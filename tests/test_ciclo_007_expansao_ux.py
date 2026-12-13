#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Testes Reais (Zero Mocks) do Ciclo 007 — Expansão Externa (TLS/HTTP), Hardening Interno SSH
(Degrau A + B) & Clareza UX (--ssh, /guia, roteamento NL vs CLI, Opção 1).
"""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.analisador_servidor import (
    _SONDAS_INTERNAS_ALLOWLIST,
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    diagnosticar_erro_ssh_amigavel,
    exportar_dossie_obsidian_md,
    formatar_dossie_obsidian_md,
    inspecionar_http_cabecalhos_alvo,
    inspecionar_tls_alvo,
    parsear_saida_http_cabecalhos,
    parsear_saida_tcp_sonda,
    validar_argv_ssh_seguro,
)
from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.console_soberano import (
    MotherMindConsoleWorker,
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    TipoRotaInteracao,
)
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
from Core.escudo_simplex import DominioOperacional
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal, ResultadoExecucaoTerminal
from Core.tui_colonia import CockpitColoniaTUI
from Spores.rede_micelial_tcp import NoServidorTCP
from main import construir_parser
from mother import MotherMind


class _EstadoLlmLoopback:
    def __init__(self, respostas_chat: List[Dict[str, Any]]) -> None:
        self.lock = threading.Lock()
        self.respostas_chat = list(respostas_chat)
        self.chamadas_chat: List[Dict[str, Any]] = []
        self.indice = 0

    def proxima_resposta(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            self.chamadas_chat.append(payload)
            idx = min(self.indice, len(self.respostas_chat) - 1)
            self.indice += 1
            return dict(self.respostas_chat[idx])


class _SilentLoopbackHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


def _criar_servidor_llm_loopback(
    respostas_chat: List[Dict[str, Any]],
    modelo: str = "qwen3.5:9b",
) -> Tuple[ThreadingHTTPServer, threading.Thread, _EstadoLlmLoopback, str]:
    estado = _EstadoLlmLoopback(respostas_chat)

    class _LlmLocalHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            if self.path == "/api/tags":
                corpo = json.dumps({"models": [{"name": modelo}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            tam = int(self.headers.get("Content-Length", "0") or "0")
            bruto = self.rfile.read(tam) if tam > 0 else b"{}"
            payload = json.loads(bruto.decode("utf-8", errors="replace"))
            resp_obj = estado.proxima_resposta(payload)
            corpo_ndjson = json.dumps(
                {
                    "model": modelo,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 120,
                    "eval_count": 32,
                },
                ensure_ascii=False,
            ).encode("utf-8") + b"\n"
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(corpo_ndjson)))
            self.end_headers()
            self.wfile.write(corpo_ndjson)

    srv = _SilentLoopbackHTTPServer(("127.0.0.1", 0), _LlmLocalHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    return srv, th, estado, url


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val == 0:
        b = b"\x00"
    else:
        b = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return _der_tlv(0x02, b)


def _der_bitstring(data: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + data)


def _der_oid(parts: Tuple[int, ...]) -> bytes:
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
        else:
            enc: List[int] = []
            v = p
            while v > 0:
                enc.append(v & 0x7F)
                v >>= 7
            for i in range(len(enc) - 1, -1, -1):
                out.append(enc[i] | (0x80 if i > 0 else 0))
    return _der_tlv(0x06, bytes(out))


def _ecdsa_p256_keygen_e_assinar(msg_bytes: bytes) -> Tuple[int, int, int, int, int]:
    """Gera par ECDSA P-256 real em stdlib pura e assina SHA-256(msg_bytes) retornando (d, qx, qy, r, s)."""
    p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a = p - 3
    gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

    def _add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if x1 == x2:
            lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
        else:
            lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def _mul(k: int, pt: Tuple[int, int]) -> Tuple[int, int]:
        res: Optional[Tuple[int, int]] = None
        cur: Optional[Tuple[int, int]] = pt
        while k > 0:
            if k & 1:
                res = _add(res, cur)
            cur = _add(cur, cur)
            k >>= 1
        assert res is not None
        return res

    d = secrets.randbelow(n - 1) + 1
    qx, qy = _mul(d, (gx, gy))
    z = int.from_bytes(hashlib.sha256(msg_bytes).digest(), "big")
    while True:
        k = secrets.randbelow(n - 1) + 1
        rx, _ = _mul(k, (gx, gy))
        r = rx % n
        if r == 0:
            continue
        s = (pow(k, -1, n) * (z + r * d)) % n
        if s != 0:
            return d, qx, qy, r, s


def _gerar_certificado_autoassinado_real(
    pasta: str,
    cn: str = "127.0.0.1",
    san_dns: Optional[str] = "localhost",
    san_ip: Optional[str] = "127.0.0.1",
    valid_from: bytes = b"250101000000Z",
    valid_to: bytes = b"350101000000Z",
    sufixo: str = "lab",
) -> Tuple[str, str]:
    """Gera certificado X.509 v3 ECDSA P-256 + chave PEM reais em Python stdlib (sem MSYS2)."""
    oid_p256 = _der_oid((1, 2, 840, 10045, 3, 1, 7))
    oid_ec_pub = _der_oid((1, 2, 840, 10045, 2, 1))
    oid_ecdsa_sha256 = _der_oid((1, 2, 840, 10045, 4, 3, 2))
    oid_cn = _der_oid((2, 5, 4, 3))
    oid_san = _der_oid((2, 5, 29, 17))

    # Gera par temporário primeiro para obter Qx, Qy e montar TBSCertificate
    d, qx, qy, _, _ = _ecdsa_p256_keygen_e_assinar(b"init")
    pub_bytes = b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")

    nome_rdn = _der_tlv(0x31, _der_tlv(0x30, oid_cn + _der_tlv(0x0C, cn.encode("utf-8"))))
    nome_der = _der_tlv(0x30, nome_rdn)
    sig_alg = _der_tlv(0x30, oid_ecdsa_sha256)
    validade = _der_tlv(0x30, _der_tlv(0x17, valid_from) + _der_tlv(0x17, valid_to))
    spki = _der_tlv(0x30, _der_tlv(0x30, oid_ec_pub + oid_p256) + _der_bitstring(pub_bytes))
    san_itens = b""
    if san_dns:
        san_itens += _der_tlv(0x82, san_dns.encode("ascii"))
    if san_ip:
        san_itens += _der_tlv(0x87, socket.inet_aton(san_ip))
    san_seq = _der_tlv(0x30, san_itens) if san_itens else b""
    exts = _der_tlv(0xA3, _der_tlv(0x30, _der_tlv(0x30, oid_san + _der_tlv(0x04, san_seq)))) if san_seq else b""

    tbs_body = (
        _der_tlv(0xA0, _der_int(2))
        + _der_int(secrets.randbelow(1 << 62) + 1)
        + sig_alg
        + nome_der
        + validade
        + nome_der
        + spki
        + exts
    )
    tbs_der = _der_tlv(0x30, tbs_body)

    # Assina o TBS real com a chave d
    p_n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    p_mod = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a_ec = p_mod - 3
    gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

    def _pt_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and (y1 + y2) % p_mod == 0:
            return None
        lam = (((3 * x1 * x1 + a_ec) * pow(2 * y1, -1, p_mod)) if x1 == x2 else ((y2 - y1) * pow(x2 - x1, -1, p_mod))) % p_mod
        x3 = (lam * lam - x1 - x2) % p_mod
        y3 = (lam * (x1 - x3) - y1) % p_mod
        return (x3, y3)

    def _pt_mul(k_s: int) -> Tuple[int, int]:
        res: Optional[Tuple[int, int]] = None
        cur: Optional[Tuple[int, int]] = (gx, gy)
        while k_s > 0:
            if k_s & 1:
                res = _pt_add(res, cur)
            cur = _pt_add(cur, cur)
            k_s >>= 1
        assert res is not None
        return res

    z = int.from_bytes(hashlib.sha256(tbs_der).digest(), "big")
    while True:
        k_r = secrets.randbelow(p_n - 1) + 1
        rx, _ = _pt_mul(k_r)
        r_sig = rx % p_n
        if r_sig == 0:
            continue
        s_sig = (pow(k_r, -1, p_n) * (z + r_sig * d)) % p_n
        if s_sig != 0:
            break

    sig_der = _der_tlv(0x30, _der_int(r_sig) + _der_int(s_sig))
    cert_der = _der_tlv(0x30, tbs_der + sig_alg + _der_bitstring(sig_der))

    ec_priv_der = _der_tlv(
        0x30,
        _der_int(1)
        + _der_tlv(0x04, d.to_bytes(32, "big"))
        + _der_tlv(0xA0, oid_p256)
        + _der_tlv(0xA1, _der_bitstring(pub_bytes)),
    )

    def _pem(rotulo: str, raw_b: bytes) -> str:
        b64 = base64.encodebytes(raw_b).decode("ascii")
        return f"-----BEGIN {rotulo}-----\n{b64}-----END {rotulo}-----\n"

    cert_path = os.path.join(pasta, f"cert_{sufixo}.pem")
    key_path = os.path.join(pasta, f"key_{sufixo}.pem")
    with open(cert_path, "w", encoding="ascii", newline="\n") as f_c:
        f_c.write(_pem("CERTIFICATE", cert_der))
    with open(key_path, "w", encoding="ascii", newline="\n") as f_k:
        f_k.write(_pem("EC PRIVATE KEY", ec_priv_der))
    return cert_path, key_path


class TestCiclo007ExpansaoUX(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp_dir.name, "hivemind_test_007.db")
        self.mother = MotherMind(db_path=self.db_path, silencioso=True)
        self.addCleanup(self._limpar_recursos)

    def _limpar_recursos(self) -> None:
        try:
            self.mother.fechar()
        finally:
            self._tmp_dir.cleanup()

    def _criar_processador(self, url_llm: str) -> Tuple[MotherMind, ProcessadorSoberanoMotherMind]:
        adapter = OllamaAdapter(
            endpoint_url=url_llm,
            modelo="qwen3.5:9b",
            timeout_segundos=5.0,
        )
        db_proc = os.path.join(self._tmp_dir.name, f"hm_proc_{os.urandom(3).hex()}.db")
        m_local = MotherMind(db_path=db_proc, silencioso=True, llm_adapter=adapter)
        m_local.policy_engine.criar_regra(
            nome="permitir_loopback_teste_007",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=("*",),
            ferramentas=("*",),
            prioridade=10,
        )
        self.addCleanup(adapter.fechar)
        self.addCleanup(m_local.fechar)
        proc = ProcessadorSoberanoMotherMind(m_local)
        return m_local, proc

    def test_1_ux_banner_boas_vindas_guia_help_e_cli_ssh_help(self) -> None:
        """Verifica banner didático do Q4, comandos /guia e /help e ajuda CLI --ssh."""
        srv, th, _est, url = _criar_servidor_llm_loopback(
            [{"modo": "RESPOSTA_DIRETA", "resposta_final": "ok"}]
        )
        try:
            m_tui, proc = self._criar_processador(url)
            worker = MotherMindConsoleWorker(proc)
            tui = CockpitColoniaTUI(
                db_path=self.db_path,
                mother=m_tui,
                console_worker=worker,
                somente_observador=False,
            )
            hist_txt = "\n".join(msg for _, msg in tui._historico_mother)
            self.assertIn("--ssh", hist_txt)
            self.assertIn("127.0.0.1", hist_txt)
            self.assertIn("/guia", hist_txt)
            self.assertIn("versoes futuras", hist_txt.lower())

            # Garante que todo o banner inicial cabe visível em 80x24 Q4 sem cortar o topo
            grid80, _ = tui.renderizar_frame_em_buffer(80, 24)
            txt_80 = "\n".join(grid80.extrair_linhas_texto())
            self.assertIn("MotherMind pronta", txt_80)
            self.assertIn("127.0.0.1", txt_80)
            self.assertIn("--ssh", txt_80)
            worker.encerrar()

            for cmd_g in ("/guia", "guia", "/exemplos"):
                r_guia = proc.processar_entrada(cmd_g)
                self.assertEqual(r_guia.rota, TipoRotaInteracao.CONTROLE_LOCAL)
                self.assertIn("[GUIA RAPIDO]", r_guia.resumo_texto)
                det_g = "\n".join(r_guia.linhas_detalhe)
                self.assertIn("--ssh", det_g)
                self.assertIn("127.0.0.1", det_g)
                self.assertIn("/dossie list", det_g)

            r_help = proc.processar_entrada("/help")
            self.assertEqual(r_help.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            det_h = "\n".join(r_help.linhas_detalhe)
            self.assertIn("/guia", det_h)
            self.assertIn("--ssh", det_h)

            parser = construir_parser()
            buf = io.StringIO()
            with self.assertRaises(SystemExit) as cm:
                old_stdout = sys.stdout
                sys.stdout = buf
                try:
                    parser.parse_args(["dossie", "run", "--help"])
                finally:
                    sys.stdout = old_stdout
            self.assertEqual(cm.exception.code, 0)
            self.assertIn("temporário", buf.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_2_roteamento_nl_vs_cli_sem_barra_e_guarda_guia(self) -> None:
        """Frases NL iniciadas por 'analisar'/'dossie'/'guia' devem ir ao ReAct/LLM e CLI exato ao parser."""
        self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("analisar", ["127.0.0.1"]))
        self.assertTrue(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra(
                "analisar", ["10.0.0.5", "--ssh", "admin@10.0.0.5"]
            )
        )
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra(
                "analisar", ["o", "servidor", "10.0.0.5", "por", "fora", "e", "por", "dentro"]
            )
        )
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra(
                "analisar", ["o", "servidor", "10.0.0.5", "--ssh", "admin@10.0.0.5"]
            )
        )
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra(
                "analisar", ["portas", "abertas", "em", "127.0.0.1"]
            )
        )
        self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("analisar", ["firewall"]))
        self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", []))
        self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["list"]))
        self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["list", "hoje"]))
        self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["1"]))
        self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["1", "tem", "alerta?"]))
        self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["run", "127.0.0.1"]))
        self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["export", "all"]))
        self.assertTrue(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra(
                "dossie", ["export", "all", "--vault", r"C:\vault"]
            )
        )
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["salvo", "tem", "alerta?"])
        )

        srv, th, est, url = _criar_servidor_llm_loopback(
            [
                {"modo": "RESPOSTA_DIRETA", "resposta_final": "Entendido em NL via ReAct."},
                {"modo": "RESPOSTA_DIRETA", "resposta_final": "Guia conceitual via ReAct."},
                {"modo": "RESPOSTA_DIRETA", "resposta_final": "Risco firewall explicado via ReAct."},
                {"modo": "RESPOSTA_DIRETA", "resposta_final": "NL com --ssh encaminhado via ReAct."},
            ]
        )
        try:
            _m, proc = self._criar_processador(url)
            r_nl = proc.processar_entrada("analisar portas abertas do servidor local e explicar")
            self.assertNotIn("ANALISAR-SINTAXE", r_nl.resumo_texto)
            self.assertTrue(r_nl.modo_motor.startswith("LLM_LOCAL_"))
            self.assertIn("NL via ReAct", r_nl.resumo_texto)

            r_guia_nl = proc.processar_entrada("guia pratico de hardening linux")
            self.assertNotIn("[GUIA RAPIDO]", r_guia_nl.resumo_texto)
            self.assertTrue(r_guia_nl.modo_motor.startswith("LLM_LOCAL_"))

            r_fw_nl = proc.processar_entrada("analisar risco de firewall em 10.0.0.5")
            self.assertNotIn("ANALISAR-SINTAXE", r_fw_nl.resumo_texto)
            self.assertEqual(len(est.chamadas_chat), 3)

            r_nl_ssh = proc.processar_entrada("analisar o servidor 10.0.0.5 --ssh admin@10.0.0.5")
            self.assertNotIn("ANALISAR-SINTAXE", r_nl_ssh.resumo_texto)
            self.assertTrue(r_nl_ssh.modo_motor.startswith("LLM_LOCAL_"))
            self.assertGreater(len(est.chamadas_chat), 3)
            self.assertTrue(
                any(
                    "DIRETRIZ SOBERANA DE FASE" in str(msg.get("content", ""))
                    for ch in est.chamadas_chat[3:]
                    for msg in ch.get("messages", [])
                )
            )
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_3_opcao_1_alvo_remoto_sem_ssh_aviso_e_zero_turno_desperdicado(self) -> None:
        """
        Opção 1: Alvo remoto sem --ssh executa FASE_EXTERNA sem gastar turno forçado
        para `conector_interno`, emite `[AVISO-SSH]` com comando pronto e exporta tip no Obsidian.
        """
        srv, th, est, url = _criar_servidor_llm_loopback(
            [
                {
                    "modo": "CONCLUIDO",
                    "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                    "fase_missao": "FASE_EXTERNA",
                    "resposta_final": "Varredura externa inicial concluida.",
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Sintese final: coleta externa feita; --ssh ausente para fase interna.",
                },
            ]
        )
        try:
            m_rem, proc = self._criar_processador(url)
            parciais: List[RespostaSoberana] = []
            resp = proc.processar_entrada(
                "/analisar 198.51.100.77",
                callback_progresso=parciais.append,
            )
            # Nenhuma chamada extra forçada para pedir `conector_interno` (apenas 2 chamadas LLM: passo 1 + síntese)
            self.assertEqual(len(est.chamadas_chat), 2)
            self.assertIn("[AVISO-SSH]", resp.resumo_texto)
            self.assertIn("--ssh usuario@198.51.100.77", resp.resumo_texto)

            detalhes_txt = "\n".join(resp.linhas_detalhe)
            self.assertIn("[AVISO-SSH]", detalhes_txt)
            self.assertIn("/analisar 198.51.100.77 --ssh usuario@198.51.100.77", detalhes_txt)
            self.assertTrue(any("[AVISO-SSH]" in p.resumo_texto for p in parciais))

            dossies = m_rem.listar_dossies_servidor(limite=5)
            self.assertGreaterEqual(len(dossies), 1)
            d0 = dossies[0]
            self.assertEqual(d0.status_interno, "SEM_CREDENCIAL_SSH")
            self.assertEqual(d0.modo_interno, "SEM_SSH")

            md_txt = formatar_dossie_obsidian_md(d0)
            self.assertIn("[!tip] Coleta Interna Remota", md_txt)
            self.assertIn("--ssh usuario@198.51.100.77", md_txt)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_4_dica_ssh_preserva_erro_bruto_e_curto_circuito_sshd_t(self) -> None:
        """[DICA-SSH] orienta erros reais OpenSSH sem ocultar stderr; `sshd -T` rc=255 não aborta transporte."""
        d1 = diagnosticar_erro_ssh_amigavel("Permission denied (publickey,keyboard-interactive).", alvo="10.0.0.8")
        self.assertIsNotNone(d1)
        self.assertIn("[DICA-SSH]", d1 or "")
        self.assertIn("--chave", d1 or "")

        d2 = diagnosticar_erro_ssh_amigavel("Host key verification failed.", alvo="10.0.0.8")
        self.assertIn("known_hosts", d2 or "")

        d3 = diagnosticar_erro_ssh_amigavel("ssh: connect to host 10.0.0.8 port 22: Connection timed out", alvo="10.0.0.8")
        self.assertIn("PORTA", d3 or "")

        res_sshd_255 = ResultadoExecucaoTerminal(
            comando=("ssh", "u@10.0.0.8", "sshd -T"),
            binario="ssh",
            returncode=255,
            stdout="",
            stderr="Missing privilege separation directory: /run/sshd",
            duracao_ms=10.0,
            timed_out=False,
            causa=CausaErroTerminal.RUNTIME_ERROR,
            classe_epigenetica=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        self.assertFalse(ConectorInternoServidor._eh_erro_transporte_ssh("sshd_config_eff", res_sshd_255))

        res_transp_255 = ResultadoExecucaoTerminal(
            comando=("ssh", "u@10.0.0.8", "uname -a"),
            binario="ssh",
            returncode=255,
            stdout="",
            stderr="ssh: connect to host 10.0.0.8 port 22: Connection refused",
            duracao_ms=10.0,
            timed_out=False,
            causa=CausaErroTerminal.NET_REFUSED_OR_DROP,
            classe_epigenetica=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        self.assertTrue(ConectorInternoServidor._eh_erro_transporte_ssh("uname", res_transp_255))

    def test_5_http_headers_cookies_cors_metodos_basic_e_servidor_real(self) -> None:
        """Valida parser WAHH 2e e inspeção HTTP real em loopback (HEAD + OPTIONS)."""
        hdrs_fortes = (
            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://app/\r\n\r\n"
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Set-Cookie: sid=xyz; HttpOnly; Secure; SameSite=Strict\r\n\r\n"
        )
        ep_ok = parsear_saida_http_cabecalhos(hdrs_fortes, porta=443, tls_ativo=True)[0]
        self.assertEqual(ep_ok.achados_seguranca, ())

        # HSTS max-age=0, WebDAV PROPFIND/MOVE/COPY e SameSite=None sem Secure
        hdrs_webdav = (
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=0\r\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Set-Cookie: cross=1; HttpOnly; SameSite=None\r\n"
            "Public: GET, PROPFIND, MOVE, COPY\r\n\r\n"
        )
        ep_wd = parsear_saida_http_cabecalhos(hdrs_webdav, porta=443, tls_ativo=True)[0]
        wd_txt = "\n".join(ep_wd.achados_seguranca)
        self.assertIn("[HTTP-HSTS-AUSENTE]", wd_txt)
        self.assertIn("[HTTP-COOKIE-SEM-SECURE]", wd_txt)
        self.assertIn("PROPFIND", wd_txt)
        self.assertIn("MOVE", wd_txt)
        self.assertIn("COPY", wd_txt)

        class _HttpSegurancaHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_HEAD(self) -> None:
                self.send_response(401)
                self.send_header("Server", "Apache/2.4.57")
                self.send_header("X-Powered-By", "PHP/8.2.0")
                self.send_header("Set-Cookie", "session=abc123; Path=/")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("WWW-Authenticate", 'Basic realm="Painel"')
                self.end_headers()

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self.send_header("Allow", "GET, HEAD, PUT, DELETE, TRACE")
                self.end_headers()

        srv = _SilentLoopbackHTTPServer(("127.0.0.1", 0), _HttpSegurancaHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            porta_http = srv.server_address[1]
            gw_h = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_http_007.db"))
            try:
                pe_h = PolicyEngine(gw_h)
                pe_h.criar_regra(
                    nome="allow_http_sonda_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(porta_http,),
                    ferramentas=("http_sonda",),
                )
                ep = inspecionar_http_cabecalhos_alvo(
                    "127.0.0.1", porta=porta_http, timeout_s=3.0, policy_engine=pe_h
                )
            finally:
                gw_h.fechar()
            self.assertIsNotNone(ep)
            assert ep is not None
            txt_ach = "\n".join(ep.achados_seguranca)
            self.assertIn("[HTTP-CSP-AUSENTE]", txt_ach)
            self.assertIn("[HTTP-CLICKJACKING-EXPOSTO]", txt_ach)
            self.assertIn("[HTTP-NOSNIFF-AUSENTE]", txt_ach)
            self.assertIn("[HTTP-COOKIE-SEM-HTTPONLY]", txt_ach)
            self.assertIn("[HTTP-COOKIE-SEM-SAMESITE]", txt_ach)
            self.assertIn("[HTTP-CORS-PERMISSIVO-CRITICO]", txt_ach)
            self.assertIn("[HTTP-METODO-PERIGOSO]", txt_ach)
            self.assertIn("[HTTP-BASIC-CLEARTEXT]", txt_ach)
            self.assertIn("[HTTP-INFO-EXPOSTA]", txt_ach)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_6_tls_real_x509_e_spore_tcp_sonda_nao_micelial(self) -> None:
        """
        Valida `inspecionar_tls_alvo` com TLS/X.509 real e `SporeChassis` `REDE_SONDA`
        contra listeners reais não-miceliais (SSH banner, HTTP) e `NoServidorTCP`.
        """
        import ssl

        cert_path, key_path = _gerar_certificado_autoassinado_real(self._tmp_dir.name)

        class _HttpsHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Server", "nginx")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()

        srv_https = _SilentLoopbackHTTPServer(("127.0.0.1", 0), _HttpsHandler)
        ctx_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_srv.load_cert_chain(certfile=cert_path, keyfile=key_path)
        srv_https.socket = ctx_srv.wrap_socket(srv_https.socket, server_side=True)
        th_https = threading.Thread(target=srv_https.serve_forever, daemon=True)
        th_https.start()

        # Servidor TCP não-micelial simulando banner SSH real em loopback
        sock_ssh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_ssh.bind(("127.0.0.1", 0))
        sock_ssh.listen(4)
        porta_ssh_sim = sock_ssh.getsockname()[1]
        parar_ssh = threading.Event()

        def _loop_ssh_banner() -> None:
            sock_ssh.settimeout(0.2)
            while not parar_ssh.is_set():
                try:
                    conn, _ = sock_ssh.accept()
                    with conn:
                        conn.sendall(b"SSH-2.0-OpenSSH_9.9_HivemindLab\r\n")
                except (socket.timeout, TimeoutError, OSError):
                    continue

        th_ssh = threading.Thread(target=_loop_ssh_banner, daemon=True)
        th_ssh.start()

        # Nó micelial real para garantir retrocompatibilidade
        no_micelial = NoServidorTCP(host="127.0.0.1", porta=0)
        porta_mic = int(no_micelial.endereco_rede.split(":")[-1])

        # Porta garantidamente fechada em loopback para testar ConnectionRefused sem travar
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_fechada:
            s_fechada.bind(("127.0.0.1", 0))
            porta_fechada = s_fechada.getsockname()[1]

        colonia = OrquestradorColoniaViva(mother=self.mother, harness=self.mother.terminal_harness)
        colonia.iniciar()

        try:
            porta_tls = srv_https.server_address[1]
            gw_tls = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_tls_007.db"))
            try:
                pe_tls = PolicyEngine(gw_tls)
                pe_tls.criar_regra(
                    nome="allow_tls_http_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(porta_tls,),
                    ferramentas=("tls_sonda", "http_sonda"),
                )
                ep_tls = inspecionar_tls_alvo(
                    "127.0.0.1", porta=porta_tls, timeout_s=3.0, policy_engine=pe_tls
                )
                self.assertIsNotNone(ep_tls)
                assert ep_tls is not None
                self.assertTrue(any("[TLS-CADEIA-NAO-CONFIAVEL]" in a for a in ep_tls.achados_seguranca))
                self.assertTrue(any("protocolo=TLS" in d for d in ep_tls.detalhes_tls))
                self.assertTrue(any("cert_sha256_prefix=" in d for d in ep_tls.detalhes_tls))

                ep_https_hdr = inspecionar_http_cabecalhos_alvo(
                    "127.0.0.1", porta=porta_tls, usar_tls=True, policy_engine=pe_tls
                )
            finally:
                gw_tls.fechar()
            self.assertIsNotNone(ep_https_hdr)
            assert ep_https_hdr is not None
            self.assertTrue(any("[HTTP-HSTS-AUSENTE]" in a for a in ep_https_hdr.achados_seguranca))

            # Onda real REDE_SONDA em SSH não-micelial, HTTPS não-micelial, NoServidorTCP e porta fechada
            self.mother.policy_engine.criar_regra(
                nome="permitir_sonda_007",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("*",),
                ferramentas=("*",),
                prioridade=10,
            )
            tarefas = [
                TarefaColonia(
                    tarefa_id="t_ssh_banner",
                    ferramenta="tcp_sonda",
                    argv=("tcp_sonda", "127.0.0.1", str(porta_ssh_sim)),
                    alvo_recurso="127.0.0.1",
                    porta=porta_ssh_sim,
                    dominio=DominioOperacional.REDE_SONDA,
                    timeout_s=4.0,
                ),
                TarefaColonia(
                    tarefa_id="t_https_tls",
                    ferramenta="tcp_sonda",
                    argv=("tcp_sonda", "127.0.0.1", str(porta_tls)),
                    alvo_recurso="127.0.0.1",
                    porta=porta_tls,
                    dominio=DominioOperacional.REDE_SONDA,
                    timeout_s=4.0,
                ),
                TarefaColonia(
                    tarefa_id="t_micelial",
                    ferramenta="tcp_sonda",
                    argv=("tcp_sonda", "127.0.0.1", str(porta_mic)),
                    alvo_recurso="127.0.0.1",
                    porta=porta_mic,
                    dominio=DominioOperacional.REDE_SONDA,
                    timeout_s=4.0,
                ),
                TarefaColonia(
                    tarefa_id="t_fechada",
                    ferramenta="tcp_sonda",
                    argv=("tcp_sonda", "127.0.0.1", str(porta_fechada)),
                    alvo_recurso="127.0.0.1",
                    porta=porta_fechada,
                    dominio=DominioOperacional.REDE_SONDA,
                    timeout_s=3.0,
                ),
            ]
            res_lote = colonia.executar_lote(tarefas, timeout_lote_s=15.0)
            self.assertEqual(len(res_lote), 4)
            res_ssh, res_https, res_mic, res_fech = res_lote

            self.assertEqual(res_ssh.causa, CausaErroTerminal.SUCESSO)
            eps_ssh = parsear_saida_tcp_sonda(res_ssh.stdout, porta_padrao=porta_ssh_sim)
            self.assertEqual(len(eps_ssh), 1)
            self.assertEqual(eps_ssh[0].servico, "ssh")
            self.assertIn("OpenSSH_9.9_HivemindLab", eps_ssh[0].banner)

            self.assertEqual(res_https.causa, CausaErroTerminal.SUCESSO)
            eps_https = parsear_saida_tcp_sonda(res_https.stdout, porta_padrao=porta_tls)
            self.assertEqual(len(eps_https), 1)
            self.assertTrue(any("[TLS-CADEIA-NAO-CONFIAVEL]" in a for a in eps_https[0].achados_seguranca))
            self.assertTrue(any("protocolo=TLS" in d for d in eps_https[0].detalhes_tls))

            self.assertEqual(res_mic.causa, CausaErroTerminal.SUCESSO)
            self.assertIn("OK", res_mic.stdout)

            self.assertNotEqual(res_fech.causa, CausaErroTerminal.SUCESSO)
        finally:
            colonia.parar(aguardar_s=2.0)
            parar_ssh.set()
            sock_ssh.close()
            th_ssh.join(timeout=2.0)
            no_micelial.encerrar()
            srv_https.shutdown()
            srv_https.server_close()
            th_https.join(timeout=2.0)

    def test_7_degrau_a_e_degrau_b_correlacao_hardening_e_retrocompatibilidade(self) -> None:
        """
        Valida allowlist SSH para 18 novas sondas (Degrau A+B), retrocompatibilidade
        de snapshots Ciclo 006 e regras de correlação de risco sem falsos positivos.
        """
        novas_sondas = (
            "sshd_config_eff", "sshd_config_file", "sysctl_hardening", "lsm_active",
            "mac_apparmor", "mac_selinux", "cron_dir", "cron_user", "ssh_user_perms",
            "passwd_accounts", "docker_sock_perm", "containers_podman", "mounts_security",
            "exports_nfs", "ld_so_preload", "net_promisc", "packet_sockets", "kernel_modules",
        )
        cfg_ref = ConfigConexaoSSH(host="10.0.0.5", usuario="audit")
        conector = ConectorInternoServidor(harness=self.mother.terminal_harness)
        for pid in novas_sondas:
            self.assertIn(pid, _SONDAS_INTERNAS_ALLOWLIST)
            argv_ssh = conector.montar_argv_ssh(cfg_ref, pid)
            self.assertEqual(validar_argv_ssh_seguro(argv_ssh, exigir_sonda_allowlist=True), argv_ssh)

        # Retrocompatibilidade com JSON do Ciclo 006 sem os novos campos
        raw_legacy_ext = {"proto": "tcp", "porta": 22, "servico": "ssh", "versao": "OpenSSH 9.6"}
        ep_leg = EndpointExterno.from_dict(raw_legacy_ext)
        self.assertEqual(ep_leg.achados_seguranca, ())
        self.assertEqual(ep_leg.detalhes_tls, ())

        raw_legacy_post = {
            "modo_coleta": "SSH_BATCHMODE",
            "status_coleta": "OK",
            "sistema_operacional": "Arch Linux",
            "kernel": "6.11.0",
            "usuario_atual": "audit",
            "uid_ou_priv": "uid=1000(audit)",
            "sudo_nopasswd": False,
        }
        post_leg = PosturaInternaSnapshot.from_dict(raw_legacy_post)
        self.assertEqual(post_leg.sshd_config_resumo, ())
        self.assertEqual(post_leg.integridade_host, ())

        # Cenário vulnerável completo (Degrau A + B)
        post_vuln = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Ubuntu 24.04 LTS",
            kernel="6.8.0-generic",
            usuario_atual="audit",
            uid_ou_priv="uid=1000(audit)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=12.0,
            sshd_config_resumo=(
                "permitrootlogin yes",
                "passwordauthentication yes",
                "permitemptypasswords yes",
                "x11forwarding yes",
            ),
            sysctl_hardening=(
                "net.ipv4.ip_forward = 1",
                "net.ipv4.conf.all.accept_redirects = 1",
                "kernel.yama.ptrace_scope = 0",
                "kernel.kptr_restrict = 0",
                "fs.protected_symlinks = 0",
                "fs.suid_dumpable = 1",
            ),
            mac_status=("lsm=lockdown,capability,yama",),
            contas_privilegiadas=(
                "[uid0] root:uid=0:/bin/bash",
                "[uid0] toor:uid=0:/bin/sh",
                "[docker_sock] srw-rw---- 1 root docker 0 nov 23 /var/run/docker.sock",
                "[ssh_perms] -rw-r--r-- 1 audit audit 411 nov 23 id_ed25519",
            ),
            montagens_seguranca=(
                "[mount] /tmp tmpfs rw,relatime",
                "[nfs_export] /srv/share *(rw,no_root_squash,insecure)",
            ),
            integridade_host=(
                "[ld_so_preload] /dev/shm/hook.so",
                "[net_promisc] eth0: <BROADCAST,MULTICAST,UP,LOWER_UP,PROMISC> promiscuity 1",
                "[packet_socket] 0000000000000000 3 0003 eth0 1000",
            ),
        )
        corr_v = CorrelatorExternoInterno.correlacionar((), post_vuln)
        alertas_txt = "\n".join(corr_v.alertas_hardening)
        for tag in (
            "[CIS/SSHD-ROOT-LOGIN]",
            "[CIS/SSHD-SENHA-ATIVA]",
            "[CIS/SSHD-SENHA-VAZIA]",
            "[CIS/SSHD-X11]",
            "[CIS/KERNEL-IP-FORWARD]",
            "[CIS/KERNEL-ICMP-REDIRECT]",
            "[CIS/KERNEL-PTRACE-ABERTO]",
            "[CIS/KERNEL-INFO-LEAK]",
            "[CIS/KERNEL-FS-LINKS]",
            "[CIS/KERNEL-SUID-DUMP]",
            "[CIS/MAC-INATIVO]",
            "[CIS/UID0-EXTRA]",
            "[ATT&CK T1611/DOCKER-SOCK-EXPOSTO]",
            "[CIS/SSH-PERMS-FRACAS]",
            "[CIS/MOUNT-SEM-NOEXEC]",
            "[CIS/NFS-EXPORT-PERMISSIVO]",
            "[ATT&CK T1574.006/LD-PRELOAD-ATIVO]",
            "[ATT&CK T1040/INTERFACE-PROMISC]",
            "[ATT&CK T1040/PACKET-SOCKET-ATIVO]",
        ):
            self.assertIn(tag, alertas_txt)

        # Cenário hardened (zero falsos positivos de hardening)
        post_hard = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Arch Linux",
            kernel="6.11.0-hardened",
            usuario_atual="audit",
            uid_ou_priv="uid=1000(audit)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=9.0,
            sshd_config_resumo=("permitrootlogin no", "passwordauthentication no", "permitemptypasswords no"),
            sysctl_hardening=(
                "net.ipv4.ip_forward = 0",
                "kernel.yama.ptrace_scope = 1",
                "kernel.dmesg_restrict = 1",
                "kernel.kptr_restrict = 2",
                "fs.protected_symlinks = 1",
                "fs.protected_hardlinks = 1",
                "fs.suid_dumpable = 0",
            ),
            mac_status=("lsm=lockdown,capability,yama,apparmor", "apparmor:42 profiles are in enforce mode"),
            contas_privilegiadas=(
                "[uid0] root:uid=0:/bin/bash",
                "[ssh_perms] -rw------- 1 audit audit 411 nov 23 id_ed25519",
                "[ssh_perms] -rw-r--r-- 1 audit audit 120 nov 23 id_ed25519.pub",
            ),
            montagens_seguranca=("[mount] /tmp tmpfs rw,nosuid,nodev,noexec",),
            integridade_host=("[lsmod] 25 módulo(s): ext4, nft_tables",),
        )
        corr_h = CorrelatorExternoInterno.correlacionar((), post_hard)
        self.assertEqual(corr_h.alertas_hardening, ())
        self.assertEqual(corr_h.risco_score, 0.0)

    def test_8_enriquecimento_automatico_e2e_ciclo_007_com_wal(self) -> None:
        """
        E2E real: `tcp_sonda` em porta HTTP loopback -> enriquecimento automático pós-FASE_EXTERNA
        descobre achados HTTP/CORS/Cookie, correlaciona com LOCAL_OS, persiste no WAL e exporta Obsidian.
        """
        class _HttpLabE2EHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Server", "LabHTTP/0.7")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()

        srv_web = _SilentLoopbackHTTPServer(("127.0.0.1", 0), _HttpLabE2EHandler)
        th_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
        th_web.start()
        porta_web = srv_web.server_address[1]

        srv_llm, th_llm, _est, url_llm = _criar_servidor_llm_loopback(
            [
                {
                    "modo": "EXECUTAR_PASSO",
                    "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                    "fase_missao": "FASE_EXTERNA",
                    "ferramenta": "tcp_sonda",
                    "args": [],
                    "alvo_recurso": "127.0.0.1",
                    "porta": porta_web,
                    "dominio": "rede",
                    "justificativa": "Sonda TCP inicial no serviço web local",
                    "deseja_mais_passos": False,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Correlação E2E Ciclo 007 concluída com CORS crítico identificado.",
                },
            ]
        )
        try:
            m_e2e, proc = self._criar_processador(url_llm)
            sys_a = proc._construir_system_prompt_react(k_max=4, auditoria_completa=False, ssh_disponivel=False)
            sys_b = proc._construir_system_prompt_react(k_max=10, auditoria_completa=True, ssh_disponivel=True)
            self.assertEqual(sys_a, sys_b)

            resp = proc.executar_analise_completa_servidor("127.0.0.1", ssh_config=None, k_max=6)
            detalhes = "\n".join(resp.linhas_detalhe)
            self.assertIn("[HTTP-CORS-PERMISSIVO-CRITICO]", detalhes)
            self.assertIn("[EXTERNO_TLS_HTTP]", detalhes)

            dossie = m_e2e.listar_dossies_servidor(limite=1)[0]
            self.assertTrue(any(any("[HTTP-CORS-PERMISSIVO-CRITICO]" in a for a in ep.achados_seguranca) for ep in dossie.superficie_externa))
            arq_md = exportar_dossie_obsidian_md(dossie, pasta_vault=os.path.join(self._tmp_dir.name, "Vault"))
            self.assertTrue(arq_md.is_file())
            self.assertIn("Hardening SSH / Sysctl / MAC", arq_md.read_text(encoding="utf-8"))

            # Enriquecimento direto a partir de endpoint descoberto via nmap (sem headers prévios)
            mapa_nmap: Dict[Tuple[str, int], EndpointExterno] = {
                ("tcp", porta_web): EndpointExterno(
                    proto="tcp", porta=porta_web, servico="http", origem_ferramenta="nmap"
                )
            }
            linhas_nmap = proc._enriquecer_superficie_externa_tls_http(
                alvo_missao="127.0.0.1",
                escopo_pinado=frozenset({"127.0.0.1"}),
                mapa_endpoints_ext=mapa_nmap,
                callback_progresso=None,
                motor_tag="TEST",
            )
            self.assertEqual(len(linhas_nmap), 1)
            self.assertTrue(any("[HTTP-CORS-PERMISSIVO-CRITICO]" in a for a in mapa_nmap[("tcp", porta_web)].achados_seguranca))

            # PolicyEngine DENY para http_sonda bloqueia inspeção complementar
            m_e2e.policy_engine.criar_regra(
                nome="negar_http_sonda_007",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=("*",),
                ferramentas=("http_sonda",),
                prioridade=1,
            )
            mapa_deny: Dict[Tuple[str, int], EndpointExterno] = {
                ("tcp", porta_web): EndpointExterno(
                    proto="tcp", porta=porta_web, servico="http", origem_ferramenta="nmap"
                )
            }
            linhas_deny = proc._enriquecer_superficie_externa_tls_http(
                alvo_missao="127.0.0.1",
                escopo_pinado=frozenset({"127.0.0.1"}),
                mapa_endpoints_ext=mapa_deny,
                callback_progresso=None,
                motor_tag="TEST",
            )
            self.assertEqual(linhas_deny, ())
            self.assertEqual(mapa_deny[("tcp", porta_web)].achados_seguranca, ())
        finally:
            srv_web.shutdown()
            srv_web.server_close()
            th_web.join(timeout=2.0)
            srv_llm.shutdown()
            srv_llm.server_close()
            th_llm.join(timeout=2.0)

    def test_9_parsers_posix_degrau_a_e_b_e_tls_em_porta_plaintext(self) -> None:
        """
        Valida parsing POSIX de todas as 18 sondas Degrau A+B via `_interpretar_saidas_extras_posix`,
        tratamento de ausências benignas e `inspecionar_tls_alvo` em porta plaintext.
        """
        def _res(cmd: str, stdout: str, rc: int = 0, stderr: str = "", causa: CausaErroTerminal = CausaErroTerminal.SUCESSO) -> ResultadoExecucaoTerminal:
            return ResultadoExecucaoTerminal(
                comando=tuple(cmd.split()),
                binario=cmd.split()[0],
                returncode=rc,
                stdout=stdout,
                stderr=stderr,
                duracao_ms=4.0,
                timed_out=False,
                causa=causa,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        saidas_posix = {
            "sshd_config_file": _res(
                "cat /etc/ssh/sshd_config",
                "#PermitRootLogin no\nPermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication yes\n",
            ),
            "sysctl_hardening": _res(
                "sysctl ...",
                "net.ipv4.ip_forward = 1\nkernel.yama.ptrace_scope = 0\n",
                rc=1,
                stderr="sysctl: cannot stat /proc/sys/foo: No such file or directory",
                causa=CausaErroTerminal.RUNTIME_ERROR,
            ),
            "lsm_active": _res("cat /sys/kernel/security/lsm", "lockdown,capability,yama"),
            "mac_selinux": _res("getenforce", "Disabled"),
            "cron_dir": _res(
                "ls -la /etc/cron.d",
                "/etc/cron.d:\ntotal 8\ndrwxr-xr-x 2 root root 4096 nov 23 .\n-rw-r--r-- 1 root root 128 nov 23 backup_job\n",
            ),
            "cron_user": _res("crontab -l", "*/5 * * * * /usr/local/bin/check.sh\n"),
            "passwd_accounts": _res(
                "cat /etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nshadowroot:x:0:0::/root:/bin/sh\n",
            ),
            "docker_sock_perm": _res(
                "ls -la /var/run/docker.sock",
                "srw-rw---- 1 root docker 0 nov 23 /var/run/docker.sock\n",
            ),
            "ssh_user_perms": _res(
                "ls -la ~/.ssh",
                "total 12\ndrwx------ 2 audit audit 4096 nov 23 .\n-rw-r--r-- 1 audit audit 411 nov 23 id_ed25519\n",
            ),
            "mounts_security": _res(
                "findmnt -rn",
                "/ /dev/sda1 ext4 rw,relatime\n/tmp tmpfs tmpfs rw,nosuid,nodev\n/dev/shm tmpfs tmpfs rw,nosuid,nodev,noexec\n",
            ),
            "exports_nfs": _res("cat /etc/exports", "/srv/nfs *(rw,sync,no_root_squash)\n"),
            "ld_so_preload": _res("cat /etc/ld.so.preload", "/tmp/rootkit.so\n"),
            "net_promisc": _res(
                "ip -d link show",
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP,PROMISC> mtu 1500\n    link/ether 00:11:22:33:44:55 promiscuity 1\n",
            ),
            "packet_sockets": _res(
                "cat /proc/net/packet",
                "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\nffff8880 2      3    0003   2     1 0      0      12345\n",
            ),
            "kernel_modules": _res(
                "lsmod",
                "Module                  Size  Used by\nnft_tables            245760  2\next4                 999424  1\n",
            ),
            "containers_podman": _res("podman ps -a", "abcdef012345 alpine:latest Up 2h\n"),
        }

        parsed = ConectorInternoServidor._interpretar_saidas_extras_posix(saidas_posix)
        self.assertIn("permitrootlogin yes", parsed["sshd_config_resumo"])
        self.assertIn("net.ipv4.ip_forward = 1", parsed["sysctl_hardening"])
        self.assertIn("kernel.yama.ptrace_scope = 0", parsed["sysctl_hardening"])
        self.assertTrue(any("backup_job" in c for c in parsed["cron_extra"]))
        self.assertTrue(any("[uid0] shadowroot:uid=0:/bin/sh" in c for c in parsed["contas_privilegiadas"]))
        self.assertTrue(any("[mount] /tmp tmpfs rw,nosuid,nodev" in m for m in parsed["montagens_seguranca"]))
        self.assertTrue(any("[ld_so_preload]" in i for i in parsed["integridade_host"]))
        self.assertTrue(any("[net_promisc] eth0:" in i for i in parsed["integridade_host"]))
        self.assertTrue(any("[packet_socket]" in i for i in parsed["integridade_host"]))
        self.assertTrue(any("[lsmod] 2 módulo(s): nft_tables, ext4" in i for i in parsed["integridade_host"]))

        snap = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Arch Linux",
            kernel="6.11.0",
            usuario_atual="audit",
            uid_ou_priv="uid=1000(audit)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=10.0,
            cron_e_timers=parsed["cron_extra"],
            containers_resumo=parsed["containers_podman"],
            sshd_config_resumo=parsed["sshd_config_resumo"],
            sysctl_hardening=parsed["sysctl_hardening"],
            mac_status=parsed["mac_status"],
            contas_privilegiadas=parsed["contas_privilegiadas"],
            montagens_seguranca=parsed["montagens_seguranca"],
            integridade_host=parsed["integridade_host"],
        )
        corr = CorrelatorExternoInterno.correlacionar((), snap)
        al_str = "\n".join(corr.alertas_hardening)
        self.assertIn("[CIS/SSHD-ROOT-LOGIN]", al_str)
        self.assertIn("[CIS/UID0-EXTRA]", al_str)
        self.assertIn("[CIS/SSH-PERMS-FRACAS]", al_str)
        self.assertIn("[CIS/MOUNT-SEM-NOEXEC]", al_str)
        self.assertIn("[CIS/NFS-EXPORT-PERMISSIVO]", al_str)
        self.assertIn("[ATT&CK T1574.006/LD-PRELOAD-ATIVO]", al_str)
        self.assertIn("[ATT&CK T1040/INTERFACE-PROMISC]", al_str)
        self.assertIn("[ATT&CK T1040/PACKET-SOCKET-ATIVO]", al_str)

        # Ausência opcional benigna não gera ruído fatal; sonda core mantém diagnóstico
        self.assertTrue(
            ConectorInternoServidor._eh_ausencia_opcional_benigna(
                "ld_so_preload",
                _res("cat /etc/ld.so.preload", "", rc=1, stderr="cat: /etc/ld.so.preload: No such file or directory", causa=CausaErroTerminal.RUNTIME_ERROR),
            )
        )
        self.assertFalse(
            ConectorInternoServidor._eh_ausencia_opcional_benigna(
                "uname",
                _res("uname -a", "", rc=1, stderr="error", causa=CausaErroTerminal.RUNTIME_ERROR),
            )
        )

        # `inspecionar_tls_alvo` em porta TCP plaintext retorna None sem vazar socket
        srv_plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_plain.bind(("127.0.0.1", 0))
        srv_plain.listen(2)
        p_plain = srv_plain.getsockname()[1]
        parar_p = threading.Event()

        def _plain_loop() -> None:
            srv_plain.settimeout(0.2)
            while not parar_p.is_set():
                try:
                    c, _ = srv_plain.accept()
                    with c:
                        c.sendall(b"220 plain-smtp.local ESMTP\r\n")
                except (socket.timeout, TimeoutError, OSError):
                    continue

        th_p = threading.Thread(target=_plain_loop, daemon=True)
        th_p.start()
        try:
            gw_p = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_plain_007.db"))
            try:
                pe_p = PolicyEngine(gw_p)
                pe_p.criar_regra(
                    nome="allow_tls_plain_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(p_plain,),
                    ferramentas=("tls_sonda",),
                )
                self.assertIsNone(
                    inspecionar_tls_alvo("127.0.0.1", porta=p_plain, timeout_s=1.0, policy_engine=pe_p)
                )
            finally:
                gw_p.fechar()
        finally:
            parar_p.set()
            srv_plain.close()
            th_p.join(timeout=2.0)

    def test_10_tls_expirado_hostname_divergente_pfs_e_correcao_degrau_ab(self) -> None:
        """
        Valida em sockets TLS reais:
        - `[TLS-CERT-EXPIRADO]` e extração X.509 DER mesmo quando `CERT_REQUIRED` rejeita;
        - `[TLS-HOSTNAME-DIVERGENTE]` para CN/SAN incompatível com o alvo;
        - `[TLS-SEM-PFS]` + `[TLS-CIFRA-FRACA]` via handshake diagnóstico real (`AECDH-AES256-SHA`);
        - Correções Degrau A+B (`sshd_config` `#` / `Match`, `net_promisc` único, `packet_sockets`,
          `sysctl` `accept_source_route`/`syncookies`/`randomize_va_space` e guarda Win32 `~/.ssh`).
        """
        import ssl

        # 1. Certificado X.509 expirado real (valid_to=220101000000Z)
        cert_exp, key_exp = _gerar_certificado_autoassinado_real(
            self._tmp_dir.name,
            valid_from=b"200101000000Z",
            valid_to=b"220101000000Z",
            sufixo="exp",
        )
        srv_exp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_exp.bind(("127.0.0.1", 0))
        srv_exp.listen(2)
        p_exp = srv_exp.getsockname()[1]
        ctx_exp = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_exp.load_cert_chain(certfile=cert_exp, keyfile=key_exp)
        parar_exp = threading.Event()

        def _srv_exp() -> None:
            srv_exp.settimeout(0.2)
            while not parar_exp.is_set():
                try:
                    c, _ = srv_exp.accept()
                    with ctx_exp.wrap_socket(c, server_side=True) as ss:
                        ss.recv(16)
                except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
                    continue

        th_exp = threading.Thread(target=_srv_exp, daemon=True)
        th_exp.start()
        try:
            gw_exp = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_exp_007.db"))
            try:
                pe_exp = PolicyEngine(gw_exp)
                pe_exp.criar_regra(
                    nome="allow_tls_exp_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(p_exp,),
                    ferramentas=("tls_sonda",),
                )
                ep_exp = inspecionar_tls_alvo(
                    "127.0.0.1", porta=p_exp, timeout_s=3.0, policy_engine=pe_exp
                )
            finally:
                gw_exp.fechar()
            self.assertIsNotNone(ep_exp)
            assert ep_exp is not None
            self.assertTrue(any("[TLS-CERT-EXPIRADO]" in a for a in ep_exp.achados_seguranca))
            self.assertTrue(any("cn=127.0.0.1" == d for d in ep_exp.detalhes_tls))
            self.assertTrue(any(d.startswith("expira_em_dias=-") for d in ep_exp.detalhes_tls))
        finally:
            parar_exp.set()
            srv_exp.close()
            th_exp.join(timeout=2.0)

        # 2. Certificado com hostname divergente (CN=outro.interno, SAN=DNS:outro.interno)
        cert_mis, key_mis = _gerar_certificado_autoassinado_real(
            self._tmp_dir.name,
            cn="outro.interno",
            san_dns="outro.interno",
            san_ip=None,
            sufixo="mis",
        )
        srv_mis = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_mis.bind(("127.0.0.1", 0))
        srv_mis.listen(2)
        p_mis = srv_mis.getsockname()[1]
        ctx_mis = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_mis.load_cert_chain(certfile=cert_mis, keyfile=key_mis)
        parar_mis = threading.Event()

        def _srv_mis() -> None:
            srv_mis.settimeout(0.2)
            while not parar_mis.is_set():
                try:
                    c, _ = srv_mis.accept()
                    with ctx_mis.wrap_socket(c, server_side=True) as ss:
                        ss.recv(16)
                except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
                    continue

        th_mis = threading.Thread(target=_srv_mis, daemon=True)
        th_mis.start()
        try:
            gw_mis = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_mis_007.db"))
            try:
                pe_mis = PolicyEngine(gw_mis)
                pe_mis.criar_regra(
                    nome="allow_tls_mis_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(p_mis,),
                    ferramentas=("tls_sonda",),
                )
                ep_mis = inspecionar_tls_alvo(
                    "127.0.0.1",
                    porta=p_mis,
                    timeout_s=3.0,
                    hostname_sni="alvo.interno",
                    policy_engine=pe_mis,
                )
            finally:
                gw_mis.fechar()
            self.assertIsNotNone(ep_mis)
            assert ep_mis is not None
            self.assertTrue(any("[TLS-HOSTNAME-DIVERGENTE]" in a for a in ep_mis.achados_seguranca))
            self.assertTrue(any("cn=outro.interno" == d for d in ep_mis.detalhes_tls))
        finally:
            parar_mis.set()
            srv_mis.close()
            th_mis.join(timeout=2.0)

        # 3. Cifra fraca sem PFS (`AECDH-AES256-SHA`, TLSv1.2) via fallback diagnóstico
        srv_pfs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_pfs.bind(("127.0.0.1", 0))
        srv_pfs.listen(2)
        p_pfs = srv_pfs.getsockname()[1]
        ctx_pfs = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_pfs.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx_pfs.set_ciphers("AECDH-AES256-SHA:@SECLEVEL=0")
        parar_pfs = threading.Event()

        def _srv_pfs() -> None:
            srv_pfs.settimeout(0.2)
            while not parar_pfs.is_set():
                try:
                    c, _ = srv_pfs.accept()
                    with ctx_pfs.wrap_socket(c, server_side=True) as ss:
                        ss.recv(16)
                except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
                    continue

        th_pfs = threading.Thread(target=_srv_pfs, daemon=True)
        th_pfs.start()
        try:
            gw_pfs = GerenciadorSQLiteWAL(os.path.join(self._tmp_dir.name, "pol_pfs_007.db"))
            try:
                pe_pfs = PolicyEngine(gw_pfs)
                pe_pfs.criar_regra(
                    nome="allow_tls_pfs_007",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(p_pfs,),
                    ferramentas=("tls_sonda",),
                )
                ep_pfs = inspecionar_tls_alvo(
                    "127.0.0.1", porta=p_pfs, timeout_s=3.0, policy_engine=pe_pfs
                )
            finally:
                gw_pfs.fechar()
            self.assertIsNotNone(ep_pfs)
            assert ep_pfs is not None
            self.assertTrue(any("[TLS-SEM-PFS]" in a for a in ep_pfs.achados_seguranca))
            self.assertTrue(any("[TLS-CIFRA-FRACA]" in a for a in ep_pfs.achados_seguranca))
        finally:
            parar_pfs.set()
            srv_pfs.close()
            th_pfs.join(timeout=2.0)

        # 4. Degrau A+B correções: sshd inline comment + Match, net_promisc único, packet_sockets agregado, sysctl extra
        def _res_px(cmd: str, stdout: str) -> ResultadoExecucaoTerminal:
            return ResultadoExecucaoTerminal(
                comando=tuple(cmd.split()),
                binario=cmd.split()[0],
                returncode=0,
                stdout=stdout,
                stderr="",
                duracao_ms=2.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        parsed_fix = ConectorInternoServidor._interpretar_saidas_extras_posix(
            {
                "sshd_config_file": _res_px(
                    "cat /etc/ssh/sshd_config",
                    "PermitRootLogin yes # temporario\nMatch Address 127.0.0.1\n  PermitEmptyPasswords yes\n",
                ),
                "sysctl_hardening": _res_px(
                    "sysctl",
                    "net.ipv4.conf.all.accept_source_route = 1\n"
                    "net.ipv4.tcp_syncookies = 0\n"
                    "kernel.randomize_va_space = 1\n",
                ),
                "net_promisc": _res_px(
                    "ip -d link show",
                    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP,PROMISC> mtu 1500\n"
                    "    link/ether 00:11:22:33:44:55 promiscuity 1\n",
                ),
                "packet_sockets": _res_px(
                    "cat /proc/net/packet",
                    "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
                    "ffff8880 2      3    0800   2     1 0      0      1001\n"
                    "ffff8881 2      3    0806   2     1 0      0      1002\n"
                    "ffff8882 2      3    888e   2     1 0      0      1003\n",
                ),
            }
        )
        self.assertIn("permitrootlogin yes", parsed_fix["sshd_config_resumo"])
        self.assertFalse(any("permitemptypasswords" in s for s in parsed_fix["sshd_config_resumo"]))
        self.assertEqual(len([x for x in parsed_fix["integridade_host"] if x.startswith("[net_promisc]")]), 1)

        snap_fix = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Arch Linux",
            kernel="6.11.0",
            usuario_atual="audit",
            uid_ou_priv="uid=1000(audit)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=5.0,
            sshd_config_resumo=parsed_fix["sshd_config_resumo"],
            sysctl_hardening=parsed_fix["sysctl_hardening"],
            integridade_host=parsed_fix["integridade_host"],
        )
        corr_fix = CorrelatorExternoInterno.correlacionar((), snap_fix)
        al_fix = "\n".join(corr_fix.alertas_hardening)
        self.assertIn("[CIS/SSHD-ROOT-LOGIN]", al_fix)
        self.assertNotIn("[CIS/SSHD-SENHA-VAZIA]", al_fix)
        self.assertIn("[CIS/KERNEL-SOURCE-ROUTE]", al_fix)
        self.assertIn("[CIS/KERNEL-SEM-SYNCOOKIES]", al_fix)
        self.assertIn("[CIS/KERNEL-ASLR-FRACO]", al_fix)
        self.assertEqual(sum(1 for n, _, _ in corr_fix.fatores_risco if n == "interface_promisc"), 1)
        self.assertEqual(sum(1 for n, _, _ in corr_fix.fatores_risco if n == "packet_socket_ativo"), 1)
        if sys.platform == "win32":
            self.assertEqual(ConectorInternoServidor._inspecionar_dir_ssh_local(), [])


if __name__ == "__main__":
    unittest.main()
