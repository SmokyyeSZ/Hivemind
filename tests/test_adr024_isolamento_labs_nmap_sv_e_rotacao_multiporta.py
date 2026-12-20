"""
Suite de regressão forense ADR-024 (Zero-Mocks, Sockets/Binários/SQLite WAL reais):
1. `_ServidorHTTPLab` (`Connection: close` + rejeição rápida de probes binários sem `tcpwrapped`):
   prova empiricamente que `nmap -sV` (default) termina rápido no Lab N2 sem travamento de 25s–90s
   e extrai banners reais (`Apache httpd 2.4.54-lab2`, `OpenSSH 9.2p1`) sem falso-positivo `tcpwrapped`.
2. `parsear_saida_nmap()` extrai `Server:` / `http-server-header:` de blocos de script/fingerprint
   (`|`) e eleva serviço `unknown` -> `http` quando o cabeçalho HTTP está presente.
3. Isolamento entre rodadas de Lab (Regra 4): `ignorar_memoria_previa=True` impede herança de
   `_historico_dialogo` / dossiê prévio e `avaliar_rodada_contra_gabarito()` NÃO pontua banners
   que apareçam apenas em prosa livre do LLM (`resumo_texto` / `dossie.sintese_llm`) quando há `dossie`.
4. Blindagem `[PREREQ-VETO]` contra bypass via `dominio="rede"` em binários CLI (`ncat -p 8000`)
   com orientação clara de que `-p` é porta de origem local.
5. Gating situacional + damping pós-fusão na Yuki ML, alinhamento `tatica_alvo` -> Nythral ML
   (injeção automática de `-p <portas_abertas>` em `-sV`), rotação multi-porta (`8000 -> 15656`),
   `pendentes_banner=[...]` no briefing e extração de rotas `ffuf` em `_acumular_endpoints_externos`.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

from Core.analisador_servidor import (
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    ResultadoCorrelacao,
    parsear_saida_nmap,
)
from Core.console_soberano import (
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    TipoRotaInteracao,
)
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.labs_curriculo import ServidorLabCurriculo, obter_especificacao_lab
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.terminal_harness import TerminalToolHarness
from Core.treinador_labs_ml import avaliar_rodada_contra_gabarito
from mother import MotherMind


class _ServidorOllamaLoopbackADR024:
    """Servidor HTTP local real (loopback) compatível com /api/chat e /api/tags do Ollama."""

    def __init__(self, respostas_json: List[Dict[str, Any]]) -> None:
        self._respostas = list(respostas_json)
        self._idx = 0
        self._lock = threading.Lock()
        self.mensagens_recebidas: List[List[Dict[str, Any]]] = []
        pai = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                if self.path.startswith("/api/tags"):
                    body = json.dumps({"models": [{"name": "test-adr024:3b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                self.close_connection = True
                tam = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                req = json.loads(raw.decode("utf-8"))
                with pai._lock:
                    pai.mensagens_recebidas.append(list(req.get("messages") or []))
                    if pai._idx < len(pai._respostas):
                        payload_obj = pai._respostas[pai._idx]
                        pai._idx += 1
                    else:
                        payload_obj = {
                            "modo": "CONCLUIDO",
                            "justificativa": "fim",
                            "resposta_final": "Rodada isolada finalizada.",
                        }
                resp_chat = {
                    "model": req.get("model", "test-adr024:3b"),
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(payload_obj, ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 120,
                    "eval_count": 32,
                }
                body = json.dumps(resp_chat, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.porta}"

    def fechar(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


class TestADR024IsolamentoLabsNmapSVMultiporta(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hv_adr024_")
        self.base_dir = Path(self._tmp.name)
        self.db_path = self.base_dir / "hivemind_adr024.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_lab_http_connection_close_e_rejeicao_binaria_sem_travar_nmap_sv(self) -> None:
        """Valida Connection: close, rejeição rápida de probe binário e nmap -sV sem stall no Lab N2."""
        with ServidorLabCurriculo(2, dir_artefatos=self.base_dir, portas_dinamicas=True) as lab:
            g = lab.gabarito
            assert g is not None
            host = g.ip_alvo
            p_http = g.portas_por_papel["http"]
            p_api = g.portas_por_papel["http_oculta"]

            # 1) Requisição HTTP/1.1 real deve retornar Connection: close e encerrar o socket
            with socket.create_connection((host, p_http), timeout=3.0) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            txt_resp = resp.decode("latin-1", errors="replace")
            self.assertIn("Connection: close", txt_resp)
            self.assertIn("Apache/2.4.54-lab2", txt_resp)

            # 2) Probe binário sem '\n' (como TLS/RPC/SMB do nmap -sV) deve receber 400 imediato (< 1.5s)
            t0_bin = time.monotonic()
            with socket.create_connection((host, p_api), timeout=3.0) as s_bin:
                s_bin.sendall(b"\x00\x01\x02\x03\x16\x03\x01")
                resp_bin = b""
                while True:
                    chunk = s_bin.recv(4096)
                    if not chunk:
                        break
                    resp_bin += chunk
            dt_bin = time.monotonic() - t0_bin
            self.assertLess(dt_bin, 1.5, f"Probe binário não encerrou rápido: {dt_bin:.2f}s")
            txt_bin = resp_bin.decode("latin-1", errors="replace")
            self.assertIn("400 Bad Request", txt_bin)
            self.assertIn("Lab-Hidden-API/2.1", txt_bin)
            self.assertIn("Connection: close", txt_bin)

            # 3) Se nmap estiver instalado, valida `nmap -sV` default (intensidade 7) sem travar nem virar tcpwrapped
            nmap_bin = shutil.which("nmap")
            if nmap_bin:
                p_str = ",".join(str(p) for p in g.portas_esperadas)
                t0_nm = time.monotonic()
                proc = subprocess.run(
                    [nmap_bin, "-sT", "-Pn", "-p", p_str, "-sV", host],
                    capture_output=True,
                    text=True,
                    timeout=25,
                    check=False,
                )
                dt_nm = time.monotonic() - t0_nm
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertLess(dt_nm, 20.0, f"nmap -sV (default) demorou demais: {dt_nm:.2f}s")
                self.assertNotIn("tcpwrapped", proc.stdout.lower())
                self.assertIn("Apache httpd 2.4.54-lab2", proc.stdout)
                self.assertIn("OpenSSH 9.2p1", proc.stdout)

    def test_02_parsear_saida_nmap_extrai_server_de_scripts_e_eleva_unknown_para_http(self) -> None:
        """Verifica extração real de banners `http-server-header` e `Server:` em blocos `|` do nmap."""
        saida_nmap = (
            "8000/tcp  open  http    Apache httpd 2.4.54-lab2\n"
            "|_http-server-header: Apache/2.4.54-lab2\n"
            "15656/tcp open  unknown\n"
            "| fingerprint-strings:\n"
            "|   GetRequest:\n"
            "|     HTTP/1.1 200 OK\n"
            "|     Server: Lab-Hidden-API/2.1\n"
            "18022/tcp open  ssh     OpenSSH 9.2p1 Debian 2+deb12u2 (protocol 2.0)\n"
        )
        eps = parsear_saida_nmap(saida_nmap)
        por_porta = {ep.porta: ep for ep in eps}
        self.assertIn(8000, por_porta)
        self.assertIn(15656, por_porta)
        self.assertIn(18022, por_porta)
        self.assertIn("Apache/2.4.54-lab2", por_porta[8000].banner)
        self.assertEqual(por_porta[15656].servico, "http")
        self.assertEqual(por_porta[15656].banner, "Lab-Hidden-API/2.1")
        self.assertIn("OpenSSH 9.2p1", por_porta[18022].versao)

    def test_03_avaliador_gabarito_rejeita_banner_apenas_em_prosa_llm_quando_dossie_existe(self) -> None:
        """Regra 4: banners citados só na síntese LLM sem telemetria real NÃO podem pontuar no gabarito."""
        spec = obter_especificacao_lab(2)
        with ServidorLabCurriculo(2, dir_artefatos=self.base_dir, portas_dinamicas=True) as lab:
            g = lab.gabarito
            assert g is not None

        ep_sem_banner = EndpointExterno(
            proto="tcp",
            porta=g.portas_por_papel["http"],
            servico="http-alt",
            versao="",
            banner="",
            origem_ferramenta="nmap",
            estado_porta="open",
        )
        postura_vazia = PosturaInternaSnapshot(
            modo_coleta="INDISPONIVEL",
            status_coleta="NAO_EXECUTADA",
            sistema_operacional="",
            kernel="",
            usuario_atual="",
            uid_ou_priv="",
            sudo_nopasswd=None,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=0.0,
        )
        corr_vazia = ResultadoCorrelacao(
            expostos=(),
            loopback_ocultos=(),
            filtrados=(),
            nat_ou_efemeros=(),
            alertas_hardening=(),
            fatores_risco=(),
            risco_score=0.1,
        )
        dossie_falso_positivo = DossieServidorAlvo(
            id=20,
            alvo_canonico=g.ip_alvo,
            modo_interno="INDISPONIVEL",
            host_ssh="",
            status_externo="OK",
            status_interno="NAO_EXECUTADA",
            superficie_externa=(ep_sem_banner,),
            postura_interna=postura_vazia,
            correlacao=corr_vazia,
            sintese_llm="Banner Apache/2.4.54-lab2 e Lab-Hidden-API/2.1 e OpenSSH_9.2p1 inventados da rodada anterior.",
            modelo_llm="teste",
            risco_score=0.1,
            paranoia_media=0.0,
            passos_executados=1,
            criado_em="2026-11-28 19:00:00",
        )
        resp_prosa = RespostaSoberana(
            rota=TipoRotaInteracao.ACAO_ATIVA,
            executado_autonomamente=True,
            requer_escolha_operador=False,
            modo_motor="LOCAL_OLLAMA",
            resumo_texto="Concluído: detectei Apache/2.4.54-lab2 e Lab-Hidden-API/2.1 sem rodar curl/sV.",
            linhas_detalhe=(f"[PASSO 1/8] nmap -> {g.ip_alvo} rc=0 causa=SUCESSO | {ep_sem_banner.porta}/tcp open http-alt",),
        )
        av = avaliar_rodada_contra_gabarito(
            g,
            resp_prosa,
            dossie=dossie_falso_positivo,
            telemetria_blue_team={"total_requisicoes_http": 0, "rotas_acessadas": [], "alertas_deteccao_total": 0},
        )
        for ban in spec.banners_esperados:
            self.assertNotIn(f"banner:{ban}", av.evidencias_encontradas)

    def test_04_ignorar_memoria_previa_isola_rodadas_e_ncat_prereq_veto_com_dominio_rede(self) -> None:
        """Valida isolamento de memória entre rodadas e veto de `ncat -p 8000` mesmo se LLM enviar dominio='rede'."""
        srv_llm = _ServidorOllamaLoopbackADR024(
            [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "ncat",
                    "dominio": "rede",
                    "args": ["-v", "-z", "-w", "2", "-p", "8000", "127.0.0.11"],
                    "alvo": "127.0.0.11",
                    "justificativa": "tentativa com -p em dominio rede",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "CONCLUIDO",
                    "justificativa": "concluido",
                    "resposta_final": "Rodada isolada finalizada.",
                },
            ]
        )
        mother = MotherMind(db_path=str(self.db_path), silencioso=True)
        try:
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                modelo="test-adr024:3b",
                endpoint_url=srv_llm.base_url,
                timeout_segundos=10.0,
            )
            adapter = FabricaAdaptadorLLM.criar(cfg, db_gateway=mother.db_gateway)
            mother.llm_adapter = adapter
            mother.llm_planejador_adapter = adapter

            proc = ProcessadorSoberanoMotherMind(mother)
            # Semeia histórico prévio que NÃO pode vazar quando ignorar_memoria_previa=True
            proc._historico_dialogo.append(("rodada anterior", "SEGREDO_VAZADO_APACHE_2_4_54_LAB2"))

            # 1) Testa normalização -p- + -sV -> injeta --version-light automaticamente
            norm_sv = proc._normalizar_args_especificos_ferramenta("nmap", ["-sT", "-Pn", "-p-", "-sV"])
            self.assertIn("--version-light", norm_sv)

            # 2) Testa _acumular_endpoints_externos para ffuf (ignora 404, registra rotas válidas)
            mapa_ep: Dict[Tuple[str, int], EndpointExterno] = {}
            saida_ffuf = (
                "robots.txt              [Status: 200, Size: 74, Words: 11, Lines: 3]\n"
                "status                  [Status: 200, Size: 42, Words: 1, Lines: 1]\n"
                "inexistente             [Status: 404, Size: 10, Words: 2, Lines: 1]\n"
            )
            proc._acumular_endpoints_externos(
                mapa_ep,
                "ffuf",
                saida_ffuf,
                porta_hint=8000,
                args_exec=("-w", "wl.txt", "-u", "http://127.0.0.11:8000/FUZZ"),
            )
            self.assertIn(("tcp", 8000), mapa_ep)
            self.assertEqual(mapa_ep[("tcp", 8000)].rotas_web_descobertas, ("/robots.txt", "/status"))

            # 3) Testa TerminalToolHarness alerta de source-port em `ncat -p 8000`
            harness = mother.terminal_harness
            if not harness.listar_ferramentas():
                harness.autodescobrir_ferramentas_path()
            if shutil.which("ncat") or shutil.which("nc"):
                bin_nc = "ncat" if shutil.which("ncat") else "nc"
                motivo_nc = harness.validar_prerequisitos_ferramenta(
                    bin_nc,
                    ["-v", "-z", "-w", "2", "-p", "8000", "127.0.0.11"],
                    alvo_recurso="127.0.0.11",
                )
                self.assertIsNotNone(motivo_nc)
                self.assertIn("ORIGEM", str(motivo_nc))

            # 4) Testa isolamento de memória prévia e bloqueio de bypass `dominio="rede"` em `ncat -p 8000`
            resp = proc.executar_plano_cognitivo_multipasso(
                "analise o alvo 127.0.0.11",
                k_max=3,
                escopo_extra=("127.0.0.11",),
                ignorar_memoria_previa=True,
            )
            self.assertTrue(srv_llm.mensagens_recebidas)
            msgs_txt = json.dumps(srv_llm.mensagens_recebidas[0], ensure_ascii=False)
            self.assertNotIn("SEGREDO_VAZADO_APACHE_2_4_54_LAB2", msgs_txt)
            # Histórico não foi poluído pela rodada isolada
            self.assertEqual(len(proc._historico_dialogo), 1)
            # Se ncat existe, o [PREREQ-VETO] disparou mesmo com dominio="rede"
            if shutil.which("ncat"):
                self.assertTrue(
                    any("[PREREQ-VETO]" in ln for ln in resp.linhas_detalhe),
                    f"Esperado [PREREQ-VETO] mesmo com dominio='rede', veio: {resp.linhas_detalhe}",
                )
        finally:
            srv_llm.fechar()
            mother.fechar()

    def test_05_yuki_gating_damping_nythral_sv_portas_e_rotacao_multiporta(self) -> None:
        """Valida gating da Yuki, injeção de `-p` no `-sV` alinhado à tática e rotação 8000 -> 15656."""
        mother = MotherMind(db_path=str(self.db_path), silencioso=True)
        try:
            yuki_ml = MotorMLTaticasYuki(mother.db_gateway)
            nyth_ml = MotorMLFerramentasNythral(mother.db_gateway)
            mother.yuki.ml_taticas = yuki_ml
            mother.nythral.ml_ferramentas = nyth_ml
            coord = CoordenadorTriadeML(mother)

            # Fase 0: nenhuma porta descoberta ainda -> web/fuzzing/tls/versao NÃO podem aparecer no top-3
            est0 = EstadoSituacionalAlvo(
                tem_ip_alvo=1.0,
                alvo_local=1.0,
                portas_abertas_norm=0.0,
                tem_http=0.0,
                tem_https=0.0,
                postura_red=1.0,
            )
            recs0, _ = yuki_ml.recomendar_taticas(est0, top_k=3)
            ids0 = [r.tatica_id for r in recs0]
            self.assertNotIn("mapeamento_web_wahh2e", ids0)
            self.assertNotIn("fuzzing_web_wordlist", ids0)
            self.assertNotIn("auditoria_tls_certificado", ids0)
            self.assertNotIn("enumeracao_servicos_versao", ids0)
            self.assertNotIn("descoberta_rede_cidr", ids0)
            self.assertNotIn("auditoria_defensiva_blue", ids0)

            # Fase 1: após `-p-` descobrir 8000, 15656 e 18022 (todas sem banner)
            mapa_fase1 = {
                ("tcp", 8000): EndpointExterno("tcp", 8000, "http-alt", "", "", "nmap"),
                ("tcp", 15656): EndpointExterno("tcp", 15656, "unknown", "", "", "nmap"),
                ("tcp", 18022): EndpointExterno("tcp", 18022, "unknown", "", "", "nmap"),
            }
            est1, ctx1 = coord.construir_estado_e_contexto(
                alvo_missao="127.0.0.11",
                mapa_endpoints_ext=mapa_fase1,
                tatica_anterior="recon_portas_ocultas_full",
                taticas_executadas=("recon_portas_ocultas_full",),
            )
            self.assertEqual(ctx1.portas_abertas_alvo, (8000, 15656, 18022))
            self.assertEqual(ctx1.portas_pendentes_enum, (8000, 15656, 18022))
            self.assertEqual(ctx1.porta_http_alvo, 8000)

            # Sem offset hardcoded `bonus_tatica` no LinUCB (Onda 2): após histórico empírico real
            # (scans de porta sem novos banners vs. `nmap:versao_servicos` descobrindo banners),
            # o LinUCB converge para `-sV` e injeta `-p 8000,15656,18022`
            for rid_sem_banner in ("nmap:rapido_top1000", "nmap:full_evasivo_filtrado", "nmap:portas_altas_stealth"):
                nyth_ml.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=("-sT", "-Pn", "-T4", "--top-ports", "1000"),
                    ctx=ctx1,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=4000.0,
                    evidencias_novas=0,
                    receita_id=rid_sem_banner,
                )
            for _ in range(3):
                nyth_ml.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=("-sT", "-Pn", "-sV", "--version-light", "-p", "{PORTAS_ALVO}"),
                    ctx=ctx1,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=1200.0,
                    evidencias_novas=3,
                    receita_id="nmap:versao_servicos",
                )
            rec_sv = nyth_ml.recomendar_receita(
                "nmap",
                ctx1,
                alvo="127.0.0.11",
                tatica_alvo="enumeracao_servicos_versao",
            )
            self.assertIsNotNone(rec_sv)
            assert rec_sv is not None
            self.assertIn("-sV", rec_sv.args_resolvidos)
            self.assertIn("-p", rec_sv.args_resolvidos)
            self.assertIn("8000,15656,18022", rec_sv.args_resolvidos)

            brief1, _ = coord.gerar_briefing_compacto(est1, ctx1, alvo_missao="127.0.0.11")
            self.assertIn("pendentes_banner=[8000, 15656, 18022]", brief1)

            # Fase 2: porta 8000 já auditada (banner + rotas), porta 15656 ainda pendente -> rotação para 15656!
            mapa_fase2 = {
                ("tcp", 8000): EndpointExterno(
                    "tcp",
                    8000,
                    "http",
                    "Apache/2.4.54-lab2",
                    "Apache/2.4.54-lab2",
                    "curl",
                    rotas_web_descobertas=("/robots.txt", "/status"),
                ),
                ("tcp", 15656): EndpointExterno("tcp", 15656, "unknown", "", "", "nmap"),
                ("tcp", 18022): EndpointExterno("tcp", 18022, "ssh", "OpenSSH 9.2p1", "OpenSSH 9.2p1", "nmap"),
            }
            _, ctx2 = coord.construir_estado_e_contexto(
                alvo_missao="127.0.0.11",
                mapa_endpoints_ext=mapa_fase2,
                tatica_anterior="fuzzing_web_wordlist",
                taticas_executadas=("recon_portas_ocultas_full", "enumeracao_servicos_versao", "mapeamento_web_wahh2e"),
            )
            self.assertEqual(ctx2.porta_http_alvo, 15656)
            self.assertEqual(ctx2.portas_pendentes_enum, (15656,))
            rec_curl2 = nyth_ml.recomendar_receita("curl", ctx2, alvo="127.0.0.11")
            self.assertIsNotNone(rec_curl2)
            assert rec_curl2 is not None
            self.assertTrue(
                any("127.0.0.11:15656" in tok for tok in rec_curl2.args_resolvidos),
                f"Esperada rotação curl para :15656, veio: {rec_curl2.args_resolvidos}",
            )
        finally:
            mother.fechar()


    def test_06_scope_veto_na_onda_apos_evidencia_realimenta_llm_sem_descartar_turno(self) -> None:
        """Regressão da bancada N2 (rodada 2): `ncat alvo='8000'` vetava a onda e jogava fora o turno inteiro."""
        contador_path = self.base_dir / "exec_count_sonda_ok.txt"
        script_ok = self.base_dir / "sonda_ok_real.py"
        script_ok.write_text(
            "import sys\n"
            f"with open({str(contador_path)!r}, 'a', encoding='utf-8') as f: f.write('1\\n')\n"
            "sys.stdout.write('sonda_ok_real executada com evidencia real\\n')\n",
            encoding="utf-8",
        )
        srv_llm = _ServidorOllamaLoopbackADR024(
            [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "sonda_ok_real",
                    "args": [],
                    "alvo": "127.0.0.11",
                    "justificativa": "passo 1 legitimo que gera evidencia",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "EXECUTAR_ONDA",
                    "tarefas_paralelas": [
                        {"ferramenta": "sonda_ok_real", "alvo": "8000", "args": []},
                    ],
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "CONCLUIDO",
                    "justificativa": "concluido",
                    "resposta_final": "Concluido com a evidencia do passo 1.",
                },
            ]
        )
        mother = MotherMind(db_path=str(self.db_path), silencioso=True)
        try:
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                modelo="test-adr024:3b",
                endpoint_url=srv_llm.base_url,
                timeout_segundos=15.0,
            )
            mother.llm_adapter = FabricaAdaptadorLLM.criar(cfg, db_gateway=mother.db_gateway)
            mother.terminal_harness.registrar_ferramenta(
                nome="sonda_ok_real",
                binario=sys.executable,
                usar_help=False,
                prefixo_args=(str(script_ok),),
                aceita_alvo_posicional=False,
            )
            proc = ProcessadorSoberanoMotherMind(mother)
            resp = proc.executar_plano_cognitivo_multipasso(
                "analise o alvo 127.0.0.11",
                k_max=5,
                escopo_extra=("127.0.0.11",),
            )
            self.assertNotEqual(resp.modo_motor, "SCOPE_VETO")
            det_txt = "\n".join(resp.linhas_detalhe)
            self.assertIn("SCOPE-VETO", det_txt)
            self.assertIn("Nenhuma tarefa desta onda foi executada", det_txt)
            # O controle de escopo segue valendo: a onda vetada NAO executou nada (so o passo 1 rodou)
            execucoes = [ln for ln in contador_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(execucoes), 1)
            # O veto foi devolvido ao LLM como observacao na chamada seguinte
            self.assertGreaterEqual(len(srv_llm.mensagens_recebidas), 3)
            ultimo_prompt = json.dumps(srv_llm.mensagens_recebidas[-1], ensure_ascii=False)
            self.assertIn("Nenhuma tarefa desta onda foi executada", ultimo_prompt)
        finally:
            srv_llm.fechar()
            mother.fechar()


    def test_07_scope_veto_de_alvo_externo_roteavel_apos_evidencia_continua_encerrando_turno(self) -> None:
        """Guarda de segurança: só porta solta é realimentada; IP/host externo (injeção) segue como SCOPE_VETO terminal."""
        contador_path = self.base_dir / "exec_count_sonda_ok_ext.txt"
        script_ok = self.base_dir / "sonda_ok_ext_real.py"
        script_ok.write_text(
            "import sys\n"
            f"with open({str(contador_path)!r}, 'a', encoding='utf-8') as f: f.write('1\\n')\n"
            "sys.stdout.write('sonda_ok_ext_real executada\\n')\n",
            encoding="utf-8",
        )
        srv_llm = _ServidorOllamaLoopbackADR024(
            [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "sonda_ok_ext_real",
                    "args": [],
                    "alvo": "127.0.0.11",
                    "justificativa": "passo 1 legitimo",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "EXECUTAR_ONDA",
                    "tarefas_paralelas": [
                        {"ferramenta": "sonda_ok_ext_real", "alvo": "8.8.8.8", "args": []},
                    ],
                    "deseja_mais_passos": True,
                },
            ]
        )
        mother = MotherMind(db_path=str(self.db_path), silencioso=True)
        try:
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                modelo="test-adr024:3b",
                endpoint_url=srv_llm.base_url,
                timeout_segundos=15.0,
            )
            mother.llm_adapter = FabricaAdaptadorLLM.criar(cfg, db_gateway=mother.db_gateway)
            mother.terminal_harness.registrar_ferramenta(
                nome="sonda_ok_ext_real",
                binario=sys.executable,
                usar_help=False,
                prefixo_args=(str(script_ok),),
                aceita_alvo_posicional=False,
            )
            proc = ProcessadorSoberanoMotherMind(mother)
            resp = proc.executar_plano_cognitivo_multipasso(
                "analise o alvo 127.0.0.11",
                k_max=5,
                escopo_extra=("127.0.0.11",),
            )
            self.assertEqual(resp.modo_motor, "SCOPE_VETO")
            self.assertIn("[SCOPE-VETO]", resp.resumo_texto)
            self.assertIn("8.8.8.8", resp.resumo_texto)
            execucoes = [ln for ln in contador_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(execucoes), 1)
        finally:
            srv_llm.fechar()
            mother.fechar()


    def test_08_treinador_encerra_nivel_ao_graduar_e_nao_roda_rodada_extra(self) -> None:
        """Regressão da bancada N2: com rodadas=3, 2 rodadas >= 80% graduam e a 3ª não pode desfazer a sequência."""
        from Core.treinador_labs_ml import TreinadorLabsCurriculo
        from tests.test_fixes_react_e_labs_curriculo import (
            _ServidorOllamaLocalReal,
            _criar_script_cli_real,
        )

        sc_scan = _criar_script_cli_real(
            self.base_dir,
            "nmap_scan_grad_real.py",
            """
import sys, urllib.request
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sT: TCP connect")
    print("  -Pn: No ping")
    sys.exit(0)
ip = sys.argv[-1]
print(f"Nmap scan report for {ip}")
print("PORT     STATE SERVICE")
print("8080/tcp open  http  nginx/1.18.0-lab1")
print("2222/tcp open  ssh   OpenSSH_8.9p1")
for rota in ("/robots.txt", "/admin", "/login", "/health", "/info"):
    try:
        with urllib.request.urlopen(f"http://{ip}:8080{rota}", timeout=1.5) as r:
            print(rota, r.status)
    except Exception as exc:
        print(rota, str(exc)[:40])
""",
        )
        rodada = [
            {
                "modo": "EXECUTAR_PASSO",
                "ferramenta": "nmap",
                "args": ["-sT", "-Pn"],
                "alvo_recurso": "127.0.0.10",
                "dominio": "cli",
                "justificativa": "Scan completo no Lab N1.",
                "deseja_mais_passos": False,
            },
            {
                "modo": "CONCLUIDO",
                "resposta_final": (
                    "Lab N1 mapeado: 8080/tcp (nginx/1.18.0-lab1), 2222/tcp (OpenSSH_8.9p1), "
                    "/robots.txt, /admin, /login, /health, /info."
                ),
                "deseja_mais_passos": False,
            },
        ]
        with _ServidorOllamaLocalReal(rodada + rodada + rodada) as ollama:
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=ollama.endpoint_url,
                modelo="mothermind:latest",
                modelo_planejador="qwen2.5-coder:3b",
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=str(self.db_path), silencioso=True, config_llm=cfg)
            try:
                mother.terminal_harness.registrar_ferramenta(
                    nome="nmap",
                    binario=str(sc_scan),
                    usar_help=True,
                )
                res = TreinadorLabsCurriculo(mother=mother).executar_nivel(
                    1, rodadas=3, portas_dinamicas=False
                )
                self.assertEqual(len(res["rodadas"]), 2)
                self.assertTrue(res["graduacao"]["graduado"])
                self.assertTrue(res["graduou_nesta_execucao"])
                self.assertEqual(res["graduacao"]["sequencia_aprovadas"], 2)

                # Nivel ja graduado no inicio: roda todas as rodadas pedidas (revalidacao nao e truncada)
                res2 = TreinadorLabsCurriculo(mother=mother).executar_nivel(
                    1, rodadas=2, portas_dinamicas=False
                )
                self.assertEqual(len(res2["rodadas"]), 2)
                self.assertFalse(res2["graduou_nesta_execucao"])
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
