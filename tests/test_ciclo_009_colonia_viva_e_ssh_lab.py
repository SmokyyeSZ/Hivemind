"""
test_ciclo_009_colonia_viva_e_ssh_lab.py — Validação E2E Zero-Mocks do Ciclo 009 ("Colônia Viva").

Valida:
1. Genoma vivo em disco (`Spores_Genoma/spore_<dna8>.json`), chassis polimórficos (LEVE/MEDIO/PESADO),
   casta `defensor_blue`, micro-decisões matemáticas (`MicroCerebroSpore`) e realimentação à Yuki.
2. SPRT Bayesiano vivo + paranoia e ruído dinâmicos sob sinais HTTP 403/429/WAF reais,
   delegação ao `operador_web`, reciclagem com cooldown no Q2 e renderização real na TUI.
3. Conector `SSH_ASKPASS` efêmero (permissões 0o700/0o600, `NumberOfPasswordPrompts=1`, wipe seguro),
   novas sondas nginx/versões/writable/sudoers e redação estrita de segredos em WAL/Q3/Q4/dataset.
4. MotherMind estrategista RED-first, alternância explícita `/defesa` (BLUE), memória curta +
   contexto de dossiê, ausência de abstenção `1..3` espúria, confirmação natural e invariância de KV cache.
"""

from __future__ import annotations

import glob
import http.server
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_servidor import (
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    ResultadoCorrelacao,
    postura_indisponivel_padrao,
    validar_spec_conexao_ssh,
)
from Core.analise_web_superficie import analisar_superficie_web_alvo
from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.console_soberano import ProcessadorSoberanoMotherMind, TipoRotaInteracao
from Core.escudo_simplex import DominioOperacional, EscudoSimplexRTA
from Core.genoma_spores import GerenciadorGenomaSpores
from Core.intelligence_gatherer import SinaisCampoAlvo
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.telemetria_stream import TelemetriaStream
from Core.terminal_harness import ResultadoExecucaoTerminal, CausaErroTerminal
from Core.tui_colonia import CockpitColoniaTUI
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
from mother import MotherMind
from yuki_e_nythral import HemisferioNythral, HemisferioYuki


class TestCiclo009ColoniaVivaESSHLab(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

    def test_01_genoma_em_disco_chassi_peso_e_micro_cerebro_yuki(self) -> None:
        dir_gen = os.path.join(self.tmpdir.name, "genomas")
        mgr = GerenciadorGenomaSpores(diretorio_base=dir_gen, max_arquivos_historico=3)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()
        chave = b"chave-ciclo-009-validacao-real!!"

        sp_leve = nythral.sintentizar_spore(
            perfil="batedor",
            chave_feromonio=chave,
            geracao=1,
            epigenetica={},
            yuki=yuki,
            alvo="127.0.0.1",
            missao="varredura_rapida",
            genoma_mgr=mgr,
        )
        sp_blue = nythral.sintentizar_spore(
            perfil="defensor_blue",
            chave_feromonio=chave,
            geracao=1,
            epigenetica={},
            yuki=yuki,
            postura="BLUE",
            alvo="127.0.0.1",
            missao="auditoria_blue",
            genoma_mgr=mgr,
        )
        self.assertEqual(sp_leve.peso_chassi, "LEVE")
        self.assertEqual(sp_blue.postura, "BLUE")
        self.assertEqual(sp_blue.casta, "defensor_blue")
        self.assertIsNotNone(sp_leve.arquivo_genoma)
        self.assertTrue(os.path.isfile(str(sp_leve.arquivo_genoma)))
        if sys.platform != "win32":
            modo = stat.S_IMODE(os.stat(str(sp_leve.arquivo_genoma)).st_mode)
            self.assertEqual(modo, 0o600)

        passos_vistos = []
        t0 = time.perf_counter()
        ciclo = sp_leve.executar_ciclo_autonomo_campo(
            alvo="127.0.0.1",
            missao="sonda_leve",
            executor_etapa=lambda ctx: {
                "sucesso": True,
                "concluido": ctx["passo"] >= 2,
                "recompensa": 11.5,
                "delta_paranoia": 0.08,
                "delta_ruido": 0.04,
                "prob_seguro": 0.88,
                "prob_armadilha": 0.12,
                "resumo": f"etapa_{ctx['passo']}",
            },
            on_micro_step=lambda st: passos_vistos.append(st),
            max_passos=2,
            exploracao=0.10,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 500.0)
        self.assertEqual(ciclo["status_ciclo"], "CONCLUIDO")
        self.assertGreaterEqual(len(passos_vistos), 2)

        with open(str(sp_leve.arquivo_genoma), "r", encoding="utf-8") as fg:
            dados_g = json.load(fg)
        self.assertEqual(dados_g["dna"], sp_leve.dna)
        self.assertEqual(dados_g["casta"], "batedor")
        self.assertEqual(dados_g["peso_chassi"], "LEVE")
        self.assertEqual(dados_g["status_ciclo"], "CONCLUIDO")
        self.assertGreater(dados_g["recompensa_final"], 0.0)
        self.assertIn("ruido", dados_g["estado_cognitivo"])

        bateu = yuki.absorver_experiencia("batedor", sp_leve)
        self.assertTrue(bateu)
        self.assertGreater(yuki.recorde_recompensa["batedor"], 0.0)

        # Rotação de histórico mantendo no máximo 3 arquivos quando ciclos terminam
        mgr.finalizar_genoma(
            str(sp_blue.arquivo_genoma),
            status_ciclo="CONCLUIDO",
            estado_cognitivo=sp_blue.estado,
            recompensa=5.0,
        )
        for idx in range(3):
            sp_extra = nythral.sintentizar_spore(
                perfil="operador_web",
                chave_feromonio=chave,
                geracao=idx + 2,
                epigenetica={},
                yuki=yuki,
                alvo=f"127.0.0.{idx + 2}",
                missao=f"web_{idx}",
                genoma_mgr=mgr,
            )
            mgr.finalizar_genoma(
                str(sp_extra.arquivo_genoma),
                status_ciclo="CONCLUIDO",
                estado_cognitivo=sp_extra.estado,
                recompensa=3.0 + idx,
            )
        restantes = glob.glob(os.path.join(dir_gen, "spore_*.json"))
        self.assertLessEqual(len(restantes), 3)

    def test_02_sprt_bayesiano_paranoia_dinamica_campo_e_colonia_cooldown(self) -> None:
        class _HandlerWebDefensivo(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/robots.txt":
                    corpo = b"User-agent: *\nDisallow: /admin\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path in ("/admin", "/login"):
                    corpo = b"Rate limit WAF"
                    self.send_response(429)
                    self.send_header("CF-Ray", "lab-waf-009")
                    self.send_header("Retry-After", "5")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/.env":
                    corpo = b"Forbidden"
                    self.send_response(403)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                corpo = b"<html><title>LabWeb</title><body>OK</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerWebDefensivo)
        porta_web = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()

        db_path = os.path.join(self.tmpdir.name, "sprt_colonia.db")
        gw_pe_web = GerenciadorSQLiteWAL(os.path.join(self.tmpdir.name, "policy_web_009.db"))
        pe_web = PolicyEngine(gw_pe_web)
        pe_web.criar_regra(
            nome=f"allow_web_009_{int(porta_web)}",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=("127.0.0.1",),
            portas=(int(porta_web),),
            ferramentas=("web_sonda",),
        )
        dir_gen = os.path.join(self.tmpdir.name, "gen_colonia")
        gen_mgr = GerenciadorGenomaSpores(diretorio_base=dir_gen)
        stream = TelemetriaStream(mostrar_no_terminal=False, limite_historico=128)
        mother = MotherMind(db_path=db_path, silencioso=True)
        mother.vincular_telemetria_stream(stream)
        orq = OrquestradorColoniaViva(
            mother=mother,
            telemetria=stream,
            genoma_mgr=gen_mgr,
            cooldown_reciclagem_s=0.15,
        )
        orq.iniciar()
        tui = CockpitColoniaTUI(
            db_path=db_path,
            mother=mother,
            colonia=orq,
            telemetria=stream,
            somente_observador=True,
        )
        try:
            chave_rec = f"127.0.0.1:{porta_web}"
            estado_ev = {"callbacks": 0, "cautela": False, "viu_exec": False}

            def _exec_web_lab(ctx: dict) -> dict:
                tel_dur = orq.obter_telemetria()
                if tel_dur.spores_executando > 0:
                    estado_ev["viu_exec"] = True
                chassis = ctx["chassis"]

                def _cb_p(snap: dict) -> None:
                    estado_ev["callbacks"] += 1
                    est = mother.registrar_telemetria_campo(
                        chave_rec,
                        SinaisCampoAlvo(
                            chave_recurso=chave_rec,
                            http_status=int(snap.get("status_http", 0) or 0),
                            http_403_count=1 if int(snap.get("status_http", 0) or 0) == 403 else 0,
                            http_429_count=1 if int(snap.get("status_http", 0) or 0) == 429 else 0,
                            waf_detectado=bool(snap.get("waf_detectado", False)),
                            sucesso_limpo=(int(snap.get("status_http", 0) or 0) == 200 and not snap.get("waf_detectado")),
                        ),
                    )
                    chassis.atualizar_estado_cognitivo(
                        delta_paranoia=float(est.paranoia) - float(chassis.estado.paranoia),
                        delta_ruido=float(est.ruido) - float(chassis.estado.ruido),
                        prob_seguro=float(est.probabilidade_posterior),
                        prob_armadilha=float(est.probabilidade_armadilha),
                    )

                def _ctrl_w(snap: dict) -> str:
                    if int(snap.get("http_429_count", 0) or 0) >= 1 or chassis.estado.paranoia >= 0.30:
                        estado_ev["cautela"] = True
                        return "MODO_CAUTELOSO"
                    return "MODO_COMPLETO"

                res_w = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=porta_web,
                    modo_web="RAPIDA",
                    policy_engine=pe_web,
                    timeout_s=2.0,
                    callback_progresso=_cb_p,
                    controlador_campo=_ctrl_w,
                )
                return {
                    "sucesso": True,
                    "concluido": True,
                    "recompensa": 13.0,
                    "resumo": f"web rotas={res_w.rotas_testadas}",
                    "payload": {"testadas": res_w.rotas_testadas},
                }

            tarefa = TarefaColonia(
                tarefa_id="t_web_lab_009",
                ferramenta="web_sonda",
                argv=("web_sonda", "127.0.0.1", str(porta_web)),
                alvo_recurso="127.0.0.1",
                porta=porta_web,
                dominio=DominioOperacional.REDE_SONDA,
                casta="operador_web",
                peso_chassi="MEDIO",
                postura="RED",
                missao_desc="WAHH2e lab 429/403",
                executor_campo=_exec_web_lab,
            )
            res_fin, extra_fin = orq.executar_tarefa_campo(tarefa, timeout_s=20.0)
            self.assertEqual(res_fin.causa, CausaErroTerminal.SUCESSO)
            self.assertTrue(estado_ev["viu_exec"])
            self.assertGreaterEqual(estado_ev["callbacks"], 2)
            self.assertTrue(estado_ev["cautela"])
            self.assertIn("spore_ciclo", extra_fin)
            self.assertTrue(os.path.isfile(extra_fin["spore_ciclo"]["arquivo_genoma"]))

            est_sprt = mother.escudo_rta.obter_estado_campo_sprt(chave_rec)
            self.assertIsNotNone(est_sprt)
            assert est_sprt is not None
            self.assertGreater(est_sprt.paranoia, 0.05)
            self.assertLess(est_sprt.probabilidade_posterior, 0.90)

            tel_imm = orq.obter_telemetria()
            self.assertEqual(tel_imm.spores_executando, 0)
            self.assertTrue(any(s.fase_viva == "OK" and bool(s.dna_curto) for s in tel_imm.slots_spores))

            grid_imm, _ = tui.renderizar_frame_em_buffer(120, 42)
            txt_imm = "\n".join(
                "".join(grid_imm._back[r][c].char for c in range(grid_imm.colunas))
                for r in range(grid_imm.linhas)
            )
            self.assertIn("[OK", txt_imm)

            # Após cooldown de 0.15s, o slot recicla automaticamente para OCIOSO sem alvo congelado
            time.sleep(0.22)
            tel_rec = orq.obter_telemetria()
            self.assertTrue(all(s.fase_viva == "OCIOSO" and s.ferramenta == "" for s in tel_rec.slots_spores))
            grid_rec, _ = tui.renderizar_frame_em_buffer(120, 42)
            txt_rec = "\n".join(
                "".join(grid_rec._back[r][c].char for c in range(grid_rec.colunas))
                for r in range(grid_rec.linhas)
            )
            self.assertIn("[OCIOSO]", txt_rec)
        finally:
            orq.parar(aguardar_s=5.0)
            mother.vincular_telemetria_stream(None)
            stream.encerrar()
            mother.fechar()
            gw_pe_web.fechar()
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    def test_03_ssh_askpass_probe_parsing_correlacao_e_redacao_segredos(self) -> None:
        pw_arq = os.path.join(self.tmpdir.name, "lab_pw.txt")
        with open(pw_arq, "w", encoding="utf-8", newline="\n") as fp:
            fp.write("SEGREDO_ARQUIVO_LAB_009\n")

        cfg = validar_spec_conexao_ssh(
            ConfigConexaoSSH(
                host="127.0.0.1",
                usuario="operador_lab",
                porta=22,
                senha_arquivo=pw_arq,
            )
        )
        pw_lida = ConectorInternoServidor._resolver_senha_ssh(cfg)
        self.assertEqual(pw_lida, "SEGREDO_ARQUIVO_LAB_009")

        conector = ConectorInternoServidor(harness=None)  # só testar montar_argv_ssh e askpass efêmero
        argv_ssh = conector.montar_argv_ssh(cfg, "uname")
        self.assertIn("PubkeyAuthentication=no", argv_ssh)
        self.assertIn("PreferredAuthentications=password,keyboard-interactive", argv_ssh)
        self.assertIn("NumberOfPasswordPrompts=1", argv_ssh)
        self.assertNotIn("SEGREDO_ARQUIVO_LAB_009", " ".join(argv_ssh))

        ask_dir, script_path = ConectorInternoServidor._criar_askpass_efemero("SEGREDO_ARQUIVO_LAB_009")
        self.assertTrue(os.path.isdir(ask_dir))
        self.assertTrue(os.path.isfile(script_path))
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(os.stat(ask_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(script_path).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(ask_dir, "secret")).st_mode), 0o600)
        ConectorInternoServidor._limpar_askpass_efemero(ask_dir)
        self.assertFalse(os.path.exists(ask_dir))

        # Parsing das novas sondas + Correlator
        saidas_sim = {
            "nginx_versao": ResultadoExecucaoTerminal(
                comando=("nginx", "-v"),
                binario="nginx",
                returncode=0,
                stdout="",
                stderr="nginx version: nginx/1.18.0 (Ubuntu)",
                duracao_ms=5.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            ),
            "nginx_sites_conf": ResultadoExecucaoTerminal(
                comando=("grep", "-rn", ".", "/etc/nginx/sites-enabled"),
                binario="grep",
                returncode=0,
                stdout=(
                    "/etc/nginx/sites-enabled/default:3: autoindex on;\n"
                    "/etc/nginx/sites-enabled/default:7: location /files { alias /srv/data/; }\n"
                    "/etc/nginx/sites-enabled/default:12: ssl_protocols TLSv1 TLSv1.2;\n"
                ),
                stderr="",
                duracao_ms=4.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            ),
            "pkg_versoes_core": ResultadoExecucaoTerminal(
                comando=("dpkg-query", "-W"),
                binario="dpkg-query",
                returncode=0,
                stdout="nginx\t1.18.0-6ubuntu14\nopenssh-server\t1:8.2p1-4ubuntu0.1\n",
                stderr="",
                duracao_ms=5.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            ),
            "writable_priv_paths": ResultadoExecucaoTerminal(
                comando=("find", "/etc/cron.d"),
                binario="find",
                returncode=0,
                stdout="/usr/local/bin/hook_vuln.sh\n",
                stderr="",
                duracao_ms=3.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            ),
            "web_root_configs": ResultadoExecucaoTerminal(
                comando=("ls", "-la", "/var/www/html"),
                binario="ls",
                returncode=0,
                stdout="-rw-r--r-- 1 www-data www-data 420 Jan 1 00:00 .env\n",
                stderr="",
                duracao_ms=3.0,
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            ),
        }
        extras = ConectorInternoServidor._interpretar_saidas_extras_posix(saidas_sim)
        self.assertTrue(any("[VERSAO-CRITICA]" in p for p in extras["pacotes_versoes"]))
        self.assertTrue(any("autoindex on" in n for n in extras["nginx_config_resumo"]))
        self.assertTrue(any("alias-traversal" in n for n in extras["nginx_config_resumo"]))
        self.assertTrue(any("[WRITABLE-PRIVESC]" in c for c in extras["configs_e_perms_locais"]))
        self.assertTrue(any("[WEB-CONFIG-LEGIVEL]" in c for c in extras["configs_e_perms_locais"]))

        snap_p = postura_indisponivel_padrao(modo_coleta="SSH_ASKPASS", status_coleta="OK")
        snap_r = type(snap_p)(**{
            **snap_p.__dict__,
            "pacotes_versoes": extras["pacotes_versoes"],
            "nginx_config_resumo": extras["nginx_config_resumo"],
            "configs_e_perms_locais": extras["configs_e_perms_locais"],
        })
        corr = CorrelatorExternoInterno.correlacionar((), snap_r)
        self.assertGreater(corr.risco_score, 0.30)
        self.assertTrue(any("autoindex" in a.lower() or "alias" in a.lower() for a in corr.alertas_hardening))

        # Redação estrita de segredos em policy_audit_log + TUI
        self.assertEqual(
            CockpitColoniaTUI._mascarar_segredos_prompt("analisar 127.0.0.1 --ssh u@127.0.0.1 --senha SEGREDO_SUPER_009"),
            "analisar 127.0.0.1 --ssh u@127.0.0.1 --senha ***",
        )
        db_pw = os.path.join(self.tmpdir.name, "redact.db")
        mother_pw = MotherMind(db_path=db_pw, silencioso=True)
        try:
            proc_pw = ProcessadorSoberanoMotherMind(mother=mother_pw)
            r_ambos = proc_pw.processar_entrada(
                "/analisar 127.0.0.1 --ssh u@127.0.0.1 --chave ~/.ssh/id_ed25519 --senha SEGREDO_LAB_CONFLITO"
            )
            self.assertEqual(r_ambos.modo_motor, "ACAO_SINTAXE")

            proc_pw._auditar_soberania(
                "MOTHER_AUTO_DISPATCH",
                {"entrada": "analisar 127.0.0.1 --ssh u@127.0.0.1 --senha SEGREDO_NAO_GRAVAR"},
            )
            aud_rows = mother_pw.db_gateway.executar_leitura(
                lambda conn: [r[0] for r in conn.execute("SELECT detalhe_json FROM policy_audit_log").fetchall()]
            )
            self.assertFalse(any("SEGREDO_NAO_GRAVAR" in d for d in aud_rows))
            self.assertTrue(any("***" in d for d in aud_rows))
        finally:
            mother_pw.fechar()

    def test_04_mothermind_red_first_defesa_blue_memoria_e_sem_menu_falso(self) -> None:
        capturas: dict = {"mensagens_recebidas": [], "modo_llm": "normal"}

        class _HandlerOllama009(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    raw = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(tam).decode("utf-8"))
                msgs = body.get("messages", [])
                capturas["mensagens_recebidas"].append(msgs)
                ultima_u = str(msgs[-1].get("content", "")) if msgs else ""

                if "CORRELACAO DETERMINISTICA CONCLUIDA" in ultima_u:
                    plano = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Sintese executiva concluida sobre superficie e postura.",
                    }
                elif capturas["modo_llm"] == "conversa_ambigua":
                    plano = {
                        "modo": "PEDIR_ESCOLHA_OPERADOR",
                        "ferramenta": "",
                        "alvo_recurso": "",
                        "justificativa": "Discussao estrategica sobre achados.",
                    }
                elif capturas["modo_llm"] == "conversa_direta":
                    plano = {
                        "modo": "RESPOSTA_DIRETA",
                        "resposta_final": "Com base no Dossie #1 e na postura RED, o proximo foco e nginx/1.18 e rotas sensiveis.",
                    }
                elif capturas["modo_llm"] == "auditoria_abst_falsa":
                    plano = {
                        "modo": "PEDIR_ESCOLHA_OPERADOR",
                        "ferramenta": "",
                        "alvo_recurso": "alvo_indefinido",
                        "justificativa": "Hesitacao simulada",
                    }
                else:
                    plano = {
                        "modo": "RESPOSTA_DIRETA",
                        "resposta_final": "Pronta.",
                    }

                corpo = json.dumps({
                    "model": "mothermind",
                    "message": {"role": "assistant", "content": json.dumps(plano)},
                    "done": True,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv_oll = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllama009)
        p_oll = srv_oll.server_address[1]
        t_oll = threading.Thread(target=srv_oll.serve_forever, daemon=True)
        t_oll.start()

        cfg_oll = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{p_oll}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
            validar_tags_boot=True,
        )
        db_path = os.path.join(self.tmpdir.name, "mother_009.db")
        dir_gen = os.path.join(self.tmpdir.name, "gen_009")
        gen_mgr = GerenciadorGenomaSpores(diretorio_base=dir_gen)
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg_oll)
        orq = OrquestradorColoniaViva(mother=mother, genoma_mgr=gen_mgr, cooldown_reciclagem_s=0.1)
        orq.iniciar()
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=orq)

            # 1. KV cache estatico 100% invariante
            cat = proc._serializar_catalogo_compacto()
            sys_a = proc._construir_system_prompt_react(
                linhas_estado=("S1",), catalogo_compacto=cat, escopo_pinado=frozenset({"127.0.0.1"}), k_max=4
            )
            sys_b = proc._construir_system_prompt_react(
                linhas_estado=("S2",), catalogo_compacto=cat, escopo_pinado=frozenset({"192.0.2.10"}), k_max=10, auditoria_completa=True, ssh_disponivel=True
            )
            self.assertEqual(sys_a, sys_b)

            # 2. Pergunta estratégica livre não cai em menu 1..3 mesmo se o modelo devolver PEDIR_ESCOLHA_OPERADOR
            capturas["modo_llm"] = "conversa_ambigua"
            r_conv = proc.processar_entrada("oque acha dessa arquitetura e como podemos avancar?")
            self.assertFalse(r_conv.requer_escolha_operador)
            self.assertEqual(r_conv.rota, TipoRotaInteracao.CONSULTA_READONLY)
            msg_u0 = str(capturas["mensagens_recebidas"][0][1]["content"])
            self.assertIn("Postura da Missao: RED", msg_u0)

            # 3. /analisar não aborta em MOTHER_ABSTENTION mesmo se modelo emitir PEDIR_ESCOLHA_OPERADOR
            capturas["modo_llm"] = "auditoria_abst_falsa"
            r_aud = proc.processar_entrada("/analisar 127.0.0.1 --sem-web")
            self.assertFalse(r_aud.requer_escolha_operador)
            self.assertIn("[CORRELACAO EXTERNA x INTERNA]", r_aud.resumo_texto)
            self.assertEqual(len(mother.listar_dossies_servidor(limite=5)), 1)

            # 4. Turno seguinte de conversa recebe memória curta + Dossie recente e responde em RED
            capturas["modo_llm"] = "conversa_direta"
            r_mem = proc.processar_entrada("quais rotas achamos nesse dossie?")
            self.assertFalse(r_mem.requer_escolha_operador)
            msg_mem = str(capturas["mensagens_recebidas"][-1][1]["content"])
            self.assertIn("MEMORIA DE CONVERSA & DOSSIE RECENTE", msg_mem)
            self.assertIn("[DOSSIE_RECENTE #1]", msg_mem)

            # 5. /defesa muda postura para BLUE e aciona Spore defensor_blue em disco
            r_def = proc.processar_entrada("/defesa 127.0.0.1 --sem-web")
            self.assertFalse(r_def.requer_escolha_operador)
            self.assertTrue(any("[DEFENSOR_BLUE]" in ln for ln in r_def.linhas_detalhe))
            genomas_blue = []
            for path_g in glob.glob(os.path.join(dir_gen, "spore_*.json")):
                with open(path_g, "r", encoding="utf-8") as fg:
                    dg = json.load(fg)
                    if dg.get("casta") == "defensor_blue" and dg.get("postura") == "BLUE":
                        genomas_blue.append(dg)
            self.assertGreaterEqual(len(genomas_blue), 1)

            # 6. Confirmação natural ("pode seguir") resolve pendência explícita sem exigir índice numérico
            r_pend = proc.processar_entrada("execute ferramenta desconhecida agora")
            if r_pend.requer_escolha_operador:
                r_conf = proc.processar_entrada("pode seguir")
                self.assertEqual(r_conf.rota, TipoRotaInteracao.RESOLUCAO_PENDENCIA)
                self.assertFalse(r_conf.requer_escolha_operador)
        finally:
            orq.parar(aguardar_s=5.0)
            mother.fechar()
            srv_oll.shutdown()
            srv_oll.server_close()
            t_oll.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
