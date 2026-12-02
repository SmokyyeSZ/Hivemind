"""
tests/test_hotfix_adr029_command_center_e_grafo.py — Suíte TDD 100% real (zero mocks)
cobrindo os 8 pontos do hotfix pós-inspeção ao vivo da ADR-028/029 e do Dossiê #37:

1. Sincronia automática da Aba 3 (lista de dossiês, contador e Diff A→B) em onDossierCreated / Ver Dossiê;
2. Contenção vertical de .ops-workspace / .ops-left-col (3 : SPORES & CB nunca vaza sobre o rodapé);
3. Causalidade e deduplicação do streaming react_thought (não herdar justificativa do passo anterior; sem [THOUGHT Pn] duplicados);
4. Rótulo `Exec Méd:` e escala completa (`min` / `max` / `últ`) no sparkline Murphy Brier / tok/s;
5. Legibilidade do Mini-Grafo (distribuição Y sem empilhamento, contraste EXT/SVC/WEB/INT) e isolamento do card THOUGHT contra `[CORRELACAO...]`;
6. Correlação estrita por `(proto, porta)` no grafo (udp/53 jamais sai de ext_tcp_53);
7. IDs únicos IPv4 vs IPv6 em loopback (ex.: 127.0.0.1:323 vs ::1:323) e cobertura completa sem corte prematuro [:10];
8. Inclusão de todos os alertas de hardening (CIS/MAC-INATIVO, /dev/shm e /tmp sem noexec, AF_PACKET, SUID/Caps) em Interna_Perms.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_servidor import (
    AchadoCorrelacao,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    ResultadoCorrelacao,
    SocketInterno,
)
from Core.console_soberano import (
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    TipoRotaInteracao,
)
from Core.grafo_superficie import construir_grafo_superficie
from Core.llm_factory import ConfiguracaoLLM
from Core.web_command_center import criar_servidor_command_center
from Core.web_ops_bridge import BridgeOperacionalWeb
from mother import MotherMind
from tests.test_adr029_web_ops_ao_vivo import (
    SHA256_SYSTEM_PROMPT_BASELINE,
    ServidorOllamaLoopbackTeste,
)


def _construir_dossie_estilo_37(*, num_loopbacks_extras: int = 0) -> DossieServidorAlvo:
    """Monta dossiê real espelhando fielmente os achados do Dossiê #37 (127.0.0.1)."""
    loopbacks = [
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=11434,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="MEDIA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:11434).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=18787,
            servico_externo="",
            processo_interno="python3",
            pid=79211,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:18787).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=36247,
            servico_externo="",
            processo_interno="agy",
            pid=2096,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:36247).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=38869,
            servico_externo="",
            processo_interno="code",
            pid=1295,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:38869).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=41301,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:41301).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=41539,
            servico_externo="",
            processo_interno="code",
            pid=12010,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:41539).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="tcp",
            porta=45127,
            servico_externo="",
            processo_interno="agy",
            pid=2096,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:45127).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="udp",
            porta=53,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:53).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="udp",
            porta=323,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:323).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="udp",
            porta=323,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="::1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (::1:323).",
        ),
        AchadoCorrelacao(
            categoria="LOOPBACK_OCULTO",
            proto="udp",
            porta=5353,
            servico_externo="",
            processo_interno="",
            pid=None,
            ip_bind="127.0.0.1",
            escopo_bind="LOOPBACK",
            severidade="BAIXA",
            motivo="Serviço interno ligado apenas a loopback (127.0.0.1:5353).",
        ),
    ]
    for i in range(num_loopbacks_extras):
        loopbacks.append(
            AchadoCorrelacao(
                categoria="LOOPBACK_OCULTO",
                proto="tcp",
                porta=50000 + i,
                servico_externo="",
                processo_interno=f"worker{i}",
                pid=9000 + i,
                ip_bind="127.0.0.1",
                escopo_bind="LOOPBACK",
                severidade="BAIXA",
                motivo=f"Worker interno loopback (127.0.0.1:{50000 + i}).",
            )
        )

    return DossieServidorAlvo(
        id=37,
        alvo_canonico="127.0.0.1",
        modo_interno="LOCAL_OS",
        host_ssh="",
        status_externo="OK",
        status_interno="PARCIAL",
        superficie_externa=(
            EndpointExterno(
                proto="tcp",
                porta=53,
                servico="domain",
                versao="(generic dns response: NXDOMAIN)",
                banner="(generic dns response: NXDOMAIN)",
                origem_ferramenta="nmap",
            ),
            EndpointExterno(
                proto="tcp",
                porta=9040,
                servico="tor-trans",
                versao="",
                banner="",
                origem_ferramenta="nmap",
            ),
            EndpointExterno(
                proto="tcp",
                porta=9050,
                servico="tor-socks",
                versao="Tor SOCKS proxy",
                banner="Tor SOCKS proxy",
                origem_ferramenta="nmap",
            ),
        ),
        postura_interna=PosturaInternaSnapshot(
            modo_coleta="LOCAL_OS",
            status_coleta="PARCIAL",
            sistema_operacional="Arch Linux",
            kernel="Linux 7.2.15-hardened1-3-hardened",
            usuario_atual="pesquisador",
            uid_ou_priv="uid=1000",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(
                SocketInterno(proto="tcp", porta=53, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="LISTEN"),
                SocketInterno(proto="udp", porta=53, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="UNCONN"),
                SocketInterno(proto="udp", porta=323, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="UNCONN"),
                SocketInterno(proto="udp", porta=323, ip_bind="::1", escopo_bind="LOOPBACK", estado="UNCONN"),
                SocketInterno(proto="udp", porta=5353, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="UNCONN"),
            ),
            processos_resumo=(),
            interfaces_resumo=("127.0.0.1/8",),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=10.0,
            suid_e_caps=(
                "[suid] /usr/bin/sudo",
                "[suid] /usr/bin/pkexec",
                "[cap] /usr/bin/btop cap_dac_read_search=ep",
            ),
        ),
        correlacao=ResultadoCorrelacao(
            expostos=(
                AchadoCorrelacao(
                    categoria="EXPOSTO",
                    proto="tcp",
                    porta=53,
                    servico_externo="domain",
                    processo_interno="",
                    pid=None,
                    ip_bind="127.0.0.1",
                    escopo_bind="LOOPBACK",
                    severidade="MEDIA",
                    motivo="Endpoint externo tcp/53 correlacionado ao bind 127.0.0.1:53.",
                ),
                AchadoCorrelacao(
                    categoria="EXPOSTO",
                    proto="tcp",
                    porta=9040,
                    servico_externo="tor-trans",
                    processo_interno="",
                    pid=None,
                    ip_bind="127.0.0.1",
                    escopo_bind="LOOPBACK",
                    severidade="MEDIA",
                    motivo="Endpoint externo tcp/9040 correlacionado ao bind 127.0.0.1:9040.",
                ),
                AchadoCorrelacao(
                    categoria="EXPOSTO",
                    proto="tcp",
                    porta=9050,
                    servico_externo="tor-socks",
                    processo_interno="",
                    pid=None,
                    ip_bind="127.0.0.1",
                    escopo_bind="LOOPBACK",
                    severidade="MEDIA",
                    motivo="Endpoint externo tcp/9050 correlacionado ao bind 127.0.0.1:9050.",
                ),
            ),
            loopback_ocultos=tuple(loopbacks),
            filtrados=(),
            nat_ou_efemeros=(),
            alertas_hardening=(
                "[ATT&CK T1548.001] 11 binário(s) SUID/cap incomum(ns) detectado(s) fora da lista mínima POSIX.",
                "[CIS/MAC-INATIVO] Nenhum módulo MAC (AppArmor/SELinux) em modo enforce ativo.",
                "[CIS/MOUNT-SEM-NOEXEC] Montagem compartilhada /dev/shm sem opção(ões) noexec.",
                "[CIS/MOUNT-SEM-NOEXEC] Montagem compartilhada /tmp sem opção(ões) noexec.",
                "[ATT&CK T1040/PACKET-SOCKET-ATIVO] Socket raw/AF_PACKET ativo no kernel: 3 socket(s) — ex.: 0000000000000000.",
            ),
            fatores_risco=(),
            risco_score=0.88,
        ),
        sintese_llm="Auditoria completa loopback.",
        modelo_llm="mothermind:latest",
        risco_score=0.88,
        paranoia_media=0.0,
        passos_executados=4,
        criado_em="2026-12-02 21:40:00",
    )


class TestHotfixADR029CommandCenterEGrafo(unittest.TestCase):
    """Testes TDD zero-mocks cobrindo os 8 itens do hotfix Command Center + Grafo de Superfície."""

    def test_01_grafo_correlacao_estrita_proto_porta_sem_misturar_tcp_udp(self) -> None:
        """Item 6: udp/53 (loopback_oculto) NUNCA pode sair de ext_tcp_53; deve sair do nó alvo."""
        dossie = _construir_dossie_estilo_37()
        grafo = construir_grafo_superficie(dossie, cves_offline=(), max_nos=48)
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=48)

        nos_ext_tcp53 = [
            n for n in grafo.nos
            if n.categoria == "PORTA_EXTERNA"
            and n.metadados.get("proto") == "tcp"
            and n.metadados.get("porta") == 53
        ]
        nos_int_tcp53 = [
            n for n in grafo.nos
            if n.categoria == "LISTENER_INTERNO"
            and n.metadados.get("proto") == "tcp"
            and n.metadados.get("porta") == 53
        ]
        nos_int_udp53 = [
            n for n in grafo.nos
            if n.categoria == "LISTENER_INTERNO"
            and n.metadados.get("proto") == "udp"
            and n.metadados.get("porta") == 53
        ]
        no_alvo = next(n for n in grafo.nos if n.categoria == "ALVO")

        self.assertEqual(len(nos_ext_tcp53), 1)
        self.assertEqual(len(nos_int_tcp53), 1)
        self.assertEqual(len(nos_int_udp53), 1)

        id_ext_tcp53 = nos_ext_tcp53[0].no_id
        id_int_tcp53 = nos_int_tcp53[0].no_id
        id_int_udp53 = nos_int_udp53[0].no_id

        # TCP/53 externo -> E_INTER_I TCP/53 interno
        arestas_tcp53 = [a for a in grafo.arestas if a.origem_id == id_ext_tcp53 and a.destino_id == id_int_tcp53]
        self.assertEqual(len(arestas_tcp53), 1)
        self.assertEqual(arestas_tcp53[0].relacao, "E_inter_I")

        # PROIBIDO: ext_tcp_53 -> udp/53
        arestas_cruzadas = [a for a in grafo.arestas if a.origem_id == id_ext_tcp53 and a.destino_id == id_int_udp53]
        self.assertEqual(arestas_cruzadas, [], f"Aresta ilegal TCP->UDP detectada: {arestas_cruzadas}")
        self.assertNotIn(f'{id_ext_tcp53} -->|"loopback_oculto"| {id_int_udp53}', mermaid)

        # CORRETO: alvo -> udp/53 (loopback_oculto)
        arestas_alvo_udp53 = [a for a in grafo.arestas if a.origem_id == no_alvo.no_id and a.destino_id == id_int_udp53]
        self.assertEqual(len(arestas_alvo_udp53), 1)
        self.assertEqual(arestas_alvo_udp53[0].relacao, "loopback_oculto")

    def test_02_grafo_ids_unicos_loopback_ipv4_vs_ipv6_e_cobertura_completa(self) -> None:
        """Item 7: 127.0.0.1:323 e ::1:323 geram nós distintos e udp/5353 (#11) não é cortado abaixo de max_nos."""
        dossie = _construir_dossie_estilo_37()
        grafo = construir_grafo_superficie(dossie, cves_offline=(), max_nos=48)
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=48)

        nos_323 = [
            n for n in grafo.nos
            if n.categoria == "LISTENER_INTERNO"
            and n.metadados.get("proto") == "udp"
            and n.metadados.get("porta") == 323
        ]
        self.assertEqual(len(nos_323), 2, f"Esperados 2 nós distintos para udp/323 (IPv4 e IPv6), obtidos: {nos_323}")
        binds_323 = {n.metadados.get("ip_bind") for n in nos_323}
        self.assertEqual(binds_323, {"127.0.0.1", "::1"})
        self.assertNotEqual(nos_323[0].no_id, nos_323[1].no_id)

        # 11º loopback (udp/5353) não pode ser cortado por slice [:10] quando há folga abaixo de max_nos
        nos_5353 = [
            n for n in grafo.nos
            if n.categoria == "LISTENER_INTERNO"
            and n.metadados.get("proto") == "udp"
            and n.metadados.get("porta") == 5353
        ]
        self.assertEqual(len(nos_5353), 1, "Listener loopback #11 (udp/5353) foi cortado prematuramente!")
        self.assertIn("127.0.0.1:323", mermaid)
        self.assertIn("::1:323", mermaid)
        self.assertIn("127.0.0.1:5353", mermaid)

        # Todos os IDs permanecem estritamente em ^[a-z][a-z0-9_]*$
        for nd in grafo.nos:
            self.assertRegex(nd.no_id, r"^[a-z][a-z0-9_]*$")

    def test_03_grafo_todos_alertas_hardening_em_interna_perms_e_sem_starvation(self) -> None:
        """Item 8: todos os alertas de hardening (MAC-INATIVO, /dev/shm, /tmp noexec, AF_PACKET, SUID) em Interna_Perms."""
        dossie = _construir_dossie_estilo_37()
        grafo = construir_grafo_superficie(dossie, cves_offline=(), max_nos=48)
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=48)

        nos_perm = [n for n in grafo.nos if n.categoria == "PERMISSAO_POSTURA"]
        rotulos_perm = [n.rotulo for n in nos_perm]
        blob_perm = "\n".join(rotulos_perm)

        self.assertIn("CIS/MAC-INATIVO", blob_perm, f"Faltou CIS/MAC-INATIVO em {rotulos_perm}")
        self.assertIn("/dev/shm", blob_perm, f"Faltou /dev/shm sem noexec em {rotulos_perm}")
        self.assertIn("/tmp", blob_perm, f"Faltou /tmp sem noexec em {rotulos_perm}")
        self.assertIn("AF_PACKET", blob_perm, f"Faltou AF_PACKET em {rotulos_perm}")
        self.assertTrue(
            any("SUID" in r or "T1548" in r for r in rotulos_perm),
            f"Faltou alerta SUID/Caps em {rotulos_perm}",
        )

        # Todos devem estar dentro do subgraph Interna_Perms no Mermaid
        m_sg = re.search(r'subgraph Interna_Perms\["[^"]+"](.*?)    end', mermaid, flags=re.DOTALL)
        self.assertIsNotNone(m_sg, "Subgraph Interna_Perms ausente no Mermaid.")
        assert m_sg is not None
        bloco_int = m_sg.group(1)
        for marcador in ("CIS/MAC-INATIVO", "/dev/shm", "/tmp", "AF_PACKET"):
            self.assertIn(marcador, bloco_int)

        # Mesmo com excesso de 40 listeners loopback extras, alertas de hardening não sofrem starvation
        dossie_grande = _construir_dossie_estilo_37(num_loopbacks_extras=40)
        grafo_g = construir_grafo_superficie(dossie_grande, cves_offline=(), max_nos=48)
        blob_perm_g = "\n".join(n.rotulo for n in grafo_g.nos if n.categoria == "PERMISSAO_POSTURA")
        self.assertIn("CIS/MAC-INATIVO", blob_perm_g)
        self.assertIn("/dev/shm", blob_perm_g)
        self.assertIn("/tmp", blob_perm_g)
        self.assertIn("AF_PACKET", blob_perm_g)

    def test_04_bridge_react_thought_causalidade_dedup_e_isolamento_correlacao(self) -> None:
        """Itens 3 e 5c: não herdar justificativa entre passos, deduplicar [THOUGHT Pn] e isolar [CORRELACAO...]."""
        td = tempfile.TemporaryDirectory(prefix="hm_hotfix_bridge_")
        self.addCleanup(td.cleanup)
        db_path = str(Path(td.name) / "hotfix.db")
        logs_dir = Path(td.name) / "logs"

        ollama = ServidorOllamaLoopbackTeste()
        self.addCleanup(ollama.fechar)
        mother = MotherMind(
            db_path=db_path,
            silencioso=True,
            config_llm=ConfiguracaoLLM(
                modo="ollama",
                modelo="mothermind:latest",
                endpoint_url=ollama.url,
                timeout_segundos=8.0,
                validar_tags_boot=True,
            ),
        )
        srv = criar_servidor_command_center(
            host="127.0.0.1",
            port=0,
            porta_explicita=True,
            db_path=db_path,
            modo_somente_leitura=False,
            logs_dir=logs_dir,
        )
        bridge = BridgeOperacionalWeb(
            mother=mother,
            sse=srv.sse,
            db_path=db_path,
            logs_dir=logs_dir,
            possui_mother=True,
            habilitar_warmup=False,
            descobrir_tools_no_boot=False,
        )
        srv.bridge_ops = bridge
        bridge.iniciar()
        t_web = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t_web.start()
        self.addCleanup(lambda: (srv.encerrar(), t_web.join(timeout=2.5)))

        with bridge._ops_lock:
            tid = 91
            bridge._turno_atual_id = tid
            rec = {
                "turno_id": tid,
                "texto_original": "/analisar 127.0.0.1",
                "texto_enviado": "/analisar 127.0.0.1",
                "postura": "RED",
                "modo_web": "completa",
                "status": "executando",
                "iniciado_em": "22:00:00",
                "concluido_em": "",
                "modo_motor": "",
                "resumo_texto": "",
                "linhas_detalhe": [],
                "passos": [],
                "dossie_id": None,
                "resultado_execucao": None,
                "deliberacao_pendente": None,
                "abortado": False,
            }
            bridge._turnos_por_id[tid] = rec
            bridge._turnos_recentes.append(rec)

            # 1) Passo 1 THOUGHT planejado
            evs1, _ = bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[THOUGHT 1/4] Mapear portas TCP abertas em 127.0.0.1.",
                    linhas_detalhe=(),
                    eh_parcial=True,
                    metadados_react={
                        "fase": "THOUGHT",
                        "passo": 1,
                        "k_max": 4,
                        "tatica_yuki": "recon_portas_inicial (T1046)",
                        "justificativa": "Mapear portas TCP abertas em 127.0.0.1.",
                        "ferramenta": "nmap",
                        "alvo": "127.0.0.1",
                    },
                )
            )
            self.assertEqual([e[0] for e in evs1], ["react_thought"])
            self.assertEqual(len([p for p in rec["passos"] if p["fase"] == "THOUGHT"]), 1)

            # 2) Reemissão idêntica no Passo 1 deve deduplicar in-place (0 linhas duplicadas)
            bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[THOUGHT 1/4] Mapear portas TCP abertas em 127.0.0.1.",
                    linhas_detalhe=(),
                    eh_parcial=True,
                    metadados_react={
                        "fase": "THOUGHT",
                        "passo": 1,
                        "k_max": 4,
                        "tatica_yuki": "recon_portas_inicial (T1046)",
                        "justificativa": "Mapear portas TCP abertas em 127.0.0.1.",
                        "ferramenta": "nmap",
                        "alvo": "127.0.0.1",
                    },
                )
            )
            self.assertEqual(
                len([p for p in rec["passos"] if p["fase"] == "THOUGHT" and p["passo"] == 1]),
                1,
                f"THOUGHT P1 duplicado em rec['passos']: {rec['passos']}",
            )

            # 3) Heartbeat streaming no MESMO Passo 1 preserva justificativa do P1 e não duplica passos
            bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[MOTHER] raciocinando (32t · 1.4s)...",
                    linhas_detalhe=(),
                    eh_parcial=True,
                    metadados_react={
                        "fase": "THOUGHT",
                        "passo": 1,
                        "k_max": 4,
                        "tokens_stream": 32,
                        "elapsed_s": 1.4,
                    },
                )
            )
            self.assertEqual(
                bridge._cards_react["thought"]["justificativa"],
                "Mapear portas TCP abertas em 127.0.0.1.",
            )
            self.assertEqual(len([p for p in rec["passos"] if p["fase"] == "THOUGHT"]), 1)

            # 4) Streaming do NOVO Passo 2 (passo=2, justificativa vazia) NUNCA pode herdar justificativa do Passo 1!
            evs_p2_stream, _ = bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[MOTHER] raciocinando (48t · 2.9s)...",
                    linhas_detalhe=(),
                    eh_parcial=True,
                    metadados_react={
                        "fase": "THOUGHT",
                        "passo": 2,
                        "k_max": 4,
                        "tatica_yuki": "coleta_interna_ssh_postura (T1082)",
                        "tokens_stream": 48,
                        "elapsed_s": 2.9,
                    },
                )
            )
            self.assertEqual(evs_p2_stream[0][0], "react_thought")
            self.assertEqual(
                evs_p2_stream[0][1]["justificativa"],
                "",
                f"Passo 2 herdou justificativa obsoleta do Passo 1: {evs_p2_stream[0][1]}",
            )
            self.assertEqual(evs_p2_stream[0][1]["tatica_yuki"], "coleta_interna_ssh_postura (T1082)")
            self.assertEqual(evs_p2_stream[0][1]["ferramenta"], "")
            self.assertEqual(len([p for p in rec["passos"] if p["fase"] == "THOUGHT"]), 1)

            # 5) Passo 2 THOUGHT planejado grava justificativa nova
            bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[THOUGHT 2/4] Coletar postura interna local.",
                    linhas_detalhe=(),
                    eh_parcial=True,
                    metadados_react={
                        "fase": "THOUGHT",
                        "passo": 2,
                        "k_max": 4,
                        "tatica_yuki": "coleta_interna_ssh_postura (T1082)",
                        "justificativa": "Coletar postura interna local.",
                        "ferramenta": "conector_interno",
                        "alvo": "127.0.0.1",
                    },
                )
            )
            self.assertEqual(bridge._cards_react["thought"]["justificativa"], "Coletar postura interna local.")
            self.assertEqual(len([p for p in rec["passos"] if p["fase"] == "THOUGHT"]), 2)

            # 6) Logs de pós-processamento ([CORRELACAO...], [FASE INTERNA]...) SEM metadados_react
            #    JAMAIS podem sobrescrever o card THOUGHT nem emitir react_thought!
            evs_corr, _ = bridge._traduzir_e_publicar_resposta_locked(
                RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="LLM_LOCAL_OLLAMA",
                    resumo_texto="[CORRELACAO EXTERNA x INTERNA] Matriz pronta em 127.0.0.1 (exp=3, lb=11); gerando sintese LLM...",
                    linhas_detalhe=(),
                    eh_parcial=True,
                )
            )
            self.assertFalse(
                any(ev_n == "react_thought" for ev_n, _ in evs_corr),
                f"Log [CORRELACAO...] emitiu react_thought indevido: {evs_corr}",
            )
            self.assertEqual(
                bridge._cards_react["thought"]["justificativa"],
                "Coletar postura interna local.",
                "Card THOUGHT foi sobrescrito por log de pós-processamento [CORRELACAO...]!",
            )
            self.assertNotIn("[CORRELACAO", bridge._cards_react["thought"]["texto"])
            self.assertTrue(any("[CORRELACAO" in ln for ln in rec["linhas_detalhe"]))

            bridge._turno_atual_id = None

    def test_05_contratos_frontend_css_e_invariantes_intactas(self) -> None:
        """Itens 1, 2, 4, 5 + invariantes invioláveis (zero innerHTML, TUI 0 linhas, system_prompt estático)."""
        assets = RAIZ_PROJETO / "Core" / "web_assets"
        app_js = (assets / "app.js").read_text(encoding="utf-8")
        tab_dos_js = (assets / "tab_dossiers.js").read_text(encoding="utf-8")
        tab_ops_js = (assets / "tab_ops.js").read_text(encoding="utf-8")
        charts_js = (assets / "charts.js").read_text(encoding="utf-8")
        styles_css = (assets / "styles.css").read_text(encoding="utf-8")

        # Item 1: sincronia automática da Aba 3 em onDossierCreated e Ver Dossiê
        self.assertIn("syncDossiers", tab_dos_js)
        self.assertIn("syncDossiers", app_js)

        # Item 2: contenção vertical em .ops-workspace / .ops-left-col com overflow-y: auto
        m_ops_col = re.search(r"\.ops-left-col,\s*\.ops-right-col\s*\{[^}]*\}", styles_css, flags=re.DOTALL)
        self.assertIsNotNone(m_ops_col)
        assert m_ops_col is not None
        self.assertIn("min-height: 0", m_ops_col.group(0))
        self.assertIn("overflow-y: auto", m_ops_col.group(0))

        # Item 4: Exec Méd: no Shield Metrics e max no Sparkline
        self.assertIn("Exec Méd:", tab_ops_js)
        self.assertNotIn("`Lat: ${", tab_ops_js)
        self.assertIn("`max ${", charts_js)
        self.assertIn("`min ${", charts_js)
        self.assertIn("`últ ${", charts_js)

        # Item 5: rótulos de alto contraste EXT / SVC / WEB / INT no Mini-Grafo
        self.assertIn('["EXT", "SVC", "WEB", "INT"]', charts_js)

        # Zero innerHTML em todos os JS
        for js_file in sorted(assets.glob("*.js")):
            txt = js_file.read_text(encoding="utf-8")
            for pat in (r"\.innerHTML\b", r"\.outerHTML\b", r"\binsertAdjacentHTML\s*\(", r"\bdocument\.write\s*\("):
                self.assertIsNone(re.search(pat, txt), f"Padrão proibido {pat} em {js_file.name}")

        # system_prompt byte-estático
        sha_sp = hashlib.sha256(
            ProcessadorSoberanoMotherMind._construir_system_prompt_react("").encode("utf-8")
        ).hexdigest()
        self.assertEqual(sha_sp, SHA256_SYSTEM_PROMPT_BASELINE)

        # Core/tui_colonia.py com 0 linhas modificadas
        proc = subprocess.run(
            ["git", "diff", "--stat", "Core/tui_colonia.py"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
