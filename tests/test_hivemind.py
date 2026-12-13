import os
import random
import shutil
import sys
import tempfile
import unittest

from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from mother import MotherMind
from Spores import (
    CategoriaIntel,
    CordycepsAssimilationSpore,
    NoVirtual,
    OSINTSpore,
    PacotesSpore,
)
from Spores.cerebro_neural import MicroCerebroSpore
from Spores.cortex_ia_local import AnalisadorASTCodigoFonte, RedeNeuralSintetizadoraX86
from Spores.motor_aprendizado_cli import OrquestradorAprendizadoCLI
from Spores.rede_micelial_tcp import ClienteSporeTCP, NoServidorTCP
from yuki_e_nythral import HemisferioNythral, HemisferioYuki

if sys.platform == "win32":
    from Spores.motor_dsu_binario import ControladorHotSwapDSU


class TestHivemindColonia(unittest.TestCase):
    def setUp(self) -> None:
        # Banco 100% em memória RAM para testes rápidos e isolados
        self.mother = MotherMind(db_path=":memory:", silencioso=True)

    def tearDown(self) -> None:
        self.mother.fechar()

    def test_bloqueio_c2_poisoning_feromonio_invalido(self) -> None:
        """Pacotes sem o HMAC secreto da MotherMind devem ser rejeitados na 1ª barreira."""
        pacote_falso = PacotesSpore(
            spore_dna="spore-impostor",
            geracao=1,
            categoria="recon",
            alvo_id="SRV-01",
            titulo="Injecao_Falsa",
            conteudo="Tentativa de corromper a MotherMind",
            confianca_bayesiana=0.95,
            timestamp="2026-11-05 23:50:00",
            feromonio_hmac="hmac_invalido_123",
        )
        aceito = self.mother.assimilar_pacote(pacote_falso)
        self.assertFalse(aceito)
        self.assertEqual(len(self.mother.relatorio_sinaptico()), 0)

    def test_barreira_enum_e_blindagem_sql_injection(self) -> None:
        """Categorias fora do Enum são recusadas e payloads SQL maliciosos não quebram a tabela."""
        rejeitado = self.mother.salvar_estrategia(
            nome="Teste",
            conteudo="Dado qualquer",
            categoria="passwords_invalido",
            data="2026-11-05",
        )
        self.assertFalse(rejeitado)

        payload_sqli = "'; DROP TABLE estrategias; --"
        salvo = self.mother.salvar_estrategia(
            nome=payload_sqli,
            conteudo="Porta 443 filtrada",
            categoria="recon",
            data="2026-11-05",
        )
        self.assertTrue(salvo)
        resultados = self.mother.achar_dado("recon")
        self.assertEqual(len(resultados), 1)
        self.assertEqual(resultados[0][0], payload_sqli)

    def test_kill_switch_sanitiza_chave_da_ram(self) -> None:
        """Ao detectar um Honeypot, o Spore deve emitir ALERTA_MORTE e apagar a chave da RAM."""
        honeypot = NoVirtual(
            hostname="HONEYPOT-SSH",
            tipo="Honeypot",
            protocolo_nativo="SSH",
            latencia_ms=300,
            sensibilidade_edr=0.99,
            eh_honeypot=True,
            assinatura_comportamental="SIG_COWRIE_TRAP",
        )
        spore = self.mother.gerar_esporo(OSINTSpore)
        pacotes = spore.agir(honeypot, silencioso=True)

        self.assertFalse(spore.vivo)
        self.assertIsNone(spore._chave_feromonio)
        self.assertEqual(len(pacotes), 1)
        self.assertEqual(pacotes[0].categoria, CategoriaIntel.ALERTA_MORTE.value)

    def test_evolucao_epigenetica_entre_geracoes(self) -> None:
        """Geração 2 deve herdar anticorpo da Geração 1 e ignorar o Honeypot sem morrer."""
        honeypot = NoVirtual(
            hostname="TRAP-CANARY-99",
            tipo="Honeypot",
            protocolo_nativo="SMB",
            latencia_ms=240,
            sensibilidade_edr=0.95,
            eh_honeypot=True,
            assinatura_comportamental="SIG_CANARY_DECOY_V4",
        )

        # Geração 1 morre e ensina a MotherMind
        g1 = self.mother.gerar_esporo(OSINTSpore)
        for pkt in g1.agir(honeypot, silencioso=True):
            self.mother.assimilar_pacote(pkt)
        self.assertFalse(g1.vivo)
        self.assertIn("SIG_CANARY_DECOY_V4", self.mother.extrair_epigenetica())

        # Geração 2 nasce com memória epigenética, reconhece a armadilha e sobrevive!
        self.mother.avancar_geracao()
        g2 = self.mother.gerar_esporo(CordycepsAssimilationSpore)
        pacotes_g2 = g2.agir(honeypot, silencioso=True)
        self.assertTrue(g2.vivo)
        self.assertEqual(pacotes_g2, [])

    def test_limiar_bayesiano_85_porcento_e_assimilacao(self) -> None:
        """CordycepsAssimilationSpore só assimila o Firewall após cruzar P(H|E) >= 85%."""
        firewall = NoVirtual(
            hostname="FW-EDGE-01",
            tipo="Firewall",
            protocolo_nativo="HTTPS-TLS1.3",
            latencia_ms=6,
            sensibilidade_edr=0.25,
            eh_honeypot=False,
            assinatura_comportamental="SIG_FW_NORMAL",
        )
        spore = self.mother.gerar_esporo(CordycepsAssimilationSpore)
        pacotes = spore.agir(firewall, silencioso=True)

        self.assertGreaterEqual(spore.estado.confianca, 0.85)
        self.assertEqual(firewall.grau_assimilacao, 1.0)
        self.assertEqual(len(pacotes), 1)
        self.assertEqual(pacotes[0].categoria, CategoriaIntel.ASSIMILACAO.value)
        self.assertTrue(self.mother.assimilar_pacote(pacotes[0]))

    def test_micro_cerebro_hebbiano_e_sanitizacao_ram(self) -> None:
        """MicroCerebroSpore deve reforçar sinapses com recompensa positiva e zerar tudo no limpar_ram()."""
        cerebro = MicroCerebroSpore(num_sensores=4, num_skills=2)
        peso_antes = cerebro.pesos[1][0]
        cerebro.aprender(sensores=[1.0, 0.0, 0.0, 0.0], skill_usada=1, recompensa=10.0, taxa=0.1)
        self.assertGreater(cerebro.pesos[1][0], peso_antes)

        cerebro.limpar_ram()
        for linha in cerebro.pesos:
            for w in linha:
                self.assertEqual(w, 0.0)

    def test_arquitetura_bicameral_yuki_e_nythral(self) -> None:
        """Nythral deve montar loadouts sob medida e Yuki deve registrar telemetria e herança neural."""
        random.seed(42)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        batedor = nythral.sintentizar_spore(
            "batedor", self.mother._chave_feromonio, 1, self.mother.extrair_epigenetica(), yuki
        )
        self.assertEqual(len(batedor.skills), 2)

        assimilador = nythral.sintentizar_spore(
            "assimilador", self.mother._chave_feromonio, 1, self.mother.extrair_epigenetica(), yuki
        )
        self.assertEqual(len(assimilador.skills), 4)

        firewall = NoVirtual("FW-LAB-01", "Firewall", "HTTPS-TLS1.3", 8, 0.25, eh_honeypot=False)
        assimilador.agir(firewall, exploracao=0.0, silencioso=True)
        evoluiu = yuki.absorver_experiencia("assimilador", assimilador)
        self.assertTrue(evoluiu)
        self.assertIn("assimilador", yuki.cerebros_mestre)
        self.assertGreater(len(yuki.telemetria_skills), 0)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_motor_dsu_binario_mmu_wx_e_rollback_segfault(self) -> None:
        """
        Verifica na MMU real:
        1. Execução nativa de opcodes x86_64 em página R-X (retorno 100);
        2. Captura de exceção de hardware por violação W^X (página RW- sem bit X);
        3. Captura de exceção de hardware por desreferência nula [0x0] (#PF / SIGSEGV) com rollback;
        4. Hot-Swap atômico bem-sucedido para o binário da colônia (retorno 1400).
        """
        dsu = ControladorHotSwapDSU()
        try:
            self.assertEqual(dsu.executar_servico_atual(), 100)

            # 1. Violação do bit NX/DEP (tentar executar página RW-)
            rel_nx = dsu.tentar_hotswap("violacao_nx", dsu.OPCODES_COLONIA_V2, aplicar_transicao_wx=False)
            self.assertFalse(rel_nx.sucesso)
            self.assertTrue(rel_nx.rollback_acionado)
            self.assertIn("access violation", (rel_nx.excecao_hardware or "").lower())
            self.assertEqual(dsu.executar_servico_atual(), 100)

            # 2. Desreferência de ponteiro nulo [0x0] em código de máquina
            rel_segv = dsu.tentar_hotswap("null_deref", dsu.OPCODES_DEFEITUOSO_NULL_DEREF, aplicar_transicao_wx=True)
            self.assertFalse(rel_segv.sucesso)
            self.assertTrue(rel_segv.rollback_acionado)
            self.assertIn("0x0000000000000000", (rel_segv.excecao_hardware or "").lower())
            self.assertEqual(dsu.executar_servico_atual(), 100)

            # 3. Hot-Swap válido com transição W^X (RW- -> R-X)
            rel_ok = dsu.tentar_hotswap("colonia_v2", dsu.OPCODES_COLONIA_V2, aplicar_transicao_wx=True)
            self.assertTrue(rel_ok.sucesso)
            self.assertFalse(rel_ok.rollback_acionado)
            self.assertEqual(rel_ok.retorno_cpu, 1400)
            self.assertEqual(dsu.executar_servico_atual(), 1400)
        finally:
            dsu.encerrar()

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_no_servidor_tcp_e_hotswap_remoto(self) -> None:
        """
        Verifica transporte real de Kernel (TCP/NamedPipe) + Hot-Swap MMU remoto:
        1. Sonda inicial retorna EAX=100;
        2. Tentativa com opcode nulo [0x0] dispara rollback remoto e preserva EAX=100;
        3. Assimilação pelo Spore com Confiança >= 85% altera o binário remoto para EAX=1400.
        """
        servidor = NoServidorTCP(hostname="FW-TEST-NODE", protocolo_nativo="HTTPS-TLS1.3")
        try:
            sonda_1, rtt = ClienteSporeTCP.sondar_no_tcp(servidor.host, servidor.porta)
            self.assertEqual(sonda_1["status"], "OK")
            self.assertEqual(sonda_1["retorno_cpu"], 100)
            self.assertGreater(rtt, 0.0)

            # Envia opcode defeituoso via transporte de Kernel -> deve acionar rollback na MMU
            resp_falha, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                servidor.host,
                servidor.porta,
                nome_modulo="bad_null",
                opcodes_x86_64=ControladorHotSwapDSU.OPCODES_DEFEITUOSO_NULL_DEREF,
                aplicar_wx=True,
            )
            self.assertFalse(resp_falha["sucesso"])
            self.assertTrue(resp_falha["rollback_acionado"])
            self.assertEqual(resp_falha["retorno_cpu"], 100)

            # Envia opcode válido via transporte de Kernel -> deve comutar para EAX=1400
            resp_ok, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                servidor.host,
                servidor.porta,
                nome_modulo="v2_colonia",
                opcodes_x86_64=ControladorHotSwapDSU.OPCODES_COLONIA_V2,
                aplicar_wx=True,
            )
            self.assertTrue(resp_ok["sucesso"])
            self.assertEqual(resp_ok["retorno_cpu"], 1400)
        finally:
            servidor.encerrar()

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_cortex_ia_local_ast_e_sintese_x86_64(self) -> None:
        """
        Verifica o Córtex de IA 100% Offline:
        1. AnalisadorASTCodigoFonte extrai condições reais da árvore sintática do arquivo Python;
        2. RedeNeuralSintetizadoraX86 sintetiza do zero um binário x86_64 que retorna EAX=1400 na MMU.
        """
        nythral = HemisferioNythral()
        regras = AnalisadorASTCodigoFonte.inspecionar_skills(nythral.montar_skill("assimilador"))
        self.assertEqual(len(regras), 4)
        nomes = {r.nome_skill for r in regras}
        self.assertIn("assimilar_no", nomes)

        random.seed(7)
        rede_x86 = RedeNeuralSintetizadoraX86()
        resultado = rede_x86.sintetizar_binario_alvo(valor_eax_alvo=1400, max_epocas=40, silencioso=True)
        self.assertTrue(resultado.convergiu)
        self.assertEqual(resultado.retorno_cpu_final, 1400)
        self.assertEqual(resultado.opcodes_sintetizados, b"\xb8\x39\x05\x00\x00\x83\xc0\x1e\x83\xc0\x21\xc3")

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_persistencia_sqlite_sha256_e_relay_multihop(self) -> None:
        """
        Verifica:
        1. Persistência de sinapses e opcodes x86_64 no SQLite com verificação SHA-256;
        2. Bloqueio de Relay Multi-Hop enquanto o Firewall de Borda está em EAX=100;
        3. Desbloqueio de Relay Multi-Hop após Hot-Swap para EAX=1400, assimilando o nó interno.
        """
        opcodes_yuki = b"\xb8\x39\x05\x00\x00\x83\xc0\x1e\x83\xc0\x21\xc3"
        pesos_teste = [[0.1, -0.2, 0.5, -0.1], [-0.3, 0.2, 0.9, -0.4]]
        digest = self.mother.salvar_sinapses_yuki("teste_perfil", 38.0, pesos_teste, opcodes_yuki)
        self.assertEqual(len(digest), 64)

        carregado = self.mother.carregar_sinapses_yuki("teste_perfil")
        self.assertIsNotNone(carregado)
        rec, matriz, opcodes_lidos = carregado or (0.0, [], None)
        self.assertEqual(rec, 38.0)
        self.assertEqual(matriz, pesos_teste)
        self.assertEqual(opcodes_lidos, opcodes_yuki)

        fw_borda = NoServidorTCP(hostname="FW-DMZ-01")
        no_interno = NoServidorTCP(hostname="SRV-INTERNO-02")
        try:
            # 1. Antes da assimilação do Firewall (EAX=100), o encaminhamento é bloqueado
            bloq, _ = ClienteSporeTCP.encaminhar_via_relay(
                fw_borda.host, fw_borda.porta, no_interno.host, no_interno.porta, {"acao": "SONDAR"}
            )
            self.assertFalse(bloq["sucesso"])
            self.assertEqual(bloq["status"], "BLOQUEADO_PELO_FIREWALL_NATIVO")

            # 2. Assimila o Firewall de Borda com o binário sintetizado pela Yuki (EAX=1400)
            ClienteSporeTCP.requisitar_hotswap_tcp(
                fw_borda.host, fw_borda.porta, "v2_relay", opcodes_yuki, aplicar_wx=True
            )

            # 3. Atravessa o Firewall de Borda para assimilar o Nó Interno em cadeia (Multi-Hop)
            hop, _ = ClienteSporeTCP.encaminhar_via_relay(
                fw_borda.host,
                fw_borda.porta,
                no_interno.host,
                no_interno.porta,
                {
                    "acao": "HOTSWAP_BINARIO",
                    "nome_modulo": "v2_interno",
                    "opcodes_hex": opcodes_yuki.hex(),
                    "aplicar_wx": True,
                },
            )
            self.assertTrue(hop["sucesso"])
            self.assertEqual(hop["retorno_cpu_relay"], 1400)
            resp_int = hop["resposta_no_interno"]
            self.assertTrue(resp_int["sucesso"])
            self.assertEqual(resp_int["retorno_cpu"], 1400)
        finally:
            fw_borda.encerrar()
            no_interno.encerrar()

    def test_exercito_paralelo_e_crossover_sinaptico(self) -> None:
        """
        Verifica execução concorrente de um Exército de 8 Spores em paralelo contra cluster misto,
        validando imunização epigenética da Onda 1 para a Onda 2 e fusão sináptica (Crossover).
        """
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()
        cluster = [
            NoVirtual("FW-01", "Firewall", "HTTPS", 8, 0.25, eh_honeypot=False),
            NoVirtual("TRAP-02", "Honeypot", "SMB", 250, 0.95, eh_honeypot=True, assinatura_comportamental="SIG_SWARM_TRAP"),
        ]

        # Onda 1: parte do exército cai no Honeypot e ensina a MotherMind; sobreviventes fazem Crossover
        _, pkts_1, res_1 = nythral.despachar_exercito_paralelo(
            perfil="assimilador",
            tamanho_exercito=8,
            alvos_cluster=cluster,
            chave_feromonio=self.mother._chave_feromonio,
            geracao=1,
            epigenetica=self.mother.extrair_epigenetica(),
            yuki=yuki,
            exploracao_base=0.15,
        )
        for pkt in pkts_1:
            self.mother.assimilar_pacote(pkt)

        self.assertEqual(res_1["total_spores"], 8)
        self.assertIn("SIG_SWARM_TRAP", self.mother.extrair_epigenetica())

        # Onda 2: com o anticorpo epigenético distribuído ao exército, 100% dos 8 Spores sobrevivem!
        _, _, res_2 = nythral.despachar_exercito_paralelo(
            perfil="assimilador",
            tamanho_exercito=8,
            alvos_cluster=cluster,
            chave_feromonio=self.mother._chave_feromonio,
            geracao=2,
            epigenetica=self.mother.extrair_epigenetica(),
            yuki=yuki,
            exploracao_base=0.05,
        )
        self.assertEqual(res_2["sobreviventes"], 8)
        self.assertEqual(res_2["baixas_killswitch"], 0)
        self.assertTrue(res_2["crossover_sinaptico"])

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_mutacao_metamorfica_x86_64_contra_ids_sha256(self) -> None:
        """
        Verifica que quando um SIEM/IDS compartilha hashes SHA-256 bloqueados entre nós,
        o reuso de binário é barrado, mas a Yuki sintetiza 4 mutações metamórficas x86_64
        distintas (ADD, SUB, SHL, XOR) com hashes inéditos que todas produzem EAX=1400 na MMU.
        """
        yuki = HemisferioYuki()
        siem_global: set[str] = set()
        hashes_gerados: set[str] = set()

        for i in range(1, 5):
            srv = NoServidorTCP(hostname=f"NODE-IDS-{i}", ids_hashes_bloqueados=siem_global)
            try:
                mutacao = yuki.gerar_mutacao_metamorfica(siem_global, valor_eax_alvo=1400)
                self.assertTrue(mutacao.convergiu)
                self.assertEqual(mutacao.retorno_cpu_final, 1400)
                self.assertNotIn(mutacao.sha256_binario, hashes_gerados)
                hashes_gerados.add(mutacao.sha256_binario)

                # Assimila o nó com a nova mutação metamórfica
                resp, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                    srv.host, srv.porta, f"m_{i}", mutacao.opcodes_sintetizados, aplicar_wx=True
                )
                self.assertTrue(resp["sucesso"])
                self.assertEqual(resp["retorno_cpu"], 1400)

                # Tentar reutilizar o mesmo binário agora que o SIEM catalogou seu SHA-256 deve falhar!
                reuso, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                    srv.host, srv.porta, f"reuso_{i}", mutacao.opcodes_sintetizados, aplicar_wx=True
                )
                self.assertFalse(reuso["sucesso"])
                self.assertEqual(reuso["status"], "BLOQUEADO_IDS_SHA256")
            finally:
                srv.encerrar()

        self.assertEqual(len(hashes_gerados), 4)

    def test_aprendizado_autonomo_ferramenta_cli_via_stderr_e_help(self) -> None:
        """
        Verifica que o OrquestradorAprendizadoCLI:
        1. Recebe erro (returncode != 0) ao testar flags inválidas em subprocesso real;
        2. Extrai flags banidas do stderr e descobre a gramática correta via `--help`;
        3. Reexecuta com a sintaxe aprendida obtendo returncode == 0 e JSON válido.
        """
        import sys

        srv = NoServidorTCP(hostname="SRV-CLI-TEST")
        tmp_pol = tempfile.mkdtemp(prefix="hm_cli_pol_")
        gw_pol = GerenciadorSQLiteWAL(os.path.join(tmp_pol, "pol.db"))
        try:
            pe_pol = PolicyEngine(gw_pol)
            pe_pol.criar_regra(
                nome="allow_python_cli_learn_loopback",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(srv.host,),
                portas=(srv.porta,),
                ferramentas=(os.path.basename(sys.executable),),
            )
            orq = OrquestradorAprendizadoCLI(policy_engine=pe_pol)
            cmd_base = [sys.executable, "-m", "Spores.motor_aprendizado_cli"]
            memoria, historico = orq.aprender_ferramenta_por_tentativa_e_erro(
                comando_base=cmd_base,
                host_alvo=srv.host,
                porta_alvo=srv.porta,
                chute_inicial_flags=["--flag-inexistente", "--modo-errado"],
            )
            self.assertGreaterEqual(len(historico), 2)
            self.assertNotEqual(historico[0].returncode, 0)
            self.assertEqual(historico[-1].returncode, 0)
            self.assertIn("--flag-inexistente", memoria.flags_banidas)
            self.assertIn("--host", memoria.flags_descobertas)
            self.assertIsNotNone(memoria.sintaxe_dominada)
            self.assertIn("SRV-CLI-TEST", historico[-1].stdout)
        finally:
            gw_pol.fechar()
            shutil.rmtree(tmp_pol, ignore_errors=True)
            srv.encerrar()

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e validação W^X R-X na MMU Win32")
    def test_pipeline_cli_encadeado_e_trava_anti_alucinacao_regra_4(self) -> None:
        """
        Verifica:
        1. Pipeline encadeado entre Ferramenta 1 (`auditor_sec_ufu`) e Ferramenta 2 (`verificador_compliance_ufu`),
           alimentando automaticamente o protocolo descoberto no JSON da Etapa 1 para os argumentos da Etapa 2;
        2. Trava Epistêmica da Regra 4: diante de um requisito impossível (`QUANTUM-TLS-99` ausente no `--help`),
           a Yuki recusa-se a inventar um falso sucesso, interrompe o processo e emite `RelatorioImpasseRegra4`.
        """
        srv = NoServidorTCP(hostname="SRV-PIPELINE-R4", protocolo_nativo="HTTPS-TLS1.3")
        tmp_pol = tempfile.mkdtemp(prefix="hm_pipe_pol_")
        gw_pol = GerenciadorSQLiteWAL(os.path.join(tmp_pol, "pol.db"))
        try:
            pe_pol = PolicyEngine(gw_pol)
            pe_pol.criar_regra(
                nome="allow_python_pipeline_loopback",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(srv.host,),
                portas=(srv.porta,),
                ferramentas=(os.path.basename(sys.executable),),
            )
            orq = OrquestradorAprendizadoCLI(policy_engine=pe_pol)
            # 1. Pipeline válido (Etapa 1 -> Etapa 2)
            res_ok = orq.executar_pipeline_encadeado_cli(srv.host, srv.porta)
            self.assertTrue(res_ok["sucesso_pipeline"])
            self.assertEqual(res_ok["protocolo_encadeado"], "HTTPS-TLS1.3")
            auditoria = res_ok["auditoria_compliance"]
            self.assertEqual(auditoria["status_compliance"], "APROVADO")
            self.assertTrue(auditoria["wx_em_conformidade"])

            # 2. Impasse Real (Regra 4: Anti-Alucinação)
            res_impasse = orq.executar_pipeline_encadeado_cli(
                srv.host, srv.porta, protocolo_override_teste="QUANTUM-TLS-99"
            )
            self.assertFalse(res_impasse["sucesso_pipeline"])
            self.assertEqual(res_impasse["etapa_interrompida"], "ETAPA_2_COMPLIANCE")
            relatorio_r4 = res_impasse["relatorio_regra_4"]
            self.assertIsNotNone(relatorio_r4)
            self.assertEqual(relatorio_r4.status_epistemico, "ABORTO_REGRA_4_IMPASSE_REAL")
            self.assertIn("QUANTUM-TLS-99", relatorio_r4.causa_raiz)
            self.assertIn("Kauan", relatorio_r4.acao_humana_requerida)
        finally:
            gw_pol.fechar()
            shutil.rmtree(tmp_pol, ignore_errors=True)
            srv.encerrar()

    def test_mothermind_soberana_autorecodificacao_ast_cura_yuki_e_multicolumn(self) -> None:
        """
        Verifica a MotherMind como Mente Soberana e Extensão do Operador:
        1. Auto-Recodificação AST: reescreve e recompila seu próprio método `_politica_homeostase_sinaptica`;
        2. Cura de Delírio Sináptico na Yuki: inibe pesos positivos em skills tóxicas e amortece saturações;
        3. Resolução Autônoma de Impasse Regra 4: recoda a AST de `_cli_verificador_compliance` para destravar a Yuki;
        4. Orquestração Multi-Colônias: propaga imunidade epigenética da Colônia Alpha para a Colônia Beta.
        """
        import os

        # 1. Auto-recodificação AST da própria MotherMind
        self.assertEqual(self.mother._politica_homeostase_sinaptica(3.6), 3.6)
        patch_self = self.mother.recodar_propria_heuristica_ast(novo_limiar=3.0, novo_amortecimento=0.5)
        self.assertTrue(patch_self.bytecode_compilado_ok)
        self.assertEqual(self.mother._politica_homeostase_sinaptica(3.6), 1.8)

        # 2. Cura de delírio e saturação sináptica na Yuki
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()
        skills_eng = nythral.montar_skill("engenheiro_binario")
        yuki.cerebros_mestre["engenheiro_binario"] = [
            [0.5, -0.2, -1.0, -0.5],
            [1.2, 0.8, 0.9, 0.4],   # Delírio: pesos positivos em skill tóxica (injetar_sem_wx)
            [-0.5, -0.5, -0.5, -0.5],
            [0.2, -0.3, 4.0, -0.5], # Saturação: w=4.0 >= novo_limiar (3.0)
        ]
        yuki.telemetria_skills["injetar_sem_wx"] = {"usos": 5.0, "sucessos": 0.0, "soma_recompensa": -125.0}
        yuki.recorde_recompensa["engenheiro_binario"] = 30.0

        cura = self.mother.supervisionar_e_curar_yuki(yuki, "engenheiro_binario", skills_eng)
        self.assertEqual(cura.delirios_corrigidos, 4)
        self.assertGreaterEqual(cura.sinapses_amortecidas, 1)
        self.assertLess(cura.norma_frobenius_depois, cura.norma_frobenius_antes)
        for w_tox in yuki.cerebros_mestre["engenheiro_binario"][1]:
            self.assertLess(w_tox, 0.0)

        # 3. Resolução autônoma de Impasse da Regra 4 via AST
        srv = NoServidorTCP(hostname="SRV-MOTHER-AST", protocolo_nativo="QUANTUM-TLS-99")
        tmp_pol_ast = tempfile.mkdtemp(prefix="hm_ast_pol_")
        gw_pol_ast = GerenciadorSQLiteWAL(os.path.join(tmp_pol_ast, "pol.db"))
        try:
            pe_ast = PolicyEngine(gw_pol_ast)
            pe_ast.criar_regra(
                nome="allow_python_ast_loopback",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(srv.host,),
                portas=(srv.porta,),
                ferramentas=(os.path.basename(sys.executable),),
            )
            orq = OrquestradorAprendizadoCLI(policy_engine=pe_ast)
            impasse = orq.executar_pipeline_encadeado_cli(srv.host, srv.porta)
            self.assertFalse(impasse["sucesso_pipeline"])
            rel_r4 = impasse["relatorio_regra_4"]
            self.assertIsNotNone(rel_r4)

            patch_cli = self.mother.resolver_impasse_yuki_autonomo(rel_r4)
            self.assertIsNotNone(patch_cli)
            self.assertTrue(patch_cli.bytecode_compilado_ok)

            # Agora que a MotherMind recodou a AST da ferramenta, valida comportamento real por SO:
            # no Win32 há página R-X na MMU -> APROVADO; no POSIX sem driver W^X falha fechado em wx_integro.
            res_destravado = orq.executar_pipeline_encadeado_cli(srv.host, srv.porta)
            self.assertTrue(res_destravado["sucesso_pipeline"])
            aud_dest = res_destravado["auditoria_compliance"]
            if sys.platform == "win32":
                self.assertTrue(aud_dest["wx_em_conformidade"])
                self.assertEqual(aud_dest["status_compliance"], "APROVADO")
            else:
                self.assertEqual(aud_dest["protocolo_validado"], "QUANTUM-TLS-99")
                self.assertFalse(aud_dest["wx_em_conformidade"])
                self.assertEqual(aud_dest["status_compliance"], "REPROVADO")
        finally:
            os.environ.pop("HIVEMIND_MOTHER_AST_CHOICES", None)
            gw_pol_ast.fechar()
            shutil.rmtree(tmp_pol_ast, ignore_errors=True)
            srv.encerrar()

        # 4. Rede Multi-Colônias sincronizada pela MotherMind
        honeypot_rede = NoVirtual(
            "TRAP-MULTI", "Honeypot", "SSH", 250, 0.95, eh_honeypot=True, assinatura_comportamental="SIG_MULTI_COL"
        )
        fw_rede = NoVirtual("FW-MULTI", "Firewall", "HTTPS-TLS1.3", 8, 0.20, eh_honeypot=False)
        self.mother.registrar_colonia("Colonia_Alpha", "batedor", 4, [honeypot_rede])
        self.mother.registrar_colonia("Colonia_Beta", "assimilador", 6, [honeypot_rede, fw_rede])

        random.seed(1)
        rel_rede = self.mother.orquestrar_rede_de_colonias(yuki, nythral, exploracao_base=0.05)
        self.assertIn("SIG_MULTI_COL", self.mother.extrair_epigenetica())
        # Colônia Beta já recebe o anticorpo descoberto pela Colônia Alpha na mesma rodada e tem 0 baixas!
        self.assertEqual(rel_rede["Colonia_Beta"]["baixas"], 0)
        self.assertEqual(rel_rede["Colonia_Beta"]["sobreviventes"], 6)
        self.assertGreaterEqual(len(self.mother.listar_autorecodificacoes()), 2)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_ginasio_intensivo_triade_ucb1_entropia_e_coevolucao_ast(self) -> None:
        """
        Verifica a evolução conjunta da Tríade (MotherMind + Yuki + Nythral):
        1. Treinamento intensivo (15 ondas x 8 Spores = 120 missões) com Bandit UCB1 do Nythral;
        2. Redução da Entropia Cognitiva de Shannon H(pi) da Yuki com convergência de política;
        3. Ativação real do neurônio `dormir` em cenários de alto jitter/paranoia;
        4. Diagnóstico arquitetural via AST e auto-patch de `SkillDormir.executar` reduzindo `estado.paranoia`.
        """
        from Spores.spore_moldes import EstadoCognitivo

        random.seed(21)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        rel = self.mother.executar_ginasio_intensivo_triade(
            yuki=yuki, nythral=nythral, ondas=15, tamanho_exercito=8
        )
        self.assertEqual(rel["total_missoes_spores"], 120)
        self.assertLess(rel["entropia_final_bits"], rel["entropia_inicial_bits"])
        self.assertGreater(rel["usos_skill_dormir"], 0)
        self.assertIn(rel["melhor_braco_ucb1"], nythral.BRACOS_MUTACAO)

        # Verifica que as 3 IAs detectaram as 2 lacunas antes e que os 2 auto-patches AST zeraram as lacunas (2 -> 0)
        self.assertEqual(len(rel["propostas_antes_evolucao"]), 2)
        self.assertEqual(len(rel["propostas_apos_evolucao"]), 0)
        self.assertEqual(len(rel["dialogo_triade"]), 4)

        # Verifica empiricamente que a SkillDormir recodificada agora reduz `estado.paranoia` em -0.25!
        skill_dormir = nythral.montar_skill("batedor")[0]
        estado_teste = EstadoCognitivo(energia=1.0, paranoia=0.65, confianca=0.50)
        alvo_teste = NoVirtual("GW-TESTE", "Gateway", "HTTPS", 10, 0.2, eh_honeypot=False)
        skill_dormir.executar(alvo_teste, estado_teste)
        self.assertAlmostEqual(estado_teste.paranoia, 0.40, places=3)

        # Verifica que a SkillMimetizar recodificada via AST agora faz Handshake DPI real contra Firewall Stateful!
        fw_dpi = NoServidorTCP(hostname="FW-DPI-HARD", protocolo_nativo="HTTPS-TLS1.3", exigir_handshake_dpi=True)
        try:
            bloq_dpi, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                fw_dpi.host, fw_dpi.porta, "sem_handshake", ControladorHotSwapDSU.OPCODES_COLONIA_V2
            )
            self.assertFalse(bloq_dpi["sucesso"])
            self.assertEqual(bloq_dpi["status"], "BLOQUEADO_WAF_DPI_SEM_HANDSHAKE")

            # Executa a SkillMimetizar recodificada pela MotherMind -> realiza handshake DPI real na rede
            skill_mim = nythral.montar_skill("assimilador")[2]
            no_dpi = NoVirtual(
                "FW-DPI-HARD",
                "Firewall-DPI",
                "HTTPS-TLS1.3",
                5,
                0.2,
                eh_honeypot=False,
                host_tcp=fw_dpi.host,
                porta_tcp=fw_dpi.porta,
            )
            skill_mim.executar(no_dpi, EstadoCognitivo())
            self.assertTrue(fw_dpi.handshake_dpi_validado)

            ok_dpi, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                fw_dpi.host, fw_dpi.porta, "com_handshake", ControladorHotSwapDSU.OPCODES_COLONIA_V2
            )
            self.assertTrue(ok_dpi["sucesso"])
            self.assertEqual(ok_dpi["retorno_cpu"], 1400)
        finally:
            fw_dpi.encerrar()

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_operador_stateful_dpi_alvo_cego_3_etapas_reais(self) -> None:
        """
        Verifica que o Spore aprende a sequência causal de 3 etapas contra um Firewall Stateful DPI
        iniciando às cegas (`protocolo_nativo="DESCONHECIDO"`):
        1. `sondar_passivo` (descobre 'gRPC-mTLS' no banner real do servidor);
        2. `mimetizar_protocolo` (autentica o Handshake DPI com 'gRPC-mTLS');
        3. `assimilar_no` (executa Hot-Swap x86_64 na MMU -> EAX=1400, Recompensa=+44.0).
        """
        random.seed(7)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        res = self.mother.treinar_operador_firewall_stateful_dpi(
            yuki=yuki, nythral=nythral, geracoes=18, silencioso=True
        )
        ult = res["ultima_geracao"]
        self.assertEqual(res["recorde_dpi"], 44.0)
        self.assertTrue(ult["handshake_dpi_ok"])
        self.assertEqual(ult["eax_final"], 1400)
        self.assertEqual(ult["protocolo_descoberto"], "gRPC-mTLS")
        self.assertEqual(
            ult["sequencia_skills"],
            ["sondar_passivo", "mimetizar_protocolo", "assimilar_no"],
        )

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_ambiente_multiporta_ssh_web_autodescoberta_skills(self) -> None:
        """
        Verifica o ciclo completo de aprendizado multi-porta (:443, :2222, :8080, :2323):
        1. Na Fase 14.A, o Spore com 4 skills domina :443, mas falha em :2222 (REQUER_KEX_SSH_ED25519)
           e em :8080 (REQUER_ENUMERACAO_HTTP_CSRF);
        2. A Yuki diagnostica o ambiente e solicita `SkillNegociarKexSSH` e `SkillInspecionarWebHTTP`;
        3. Na Fase 14.B, após adicionar as skills no catálogo e treinar por tentativa e erro,
           os Spores dominam :443, :2222 (SSH) e :8080 (Web HTTP/2) com EAX=1400 e sobrevivem a :2323!
        """
        random.seed(11)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        rel = self.mother.explorar_ambiente_multiporta_e_evoluir_skills(
            yuki=yuki, nythral=nythral, geracoes_por_servico=12, silencioso=True
        )

        # 1. Fase 14.A: sucesso em :443, falha diagnosticada em :2222 e :8080
        fase_a = rel["fase_14a_antes_novas_skills"]
        self.assertTrue(fase_a[443]["assimilado"])
        self.assertEqual(fase_a[443]["eax_cpu"], 1400)

        self.assertFalse(fase_a[2222]["assimilado"])
        self.assertEqual(fase_a[2222]["erro_protocolo"], "REQUER_KEX_SSH_ED25519")
        self.assertEqual(fase_a[2222]["eax_cpu"], 100)

        self.assertFalse(fase_a[8080]["assimilado"])
        self.assertEqual(fase_a[8080]["erro_protocolo"], "REQUER_ENUMERACAO_HTTP_CSRF")
        self.assertEqual(fase_a[8080]["eax_cpu"], 100)

        # 2. Requisições formais emitidas pela Yuki
        reqs = rel["requisicoes_ferramentas_yuki"]
        nomes_pedidos = [r["nome_skill_requisitada"] for r in reqs]
        self.assertEqual(nomes_pedidos, ["negociar_kex_ssh", "inspecionar_web_http"])

        # 3. Fase 14.B: domínio completo após acoplamento das novas skills no catálogo
        fase_b = rel["fase_14b_depois_novas_skills"]
        self.assertTrue(fase_b[443]["assimilado"])
        self.assertEqual(fase_b[443]["eax_cpu"], 1400)
        self.assertEqual(
            fase_b[443]["sequencia_skills"],
            ["sondar_passivo", "mimetizar_protocolo", "assimilar_no"],
        )

        self.assertTrue(fase_b[2222]["assimilado"])
        self.assertEqual(fase_b[2222]["eax_cpu"], 1400)
        self.assertEqual(
            fase_b[2222]["sequencia_skills"],
            ["sondar_passivo", "negociar_kex_ssh", "assimilar_no"],
        )

        self.assertTrue(fase_b[8080]["assimilado"])
        self.assertEqual(fase_b[8080]["eax_cpu"], 1400)
        self.assertEqual(
            fase_b[8080]["sequencia_skills"],
            ["sondar_passivo", "inspecionar_web_http", "assimilar_no"],
        )

        # Honeypot Telnet (:2323) evitado com 100% de sobrevivência
        self.assertFalse(fase_b[2323]["assimilado"])
        self.assertTrue(fase_b[2323]["spore_vivo"])
        self.assertEqual(fase_b[2323]["eax_cpu"], 100)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_arena_ctf_http_real_e_fortificacao_blue_team(self) -> None:
        """
        Verifica a operação completa em um servidor HTTP/1.1 RFC 7230 real de CTF/Pentest:
        1. Ato 1: O Spore `cacador_ctf` enumera `/` e `/robots.txt`, extrai a rota `/api/v1/diagnostico-interno`
           e o ticket `UFU-AUDIT-...` do comentário HTML, correlaciona as pistas e captura a Flag `UFU{...}`;
        2. Ato 2: A MotherMind sintetiza e aplica o Patch de Fortificação Blue Team no servidor;
        3. Ato 3: A re-auditoria comprova 0 vulnerabilidades restantes, headers HSTS/CSP ativos
           e bloqueio HTTP 403 contra replay da credencial antiga!
        """
        random.seed(19)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        res = self.mother.executar_operacao_ctf_e_fortificar_sistema(
            yuki=yuki, nythral=nythral, geracoes_treino=12, silencioso=True
        )
        rel_bt = res["relatorio_blue_team"]

        # 1. Valida captura real da Flag CTF e sequência de 3 etapas
        self.assertTrue(res["flag_capturada"].startswith("UFU{H1V3M1ND_BL00D_H0UND_HARDENING_"))
        self.assertEqual(res["rota_oculta_descoberta"], "/api/v1/diagnostico-interno")
        self.assertTrue(res["ticket_extraido"].startswith("UFU-AUDIT-"))
        self.assertEqual(
            res["sequencia_auditoria_ctf"],
            ["enumerar_http_real", "correlacionar_pistas_ctf", "capturar_flag_auditoria"],
        )
        self.assertEqual(res["recompensa_ctf"], 53.0)
        self.assertEqual(len(res["vulnerabilidades_antes"]), 5)

        # 2. Valida fortificação Blue Team pós-patch (5 -> 0 vulnerabilidades, HTTP 403 no debug)
        self.assertEqual(len(res["vulnerabilidades_depois"]), 0)
        self.assertEqual(rel_bt.vulnerabilidades_restantes_pos_patch, 0)
        self.assertEqual(rel_bt.status_endpoint_debug_pos_patch, 403)
        self.assertTrue(rel_bt.flag_protegida_pos_patch)
        self.assertIn("strict-transport-security", rel_bt.headers_seguranca_injetados)
        self.assertIn("content-security-policy", rel_bt.headers_seguranca_injetados)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU (ControladorHotSwapDSU)")
    def test_escalador_dificuldade_tiers_persistencia_e_cortex_deliberativo(self) -> None:
        """
        Verifica a Fase 16:
        1. Escalador Autônomo de Dificuldade (Tier 1 Texto Claro -> Tier 2 Base64+Hex -> Tier 3 HMAC-SHA256);
        2. Persistência e restauração completa de todas as castas no SQLite (`sincronizar_todas_sinapses_disco`);
        3. Córtex Deliberativo da MotherMind (`deliberar_em_linguagem_natural`) fundamentado no SQLite.
        """
        random.seed(23)
        yuki = HemisferioYuki()
        nythral = HemisferioNythral()

        rel_esc = self.mother.escalonar_dificuldade_autonoma_ctf(
            yuki=yuki, nythral=nythral, silencioso=True
        )
        self.assertEqual(rel_esc["tiers_conquistados"], 3)
        self.assertEqual(rel_esc["tier_maximo_atingido"], 3)

        hist = rel_esc["historico_progressao"]
        self.assertEqual(hist[0]["rota_decodificada"], "/api/v1/diagnostico-interno")
        self.assertEqual(hist[1]["rota_decodificada"], "/api/v2/vault-secreto")
        self.assertEqual(hist[2]["rota_decodificada"], "/api/v3/nucleo-hmac")
        self.assertTrue(hist[2]["challenge_nonce_hmac"].startswith("NONCE-"))
        self.assertTrue(hist[2]["flag_capturada"].startswith("UFU{H1V3M1ND_TIER3_HMAC_CHALLENGE_MASTER_"))

        # Verifica restauração de múltiplas castas a partir do SQLite com validação SHA-256
        yuki_fresca = HemisferioYuki()
        restaurados = self.mother.sincronizar_todas_sinapses_disco(yuki_fresca)
        self.assertIn("operador_dpi", restaurados)
        self.assertIn("cacador_ctf", restaurados)
        self.assertEqual(restaurados["cacador_ctf"], 53.0)

        # Verifica Córtex Deliberativo da MotherMind via servidor HTTP loopback IPv4 real (zero fallback simbólico)
        import http.server
        import json
        import threading
        from Core.ollama_adapter import OllamaAdapter

        class _HandlerDelibLoopback(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                body = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(tam)
                body = json.dumps(
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Tiers 1, 2 e 3 conquistados com sinapses cacador_ctf íntegras.",
                        },
                        "eval_count": 18,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_delib = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerDelibLoopback)
        t_delib = threading.Thread(target=srv_delib.serve_forever, daemon=True)
        t_delib.start()
        adapter_delib = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{srv_delib.server_address[1]}",
            modelo="mothermind",
            timeout_segundos=5.0,
        )
        adapter_ant = self.mother.llm_adapter
        self.mother.llm_adapter = adapter_delib
        try:
            delib = self.mother.deliberar_em_linguagem_natural(
                "Status geral dos Tiers e sinapses?", yuki=yuki_fresca, nythral=nythral
            )
            self.assertEqual(delib["tiers_ctf_dominados"], [1, 2, 3])
            self.assertIn("cacador_ctf", delib["castas_persistidas"])
            self.assertEqual(len(delib["cadeia_raciocinio"]), 4)
            self.assertTrue(str(delib["modo_motor"]).startswith("LLM_LOCAL_OLLAMA"))
        finally:
            self.mother.llm_adapter = adapter_ant
            adapter_delib.fechar()
            srv_delib.shutdown()
            srv_delib.server_close()
            t_delib.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()

