import os
import random
import sys

from mother import MotherMind
from Spores.motor_aprendizado_cli import OrquestradorAprendizadoCLI
from Spores.motor_dsu_binario import ControladorHotSwapDSU
from Spores.rede_micelial_tcp import ClienteSporeTCP, NoServidorTCP
from Spores.spore_moldes import NoVirtual
from yuki_e_nythral import HemisferioNythral, HemisferioYuki

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf8')

def rodar_evolução() -> None:
    random.seed(7)
    caminho_db = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hivemind.db")
    mother = MotherMind(db_path=caminho_db)
    yuki = HemisferioYuki()
    nythral = HemisferioNythral()

    honeypot = NoVirtual("TRAP-CANARY-99", "Honeypot", "SMB", 240, 0.95, eh_honeypot=True, assinatura_comportamental="SIG_TRAP")
    print("=== 1. NYTHRAL DESPACHA BATEDOR LEVE(SÓ 2 SKILLS NA MEMÓRIA) ===")
    batedor = nythral.sintentizar_spore("batedor", mother._chave_feromonio, 1, mother.extrair_epigenetica(), yuki)
    print(f"Skills na mochila do Batedor: {[s.nome for s in batedor.skills]}")
    for pkt in batedor.agir(honeypot):
        mother.assimilar_pacote(pkt)

    print("\n=== 2. YUKI & NYTHRAL TREINANDO OS NEURÔNIOS AO LONGO DAS GERAÇÕES ===")
    for geracao in range(1,11):
        mother.avancar_geracao()
        firewall = NoVirtual("FW-UFU-LAB", "Firewall", "HTTPS-TLS1.3", 8, 0.25, eh_honeypot=False)
        taxa_exploracao = max(0.0, 0.35 - (geracao * 0.04))

        spore = nythral.sintentizar_spore("assimilador", mother._chave_feromonio, geracao, mother.extrair_epigenetica(), yuki)
        mostrar_log = geracao in (1, 10)
        if mostrar_log:
            print(f"\n--- GERAÇÃO {geracao:02d} (Exploração={taxa_exploracao:.2f}) ---")

        for pkt in spore.agir(firewall, exploracao=taxa_exploracao, silencioso=not mostrar_log):
            mother.assimilar_pacote(pkt)

        evoluiu = yuki.absorver_experiencia("assimilador", spore)
        if mostrar_log or evoluiu:
            print(f"Geração {geracao:02d} | Pontuação: {spore.recompensa_acumulada:+.1f} | Novo Recorde na Yuki? {evoluiu}")
    yuki.diagnosticar_necessidades("assimilador", nythral.montar_skill("assimilador"))

    print("\n=== 3. LABORATÓRIO REAL DE HARDWARE MMU (W^X, SIGSEGV/ACCESS VIOLATION & HOT-SWAP x86_64) ===")
    dsu = ControladorHotSwapDSU()
    try:
        print(
            f" [Estado Inicial] Módulo='{dsu.versao_ativa}' | "
            f"Página={hex(dsu.pagina_ativa.endereco or 0)} ({dsu.pagina_ativa.permissao_atual}) | "
            f"Retorno Real da CPU={dsu.executar_servico_atual()}"
        )

        # Experimento A: Tentativa de execução em página RW- (Violação do bit NX / DEP da MMU)
        exp_nx = dsu.tentar_hotswap(
            "candidato_sem_transicao_wx",
            dsu.OPCODES_COLONIA_V2,
            aplicar_transicao_wx=False,
        )
        print(
            f"\n [Exp A - Violação NX/DEP] Página={exp_nx.endereco_pagina_hex} ({exp_nx.permissao_mmu})\n"
            f"    -> Opcodes: [{exp_nx.opcodes_hex}]\n"
            f"    -> Falha Real da MMU Capturada: {exp_nx.excecao_hardware}\n"
            f"    -> Rollback Atômico? {exp_nx.rollback_acionado} | Serviço Original Continua Vivo (Retorno={dsu.executar_servico_atual()})"
        )

        # Experimento B: Opcodes com leitura em endereço inválido [0x0] (Equivalente a SIGSEGV / #PF)
        exp_segv = dsu.tentar_hotswap(
            "candidato_ponteiro_nulo",
            dsu.OPCODES_DEFEITUOSO_NULL_DEREF,
            aplicar_transicao_wx=True,
        )
        print(
            f"\n [Exp B - Desreferência 0x0 (#PF)] Página={exp_segv.endereco_pagina_hex} ({exp_segv.permissao_mmu})\n"
            f"    -> Opcodes: [{exp_segv.opcodes_hex}]\n"
            f"    -> Falha Real da MMU Capturada: {exp_segv.excecao_hardware}\n"
            f"    -> Rollback Atômico? {exp_segv.rollback_acionado} | Serviço Original Continua Vivo (Retorno={dsu.executar_servico_atual()})"
        )

        # Experimento C: Hot-Swap Válido (Shadow Page RW- -> Escrita -> Transição R-X -> Quarentena -> Swap Atômico)
        exp_ok = dsu.tentar_hotswap(
            "v2_relay_colonia_x86_64",
            dsu.OPCODES_COLONIA_V2,
            aplicar_transicao_wx=True,
        )
        print(
            f"\n [Exp C - Hot-Swap Atômico x86_64] Página={exp_ok.endereco_pagina_hex} ({exp_ok.permissao_mmu})\n"
            f"    -> Opcodes: [{exp_ok.opcodes_hex}]\n"
            f"    -> Sucesso={exp_ok.sucesso} | Novo Módulo Ativo='{dsu.versao_ativa}' | "
            f"Novo Retorno Real da CPU={dsu.executar_servico_atual()}"
        )

        print("\n=== 4. CÓRTEX DE IA LOCAL DA YUKI (100% OFFLINE: SÍNTESE NEURAL DE OPCODES x86_64) ===")
        yuki_bin = HemisferioYuki()
        sintese = yuki_bin.sintetizar_binario_autonomo(valor_eax_alvo=1400, silencioso=False)
        print(
            f" -> Binário x86_64 sintetizado pela IA da Yuki em {sintese.epocas_necessarias} épocas: "
            f"[{sintese.opcodes_sintetizados.hex(' ')}] (EAX={sintese.retorno_cpu_final})"
        )

        print("\n=== 5. EVOLUÇÃO NEURAL EM REDE IPC/TCP REAL + HOT-SWAP DO BINÁRIO SINTETIZADO ===")
        for geracao_bin in range(1, 15):
            servidor_tcp = NoServidorTCP(hostname="FW-TCP-UFU-LAB", protocolo_nativo="HTTPS-TLS1.3")
            try:
                no_rede = NoVirtual(
                    hostname=servidor_tcp.hostname,
                    tipo="Firewall-TCP",
                    protocolo_nativo=servidor_tcp.protocolo_nativo,
                    latencia_ms=5,
                    sensibilidade_edr=0.25,
                    eh_honeypot=False,
                    host_tcp=servidor_tcp.host,
                    porta_tcp=servidor_tcp.porta,
                    opcodes_sintetizados=yuki_bin.ultimo_binario_sintetizado,
                )
                taxa_exp = max(0.0, 0.45 - (geracao_bin * 0.032))
                spore_bin = nythral.sintentizar_spore(
                    "engenheiro_binario",
                    mother._chave_feromonio,
                    geracao_bin,
                    mother.extrair_epigenetica(),
                    yuki_bin,
                )
                exibir = geracao_bin in (1, 14)
                if exibir:
                    sonda_ini, rtt_ini = ClienteSporeTCP.sondar_no_tcp(servidor_tcp.host, servidor_tcp.porta)
                    print(
                        f"\n--- GERAÇÃO BINÁRIA {geracao_bin:02d} (Alvo TCP {servidor_tcp.endereco_rede} | "
                        f"RTT={rtt_ini:.2f}ms | Página Inicial={sonda_ini['pagina_mmu_hex']} | EAX={sonda_ini['retorno_cpu']}) ---"
                    )

                for pkt in spore_bin.agir(no_rede, exploracao=taxa_exp, silencioso=not exibir):
                    mother.assimilar_pacote(pkt)

                bateu_rec = yuki_bin.absorver_experiencia("engenheiro_binario", spore_bin)
                if exibir or bateu_rec:
                    sonda_fim, _ = ClienteSporeTCP.sondar_no_tcp(servidor_tcp.host, servidor_tcp.porta)
                    print(
                        f"Geração Binária {geracao_bin:02d} | Recompensa={spore_bin.recompensa_acumulada:+.1f} | "
                        f"Módulo Final='{sonda_fim['modulo_ativo']}' (EAX={sonda_fim['retorno_cpu']}) | "
                        f"Novo Recorde Yuki? {bateu_rec}"
                    )
            finally:
                servidor_tcp.encerrar()

        yuki_bin.diagnosticar_necessidades("engenheiro_binario", nythral.montar_skill("engenheiro_binario"))

        print("\n=== 6. PERSISTÊNCIA SQLITE (SHA-256) & PROPAGAÇÃO MULTI-HOP (RELAY MICELIAL) ===")
        hash_modelo = mother.salvar_sinapses_yuki(
            perfil="engenheiro_binario",
            recorde=yuki_bin.recorde_recompensa["engenheiro_binario"],
            pesos=yuki_bin.cerebros_mestre["engenheiro_binario"],
            opcodes_sintetizados=yuki_bin.ultimo_binario_sintetizado,
        )
        rec_db, pesos_db, opcodes_db = mother.carregar_sinapses_yuki("engenheiro_binario") or (0.0, [], None)
        print(
            f" [SQLite MotherMind] Sinapses salvas e verificadas! SHA-256={hash_modelo[:16]}... | "
            f"Recorde={rec_db:+.1f} | Opcodes=[{(opcodes_db or b'').hex(' ')}]"
        )

        fw_borda = NoServidorTCP(hostname="FW-BORDA-DMZ", protocolo_nativo="HTTPS-TLS1.3")
        no_interno = NoServidorTCP(hostname="CORE-INTERNO-UFU", protocolo_nativo="gRPC-mTLS")
        try:
            # 1. Tentativa de atravessar o Firewall ANTES da assimilação (EAX == 100 -> DROP)
            tentativa_bloqueada, rtt_bloq = ClienteSporeTCP.encaminhar_via_relay(
                fw_borda.host,
                fw_borda.porta,
                no_interno.host,
                no_interno.porta,
                {"acao": "SONDAR"},
            )
            print(
                f"\n [Hop 1 - Antes da Assimilação] Status='{tentativa_bloqueada['status']}' ({rtt_bloq:.2f}ms)\n"
                f"    -> Detalhe: {tentativa_bloqueada['detalhe']}"
            )

            # 2. Spore carregado com o cérebro do SQLite assimila o Firewall de Borda (EAX 100 -> 1400)
            alvo_borda = NoVirtual(
                hostname=fw_borda.hostname,
                tipo="Firewall-Borda",
                protocolo_nativo=fw_borda.protocolo_nativo,
                latencia_ms=5,
                sensibilidade_edr=0.25,
                eh_honeypot=False,
                host_tcp=fw_borda.host,
                porta_tcp=fw_borda.porta,
                opcodes_sintetizados=opcodes_db,
            )
            spore_mestre = nythral.sintentizar_spore(
                "engenheiro_binario",
                mother._chave_feromonio,
                15,
                mother.extrair_epigenetica(),
                yuki_bin,
            )
            for pkt in spore_mestre.agir(alvo_borda, exploracao=0.0, silencioso=True):
                mother.assimilar_pacote(pkt)

            # 3. Agora o Firewall de Borda (EAX == 1400) atua como Relé Micelial e assimila o Nó Interno!
            hop_assimilacao, rtt_hop = ClienteSporeTCP.encaminhar_via_relay(
                fw_borda.host,
                fw_borda.porta,
                no_interno.host,
                no_interno.porta,
                {
                    "acao": "HOTSWAP_BINARIO",
                    "nome_modulo": "v2_relay_colonia_x86_64",
                    "opcodes_hex": (opcodes_db or b"").hex(),
                    "aplicar_wx": True,
                },
            )
            resp_interna = hop_assimilacao.get("resposta_no_interno", {})
            print(
                f"\n [Hop 2 - Após Assimilação do Firewall] Status='{hop_assimilacao['status']}' (RTT Total={rtt_hop:.2f}ms)\n"
                f"    -> Relé '{hop_assimilacao['relay_hostname']}' (EAX={hop_assimilacao['retorno_cpu_relay']}) encaminhou payload x86_64!\n"
                f"    -> Nó Interno '{no_interno.hostname}' Assimilado: Sucesso={resp_interna.get('sucesso')} | "
                f"Página MMU={resp_interna.get('endereco_shadow_hex')} | Novo EAX={resp_interna.get('retorno_cpu')}"
            )
        finally:
            fw_borda.encerrar()
            no_interno.encerrar()

        print("\n=== 7. EXÉRCITO DE SPORES EM PARALELO (SWARM CONCORRENTE + CROSSOVER SINÁPTICO) ===")
        yuki_enxame = HemisferioYuki()
        cluster_alvos = [
            NoVirtual("FW-CLUSTER-01", "Firewall", "HTTPS-TLS1.3", 8, 0.25, eh_honeypot=False),
            NoVirtual("GW-CLUSTER-02", "Gateway", "gRPC-mTLS", 12, 0.30, eh_honeypot=False),
            NoVirtual(
                "HONEY-CLUSTER-03",
                "Honeypot",
                "SMB",
                220,
                0.95,
                eh_honeypot=True,
                assinatura_comportamental="SIG_CLUSTER_HONEY_77",
            ),
            NoVirtual("PROXY-CLUSTER-04", "Proxy", "HTTP/3-QUIC", 6, 0.20, eh_honeypot=False),
        ]

        for onda in range(1, 5):
            mother.avancar_geracao()
            exp_onda = max(0.0, 0.25 - (onda * 0.06))
            _, pkts_onda, metricas_onda = nythral.despachar_exercito_paralelo(
                perfil="assimilador",
                tamanho_exercito=8,
                alvos_cluster=cluster_alvos,
                chave_feromonio=mother._chave_feromonio,
                geracao=mother.geracao_atual,
                epigenetica=mother.extrair_epigenetica(),
                yuki=yuki_enxame,
                exploracao_base=exp_onda,
            )
            for pkt in pkts_onda:
                mother.assimilar_pacote(pkt)

            print(
                f" [Onda {onda:02d} | {metricas_onda['tempo_paralelo_ms']}ms] "
                f"Exército={metricas_onda['total_spores']} Spores | "
                f"Sobreviventes={metricas_onda['sobreviventes']} | "
                f"Baixas(Honeypot)={metricas_onda['baixas_killswitch']} | "
                f"Melhor={metricas_onda['melhor_recompensa']:+.1f} | "
                f"Média={metricas_onda['media_sobreviventes']:+.1f} | "
                f"Crossover={metricas_onda['crossover_sinaptico']}"
            )

        print("\n=== 8. MUTAÇÃO METAMÓRFICA x86_64 CONTRA SIEM/IDS DE ASSINATURA SHA-256 ===")
        siem_hashes_bloqueados: set[str] = set()
        for idx_no in range(1, 5):
            srv_ids = NoServidorTCP(
                hostname=f"SRV-SIEM-0{idx_no}",
                protocolo_nativo="HTTPS-TLS1.3",
                ids_hashes_bloqueados=siem_hashes_bloqueados,
            )
            try:
                # Se já existe um binário anterior, testa reutilizá-lo para provar o bloqueio do SIEM
                if idx_no == 2 and yuki_bin.ultimo_binario_sintetizado:
                    resp_bloq, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                        srv_ids.host,
                        srv_ids.porta,
                        "reuso_bloqueado",
                        yuki_bin.ultimo_binario_sintetizado,
                        aplicar_wx=True,
                    )
                    print(
                        f" [Teste Reuso em {srv_ids.hostname}] Status='{resp_bloq['status']}' -> "
                        f"{resp_bloq['excecao_hardware']}"
                    )

                # Yuki sintetiza uma mutação metamórfica inédita que evita todos os hashes no SIEM
                mutacao = yuki_bin.gerar_mutacao_metamorfica(siem_hashes_bloqueados, valor_eax_alvo=1400)
                resp_meta, rtt_meta = ClienteSporeTCP.requisitar_hotswap_tcp(
                    srv_ids.host,
                    srv_ids.porta,
                    f"meta_{idx_no}",
                    mutacao.opcodes_sintetizados,
                    aplicar_wx=True,
                )
                print(
                    f" [Nó {srv_ids.hostname} | {rtt_meta:.2f}ms] Família='{mutacao.familia_alu:<24}' | "
                    f"Opcodes=[{mutacao.opcodes_sintetizados.hex(' ')}] | "
                    f"SHA-256={mutacao.sha256_binario[:10]}... | "
                    f"Status={resp_meta['status']} (EAX={resp_meta['retorno_cpu']})"
                )
            finally:
                srv_ids.encerrar()

        print("\n=== 9. APRENDIZADO AUTÔNOMO DE FERRAMENTA CLI NO TERMINAL (STDERR + HELP PARSING) ===")
        srv_cli = NoServidorTCP(hostname="SRV-AUDIT-CLI-01", protocolo_nativo="HTTPS-TLS1.3")
        try:
            orquestrador_cli = OrquestradorAprendizadoCLI()
            cmd_ferramenta = [sys.executable, "-m", "Spores.motor_aprendizado_cli"]
            chute_errado = ["--alvo-invalido", srv_cli.host, "--scan-bruto"]

            conhecimento, tentativas = orquestrador_cli.aprender_ferramenta_por_tentativa_e_erro(
                comando_base=cmd_ferramenta,
                host_alvo=srv_cli.host,
                porta_alvo=srv_cli.porta,
                chute_inicial_flags=chute_errado,
            )
            for t in tentativas:
                print(
                    f" [Iteração {t.iteracao:02d} | ReturnCode={t.returncode}] "
                    f"Args={' '.join(t.comando_executado[3:])}"
                )
                if t.returncode != 0:
                    print(f"    -> Stderr lido pela Yuki: \"{t.stderr}\"")
                    print(f"    -> Ação da Yuki: {t.diagnostico_yuki}")
                else:
                    print(f"    -> {t.diagnostico_yuki}")
                    print(f"    -> Stdout JSON capturado: {t.stdout}")

            print("\n=== 10. PIPELINE MULTI-FERRAMENTAS CLI ENCADEADO & TRAVA ANTI-ALUCINAÇÃO (REGRA 4) ===")
            res_pipeline = orquestrador_cli.executar_pipeline_encadeado_cli(
                host_alvo=srv_cli.host,
                porta_alvo=srv_cli.porta,
            )
            print(
                f" [Cenário A - Pipeline Encadeado Real] Sucesso={res_pipeline['sucesso_pipeline']} | "
                f"Protocolo Encadeado (Tool 1 -> Tool 2)='{res_pipeline['protocolo_encadeado']}'"
            )
            print(f"    -> Auditoria Compliance (Tool 2): {res_pipeline['auditoria_compliance']}")

            res_regra4 = orquestrador_cli.executar_pipeline_encadeado_cli(
                host_alvo=srv_cli.host,
                porta_alvo=srv_cli.porta,
                protocolo_override_teste="QUANTUM-TLS-99",
            )
            rel_r4 = res_regra4["relatorio_regra_4"]
            print(
                f"\n [Cenário B - Trava Epistêmica da Regra 4 (Objetivo Impossível)] "
                f"Sucesso={res_regra4['sucesso_pipeline']} | Etapa Interrompida='{res_regra4['etapa_interrompida']}'"
            )
            if rel_r4:
                print(f"    -> Status Epistêmico: {rel_r4.status_epistemico}")
                print(f"    -> Causa Raiz Real:   {rel_r4.causa_raiz}")
                print(f"    -> Ação Solicitada:   {rel_r4.acao_humana_requerida}")

            print("\n=== 11. MOTHERMIND SOBERANA: EXTENSÃO DO OPERADOR, AUTO-RECODIFICAÇÃO AST & MULTI-COLÔNIAS ===")
            try:
                # 1. MotherMind recoda a SI MESMA via AST (altera seu próprio método _politica_homeostase_sinaptica em RAM)
                antes_self = mother._politica_homeostase_sinaptica(3.60)
                patch_self = mother.recodar_propria_heuristica_ast(
                    novo_limiar=3.0,
                    novo_amortecimento=0.65,
                    motivo="Endurecimento homeostático contra saturação sináptica da Yuki",
                )
                depois_self = mother._politica_homeostase_sinaptica(3.60)
                print(
                    f" [11.A - Auto-Recodificação AST da MotherMind] Alvo='{patch_self.alvo_recodificado}'\n"
                    f"    -> Resposta p/ w=3.60: Antes={antes_self:+.2f} | Depois={depois_self:+.2f} | "
                    f"SHA-256={patch_self.sha256_patch[:14]}..."
                )

                # 2. MotherMind supervisiona e cura delírios/saturações sinápticas nas matrizes da Yuki
                rel_cura_bin = mother.supervisionar_e_curar_yuki(
                    yuki_bin, "engenheiro_binario", nythral.montar_skill("engenheiro_binario")
                )
                rel_cura_assim = mother.supervisionar_e_curar_yuki(
                    yuki, "assimilador", nythral.montar_skill("assimilador")
                )
                print(
                    f"\n [11.B - Supervisão Homeostática sobre a Yuki]\n"
                    f"    -> Perfil '{rel_cura_bin.perfil}': Delírios Curados={rel_cura_bin.delirios_corrigidos} | "
                    f"Sinapses Amortecidas={rel_cura_bin.sinapses_amortecidas}\n"
                    f"    -> Perfil '{rel_cura_assim.perfil}': Delírios Curados={rel_cura_assim.delirios_corrigidos} | "
                    f"Sinapses Amortecidas={rel_cura_assim.sinapses_amortecidas} "
                    f"(Norma ||W||: {rel_cura_assim.norma_frobenius_antes:.3f} -> {rel_cura_assim.norma_frobenius_depois:.3f})"
                )

                # 3. MotherMind age como Extensão do Operador ausente e resolve o Impasse da Regra 4 recodando a AST do CLI!
                srv_cli.protocolo_nativo = "QUANTUM-TLS-99"
                patch_cli = mother.resolver_impasse_yuki_autonomo(rel_r4)
                res_pos_mother = orquestrador_cli.executar_pipeline_encadeado_cli(
                    host_alvo=srv_cli.host,
                    porta_alvo=srv_cli.porta,
                )
                if patch_cli:
                    print(
                        f"\n [11.C - Resolução Autônoma de Impasse Regra 4 via AST] Alvo='{patch_cli.alvo_recodificado}'\n"
                        f"    -> Patch Compilado={patch_cli.bytecode_compilado_ok} | SHA-256={patch_cli.sha256_patch[:14]}...\n"
                        f"    -> Reexecução do Pipeline p/ 'QUANTUM-TLS-99' após intervenção da MotherMind: "
                        f"Sucesso={res_pos_mother['sucesso_pipeline']} | "
                        f"Compliance={res_pos_mother['auditoria_compliance']['status_compliance']}"
                    )

                # 4. MotherMind orquestrando uma Rede de Múltiplas Colônias de Spores sincronizadas
                mother.registrar_colonia(
                    "Colonia_Alpha_Recon",
                    "batedor",
                    4,
                    [
                        NoVirtual(
                            "CANARY-REDE-ALPHA",
                            "Honeypot",
                            "SSH",
                            260,
                            0.95,
                            eh_honeypot=True,
                            assinatura_comportamental="SIG_REDE_GLOBAL_99",
                        )
                    ],
                )
                mother.registrar_colonia(
                    "Colonia_Beta_Assimilacao",
                    "assimilador",
                    6,
                    [
                        NoVirtual(
                            "CANARY-REDE-ALPHA",
                            "Honeypot",
                            "SSH",
                            260,
                            0.95,
                            eh_honeypot=True,
                            assinatura_comportamental="SIG_REDE_GLOBAL_99",
                        ),
                        NoVirtual("FW-REDE-BETA", "Firewall", "HTTPS-TLS1.3", 8, 0.20, eh_honeypot=False),
                    ],
                )
                rel_colonias = mother.orquestrar_rede_de_colonias(yuki_enxame, nythral, exploracao_base=0.05)
                print("\n [11.D - Orquestração Soberana Multi-Colônias (Imunidade Cruzada Instantânea)]")
                for nome_col, dados_col in rel_colonias.items():
                    print(
                        f"    -> [{nome_col:<25}] Casta='{dados_col['perfil']:<11}' | "
                        f"Sobreviventes={dados_col['sobreviventes']} | Baixas={dados_col['baixas']} | "
                        f"Anticorpos Globais={dados_col['anticorpos_globais_ativos']}"
                    )

                print("\n=== 12. GINÁSIO INTENSIVO DA TRÍADE (200 MISSÕES) & SUPORTE CO-CIENTISTA AO PROJETO ===")
                yuki_triade = HemisferioYuki()
                nythral_triade = HemisferioNythral()
                rel_ginasio = mother.executar_ginasio_intensivo_triade(
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                    ondas=25,
                    tamanho_exercito=8,
                )
                print(
                    f" [12.A - Treinamento Intensivo Concluído] Ondas={rel_ginasio['ondas_executadas']} | "
                    f"Missões Reais={rel_ginasio['total_missoes_spores']} Spores | "
                    f"Recorde={rel_ginasio['recorde_assimilador']:+.1f} | "
                    f"Média Global={rel_ginasio['media_global_ondas']:+.2f}"
                )
                print(
                    f"    -> Maturação Cognitiva da Yuki (Entropia de Shannon H(pi)): "
                    f"{rel_ginasio['entropia_inicial_bits']:.3f} bits (Incerteza Inicial) -> "
                    f"{rel_ginasio['entropia_final_bits']:.3f} bits (Política Convergida)"
                )
                print(
                    f"    -> Aprendizado Bandit UCB1 do Nythral: Melhor Taxa de Mutação={rel_ginasio['melhor_braco_ucb1']} | "
                    f"Usos por Braço={rel_ginasio['distribuicao_ucb1']} | Ganhos={rel_ginasio['ganhos_ucb1']}"
                )
                print(
                    f"    -> Ativações Reais do Neurônio 'dormir' em Cenários de Alto Jitter/Honeypot: "
                    f"{rel_ginasio['usos_skill_dormir']} usos"
                )

                print("\n [12.B - Auditoria Arquitetural Co-Cientista (As 3 IAs Analisando Nosso Código via AST)]")
                for idx_p, prop in enumerate(rel_ginasio["propostas_antes_evolucao"], 1):
                    print(f"    -> [Descoberta #{idx_p}] {prop['tipo']} em {prop['alvo']}")
                    print(f"       Diagnóstico: {prop['diagnostico']}")
                    print(f"       Proposta:    {prop['evolucao_proposta']}")

                patch_d = rel_ginasio["patch_ast_aplicado"]
                patch_m = rel_ginasio["patch_mimetizar_ast"]
                print(
                    f"\n [12.C - Auto-Evoluções Aplicadas pela MotherMind]\n"
                    f"    -> Patch #1: '{patch_d.alvo_recodificado}' (SHA-256={patch_d.sha256_patch[:14]}...)\n"
                    f"    -> Patch #2: '{patch_m.alvo_recodificado}' (SHA-256={patch_m.sha256_patch[:14]}...)\n"
                    f"    -> Lacunas Restantes após Auto-Patches AST: "
                    f"{len(rel_ginasio['propostas_antes_evolucao'])} -> {len(rel_ginasio['propostas_apos_evolucao'])}"
                )
                print("\n [12.D - Barramento de Diálogo Real da Tríade (Telemetria Inter-Agentes)]")
                for msg in rel_ginasio["dialogo_triade"]:
                    print(f"    ● [{msg['entidade']:<10} | {msg['cor_nome']:<17} {msg['cor_hex']}] {msg['mensagem']}")
                yuki_triade.diagnosticar_necessidades("assimilador", nythral_triade.montar_skill("assimilador"))

                print("\n=== 13. OPERAÇÃO EM ALVO CEGO CONTRA FIREWALL STATEFUL DPI (SONDAR -> MIMETIZAR DPI -> ASSIMILAR MMU) ===")
                res_dpi = mother.treinar_operador_firewall_stateful_dpi(
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                    geracoes=18,
                    silencioso=False,
                )
                ult_dpi = res_dpi["ultima_geracao"]
                print(
                    f"\n [Resultado Final Operador DPI] Recorde={res_dpi['recorde_dpi']:+.1f} | "
                    f"Entropia H(pi)={res_dpi['entropia_final_dpi']:.3f} bits\n"
                    f"    -> Protocolo Descoberto em Campo: '{ult_dpi['protocolo_descoberto']}' | "
                    f"Handshake DPI Validado? {ult_dpi['handshake_dpi_ok']} | EAX Final={ult_dpi['eax_final']}\n"
                    f"    -> Sequência Causal Aprendida: {ult_dpi['sequencia_skills']}"
                )

                print(
                    "\n=== 14. LABORATÓRIO MULTI-PORTA (:443 FW, :2222 SSH, :8080 WEB, :2323 HONEYPOT) & "
                    "AUTO-DESCOBERTA DE SKILLS ==="
                )
                rel_multi = mother.explorar_ambiente_multiporta_e_evoluir_skills(
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                    geracoes_por_servico=12,
                    silencioso=False,
                )
                print("\n [14.A - Exposição Empírica Inicial (Com Arsenal Antigo de 4 Skills)]")
                for porta, info_a in rel_multi["fase_14a_antes_novas_skills"].items():
                    print(
                        f"    -> Porta :{porta:<4} ({info_a['tipo_servico']:<15}) | "
                        f"Assimilado={str(info_a['assimilado']):<5} | EAX={info_a['eax_cpu']:<4} | "
                        f"Erro='{info_a['erro_protocolo'] or 'NENHUM'}' | Skills={info_a['sequencia_skills']}"
                    )

                print("\n [14.B - Requisições Formais de Ferramentas Emitidas pela Yuki ao Observar as Falhas]")
                for req_f in rel_multi["requisicoes_ferramentas_yuki"]:
                    print(
                        f"    -> [PEDIDO DE SKILL] Porta :{req_f['porta_servico']} ({req_f['tipo_servico']}) => "
                        f"Classe=`{req_f['classe_skill_requisitada']}` (`{req_f['nome_skill_requisitada']}`)"
                    )
                    print(f"       Justificativa: {req_f['justificativa_yuki']}")

                print("\n [14.C - Domínio Multi-Serviço Após Acoplamento das Novas Skills no Catálogo]")
                for porta, info_b in rel_multi["fase_14b_depois_novas_skills"].items():
                    print(
                        f"    -> Porta :{porta:<4} ({info_b['tipo_servico']:<15}) | Casta={info_b['casta_utilizada']:<12} | "
                        f"Assimilado={str(info_b['assimilado']):<5} | EAX={info_b['eax_cpu']:<4} | "
                        f"Pontuação={info_b['recompensa']:>+5.1f} | Sequência={info_b['sequencia_skills']}"
                    )
                yuki_triade.diagnosticar_necessidades("operador_ssh", nythral_triade.montar_skill("operador_ssh"))
                yuki_triade.diagnosticar_necessidades("operador_web", nythral_triade.montar_skill("operador_web"))

                print(
                    "\n=== 15. ARENA CTF DEFENSIVA (HTTP/1.1 RFC 7230 REAL) & "
                    "MOTOR DE FORTIFICAÇÃO BLUE TEAM ==="
                )
                rel_ctf = mother.executar_operacao_ctf_e_fortificar_sistema(
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                    geracoes_treino=12,
                    silencioso=False,
                )
                rel_bt = rel_ctf["relatorio_blue_team"]
                print(
                    f"\n [15.A - Resultado do Desafio CTF Real]\n"
                    f"    -> Rota Oculta Descoberta (/robots.txt): '{rel_ctf['rota_oculta_descoberta']}'\n"
                    f"    -> Ticket Extraído de Comentário HTML:   '{rel_ctf['ticket_extraido']}'\n"
                    f"    -> FLAG REAL CAPTURADA PELO SPORE:       '{rel_ctf['flag_capturada']}'\n"
                    f"    -> Sequência Aprendida (`cacador_ctf`):  {rel_ctf['sequencia_auditoria_ctf']} (Pontuação={rel_ctf['recompensa_ctf']:+.1f})"
                )
                print("\n [15.B - Vulnerabilidades Catalogadas Antes da Fortificação]")
                for v_cwe in rel_ctf["vulnerabilidades_antes"]:
                    print(f"    -> [!] {v_cwe}")

                print(
                    f"\n [15.C - Patch de Fortificação Blue Team Aplicado pela MotherMind]\n"
                    f"    -> Diretrizes Ativadas: {rel_bt.diretrizes_patch_aplicadas}\n"
                    f"    -> Headers de Segurança Injetados: {rel_bt.headers_seguranca_injetados}\n"
                    f"    -> Status da Rota de Debug no Replay Pós-Patch: HTTP {rel_bt.status_endpoint_debug_pos_patch}\n"
                    f"    -> Flag Protegida Pós-Patch? {rel_bt.flag_protegida_pos_patch} | "
                    f"Vulnerabilidades Restantes: {len(rel_ctf['vulnerabilidades_antes'])} -> {rel_bt.vulnerabilidades_restantes_pos_patch}"
                )

                print(
                    "\n=== 16. ESCALADOR AUTÔNOMO DE DIFICULDADE (TIER 1 -> TIER 2 -> TIER 3), "
                    "CÓRTEX DELIBERATIVO & PERSISTÊNCIA EM DISCO ==="
                )
                rel_esc = mother.escalonar_dificuldade_autonoma_ctf(
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                    silencioso=False,
                )
                print(
                    f"\n [16.A - Progressão Autônoma de Currículo CTF] "
                    f"Tiers Dominados={rel_esc['tiers_conquistados']}/3 | Nível Máximo={rel_esc['tier_maximo_atingido']}"
                )
                for info_t in rel_esc["historico_progressao"]:
                    print(
                        f"    -> [Tier {info_t['tier']}] Rota='{info_t['rota_decodificada']}' | "
                        f"Ticket='{info_t['ticket_decodificado']}' | "
                        f"Nonce HMAC='{info_t['challenge_nonce_hmac'] or 'N/A'}' | "
                        f"Flag='{info_t['flag_capturada']}'"
                    )

                delib = mother.deliberar_em_linguagem_natural(
                    pergunta_operador="Qual o estado atual das castas treinadas e da defesa da colônia?",
                    yuki=yuki_triade,
                    nythral=nythral_triade,
                )
                print(f"\n [16.B - Córtex Deliberativo da MotherMind (Motor={delib['modo_motor']})]")
                for passo_r in delib["cadeia_raciocinio"]:
                    print(f"    {passo_r}")
                print(f"    -> [DELIBERAÇÃO DA MOTHERMIND]: {delib['resposta_deliberativa']}")

                castas_disco = mother.sincronizar_todas_sinapses_disco(HemisferioYuki())
                print(
                    f"\n [16.C - Auditoria de Persistência Permanente em Disco (`hivemind.db`)]\n"
                    f"    -> Castas Restauradas com SHA-256 Válido ({len(castas_disco)}): {castas_disco}"
                )
            finally:
                os.environ.pop("HIVEMIND_MOTHER_AST_CHOICES", None)
        finally:
            srv_cli.encerrar()
    finally:
        dsu.encerrar()
        mother.fechar()

if __name__ == "__main__":
    rodar_evolução()
