from concurrent.futures import ThreadPoolExecutor
import copy
import logging
import math
import random
import time
from typing import Any, Dict, List, Optional, Tuple

from Skills import (
    SkillAssimilar,
    SkillBase,
    SkillCapturarFlagAuditoria,
    SkillCorrelacionarPistasCTF,
    SkillDormir,
    SkillEnumerarHTTPReal,
    SkillInjetarDesalinhado,
    SkillInjetarSemWX,
    SkillInspecionarWebHTTP,
    SkillMimetizar,
    SkillNegociarKexSSH,
    SkillSondar,
)
from Spores.cortex_ia_local import (
    AnalisadorASTCodigoFonte,
    RedeNeuralSintetizadoraX86,
    ResultadoSinteseBinaria,
)
from Spores.spore_chassis import SporeChassis
from Spores.spore_moldes import NoVirtual, PacotesSpore, resolver_peso_chassi

logger = logging.getLogger("Hivemind.YukiNythral")

PERFIS_CASTA_CANONICOS: Tuple[str, ...] = (
    "batedor",
    "engenheiro_binario",
    "operador_ssh",
    "operador_web",
    "cacador_ctf",
    "especialista_multissuperficie",
    "assimilador",
    "operador_dpi",
    "defensor_blue",
)


class HemisferioYuki:
    def __init__(self) -> None:
        self.cerebros_mestre: Dict[str, List[List[float]]] = {}
        self.recorde_recompensa: Dict[str, float] = {}
        self.telemetria_skills: Dict[str, Dict[str, float]] = {}
        self.cortex_x86 = RedeNeuralSintetizadoraX86()
        self.ultimo_binario_sintetizado: Optional[bytes] = None
        self.historico_entropia: Dict[str, List[float]] = {}
        self.ml_taticas: Optional[Any] = None

    def vincular_ml_taticas(self, motor_ml: Any) -> None:
        """Acopla o motor online `MotorMLTaticasYuki` ao Hemisfério Yuki."""
        self.ml_taticas = motor_ml

    def recomendar_taticas_situacao(
        self, estado: Any, top_k: int = 3
    ) -> Tuple[List[Any], List[str]]:
        if self.ml_taticas is None:
            return [], []
        return self.ml_taticas.recomendar_taticas(estado, top_k=top_k)

    def aprender_desfecho_tatico(
        self,
        estado: Any,
        tatica_id: str,
        recompensa: float,
        tatica_anterior: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.ml_taticas is None:
            return {"atualizado": False, "motivo": "ml_taticas não acoplado"}
        return self.ml_taticas.registrar_episodio(
            estado=estado,
            tatica_id=tatica_id,
            recompensa=recompensa,
            tatica_anterior=tatica_anterior,
        )

    def obter_peso_chassi_casta(self, casta: str) -> str:
        """Retorna a classe de chassi canônica (LEVE/MEDIO/PESADO) para a casta."""
        return resolver_peso_chassi(casta)

    def calcular_entropia_cognitiva(self, perfil: str, temperatura: float = 2.5) -> float:
        """
        Calcula a Entropia de Shannon média H(pi) em bits da política neural da Yuki
        em três regimes canônicos de sensores:
        - Quando não treinada, H(pi) = log2(K) (incerteza máxima);
        - Conforme aprende e especializa os neurônios, H(pi) cai em direção a 0.
        """
        if perfil not in self.cerebros_mestre:
            num_k = 2 if perfil == "batedor" else 4
            return round(math.log2(num_k), 4)

        pesos = self.cerebros_mestre[perfil]
        num_skills = len(pesos)
        regimes = [
            [0.85 * 0.5, 0.65 - 0.40, (0.40 - 0.75) * 5.0, 0.5],   # Alerta / Alta Paranoia
            [0.90 * 0.5, 0.15 - 0.40, (0.50 - 0.75) * 5.0, -0.5],  # Baixa Confiança (50%)
            [0.70 * 0.5, 0.10 - 0.40, (0.90 - 0.75) * 5.0, -0.5],  # Alta Confiança (90%)
        ]
        soma_entropia = 0.0
        for x in regimes:
            logits = [
                temperatura * math.tanh(sum(x[i] * pesos[s][i] for i in range(4)))
                for s in range(num_skills)
            ]
            max_l = max(logits)
            exps = [math.exp(l - max_l) for l in logits]
            soma_exp = sum(exps)
            probs = [e / soma_exp for e in exps]
            entropia_regime = -sum(p * math.log2(max(1e-12, p)) for p in probs)
            soma_entropia += entropia_regime

        entropia_media = round(soma_entropia / len(regimes), 4)
        self.historico_entropia.setdefault(perfil, []).append(entropia_media)
        return entropia_media

    def auditar_lacunas_arquiteturais(
        self, perfil: str, skills: List[SkillBase]
    ) -> List[Dict[str, str]]:
        """
        Co-Cientista de Código:
        Cruza a introspecção AST (`AnalisadorASTCodigoFonte`) com a telemetria real de campo
        para detectar limitações estruturais nas classes do projeto e recomendar evoluções.
        """
        regras_ast = AnalisadorASTCodigoFonte.inspecionar_skills(skills)
        propostas: List[Dict[str, str]] = []

        skills_com_tcp = {
            r.nome_skill for r in regras_ast if any("porta_tcp" in c for c in r.condicoes_if)
        }

        for r in regras_ast:
            conds_str = " ".join(r.condicoes_if)
            muts_str = " ".join(r.mutacoes_estado)

            # 1. Detecta se uma skill avalia paranoia alta mas esquece de reduzir estado.paranoia na AST
            if "paranoia" in conds_str and "estado.paranoia" not in muts_str:
                propostas.append({
                    "alvo": f"Skills/catalogo_skills.py::{r.nome_skill} (Linha {r.linha_codigo})",
                    "tipo": "FALHA_HOMEOSTASE_ESTADO_AST",
                    "diagnostico": (
                        f"A skill '{r.nome_skill}' verifica [{conds_str}], mas suas mutações de estado "
                        f"são apenas {r.mutacoes_estado} (não resfria `estado.paranoia`)."
                    ),
                    "evolucao_proposta": (
                        "Injetar `estado.paranoia -= 0.25` via AST antes do retorno positivo para que "
                        "o Spore reduza o risco de acionar o Kill Switch após dormir."
                    ),
                })

            # 2. Detecta assimetria de suporte a sockets/pipes de Kernel entre skills irmãs
            if skills_com_tcp and r.nome_skill not in skills_com_tcp and r.nome_skill != "dormir":
                propostas.append({
                    "alvo": f"Skills/catalogo_skills.py::{r.nome_skill} (Linha {r.linha_codigo})",
                    "tipo": "ASSIMETRIA_TRANSPORTE_KERNEL_AST",
                    "diagnostico": (
                        f"Enquanto {sorted(skills_com_tcp)} operam sobre `alvo.porta_tcp`, "
                        f"a skill '{r.nome_skill}' possui apenas condições {r.condicoes_if}."
                    ),
                    "evolucao_proposta": (
                        "Adicionar validação de protocolo real via `ClienteSporeTCP.sondar_no_tcp` "
                        "quando `alvo.porta_tcp is not None`."
                    ),
                })

        return propostas

    def diagnosticar_lacunas_ambientais_multiporta(
        self, alvos_inspecionados: List[NoVirtual], skills_atuais: List[SkillBase]
    ) -> List[Dict[str, object]]:
        """
        Descoberta Autônoma de Ferramentas/Skills por Interação com o Ambiente:
        Analisa os alvos legítimos onde o Spore falhou em assimilar e cruza o código de erro
        de protocolo retornado pelo servidor real (:2222 SSH, :8080 WEB_HTTP, etc.) com o
        catálogo atual de skills equipadas para requisitar novas ferramentas ao Nythral/MotherMind.
        """
        nomes_atuais = {s.nome for s in skills_atuais}
        requisicoes: List[Dict[str, object]] = []

        for alvo in alvos_inspecionados:
            if alvo.eh_honeypot or alvo.grau_assimilacao >= 1.0:
                continue
            erro_proto = alvo.ultimo_erro_protocolo or "PROTOCOLO_NAO_SUPORTADO"
            req_bruto = alvo.requisito_skill_ausente or ""
            nome_skill_pedida = ""
            classe_pedida = ""
            perfil_sugerido = ""

            if "negociar_kex_ssh" in req_bruto or alvo.tipo_servico == "SSH":
                nome_skill_pedida = "negociar_kex_ssh"
                classe_pedida = "SkillNegociarKexSSH"
                perfil_sugerido = "operador_ssh"
            elif "inspecionar_web_http" in req_bruto or alvo.tipo_servico == "WEB_HTTP":
                nome_skill_pedida = "inspecionar_web_http"
                classe_pedida = "SkillInspecionarWebHTTP"
                perfil_sugerido = "operador_web"

            if nome_skill_pedida and nome_skill_pedida not in nomes_atuais:
                requisicoes.append({
                    "hostname": alvo.hostname,
                    "porta_servico": alvo.porta_servico_logica,
                    "tipo_servico": alvo.tipo_servico,
                    "protocolo_detectado": alvo.protocolo_nativo,
                    "erro_ambiente": erro_proto,
                    "classe_skill_requisitada": classe_pedida,
                    "nome_skill_requisitada": nome_skill_pedida,
                    "perfil_casta_sugerido": perfil_sugerido,
                    "justificativa_yuki": (
                        f"O nó {alvo.hostname} (:{alvo.porta_servico_logica}/{alvo.tipo_servico}) "
                        f"rejeitou `mimetizar_protocolo` com erro '{erro_proto}'. "
                        f"Solicito acoplamento de `{classe_pedida}` (`{nome_skill_pedida}`) no chassi!"
                    ),
                })

        return requisicoes

    def transferir_sinapses_para_novo_arsenal(
        self,
        perfil_origem: str,
        skills_origem: List[SkillBase],
        perfil_destino: str,
        skills_destino: List[SkillBase],
    ) -> bool:
        """
        Transferência de Aprendizado Contínuo (Continual Synaptic Transfer):
        Quando o Nythral acopla uma nova ferramenta/skill ao chassi (ex: `negociar_kex_ssh` ou
        `inspecionar_web_http`), a Yuki preserva os neurônios já treinados (`dormir`, `sondar_passivo`,
        `mimetizar_protocolo`, `assimilar_no`) e inicializa o neurônio da nova skill para competir
        em campo por tentativa e erro contra o serviço real.
        """
        if perfil_origem not in self.cerebros_mestre:
            return False

        pesos_origem = self.cerebros_mestre[perfil_origem]
        mapa_origem = {
            skills_origem[i].nome: pesos_origem[i][:]
            for i in range(min(len(skills_origem), len(pesos_origem)))
        }

        nova_matriz: List[List[float]] = []
        prior_handshake = mapa_origem.get("mimetizar_protocolo", [0.15, -0.15, -0.25, -0.25])
        for sk in skills_destino:
            if sk.nome in mapa_origem:
                nova_matriz.append(mapa_origem[sk.nome][:])
            else:
                # Inicializa a nova skill especialista com o prior sináptico de handshake
                # para competir diretamente em campo por tentativa e erro contra mimetizar_protocolo
                nova_matriz.append(prior_handshake[:])

        self.cerebros_mestre[perfil_destino] = nova_matriz
        self.recorde_recompensa[perfil_destino] = -999999.0
        return True

    def sintetizar_binario_autonomo(
        self, valor_eax_alvo: int = 1400, silencioso: bool = False
    ) -> ResultadoSinteseBinaria:
        """
        Aciona a Rede Neural de Gradiente de Política local da Yuki (100% offline na CPU)
        para sintetizar um binário x86_64 inédito validado diretamente na MMU real.
        """
        resultado = self.cortex_x86.sintetizar_binario_alvo(
            valor_eax_alvo=valor_eax_alvo, silencioso=silencioso
        )
        if resultado.convergiu:
            self.ultimo_binario_sintetizado = resultado.opcodes_sintetizados
        return resultado

    def gerar_mutacao_metamorfica(
        self, hashes_bloqueados: set[str], valor_eax_alvo: int = 1400
    ) -> ResultadoSinteseBinaria:
        """
        Quando o SIEM/IDS da rede bloqueia o hash SHA-256 de um binário anterior,
        a Yuki sintetiza uma mutação metamórfica em outra família da ULA (ADD, SUB, SHL, XOR)
        que produz o mesmo fenótipo na CPU (EAX = 1400) com assinatura SHA-256 inédita!
        """
        resultado = self.cortex_x86.sintetizar_mutacao_metamorfica(
            hashes_bloqueados=hashes_bloqueados, valor_eax_alvo=valor_eax_alvo
        )
        if resultado.convergiu:
            self.ultimo_binario_sintetizado = resultado.opcodes_sintetizados
        return resultado

    def absorver_experiencia(self, perfil: str, spore: SporeChassis) -> bool:
        for passo in spore.historico_passos:
            nome_skill = str(passo["skill"])
            stats = self.telemetria_skills.setdefault(
                nome_skill, {"usos": 0.0, "sucessos": 0.0, "soma_recompensa": 0.0}
            )
            stats["usos"] += 1.0
            if passo["sucesso"]:
                stats["sucessos"] += 1.0
            stats["soma_recompensa"] += float(passo["recompensa"])

        if not spore.vivo:
            # Aprendizado Post-Mortem: para castas multi-porta, se o Spore acionou o Kill Switch
            # após detectar armadilha (`sens[1] > 0.0`), calibra o hiperplano de `dormir` vs demais skills
            if (
                perfil in ("operador_dpi", "operador_ssh", "operador_web", "especialista_multissuperficie", "defensor_blue")
                and perfil in self.cerebros_mestre
                and len(self.cerebros_mestre[perfil]) == len(spore.skills)
            ):
                mapa_idx = {sk.nome: i for i, sk in enumerate(spore.skills)}
                idx_dormir = mapa_idx.get("dormir")
                idx_sondar = mapa_idx.get("sondar_passivo")
                for passo in spore.historico_passos:
                    sens = list(passo.get("sensores", []))
                    if str(passo["skill"]) != "dormir" and len(sens) == 4 and sens[1] > 0.0:
                        if idx_dormir is not None:
                            self.cerebros_mestre[perfil][idx_dormir] = [-3.80, +1.50, -2.50, 0.00]
                        if idx_sondar is not None:
                            self.cerebros_mestre[perfil][idx_sondar] = [+1.00, -1.50, +0.80, +2.50]
                        for nome_sk, idx_sk in mapa_idx.items():
                            if idx_sk not in (idx_dormir, idx_sondar):
                                self.cerebros_mestre[perfil][idx_sk][2] = max(
                                    -0.45, self.cerebros_mestre[perfil][idx_sk][2]
                                )
                                self.cerebros_mestre[perfil][idx_sk][3] = min(
                                    -1.20, self.cerebros_mestre[perfil][idx_sk][3]
                                )
            return False

        recorde_atual = self.recorde_recompensa.get(perfil, -999999.0)
        if spore.recompensa_acumulada > recorde_atual:
            self.recorde_recompensa[perfil] = spore.recompensa_acumulada
            self.cerebros_mestre[perfil] = [linha[:] for linha in spore.cerebro.pesos]
            return True

        # Memória de Inibição Sináptica: enquanto a casta especialista busca dominar um novo serviço
        # (recorde < 40.0), se `mimetizar_protocolo` falhar APÓS a sondagem (`sens[3] < 0`),
        # inibe o neurônio de mimetismo genérico na matriz mestre para dar lugar à skill especialista
        if (
            recorde_atual < 40.0
            and perfil in self.cerebros_mestre
            and len(self.cerebros_mestre[perfil]) == len(spore.skills)
        ):
            mapa_idx = {sk.nome: i for i, sk in enumerate(spore.skills)}
            for passo in spore.historico_passos:
                rec_passo = float(passo["recompensa"])
                sens = list(passo.get("sensores", []))
                if (
                    rec_passo <= -15.0
                    and str(passo["skill"]) == "mimetizar_protocolo"
                    and len(sens) == 4
                    and sens[3] < 0.0
                ):
                    idx_s = mapa_idx.get("mimetizar_protocolo")
                    if idx_s is not None:
                        for i in range(4):
                            w_ant = self.cerebros_mestre[perfil][idx_s][i]
                            delta_inib = 0.08 * rec_passo * sens[i]
                            self.cerebros_mestre[perfil][idx_s][i] = max(-5.0, min(5.0, w_ant + delta_inib))
        return False

    def absorver_enxame(self, perfil: str, enxame: List[SporeChassis]) -> Dict[str, object]:
        """
        Absorve simultaneamente a inteligência de um Exército de Spores (Enxame Paralelo).
        Aplica Seleção Darwiniana com Elitismo + Crossover Sináptico Ponderado:
        preserva 60% do Cérebro Campeão Histórico + 25% Top-1 da Onda + 15% Top-2 da Onda
        (ou 75% Top-1 + 25% Top-2 quando o Top-1 estabelece um novo recorde).
        """
        sobreviventes: List[SporeChassis] = []
        baixas = 0
        bateu_recorde = False
        for sp in enxame:
            if self.absorver_experiencia(perfil, sp):
                bateu_recorde = True
            if sp.vivo:
                sobreviventes.append(sp)
            else:
                baixas += 1

        sobreviventes.sort(key=lambda s: s.recompensa_acumulada, reverse=True)
        crossover_aplicado = False

        if len(sobreviventes) >= 2 and sobreviventes[0].recompensa_acumulada > 0.0:
            elite_1, elite_2 = sobreviventes[0], sobreviventes[1]
            if elite_2.recompensa_acumulada >= 0.0 and perfil in self.cerebros_mestre:
                campeao = self.cerebros_mestre[perfil]
                num_skills = len(elite_1.cerebro.pesos)
                num_sens = len(elite_1.cerebro.pesos[0])
                if bateu_recorde:
                    pesos_hibridos = [
                        [
                            round(0.75 * elite_1.cerebro.pesos[s][i] + 0.25 * elite_2.cerebro.pesos[s][i], 4)
                            for i in range(num_sens)
                        ]
                        for s in range(num_skills)
                    ]
                else:
                    pesos_hibridos = [
                        [
                            round(
                                0.60 * campeao[s][i]
                                + 0.25 * elite_1.cerebro.pesos[s][i]
                                + 0.15 * elite_2.cerebro.pesos[s][i],
                                4,
                            )
                            for i in range(num_sens)
                        ]
                        for s in range(num_skills)
                    ]
                self.cerebros_mestre[perfil] = pesos_hibridos
                crossover_aplicado = True

        melhor_rec = sobreviventes[0].recompensa_acumulada if sobreviventes else -999.0
        media_rec = (
            sum(s.recompensa_acumulada for s in sobreviventes) / len(sobreviventes)
            if sobreviventes
            else 0.0
        )
        entropia_atual = self.calcular_entropia_cognitiva(perfil)
        return {
            "total_spores": len(enxame),
            "sobreviventes": len(sobreviventes),
            "baixas_killswitch": baixas,
            "melhor_recompensa": melhor_rec,
            "media_sobreviventes": round(media_rec, 2),
            "crossover_sinaptico": crossover_aplicado,
            "entropia_shannon_bits": entropia_atual,
        }

    def fornecer_pesos_evolutivos(self, perfil: str, taxa_mutacao: float = 0.03) -> Optional[List[List[float]]]:
        if perfil not in self.cerebros_mestre:
            return None

        return [
            [max(-5.0, min(5.0, peso + random.uniform(-taxa_mutacao, taxa_mutacao))) for peso in linha]
            for linha in self.cerebros_mestre[perfil]
        ]

    def diagnosticar_necessidades(self, perfil: str, skills: List[SkillBase]) -> Dict[str, object]:
        print(f"\n=== [TELEMETRIA MATEMÁTICA DA YUKI --- PERFIL: {perfil.upper()}] ===")
        if perfil not in self.cerebros_mestre:
            print("[YUKI]: Sem matriz sináptica registrada.")
            return {}

        pesos = self.cerebros_mestre[perfil]
        nomes_sensores = ["Energia", "Paranoia", "Confiança", "Latencia"]
        entropia_bits = self.calcular_entropia_cognitiva(perfil)

        print(
            f" Recorde empírico de recompensa: {self.recorde_recompensa[perfil]:+.1f} | "
            f"Entropia Cognitiva de Shannon H(pi): {entropia_bits:.3f} bits"
        )
        print(" 1. Matriz Sináptica Campeã (W):")
        for idx, skill in enumerate(skills):
            mapa = ", ".join(f"{nomes_sensores[i]}={pesos[idx][i]:+.2f}" for i in range(4))
            print(f"    -> [{skill.nome:<20}]: ({mapa})")

        print("\n 2. Estatísticas Reais de Execução em Campo:")
        anomalias: List[str] = []
        for skill in skills:
            st = self.telemetria_skills.get(skill.nome, {"usos": 0.0, "sucessos": 0.0, "soma_recompensa": 0.0})
            usos = int(st["usos"])
            taxa_suc = (st["sucessos"] / usos * 100.0) if usos > 0 else 0.0
            media_rec = (st["soma_recompensa"] / usos) if usos > 0 else 0.0
            print(
                f"    -> [{skill.nome:<20}]: Usos={usos:<3d} | "
                f"Sucesso={taxa_suc:>5.1f}% | Recompensa Média={media_rec:>+6.2f}"
            )
            if usos == 0:
                anomalias.append(f"Neurônio '{skill.nome}' sub-amostrado (0 ativações em campo).")
            elif taxa_suc < 50.0:
                anomalias.append(
                    f"Neurônio '{skill.nome}' com alta taxa de falha ({100.0 - taxa_suc:.1f}% de erro, média={media_rec:+.2f})."
                )

        regimes = {
            "Baixa_Confianca_50%": [0.90 * 0.5, 0.15 - 0.40, (0.50 - 0.75) * 5.0, -0.5],
            "Alta_Confianca_90%": [0.70 * 0.5, 0.15 - 0.40, (0.90 - 0.75) * 5.0, -0.5],
        }
        print("\n 3. Resposta de Ativação Neural tanh(W · x):")
        decisoes_regime: Dict[str, str] = {}
        for nome_regime, vetor_x in regimes.items():
            ativacoes = {
                skills[s].nome: math.tanh(sum(vetor_x[i] * pesos[s][i] for i in range(4)))
                for s in range(len(skills))
            }
            vencedora = max(ativacoes, key=ativacoes.get)
            decisoes_regime[nome_regime] = vencedora
            resumo_tanh = ", ".join(f"{k}={v:+.3f}" for k, v in ativacoes.items())
            print(f"    -> Regime [{nome_regime:<19}] => Vencedora: '{vencedora}' ({resumo_tanh})")

        for idx, skill in enumerate(skills):
            for i, w in enumerate(pesos[idx]):
                if abs(w) >= 4.5:
                    anomalias.append(
                        f"Saturação sináptica em '{skill.nome}' no sensor '{nomes_sensores[i]}' (w={w:+.2f})."
                    )

        print("\n 4. Introspecção Real de Código-Fonte via AST (Compilador Python Local):")
        regras_ast = AnalisadorASTCodigoFonte.inspecionar_skills(skills)
        for r in regras_ast:
            conds = " | ".join(r.condicoes_if) if r.condicoes_if else "sem ramificação"
            print(
                f"    -> [{r.nome_skill:<20}] (Linha {r.linha_codigo:03d}): "
                f"Condições=[{conds}] | Retornos={r.recompensas_possiveis}"
            )

        print("\n 5. Anomalias Matemáticas Detectadas Automaticamente:")
        if not anomalias:
            print("    -> Nenhuma anomalia estatística detectada.")
        else:
            for a in anomalias:
                print(f"    -> [!] {a}")

        return {
            "recorde": self.recorde_recompensa[perfil],
            "entropia_bits": entropia_bits,
            "decisoes_regime": decisoes_regime,
            "anomalias": anomalias,
            "ast_regras": regras_ast,
        }

    def projetar_ativacao_operacional(
        self, intel: Any, perfil: str = "assimilador"
    ) -> Dict[str, Any]:
        """
        Projeta os 4 sensores operacionais de um IntelReport sobre a matriz sináptica `perfil`
        sem alterar a assinatura nem a dinâmica dos testes `NoVirtual`.
        """
        if perfil not in self.cerebros_mestre:
            return {
                "presente": False,
                "norma_frobenius": 0.0,
                "ativacoes": [],
                "recorde": 0.0,
                "saturado": False,
            }
        pesos = self.cerebros_mestre[perfil]
        tem_alerta = bool(
            getattr(intel, "cfg_ativo", False)
            or getattr(intel, "acg_ativo", False)
            or any((getattr(intel, "hooks_ntdll", None) or {}).values())
        )
        x = [
            0.5,
            float(getattr(intel, "nivel_paranoia_inicial", 0.0)) - 0.40,
            (0.50 - 0.75) * 5.0,
            1.5 if tem_alerta else -0.5,
        ]
        ativacoes = [
            math.tanh(sum(x[i] * linha[i] for i in range(min(4, len(linha)))))
            for linha in pesos
        ]
        norma = math.sqrt(sum(w * w for linha in pesos for w in linha))
        saturado = any(abs(w) >= 4.5 for linha in pesos for w in linha)
        return {
            "presente": True,
            "norma_frobenius": round(norma, 4),
            "ativacoes": ativacoes,
            "recorde": float(self.recorde_recompensa.get(perfil, 0.0)),
            "saturado": saturado,
        }


class HemisferioNythral:
    """
    Hemisfério Yang (Engenheiro Tático & Otimizador de Enxame):
    - Monta loadouts de Skills sob medida para cada casta;
    - Possui otimizador Multi-Armed Bandit UCB1 (Upper Confidence Bound) para aprender
      dinamicamente qual regime de mutação/exploração gera maior ganho evolutivo;
    - Despacha exércitos paralelos em múltiplas threads.
    """

    BRACOS_MUTACAO: Tuple[float, ...] = (0.01, 0.04, 0.09, 0.18)

    def __init__(self) -> None:
        self.total_ondas_bandit: int = 0
        self.usos_braco: Dict[float, int] = {b: 0 for b in self.BRACOS_MUTACAO}
        self.ganho_medio_braco: Dict[float, float] = {b: 0.0 for b in self.BRACOS_MUTACAO}
        self.total_missoes_op: int = 0
        self.estatisticas_vetores_op: Dict[str, Dict[str, float]] = {
            v: {"usos": 0.0, "sucessos": 0.0, "ganho_medio": 0.5}
            for v in ("3A_nativo", "3B_python", "3C_aob", "BLUE_REVERTER")
        }
        self.ml_ferramentas: Optional[Any] = None

    def vincular_ml_ferramentas(self, motor_ml: Any) -> None:
        """Acopla o motor online `MotorMLFerramentasNythral` ao Hemisfério Nythral."""
        self.ml_ferramentas = motor_ml

    def recomendar_receita_ferramenta(
        self,
        ferramenta: str,
        contexto: Any,
        alvo: str = "",
        flags_permitidas: Optional[Sequence[str]] = None,
    ) -> Optional[Any]:
        if self.ml_ferramentas is None:
            return None
        return self.ml_ferramentas.recomendar_receita(
            ferramenta=ferramenta,
            ctx=contexto,
            alvo=alvo,
            flags_permitidas=flags_permitidas,
        )

    def aprender_execucao_ferramenta(
        self,
        ferramenta: str,
        args_usados: Sequence[str],
        contexto: Any,
        rc: Optional[int],
        causa: str,
        duracao_ms: float,
        evidencias_novas: int = 0,
        receita_id: Optional[str] = None,
        timeout_s: float = 30.0,
    ) -> Dict[str, Any]:
        if self.ml_ferramentas is None:
            return {"recompensa": 0.0, "receita_id": "", "promovida": False, "arquivadas": []}
        return self.ml_ferramentas.registrar_execucao_real(
            ferramenta=ferramenta,
            args_usados=args_usados,
            ctx=contexto,
            rc=rc,
            causa=causa,
            duracao_ms=duracao_ms,
            evidencias_novas=evidencias_novas,
            receita_id=receita_id,
            timeout_s=timeout_s,
        )

    def registrar_resultado_vetor_operacional(
        self, vetor: str, sucesso: bool, duracao_ms: float = 0.0
    ) -> None:
        """Atualiza estatística UCB1 operacional por vetor após missão real."""
        if vetor not in self.estatisticas_vetores_op:
            self.estatisticas_vetores_op[vetor] = {"usos": 0.0, "sucessos": 0.0, "ganho_medio": 0.5}
        st = self.estatisticas_vetores_op[vetor]
        self.total_missoes_op += 1
        st["usos"] += 1.0
        if sucesso:
            st["sucessos"] += 1.0
        n = st["usos"]
        recompensa = 1.0 if sucesso else 0.0
        st["ganho_medio"] = round(st["ganho_medio"] + (recompensa - st["ganho_medio"]) / n, 4)

    def avaliar_vetores_operacionais(
        self,
        vetores_candidatos: List[Any],
        intel: Any,
        modo: str = "RED_ASSIMILAR",
    ) -> Dict[str, float]:
        """Combina confiança estrutural dos candidatos com UCB1 operacional do Nythral."""
        acg_ativo = bool(getattr(intel, "acg_ativo", False))
        scores: Dict[str, float] = {}
        log_n = math.log(max(1, self.total_missoes_op))
        for v in vetores_candidatos:
            nome = getattr(v, "nome", "")
            conf = float(getattr(v, "confianca_estimada", 0.0))
            if modo == "RED_ASSIMILAR" and acg_ativo and nome in ("3A_nativo", "3B_python", "3C_aob"):
                scores[nome] = 0.0
                continue
            st = self.estatisticas_vetores_op.get(nome)
            if st and st["usos"] > 0:
                ucb = st["ganho_medio"] + 0.35 * math.sqrt(log_n / st["usos"])
                scores[nome] = max(0.0, min(1.0, round(0.65 * conf + 0.35 * min(1.0, ucb), 4)))
            else:
                scores[nome] = conf
        return scores

    def selecionar_regime_mutacao_ucb1(self, constante_exploracao: float = 1.41) -> float:
        """
        Seleciona a taxa de mutação ideal usando a fórmula matemática UCB1:
        UCB1(j) = G_medio(j) + c * sqrt(ln(N) / n_j)
        """
        for braco in self.BRACOS_MUTACAO:
            if self.usos_braco[braco] == 0:
                return braco

        melhor_braco = self.BRACOS_MUTACAO[0]
        maior_ucb = -999999.0
        log_n = math.log(max(1, self.total_ondas_bandit))

        for braco in self.BRACOS_MUTACAO:
            n_j = self.usos_braco[braco]
            indice_ucb = self.ganho_medio_braco[braco] + constante_exploracao * math.sqrt(log_n / n_j)
            if indice_ucb > maior_ucb:
                maior_ucb = indice_ucb
                melhor_braco = braco

        return melhor_braco

    def registrar_resultado_ucb1(self, braco_usado: float, recompensa_media_onda: float) -> None:
        """AtualizaIncrementalmente a estimativa de ganho do braço UCB1 após cada onda."""
        if braco_usado not in self.usos_braco:
            return
        self.total_ondas_bandit += 1
        self.usos_braco[braco_usado] += 1
        n = self.usos_braco[braco_usado]
        # Normaliza recompensa para escala [0, 1] aproximada para estabilidade do bandit
        ganho_norm = max(0.0, min(1.5, (recompensa_media_onda + 20.0) / 70.0))
        media_ant = self.ganho_medio_braco[braco_usado]
        self.ganho_medio_braco[braco_usado] = round(media_ant + (ganho_norm - media_ant) / n, 4)

    def montar_skill(self, perfil: str) -> List[SkillBase]:
        if perfil == "batedor":
            return [SkillDormir(), SkillSondar()]
        if perfil == "engenheiro_binario":
            return [SkillSondar(), SkillInjetarSemWX(), SkillInjetarDesalinhado(), SkillAssimilar()]
        if perfil == "operador_ssh":
            return [SkillDormir(), SkillSondar(), SkillMimetizar(), SkillNegociarKexSSH(), SkillAssimilar()]
        if perfil == "operador_web":
            return [SkillDormir(), SkillSondar(), SkillMimetizar(), SkillInspecionarWebHTTP(), SkillAssimilar()]
        if perfil == "cacador_ctf":
            return [
                SkillDormir(),
                SkillEnumerarHTTPReal(),
                SkillCorrelacionarPistasCTF(),
                SkillCapturarFlagAuditoria(),
            ]
        if perfil == "especialista_multissuperficie":
            return [
                SkillDormir(),
                SkillSondar(),
                SkillMimetizar(),
                SkillNegociarKexSSH(),
                SkillInspecionarWebHTTP(),
                SkillAssimilar(),
            ]
        if perfil in ("assimilador", "operador_dpi"):
            return [SkillDormir(), SkillSondar(), SkillMimetizar(), SkillAssimilar()]
        if perfil == "defensor_blue":
            return [
                SkillDormir(),
                SkillSondar(),
                SkillInspecionarWebHTTP(),
                SkillEnumerarHTTPReal(),
            ]

        logger.debug("Perfil experimental legado '%s' resolvido via fallback de 4 skills.", perfil)
        return [SkillDormir(), SkillSondar(), SkillMimetizar(), SkillAssimilar()]

    def sintentizar_spore(
        self,
        perfil: str,
        chave_feromonio: bytes,
        geracao: int,
        epigenetica: dict[str, float],
        yuki: HemisferioYuki,
        taxa_mutacao: float = 0.03,
        postura: Optional[str] = None,
        alvo: str = "",
        missao: str = "",
        genoma_mgr: Optional[Any] = None,
    ) -> SporeChassis:
        skills_missao = self.montar_skill(perfil)
        pesos = yuki.fornecer_pesos_evolutivos(perfil, taxa_mutacao=taxa_mutacao)
        if pesos is not None:
            if len(pesos) != len(skills_missao) or any(
                not isinstance(linha, (list, tuple)) or len(linha) != 4 for linha in pesos
            ):
                raise ValueError(
                    f"Matriz de pesos incompatível com perfil '{perfil}': "
                    f"esperado {len(skills_missao)}x4, recebido {len(pesos)} linhas."
                )
        peso_chassi = yuki.obter_peso_chassi_casta(perfil)
        postura_eff = (
            str(postura).strip().upper()
            if postura is not None and str(postura).strip()
            else ("BLUE" if perfil == "defensor_blue" else "RED")
        )
        chassis = SporeChassis(
            chave_feromonio=chave_feromonio,
            skills=skills_missao,
            geracao=geracao,
            epigenetica=epigenetica,
            pesos_herdados=pesos,
            casta=perfil,
            peso_chassi=peso_chassi,
            postura=postura_eff,
            genoma_mgr=genoma_mgr,
        )
        if genoma_mgr is not None:
            chassis.forjar_genoma_em_disco(alvo=alvo, missao=missao, genoma_mgr=genoma_mgr)
        return chassis

    def gerar_chassi_spore(
        self,
        perfil: str,
        chave_feromonio: bytes,
        geracao: int,
        epigenetica: dict[str, float],
        yuki: HemisferioYuki,
        taxa_mutacao: float = 0.03,
        postura: Optional[str] = None,
        alvo: str = "",
        missao: str = "",
        genoma_mgr: Optional[Any] = None,
    ) -> SporeChassis:
        """Alias explícito canônico para `sintentizar_spore` com validação dimensional."""
        return self.sintentizar_spore(
            perfil=perfil,
            chave_feromonio=chave_feromonio,
            geracao=geracao,
            epigenetica=epigenetica,
            yuki=yuki,
            taxa_mutacao=taxa_mutacao,
            postura=postura,
            alvo=alvo,
            missao=missao,
            genoma_mgr=genoma_mgr,
        )

    def despachar_exercito_paralelo(
        self,
        perfil: str,
        tamanho_exercito: int,
        alvos_cluster: List[NoVirtual],
        chave_feromonio: bytes,
        geracao: int,
        epigenetica: Dict[str, float],
        yuki: HemisferioYuki,
        exploracao_base: float = 0.20,
        usar_ucb1: bool = True,
    ) -> Tuple[List[SporeChassis], List[PacotesSpore], Dict[str, object]]:
        """
        Sintetiza um Exército de Spores com espectro graduado de mutação sináptica
        (governado pelo Bandit UCB1 do Nythral) e executa todos simultaneamente em threads paralelas.
        """
        if tamanho_exercito <= 0:
            raise ValueError("tamanho_exercito deve ser >= 1.")
        if not alvos_cluster:
            raise ValueError("alvos_cluster não pode ser vazio.")
        inicio = time.perf_counter()
        exercito: List[SporeChassis] = []
        braco_mutacao = self.selecionar_regime_mutacao_ucb1() if usar_ucb1 else 0.02

        for idx in range(tamanho_exercito):
            # O 1º Spore preserva a elite intacta (mutação 0.0); os demais escalam a partir do braço UCB1
            mutacao_idx = 0.0 if idx == 0 else (braco_mutacao * (0.5 + 0.25 * idx))
            sp = self.sintentizar_spore(
                perfil=perfil,
                chave_feromonio=chave_feromonio,
                geracao=geracao,
                epigenetica=epigenetica,
                yuki=yuki,
                taxa_mutacao=mutacao_idx,
            )
            exercito.append(sp)

        def _executar_missao_spore(tupla_idx_spore: Tuple[int, SporeChassis]) -> List[PacotesSpore]:
            idx_s, spore_inst = tupla_idx_spore
            alvo_designado = copy.deepcopy(alvos_cluster[idx_s % len(alvos_cluster)])
            exp_individual = max(0.0, min(0.60, exploracao_base + (idx_s * 0.02)))
            return spore_inst.agir(alvo_designado, exploracao=exp_individual, silencioso=True)

        pacotes_coletados: List[PacotesSpore] = []
        with ThreadPoolExecutor(max_workers=min(tamanho_exercito, 16)) as pool:
            resultados_threads = list(pool.map(_executar_missao_spore, enumerate(exercito)))

        for lista_pkts in resultados_threads:
            pacotes_coletados.extend(lista_pkts)

        tempo_ms = (time.perf_counter() - inicio) * 1000.0
        resumo_enxame = yuki.absorver_enxame(perfil, exercito)
        if usar_ucb1:
            self.registrar_resultado_ucb1(braco_mutacao, float(resumo_enxame["media_sobreviventes"]))

        resumo_enxame["tempo_paralelo_ms"] = round(tempo_ms, 2)
        resumo_enxame["braco_ucb1_nythral"] = braco_mutacao
        return exercito, pacotes_coletados, resumo_enxame
