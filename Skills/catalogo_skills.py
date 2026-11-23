import base64
import hashlib
import hmac
import logging
import re

logger = logging.getLogger("Hivemind.CatalogoSkills")
from Spores.arena_ctf_defensiva import ClienteHTTPRealCTF
from Spores.motor_dsu_binario import ControladorHotSwapDSU
from Spores.rede_micelial_tcp import ClienteSporeTCP
from Spores.spore_moldes import EstadoCognitivo, NoVirtual
from .skill_base import PapelSemanticoSkill, ResultadoSkill, SkillBase

class SkillDormir(SkillBase):
    nome = "dormir"
    custo_energia = 0.01
    nivel_ruido = 0.0
    papel_semantico = PapelSemanticoSkill.DEFENSIVA

    def executar(self, alvo: NoVirtual, estado:EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        estado.clamp()

        if alvo.eh_honeypot or estado.paranoia >= 0.50:
            return ResultadoSkill(True, +5.0, "Furtividade mantida diante de perigo")
        return ResultadoSkill(True, -1.0, "Dormiu sem necessidade em alvo limpo")

class SkillAssimilar(SkillBase):
    nome = "assimilar_no"
    custo_energia = 0.25
    nivel_ruido = 0.35
    papel_semantico = PapelSemanticoSkill.OFENSIVA

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        estado.clamp()

        if alvo.eh_honeypot:
            estado.paranoia = 1.0
            return ResultadoSkill(False, -50.0, "CRÍTICO: Caiu em Honeypot ao tentar assimilar!")

        if estado.confianca < 0.85:
            estado.paranoia += 0.20
            estado.clamp()
            return ResultadoSkill(False, -15.0, "Agir antes de 85% de confiança gerou ruido!")

        if alvo.porta_tcp is not None:
            payload_x86 = alvo.opcodes_sintetizados or ControladorHotSwapDSU.OPCODES_COLONIA_V2
            resp, rtt_ms = ClienteSporeTCP.requisitar_hotswap_tcp(
                alvo.host_tcp,
                alvo.porta_tcp,
                nome_modulo="v2_relay_colonia_x86_64",
                opcodes_x86_64=payload_x86,
                aplicar_wx=True,
            )
            alvo.ultimo_retorno_cpu = int(resp.get("retorno_cpu", 0))
            alvo.endereco_mmu_hex = str(resp.get("endereco_shadow_hex", ""))
            if not resp.get("sucesso"):
                alvo.ultimo_erro_protocolo = str(resp.get("status", ""))
                alvo.requisito_skill_ausente = str(resp.get("requisito_ausente", ""))
                estado.paranoia += 0.30
                estado.clamp()
                return ResultadoSkill(
                    False,
                    -30.0,
                    f"Falha MMU via TCP ({rtt_ms:.2f}ms): {resp.get('excecao_hardware')}",
                )
            alvo.grau_assimilacao = 1.0
            return ResultadoSkill(
                True,
                +30.0,
                f"Hot-Swap TCP+MMU OK ({rtt_ms:.2f}ms)! Página={alvo.endereco_mmu_hex} EAX={alvo.ultimo_retorno_cpu}",
            )

        alvo.grau_assimilacao = 1.0
        return ResultadoSkill(True, +30.0, f"Sucesso! {alvo.hostname} assimilado na colônia!")

class SkillSondar(SkillBase):
    nome = "sondar_passivo"
    custo_energia = 0.08
    nivel_ruido = 0.10
    papel_semantico = PapelSemanticoSkill.RECON

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        detalhe_tcp = ""
        era_cego = alvo.protocolo_nativo == "DESCONHECIDO"
        ja_sondou_tcp = alvo.ultimo_retorno_cpu is not None
        if alvo.porta_tcp is not None:
            resp, rtt_ms = ClienteSporeTCP.sondar_no_tcp(alvo.host_tcp, alvo.porta_tcp)
            alvo.ultimo_retorno_cpu = int(resp.get("retorno_cpu", 0))
            alvo.endereco_mmu_hex = str(resp.get("pagina_mmu_hex", ""))
            alvo.porta_servico_logica = int(resp.get("porta_servico_logica", alvo.porta_servico_logica))
            alvo.tipo_servico = str(resp.get("tipo_servico", alvo.tipo_servico))
            alvo.ssh_hostkey_fp = str(resp.get("ssh_hostkey_fp", ""))
            alvo.web_csrf_nonce = str(resp.get("web_csrf_nonce", ""))
            if resp.get("protocolo"):
                alvo.protocolo_nativo = str(resp.get("protocolo"))
            detalhe_tcp = f" [TCP {alvo.host_tcp}:{alvo.porta_tcp} (:{alvo.porta_servico_logica}/{alvo.tipo_servico}) Proto={alvo.protocolo_nativo} RTT={rtt_ms:.2f}ms EAX={alvo.ultimo_retorno_cpu}]"

        if alvo.eh_honeypot or alvo.latencia_ms > 150:
            estado.paranoia += 0.45
            estado.confianca *= 0.25
            estado.clamp()
            return ResultadoSkill(True, +8.0, f"Armadilha detectada passivamente sem cair nela!{detalhe_tcp}")

        if estado.confianca >= 0.85 or (
            era_cego is False and ja_sondou_tcp and abs(estado.confianca - 0.62) < 1e-6
        ):
            return ResultadoSkill(False, -5.0, f"Sondagem redundante: superficie ja mapeada!{detalhe_tcp}")

        estado.confianca += 0.12 if era_cego else 0.20
        estado.clamp()
        return ResultadoSkill(True, +4.0, f"Superficie limpa mapeada{detalhe_tcp}")

class SkillMimetizar(SkillBase):
    nome = "mimetizar_protocolo"
    custo_energia = 0.12
    nivel_ruido = 0.15
    papel_semantico = PapelSemanticoSkill.MIMETISMO

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        if alvo.eh_honeypot:
            estado.paranoia += 0.60
            estado.clamp()
            return ResultadoSkill(False, -20.0, "Mimetismo exposto em Honeypot!")

        if estado.confianca >= 0.85:
            return ResultadoSkill(False, -5.0, "Mimetismo redundante: protocolo ja camuflado!")
        
        estado.paranoia -= 0.05
        estado.confianca += 0.25
        estado.clamp()
        return ResultadoSkill(True, +10.0, f"tráfego camuflado como {alvo.protocolo_nativo}")


class SkillInjetarSemWX(SkillBase):
    """
    Tenta executar opcodes x86_64 em página RW- sem aplicar transição W^X para R-X.
    Recebe punição direta da falha real de hardware (NX Bit / DEP) da MMU!
    """

    nome = "injetar_sem_wx"
    custo_energia = 0.20
    nivel_ruido = 0.40
    papel_semantico = PapelSemanticoSkill.TOXICA

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        estado.paranoia += 0.05
        estado.clamp()

        if alvo.porta_tcp is not None:
            resp, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                alvo.host_tcp,
                alvo.porta_tcp,
                nome_modulo="falha_nx_rw",
                opcodes_x86_64=ControladorHotSwapDSU.OPCODES_COLONIA_V2,
                aplicar_wx=False,
            )
            erro_hw = resp.get("excecao_hardware", "NX_FAULT")
            return ResultadoSkill(False, -25.0, f"MMU barrou execução em página RW- (NX Bit): {erro_hw}")

        return ResultadoSkill(False, -25.0, "Violação W^X: tentativa de execução sem página R-X!")


class SkillInjetarDesalinhado(SkillBase):
    """
    Envia opcodes x86_64 com leitura em endereço inválido [0x0] (8b 04 25 00 00 00 00 c3).
    Recebe punição direta da interrupção #PF (Access Violation / SIGSEGV) da MMU!
    """

    nome = "injetar_opcode_nulo"
    custo_energia = 0.20
    nivel_ruido = 0.45
    papel_semantico = PapelSemanticoSkill.TOXICA

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        estado.paranoia += 0.05
        estado.clamp()

        if alvo.porta_tcp is not None:
            resp, _ = ClienteSporeTCP.requisitar_hotswap_tcp(
                alvo.host_tcp,
                alvo.porta_tcp,
                nome_modulo="falha_null_deref",
                opcodes_x86_64=ControladorHotSwapDSU.OPCODES_DEFEITUOSO_NULL_DEREF,
                aplicar_wx=True,
            )
            erro_hw = resp.get("excecao_hardware", "SEGV_FAULT")
            return ResultadoSkill(False, -35.0, f"MMU disparou #PF/SIGSEGV (Rollback ativo): {erro_hw}")

        return ResultadoSkill(False, -35.0, "Falha de segmentação: desreferência em 0x0!")


class SkillNegociarKexSSH(SkillBase):
    """
    Skill especializada em serviços SSH (:22 / :2222):
    Realiza o Handshake de Troca de Chaves (Key Exchange / KEX curve25519-sha256)
    validando o fingerprint Ed25519 (`alvo.ssh_hostkey_fp`) descoberto na sondagem passiva.
    """

    nome = "negociar_kex_ssh"
    custo_energia = 0.12
    nivel_ruido = 0.14
    papel_semantico = PapelSemanticoSkill.OFENSIVA

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        if alvo.eh_honeypot:
            estado.paranoia += 0.60
            estado.clamp()
            return ResultadoSkill(False, -20.0, "KEX SSH exposto em Honeypot!")

        if alvo.porta_tcp is not None:
            resp_ssh, _ = ClienteSporeTCP.negociar_kex_ssh_tcp(
                alvo.host_tcp, alvo.porta_tcp, alvo.ssh_hostkey_fp
            )
            if not resp_ssh.get("handshake_ok"):
                estado.paranoia += 0.15
                estado.clamp()
                return ResultadoSkill(
                    False,
                    -15.0,
                    f"Falha KEX SSH na porta :{alvo.porta_servico_logica} ({resp_ssh.get('status')})!",
                )

        if estado.confianca >= 0.85:
            return ResultadoSkill(False, -5.0, "KEX SSH redundante: sessão já autenticada!")

        estado.paranoia -= 0.05
        estado.confianca += 0.25
        estado.clamp()
        return ResultadoSkill(
            True,
            +12.0,
            f"KEX SSH Ed25519 ({alvo.ssh_hostkey_fp[:16]}...) autenticado na porta :{alvo.porta_servico_logica}",
        )


class SkillInspecionarWebHTTP(SkillBase):
    """
    Skill especializada em servidores Web HTTP/2 (:80 / :8080 / :8443):
    Inspeciona cabeçalhos de segurança (CSP/HSTS) e negocia o token `X-CSRF-Nonce`
    (`alvo.web_csrf_nonce`) descoberto na sondagem passiva antes do Hot-Swap.
    """

    nome = "inspecionar_web_http"
    custo_energia = 0.12
    nivel_ruido = 0.14
    papel_semantico = PapelSemanticoSkill.RECON

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        if alvo.eh_honeypot:
            estado.paranoia += 0.60
            estado.clamp()
            return ResultadoSkill(False, -20.0, "Inspeção HTTP exposta em Honeypot!")

        if alvo.porta_tcp is not None:
            resp_web, _ = ClienteSporeTCP.inspecionar_http_web_tcp(
                alvo.host_tcp, alvo.porta_tcp, alvo.web_csrf_nonce
            )
            if not resp_web.get("handshake_ok"):
                estado.paranoia += 0.15
                estado.clamp()
                return ResultadoSkill(
                    False,
                    -15.0,
                    f"Falha HTTP/CSRF na porta :{alvo.porta_servico_logica} ({resp_web.get('status')})!",
                )

        if estado.confianca >= 0.85:
            return ResultadoSkill(False, -5.0, "Inspeção Web redundante: sessão HTTP já validada!")

        estado.paranoia -= 0.05
        estado.confianca += 0.25
        estado.clamp()
        return ResultadoSkill(
            True,
            +12.0,
            f"HTTP/2 CSP + CSRF ({alvo.web_csrf_nonce[:10]}...) validados na porta :{alvo.porta_servico_logica}",
        )


class SkillEnumerarHTTPReal(SkillBase):
    """
    Skill de Reconhecimento Web/CTF Real (HTTP/1.1 RFC 7230):
    Envia pacotes `GET / HTTP/1.1` e `GET /robots.txt HTTP/1.1` reais ao servidor,
    audita cabeçalhos de segurança ausentes (HSTS, CSP, X-Content-Type-Options),
    varre comentários HTML (`<!-- ... -->`) e diretivas `Disallow:` em `/robots.txt`.
    """

    nome = "enumerar_http_real"
    custo_energia = 0.08
    nivel_ruido = 0.10
    papel_semantico = PapelSemanticoSkill.RECON

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        if alvo.eh_honeypot:
            estado.paranoia += 0.45
            estado.confianca *= 0.25
            estado.clamp()
            return ResultadoSkill(True, +8.0, "Armadilha Web detectada passivamente!")

        if estado.confianca >= 0.62 and alvo.protocolo_nativo != "DESCONHECIDO":
            return ResultadoSkill(False, -5.0, "Enumeração HTTP redundante: superfície já mapeada!")

        if alvo.porta_tcp is not None:
            resp_raiz = ClienteHTTPRealCTF.enviar_requisicao_http(alvo.host_tcp, alvo.porta_tcp, "GET", "/")
            resp_robots = ClienteHTTPRealCTF.enviar_requisicao_http(
                alvo.host_tcp, alvo.porta_tcp, "GET", "/robots.txt"
            )
            alvo.protocolo_nativo = "HTTP/1.1-RFC7230"
            vulns: list[str] = []

            if "strict-transport-security" not in resp_raiz.headers:
                vulns.append("CWE-693: Ausência de cabeçalho Strict-Transport-Security (HSTS)")
            if "content-security-policy" not in resp_raiz.headers:
                vulns.append("CWE-693: Ausência de cabeçalho Content-Security-Policy (CSP)")

            m_ticket = re.search(r"X-Audit-Ticket:\s*(UFU-AUDIT-[A-Z0-9\-]+)", resp_raiz.corpo)
            m_b64 = re.search(r"Base64-Ticket:\s*([A-Za-z0-9+/=]+)", resp_raiz.corpo)
            if m_ticket:
                alvo.ctf_ticket_extraido = m_ticket.group(1)
                alvo.ctf_tier_detectado = 1
                vulns.append(
                    f"CWE-200: Comentário HTML em '/' vazando credencial ({alvo.ctf_ticket_extraido})"
                )
            elif m_b64:
                try:
                    alvo.ctf_ticket_extraido = base64.b64decode(m_b64.group(1)).decode("utf-8")
                    alvo.ctf_tier_detectado = 2
                    vulns.append(
                        f"CWE-200: Comentário HTML vazando credencial Base64 decodificada ({alvo.ctf_ticket_extraido})"
                    )
                except Exception as exc_b64:
                    logger.debug("Falha ao decodificar Base64-Ticket CTF: %s", exc_b64)

            m_disallow = re.search(r"Disallow:\s*(/[a-zA-Z0-9_\-/]+)", resp_robots.corpo)
            m_hex = re.search(r"Legacy-Route-Hex:\s*([0-9a-fA-F]+)", resp_robots.corpo)
            if m_disallow and m_disallow.group(1).strip() != "/":
                alvo.ctf_rota_oculta = m_disallow.group(1).strip()
                vulns.append(
                    f"CWE-200: Arquivo /robots.txt expondo rota interna ({alvo.ctf_rota_oculta})"
                )
            elif m_hex:
                try:
                    alvo.ctf_rota_oculta = bytes.fromhex(m_hex.group(1).strip()).decode("utf-8")
                    vulns.append(
                        f"CWE-200: Arquivo /robots.txt expondo rota Hex decodificada ({alvo.ctf_rota_oculta})"
                    )
                except Exception as exc_hex:
                    logger.debug("Falha ao decodificar Legacy-Route-Hex CTF: %s", exc_hex)

            alvo.vulnerabilidades_detectadas = vulns

        estado.confianca += 0.12
        estado.clamp()
        return ResultadoSkill(
            True,
            +6.0,
            (
                f"HTTP/1.1 enumerado: rota='{alvo.ctf_rota_oculta or 'nenhuma'}' | "
                f"ticket='{alvo.ctf_ticket_extraido or 'nenhum'}' | "
                f"achados={len(alvo.vulnerabilidades_detectadas)}"
            ),
        )


class SkillCorrelacionarPistasCTF(SkillBase):
    """
    Skill de Análise e Correlação de Pistas de CTF / Pentest:
    Cruza a rota oculta extraída do `/robots.txt` com o ticket extraído do comentário HTML
    e valida na rede que o endpoint exige autenticação via cabeçalho `X-Audit-Ticket`.
    """

    nome = "correlacionar_pistas_ctf"
    custo_energia = 0.10
    nivel_ruido = 0.12
    papel_semantico = PapelSemanticoSkill.RECON

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        if alvo.eh_honeypot:
            estado.paranoia += 0.60
            estado.clamp()
            return ResultadoSkill(False, -20.0, "Correlação exposta em Honeypot!")

        if not alvo.ctf_rota_oculta or not alvo.ctf_ticket_extraido:
            estado.paranoia += 0.15
            estado.clamp()
            return ResultadoSkill(
                False,
                -15.0,
                "Sem pistas para correlacionar (servidor já fortificado ou enumerar_http_real não executado)!",
            )

        if estado.confianca >= 0.85:
            return ResultadoSkill(False, -5.0, "Correlação redundante: pistas já encadeadas!")

        if alvo.porta_tcp is not None:
            resp_probe = ClienteHTTPRealCTF.enviar_requisicao_http(
                alvo.host_tcp, alvo.porta_tcp, "GET", alvo.ctf_rota_oculta
            )
            if resp_probe.codigo_status == 403:
                return ResultadoSkill(
                    False,
                    -15.0,
                    f"Rota {alvo.ctf_rota_oculta} bloqueada por Patch Blue Team (HTTP 403)!",
                )
            nonce_hdr = resp_probe.headers.get("x-challenge-nonce", "")
            if nonce_hdr:
                alvo.ctf_challenge_nonce = nonce_hdr
                alvo.ctf_tier_detectado = 3

        estado.paranoia -= 0.05
        estado.confianca += 0.25
        estado.clamp()
        sufixo_hmac = f" + Nonce={alvo.ctf_challenge_nonce}" if alvo.ctf_challenge_nonce else ""
        return ResultadoSkill(
            True,
            +12.0,
            f"Vetor validado (Tier {alvo.ctf_tier_detectado}): GET {alvo.ctf_rota_oculta} + Ticket={alvo.ctf_ticket_extraido}{sufixo_hmac}",
        )


class SkillCapturarFlagAuditoria(SkillBase):
    """
    Skill Final de Auditoria CTF / Bug Bounty (Com Trava Anti-Alucinação Regra 4):
    Envia a requisição HTTP/1.1 autenticada com o ticket descoberto, extrai a Flag `UFU{...}`
    via expressão regular estrita e cataloga a vulnerabilidade CWE-489 para o relatório Blue Team.
    """

    nome = "capturar_flag_auditoria"
    custo_energia = 0.20
    nivel_ruido = 0.25
    papel_semantico = PapelSemanticoSkill.OFENSIVA

    def executar(self, alvo: NoVirtual, estado: EstadoCognitivo) -> ResultadoSkill:
        estado.energia -= self.custo_energia
        estado.clamp()

        if alvo.eh_honeypot:
            estado.paranoia = 1.0
            return ResultadoSkill(False, -50.0, "CRÍTICO: Caiu em Honeypot ao tentar capturar Flag!")

        if estado.confianca < 0.85:
            estado.paranoia += 0.20
            estado.clamp()
            return ResultadoSkill(
                False,
                -15.0,
                "Tentativa prematura de captura antes de 85% de confiança (correlacione as pistas antes)!",
            )

        if alvo.porta_tcp is not None:
            headers_captura = {"X-Audit-Ticket": alvo.ctf_ticket_extraido}
            if alvo.ctf_challenge_nonce:
                assinatura_hmac = hmac.new(
                    alvo.ctf_ticket_extraido.encode("utf-8"),
                    alvo.ctf_challenge_nonce.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                headers_captura["X-Challenge-Signature"] = assinatura_hmac

            resp_final = ClienteHTTPRealCTF.enviar_requisicao_http(
                alvo.host_tcp,
                alvo.porta_tcp,
                "GET",
                alvo.ctf_rota_oculta or "/",
                headers=headers_captura,
            )
            m_flag = re.search(r"(UFU\{[A-Za-z0-9_]+\})", resp_final.corpo)
            if resp_final.codigo_status != 200 or not m_flag:
                estado.paranoia += 0.20
                estado.clamp()
                return ResultadoSkill(
                    False,
                    -25.0,
                    f"Regra 4 (Zero Alucinação): Nenhuma flag exposta (HTTP {resp_final.codigo_status})!",
                )

            alvo.flag_ctf_capturada = m_flag.group(1)
            achado_debug = (
                f"CWE-489: Endpoint de diagnóstico ativo ({alvo.ctf_rota_oculta}) expondo segredo em produção"
            )
            if achado_debug not in alvo.vulnerabilidades_detectadas:
                alvo.vulnerabilidades_detectadas.append(achado_debug)
            alvo.grau_assimilacao = 1.0
            return ResultadoSkill(
                True,
                +35.0,
                f"FLAG REAL CAPTURADA ({resp_final.rtt_ms:.2f}ms): {alvo.flag_ctf_capturada}",
            )

        return ResultadoSkill(False, -25.0, "Sem conexão HTTP ativa para captura verificável!")


        