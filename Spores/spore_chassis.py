from typing import Any, Dict, List, Optional, Sequence, Tuple
import json
import sys
import time

from Skills.skill_base import SkillBase
from .cerebro_neural import MicroCerebroSpore
from .spore_base import SporeBase
from .spore_moldes import CategoriaIntel, NoVirtual, PacotesSpore


class SporeChassis(SporeBase):
    def __init__(
        self,
        chave_feromonio: bytes,
        skills: List[SkillBase],
        geracao: int = 1,
        epigenetica: Optional[Dict[str, float]] = None,
        pesos_herdados: Optional[List[List[float]]] = None,
    ) -> None:
        super().__init__(chave_feromonio, geracao, epigenetica)
        self.skills = skills
        self.cerebro = MicroCerebroSpore(num_sensores=4, num_skills=len(skills))
        self.recompensa_acumulada: float = 0.0
        self.historico_passos: List[Dict[str, object]] = []

        if pesos_herdados is not None:
            self.cerebro.pesos = [linha[:] for linha in pesos_herdados]

    def ler_sensores(self, alvo: NoVirtual) -> List[float]:
        alerta_latencia = (
            1.5 if (alvo.latencia_ms > 150 or alvo.protocolo_nativo == "DESCONHECIDO") else -0.5
        )
        return [
            self.estado.energia * 0.5,
            self.estado.paranoia - 0.40,
            (self.estado.confianca - 0.75) * 5.0,
            alerta_latencia,
        ]

    def projetar_sensores_operacionais(self, intel: Any) -> List[float]:
        """Projeta um IntelReport Win32/CPython para o vetor de 4 sensores do MicroCerebroSpore."""
        tem_alerta = bool(
            getattr(intel, "cfg_ativo", False)
            or getattr(intel, "acg_ativo", False)
            or any((getattr(intel, "hooks_ntdll", None) or {}).values())
        )
        return [
            self.estado.energia * 0.5,
            self.estado.paranoia - 0.40,
            (self.estado.confianca - 0.75) * 5.0,
            1.5 if tem_alerta else -0.5,
        ]

    def _resultado_erro_operacional(
        self,
        token: Any,
        mensagem: str,
    ) -> Any:
        from Core.ciclo_operacional import ResultadoMissao
        from Core.escudo_simplex import ModoOperacaoSpore
        from Skills.assimilador_nativo import ResultadoDesassimilacao

        if getattr(token, "modo", None) == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
            return ResultadoDesassimilacao(
                sucesso=False,
                pid_alvo=int(getattr(token, "pid_alvo", 0)),
                nome_funcao=str(getattr(token, "nome_funcao", "")),
                endereco_funcao=0,
                bytes_restaurados=0,
                paginas_liberadas=0,
                erro=mensagem,
            )
        return ResultadoMissao(
            sucesso=False,
            pid_alvo=int(getattr(token, "pid_alvo", 0)),
            vetores_tentados=[],
            vetor_vencedor=None,
            anticorpos_gerados=[],
            duracao_total_ms=0.0,
            kill_switch_ativado=True,
            relatorio_completo=mensagem,
            erro_final=mensagem,
        )

    def executar_missao_operacional(
        self,
        token: Any,  # TokenCapacidadeMissao
        ciclo: Any,  # CicloOperacional
        valor_original: str = "BLOQUEADO",
        valor_assimilado: str = "ASSIMILADO",
        timeout_total_ms: int = 60000,
    ) -> Tuple[Any, List[PacotesSpore]]:
        """
        Execução polimórfica Red/Blue no Plano Rápido governada por TokenCapacidadeMissao HMAC:
        - Valida chassi vivo, HMAC-SHA256, PID alvo, TTL e anti-PID-reuse (GetProcessTimes)
          tanto para RED_ASSIMILAR quanto para BLUE_CONTER_REVERTER.
        - RED_ASSIMILAR: valida crença Bayesiana >= 0.85 e aciona CicloOperacional com token.
        - BLUE_CONTER_REVERTER: aciona CicloOperacional.reverter_missao com quiescência DSU e token.
        Nunca chama LLM nem escreve diretamente no SQLite durante o plano rápido.
        """
        from Core.escudo_simplex import ModoOperacaoSpore

        pacotes: List[PacotesSpore] = []
        if not self.vivo or self._chave_feromonio is None:
            return (
                self._resultado_erro_operacional(
                    token,
                    "VETOED_FAIL_CLOSED: Chassi inativo ou chave de feromônio ausente.",
                ),
                pacotes,
            )

        pid_token = int(getattr(token, "pid_alvo", 0))
        creation_atual: Optional[int] = None
        if sys.platform == "win32":
            try:
                from Skills.driver_mmu_win32 import DriverMMUWin32
                creation_atual = DriverMMUWin32().obter_creation_time_processo(pid_token)
            except Exception as exc:
                creation_atual = None
                erro_pre = token.validar_execucao(
                    chave_colonia=self._chave_feromonio,
                    pid=pid_token,
                    modo_esperado=getattr(token, "modo", None),
                    creation_time_atual=0,
                )
                if erro_pre and "GetProcessTimes" in erro_pre:
                    erro_pre = f"VETOED_FAIL_CLOSED: Falha na captura GetProcessTimes ({exc})."
                return (
                    self._resultado_erro_operacional(
                        token,
                        erro_pre or f"VETOED_FAIL_CLOSED: Falha na captura GetProcessTimes ({exc}).",
                    ),
                    pacotes,
                )

        erro_token = token.validar_execucao(
            chave_colonia=self._chave_feromonio,
            pid=pid_token,
            modo_esperado=getattr(token, "modo", None),
            creation_time_atual=creation_atual,
        )
        if erro_token:
            return self._resultado_erro_operacional(token, erro_token), pacotes

        # Atualiza crença Bayesiana do chassi usando o posterior SPRT validado pelo Escudo
        self.estado.confianca = 0.50
        p_post = max(0.01, min(0.99, float(token.probabilidade_posterior)))
        self.atualizar_crenca_bayesiana(
            prob_evidencia_se_seguro=p_post,
            prob_evidencia_se_armadilha=1.0 - p_post,
        )

        if token.modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
            res_blue = ciclo.reverter_missao(
                pid=token.pid_alvo,
                nome_funcao=token.nome_funcao,
                token_capacidade=token,
                chave_feromonio=self._chave_feromonio,
            )
            if getattr(res_blue, "sucesso", False):
                pkt_blue = self.emitir_pacote(
                    CategoriaIntel.CONHECIMENTO,
                    str(token.pid_alvo),
                    f"SporeChassis_Blue_Rollback_{token.nome_funcao}",
                    (
                        f"BytesRestaurados={res_blue.bytes_restaurados};"
                        f"PaginasLiberadas={res_blue.paginas_liberadas}"
                    ),
                )
                if pkt_blue:
                    pacotes.append(pkt_blue)
            return res_blue, pacotes

        # Modo RED_ASSIMILAR: exige limiar Bayesiano >= 0.85
        if self.estado.confianca < self.LIMIAR_BAYESIANO_ACAO:
            erro_bayes = (
                f"VETOED_FAIL_CLOSED: Crença Bayesiana insuficiente no chassi "
                f"({self.estado.confianca:.4f} < {self.LIMIAR_BAYESIANO_ACAO:.2f})."
            )
            return self._resultado_erro_operacional(token, erro_bayes), pacotes

        res_red = ciclo.executar_missao(
            pid=token.pid_alvo,
            nome_funcao=token.nome_funcao,
            valor_original=valor_original,
            valor_assimilado=valor_assimilado,
            timeout_total_ms=timeout_total_ms,
            token_capacidade=token,
            chave_feromonio=self._chave_feromonio,
        )

        if res_red.sucesso:
            pkt_red = self.emitir_pacote(
                CategoriaIntel.ASSIMILACAO,
                str(token.pid_alvo),
                f"SporeChassis_Red_{token.nome_funcao}",
                res_red.relatorio_completo,
            )
            if pkt_red:
                pacotes.append(pkt_red)
        else:
            hostil_confirmado = any(
                str(a.get("classe_causa", "")) in ("HARD_KERNEL_DEFENSE", "AMBIENT_HOSTILE")
                for a in getattr(res_red, "anticorpos_gerados", [])
            )
            if hostil_confirmado:
                self.estado.paranoia = max(
                    self.estado.paranoia,
                    self.LIMIAR_PARANOIA_KILL if res_red.kill_switch_ativado else 0.45,
                )
            if res_red.kill_switch_ativado and self.estado.paranoia >= self.LIMIAR_PARANOIA_KILL and hostil_confirmado:
                self.cerebro.limpar_ram()
                assinatura_kill = (
                    str(res_red.anticorpos_gerados[0].get("assinatura", f"KILL_PID_{token.pid_alvo}"))
                    if res_red.anticorpos_gerados
                    else f"KILL_PID_{token.pid_alvo}"
                )
                alvo_rep = NoVirtual(
                    hostname=f"pid_{token.pid_alvo}",
                    tipo="Process",
                    protocolo_nativo="WIN32",
                    latencia_ms=0,
                    sensibilidade_edr=0.95,
                    eh_honeypot=False,
                    assinatura_comportamental=assinatura_kill,
                )
                alerta = self.kill_switch(alvo_rep, res_red.erro_final or "Kill-switch operacional", silencioso=True)
                if alerta:
                    pacotes.append(alerta)

        return res_red, pacotes

    @staticmethod
    def _sondar_banner_passivo_ipv4(
        host: str,
        porta: int,
        timeout_s: float = 2.0,
    ) -> Optional[Dict[str, Any]]:
        """
        Fallback seguro IPv4 para alvos TCP não-miceliais (SSH/SMTP/FTP/HTTP/TLS):
        lê banner passivo ou cabeçalhos HTTP/TLS sem enviar payloads ofensivos.
        """
        import socket

        from Core.analisador_servidor import (
            _criar_conexao_tcp_explicita,
            inspecionar_http_cabecalhos_alvo,
            inspecionar_tls_alvo,
        )

        p_int = int(porta)
        if not (1 <= p_int <= 65535):
            return None

        banner_bruto = b""
        try:
            with _criar_conexao_tcp_explicita(host, p_int, timeout_s=min(float(timeout_s), 1.5)) as conn:
                conn.settimeout(min(float(timeout_s), 0.25))
                try:
                    banner_bruto = conn.recv(512)
                except (socket.timeout, TimeoutError):
                    banner_bruto = b""
        except (OSError, TimeoutError, ValueError):
            return None

        if banner_bruto:
            texto_b = banner_bruto.decode("utf-8", errors="replace").strip()
            primeira = texto_b.splitlines()[0].strip() if texto_b else ""
            primeira = "".join(ch for ch in primeira if 32 <= ord(ch) < 127 or ord(ch) > 159)
            low_b = primeira.lower()
            servico_inf = ""
            if low_b.startswith("ssh-"):
                servico_inf = "ssh"
            elif low_b.startswith("http/"):
                servico_inf = "http"
            elif low_b.startswith("220") and ("smtp" in low_b or p_int in (25, 465, 587)):
                servico_inf = "smtp"
            elif low_b.startswith("220") and ("ftp" in low_b or p_int in (21, 2121)):
                servico_inf = "ftp"
            elif low_b.startswith(("+ok", "-err")):
                servico_inf = "pop3"
            elif low_b.startswith("* ok"):
                servico_inf = "imap"
            elif low_b.startswith("+pong"):
                servico_inf = "redis"
            return {
                "status": "OK",
                "modo": "PASSIVO_BANNER",
                "porta": p_int,
                "servico": servico_inf,
                "versao": primeira[:120] if servico_inf == "ssh" else "",
                "banner": primeira[:256] or repr(banner_bruto[:64]),
            }

        portas_tls = (443, 8443, 9443, 465, 993, 995)
        ep_tls = None
        ep_http = None
        if p_int in portas_tls:
            ep_tls = inspecionar_tls_alvo(host, p_int, timeout_s=timeout_s)
            if ep_tls is not None:
                ep_http = inspecionar_http_cabecalhos_alvo(host, p_int, timeout_s=timeout_s, usar_tls=True)
        else:
            ep_http = inspecionar_http_cabecalhos_alvo(host, p_int, timeout_s=timeout_s, usar_tls=False)
            if ep_http is None:
                ep_tls = inspecionar_tls_alvo(host, p_int, timeout_s=timeout_s)
                if ep_tls is not None:
                    ep_http = inspecionar_http_cabecalhos_alvo(host, p_int, timeout_s=timeout_s, usar_tls=True)

        if ep_http is not None or ep_tls is not None:
            achados: List[str] = []
            detalhes_tls: List[str] = []
            for ep_cur in (ep_tls, ep_http):
                if ep_cur is None:
                    continue
                for a in ep_cur.achados_seguranca:
                    if a not in achados:
                        achados.append(a)
                for d in ep_cur.detalhes_tls:
                    if d not in detalhes_tls:
                        detalhes_tls.append(d)
            srv = (ep_http.servico if ep_http else "") or (ep_tls.servico if ep_tls else "")
            ver = " | ".join(v for v in (ep_http.versao if ep_http else "", ep_tls.versao if ep_tls else "") if v)
            ban = " | ".join(b for b in (ep_http.banner if ep_http else "", ep_tls.banner if ep_tls else "") if b)
            return {
                "status": "OK",
                "modo": "PASSIVO_HTTP_TLS",
                "porta": p_int,
                "servico": srv,
                "versao": ver[:160],
                "banner": ban[:256],
                "achados_seguranca": achados,
                "detalhes_tls": detalhes_tls,
            }

        return {
            "status": "OK",
            "modo": "PASSIVO_TCP_ABERTO",
            "porta": p_int,
            "servico": "",
            "banner": "tcp-open",
        }

    def executar_missao_ferramenta(
        self,
        token: Any,
        harness: Any,
        argv: Sequence[str],
        alvo_recurso: Optional[str] = None,
        politica_hash_atual: Optional[str] = None,
        timeout_s: Optional[float] = None,
        pedir_sonda_rede: Optional[Tuple[str, int]] = None,
    ) -> Tuple[Any, List[PacotesSpore]]:
        """
        Execução polimórfica multi-domínio (`CLI_TERMINAL` e `REDE_SONDA`) no Plano Rápido:
        - Revalida HMAC-SHA256, domínio, modo, TTL, `alvo_recurso` e `politica_hash`.
        - Nunca escreve diretamente no SQLite nem chama LLM no Plano Rápido.
        - Retorna `(ResultadoExecucaoTerminal, pacotes_assinados)` para drenagem pela MotherMind.
        """
        from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
        from Core.escudo_simplex import DominioOperacional
        from Core.terminal_harness import CausaErroTerminal, ResultadoExecucaoTerminal

        pacotes: List[PacotesSpore] = []
        cmd_tupla = tuple(str(x) for x in argv)
        bin_nome = cmd_tupla[0] if cmd_tupla else str(getattr(token, "ferramenta_alvo", "") or "")

        def _veto_resultado(msg: str) -> ResultadoExecucaoTerminal:
            return ResultadoExecucaoTerminal(
                comando=cmd_tupla,
                binario=bin_nome,
                returncode=-1,
                stdout="",
                stderr=msg,
                duracao_ms=0.0,
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        if not self.vivo or self._chave_feromonio is None:
            return _veto_resultado("VETOED_FAIL_CLOSED: Chassi inativo ou chave ausente."), pacotes

        dom_token = getattr(token, "dominio", DominioOperacional.WIN32_DSU)
        if dom_token not in (DominioOperacional.CLI_TERMINAL, DominioOperacional.REDE_SONDA):
            return (
                _veto_resultado(f"VETOED_FAIL_CLOSED: Domínio incompatível ({dom_token}) em missão ferramenta."),
                pacotes,
            )

        erro_token = token.validar_execucao(
            chave_colonia=self._chave_feromonio,
            pid=int(getattr(token, "pid_alvo", 0)),
            modo_esperado=getattr(token, "modo", None),
            dominio_esperado=dom_token,
            alvo_recurso_esperado=alvo_recurso,
            politica_hash_atual=politica_hash_atual,
        )
        if erro_token:
            return _veto_resultado(erro_token), pacotes

        self.estado.confianca = 0.50
        p_post = max(0.01, min(0.99, float(getattr(token, "probabilidade_posterior", 0.5))))
        self.atualizar_crenca_bayesiana(
            prob_evidencia_se_seguro=p_post,
            prob_evidencia_se_armadilha=1.0 - p_post,
        )
        if self.estado.confianca < self.LIMIAR_BAYESIANO_ACAO:
            return (
                _veto_resultado(
                    f"VETOED_FAIL_CLOSED: Crença Bayesiana insuficiente "
                    f"({self.estado.confianca:.4f} < {self.LIMIAR_BAYESIANO_ACAO:.2f})."
                ),
                pacotes,
            )

        alvo_eff = (
            alvo_recurso
            if alvo_recurso is not None and alvo_recurso.strip()
            else str(getattr(token, "alvo_recurso", "local") or "local")
        )
        t_token = float(getattr(token, "timeout_max_s", 30.0) or 30.0)
        if t_token <= 0.0:
            t_token = 30.0
        timeout_eff = min(float(timeout_s), t_token) if (timeout_s is not None and timeout_s > 0.0) else t_token

        if dom_token == DominioOperacional.REDE_SONDA and pedir_sonda_rede is not None:
            from Spores.rede_micelial_tcp import ClienteSporeTCP

            host_sonda, porta_sonda = pedir_sonda_rede
            t_ini = time.perf_counter()
            ok_sonda = False
            resp_sonda: Dict[str, Any] = {}
            erro_sonda = ""
            timed_out_sonda = False
            tentar_passivo = False
            try:
                resp_raw, rtt_ms = ClienteSporeTCP.enviar_comando(
                    host=str(host_sonda),
                    porta=int(porta_sonda),
                    payload={"acao": "SONDAR"},
                    timeout=min(float(timeout_eff), 2.0),
                )
                resp_sonda = dict(resp_raw)
                ok_sonda = str(resp_sonda.get("status", "")).upper() == "OK"
                dur_ms = float(rtt_ms)
            except (ConnectionRefusedError, PermissionError) as exc:
                dur_ms = (time.perf_counter() - t_ini) * 1000.0
                erro_sonda = f"{type(exc).__name__}: {exc}"
            except TimeoutError as exc:
                dur_ms = (time.perf_counter() - t_ini) * 1000.0
                erro_sonda = f"{type(exc).__name__}: {exc}"
                timed_out_sonda = True
                tentar_passivo = True
            except (OSError, ValueError, RuntimeError) as exc:
                dur_ms = (time.perf_counter() - t_ini) * 1000.0
                erro_sonda = f"{type(exc).__name__}: {exc}"
                tentar_passivo = True

            if not ok_sonda and tentar_passivo:
                resp_passiva = self._sondar_banner_passivo_ipv4(
                    host=str(host_sonda),
                    porta=int(porta_sonda),
                    timeout_s=min(max(0.5, float(timeout_eff)), 2.5),
                )
                if resp_passiva is not None:
                    resp_sonda = resp_passiva
                    ok_sonda = True
                    timed_out_sonda = False
                    erro_sonda = ""
                    dur_ms = (time.perf_counter() - t_ini) * 1000.0

            stdout_txt = json.dumps(resp_sonda, ensure_ascii=False) if ok_sonda else ""
            stderr_txt = "" if ok_sonda else (erro_sonda or json.dumps(resp_sonda, ensure_ascii=False))
            causa = (
                CausaErroTerminal.SUCESSO
                if ok_sonda
                else (
                    CausaErroTerminal.TIMEOUT_OR_STALL
                    if timed_out_sonda
                    else CausaErroTerminal.NET_REFUSED_OR_DROP
                )
            )
            classe = (
                ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL
                if ok_sonda
                else ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE
            )
            res = ResultadoExecucaoTerminal(
                comando=("tcp_sonda", str(host_sonda), str(int(porta_sonda))),
                binario="tcp_sonda",
                returncode=0 if ok_sonda else 1,
                stdout=stdout_txt,
                stderr=stderr_txt,
                duracao_ms=dur_ms,
                timed_out=timed_out_sonda,
                causa=causa,
                classe_epigenetica=classe,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )
        else:
            res = harness.executar_comando(
                argv=cmd_tupla,
                timeout_s=timeout_eff,
                alvo_recurso=alvo_eff,
                verificar_politica=False,
            )

        resumo_payload = json.dumps(
            {
                "dominio": dom_token.value,
                "alvo_recurso": alvo_eff,
                "ferramenta": bin_nome,
                "causa": res.causa.value,
                "classe_causa": res.classe_epigenetica.value,
                "returncode": res.returncode,
                "duracao_ms": round(res.duracao_ms, 2),
                "timed_out": res.timed_out,
            },
            ensure_ascii=False,
        )
        pkt = self.emitir_pacote(
            CategoriaIntel.CONHECIMENTO,
            alvo_eff,
            f"SporeChassis_{dom_token.value}_{res.causa.value}",
            resumo_payload,
        )
        if pkt:
            pacotes.append(pkt)
        return res, pacotes

    def agir(self, alvo: NoVirtual, exploracao: float = 0.15, silencioso: bool = False) -> List[PacotesSpore]:
        pacotes: List[PacotesSpore] = []
        if not self.vivo or not self.inspecionar_epigenetica(alvo, silencioso=silencioso):
            return pacotes

        for passo in range(1, 5):
            if not self.vivo or self.estado.energia <= 0.05 or alvo.grau_assimilacao >= 1.0:
                break

            sensores = self.ler_sensores(alvo)
            idx_skill = self.cerebro.decidir_skill(sensores, exploracao=exploracao)
            skill = self.skills[idx_skill]

            resultado = skill.executar(alvo, self.estado)
            self.recompensa_acumulada += resultado.recompensa
            self.cerebro.aprender(sensores, idx_skill, resultado.recompensa)
            self.historico_passos.append({
                "skill": skill.nome,
                "sucesso": resultado.sucesso,
                "recompensa": resultado.recompensa,
                "sensores": sensores[:],
            })

            if not silencioso:
                print(
                    f" [Passo {passo}] Skill={skill.nome:<20}|"
                    f"Recompensa={resultado.recompensa:>+5.1f}| {resultado.descricao}"
                )

            if self.estado.paranoia >= self.LIMIAR_PARANOIA_KILL:
                self.cerebro.limpar_ram()
                alerta = self.kill_switch(alvo, resultado.descricao, silencioso=silencioso)
                # Só cataloga a assinatura como anticorpo epigenético letal se o nó apresentar
                # indicadores reais de armadilha/EDR hostil (evita falso positivo por ruído interno)
                if alerta and (alvo.eh_honeypot or alvo.sensibilidade_edr >= 0.80):
                    pacotes.append(alerta)
                return pacotes

            if alvo.grau_assimilacao >= 1.0:
                pkt = self.emitir_pacote(
                    CategoriaIntel.ASSIMILACAO,
                    alvo.hostname,
                    f"Chassis_Assimilou_{alvo.tipo}",
                    resultado.descricao,
                )
                if pkt:
                    pacotes.append(pkt)
                break
        return pacotes
