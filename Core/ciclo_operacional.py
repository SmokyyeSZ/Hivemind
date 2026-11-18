"""
ciclo_operacional.py — Loop Central de Execução Autônoma Human-on-the-Loop.
HIVEMIND — FACOM/UFU.

Implementa o ciclo unificado:
Reconhecer (IntelReport) -> Selecionar (VetorSelector) -> Executar (3A/3B/3C)
-> Aprender (Epigenética/TrainingPipeline) -> Reportar (TelemetriaStream).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import logging
import sqlite3
import sys
import threading
import time
from typing import Any, Dict, List, Optional

try:
    from Core.driver_mmu_base import ResultadoHotSwap
except ImportError:
    from driver_mmu_base import ResultadoHotSwap

try:
    from Core.intelligence_gatherer import IntelligenceGatherer, IntelReport
except ImportError:
    from intelligence_gatherer import IntelligenceGatherer, IntelReport

try:
    from Core.vetor_selector import VetorSelector, VetorPrioritizado
except ImportError:
    from vetor_selector import VetorSelector, VetorPrioritizado

try:
    from Core.telemetria_stream import TelemetriaStream, NivelTelemetria
except ImportError:
    from telemetria_stream import TelemetriaStream, NivelTelemetria

try:
    from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
except ImportError:
    from epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater

try:
    from Core.escudo_simplex import ModoOperacaoSpore, TokenCapacidadeMissao
except ImportError:
    from escudo_simplex import ModoOperacaoSpore, TokenCapacidadeMissao

logger = logging.getLogger("Hivemind.CicloOperacional")


@dataclass
class ResultadoMissao:
    """Resultado consolidado da missão de assimilação inter-processo."""
    sucesso: bool
    pid_alvo: int
    vetores_tentados: List[str]
    vetor_vencedor: Optional[str]
    anticorpos_gerados: List[Dict[str, Any]]
    duracao_total_ms: float
    kill_switch_ativado: bool
    relatorio_completo: str
    erro_final: str = ""


class CicloOperacional:
    """
    Orquestrador soberano da colônia em tempo de execução.
    Age autonomamente com tolerância a falhas em cascata e telemetria Human-on-the-Loop.
    """

    # HIVEMIND-HOTL-EPIGEN: Mapeamento canônico de comandos OVERRIDE do operador humano
    MAPA_OVERRIDE_VETOR: Dict[str, str] = {
        "3A": "3A_nativo",
        "3A_NATIVO": "3A_nativo",
        "3B": "3B_python",
        "3B_PYTHON": "3B_python",
        "3C": "3C_aob",
        "3C_AOB": "3C_aob",
    }

    def __init__(
        self,
        gatherer: Optional[IntelligenceGatherer] = None,
        selector: Optional[VetorSelector] = None,
        assimilador_nativo: Optional[Any] = None,
        assimilador_python: Optional[Any] = None,
        hivemind_resolver: Optional[Any] = None,
        training_pipeline: Optional[Any] = None,
        telemetria: Optional[TelemetriaStream] = None,
        epigenetica_updater: Optional[EpigeneticaUpdater] = None,
        db_conn: Optional[sqlite3.Connection] = None,
        llm_adapter: Optional[Any] = None,
        limiar_paranoia: float = 0.80,
        db_lock: Optional[threading.RLock] = None,
    ) -> None:
        self.gatherer = gatherer or IntelligenceGatherer()
        self.selector = selector or VetorSelector()
        self.assimilador_nativo = assimilador_nativo
        self.assimilador_python = assimilador_python
        self.hivemind_resolver = hivemind_resolver
        self.training_pipeline = training_pipeline
        self.telemetria = telemetria or TelemetriaStream(mostrar_no_terminal=False)
        self.epigenetica_updater = epigenetica_updater or EpigeneticaUpdater()
        self.db_conn = db_conn
        self.llm_adapter = llm_adapter
        self.limiar_paranoia = limiar_paranoia
        self.db_lock = db_lock
        self._init_skill_lock = threading.RLock()

    def _validar_token_pre_despacho(
        self,
        pid: int,
        token_capacidade: TokenCapacidadeMissao,
        chave_feromonio: Optional[bytes],
        modo_esperado: Optional[ModoOperacaoSpore] = ModoOperacaoSpore.RED_ASSIMILAR,
    ) -> Optional[str]:
        """Valida HMAC, modo, TTL e anti-PID-reuse (GetProcessTimes) antes de qualquer escrita."""
        creation_atual: Optional[int] = None
        if sys.platform == "win32":
            try:
                from Skills.driver_mmu_win32 import DriverMMUWin32
                creation_atual = DriverMMUWin32().obter_creation_time_processo(pid)
            except Exception as exc:
                if not chave_feromonio or not token_capacidade.verificar_hmac(chave_feromonio):
                    return "VETOED_FAIL_CLOSED: TokenCapacidadeMissao com assinatura HMAC inválida."
                if pid <= 0 or token_capacidade.pid_alvo != pid:
                    return (
                        f"VETOED_FAIL_CLOSED: PID alvo ({pid}) diverge do token "
                        f"({token_capacidade.pid_alvo})."
                    )
                if modo_esperado is not None and token_capacidade.modo != modo_esperado:
                    return (
                        f"VETOED_FAIL_CLOSED: Modo do token ({token_capacidade.modo.value}) "
                        f"incompatível com {modo_esperado.value}."
                    )
                if time.monotonic_ns() > token_capacidade.expira_monotonic_ns:
                    return "VETOED_FAIL_CLOSED: TokenCapacidadeMissao expirado (TTL excedido)."
                return f"VETOED_FAIL_CLOSED: Falha na revalidação anti-PID-reuse ({exc})."
        return token_capacidade.validar_execucao(
            chave_colonia=chave_feromonio,
            pid=pid,
            modo_esperado=modo_esperado,
            creation_time_atual=creation_atual,
        )

    def executar_missao(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        valor_original: str = "BLOQUEADO",
        valor_assimilado: str = "ASSIMILADO",
        timeout_total_ms: int = 60000,
        token_capacidade: Optional[TokenCapacidadeMissao] = None,
        chave_feromonio: Optional[bytes] = None,
    ) -> ResultadoMissao:
        """
        Executa a missão autônoma completa contra o PID alvo:
        Reconhecimento -> Seleção -> Execução com fallback -> Epigenética -> Telemetria.
        Quando `token_capacidade` é fornecido (Plano Rápido), revalida HMAC/TTL/GetProcessTimes/ACG
        e proíbe chamadas síncronas a LLM e escritas diretas em SQLite no caminho crítico.
        """
        t_inicio = time.perf_counter()
        vetores_tentados: List[str] = []
        anticorpos: List[Dict[str, Any]] = []
        vetor_vencedor: Optional[str] = None
        sucesso_missao = False
        kill_switch = False
        erro_final = ""
        modo_plano_rapido = token_capacidade is not None

        if token_capacidade is not None:
            erro_token = self._validar_token_pre_despacho(
                pid=pid,
                token_capacidade=token_capacidade,
                chave_feromonio=chave_feromonio,
            )
            if erro_token:
                self.telemetria.emitir(NivelTelemetria.ABORT, erro_token, {"pid": pid})
                duracao_veto = (time.perf_counter() - t_inicio) * 1000.0
                return ResultadoMissao(
                    sucesso=False,
                    pid_alvo=pid,
                    vetores_tentados=[],
                    vetor_vencedor=None,
                    anticorpos_gerados=[],
                    duracao_total_ms=duracao_veto,
                    kill_switch_ativado=True,
                    relatorio_completo=erro_token,
                    erro_final=erro_token,
                )

        self.telemetria.emitir(
            NivelTelemetria.INFO,
            f"[T1057] Iniciando reconhecimento do alvo PID {pid}",
            {"pid": pid},
        )

        # =====================================================================
        # FASE 1: RECONHECIMENTO (IntelligenceGatherer)
        # =====================================================================
        intel = self.gatherer.analisar_alvo(pid)
        total_hooks = sum(1 for h, v in intel.hooks_ntdll.items() if v)

        self.telemetria.emitir(
            NivelTelemetria.INFO,
            f"Processo: {intel.nome_processo} | Tipo: {intel.tipo_processo} "
            f"| CFG: {'ATIVO' if intel.cfg_ativo else 'INATIVO'} "
            f"| ACG: {'ATIVO' if intel.acg_ativo else 'INATIVO'} "
            f"| Hooks detectados: {total_hooks} | Paranoia inicial: {intel.nivel_paranoia_inicial:.2f}",
            {"intel": intel},
        )

        if modo_plano_rapido and intel.acg_ativo:
            erro_acg = "VETOED_FAIL_CLOSED: ACG ativado antes da escrita remota (TOCTOU)."
            self.telemetria.emitir(NivelTelemetria.ABORT, erro_acg, {"pid": pid})
            duracao_acg = (time.perf_counter() - t_inicio) * 1000.0
            return ResultadoMissao(
                sucesso=False,
                pid_alvo=pid,
                vetores_tentados=[],
                vetor_vencedor=None,
                anticorpos_gerados=[],
                duracao_total_ms=duracao_acg,
                kill_switch_ativado=True,
                relatorio_completo=erro_acg,
                erro_final=erro_acg,
            )

        limiar_efetivo = (
            token_capacidade.limiar_paranoia if token_capacidade is not None else self.limiar_paranoia
        )
        paranoia_atual = intel.nivel_paranoia_inicial

        # Se a paranoia inicial já exceder o limiar de sobrevivência
        if paranoia_atual >= limiar_efetivo:
            kill_switch = True
            erro_final = f"Nível de paranoia inicial crítico ({paranoia_atual:.2f} >= {limiar_efetivo:.2f})"
            self.telemetria.emitir(
                NivelTelemetria.ABORT,
                f"KILL SWITCH ATIVADO: {erro_final}. Abortando assimilação para autopreservação.",
            )
            duracao = (time.perf_counter() - t_inicio) * 1000.0
            return ResultadoMissao(
                sucesso=False,
                pid_alvo=pid,
                vetores_tentados=[],
                vetor_vencedor=None,
                anticorpos_gerados=[],
                duracao_total_ms=duracao,
                kill_switch_ativado=True,
                relatorio_completo="Missão abortada preventivamente por paranoia crítica.",
                erro_final=erro_final,
            )

        # =====================================================================
        # FASE 2: SELEÇÃO DE VETOR (VetorSelector + Histórico Epigenético)
        # =====================================================================
        historico_anti: List[Dict[str, Any]] = []
        if token_capacidade is not None:
            historico_anti = [
                {
                    "padrao_assinatura": ass,
                    "risco_aprendido": risco,
                    "eh_estrutural": 1 if est else 0,
                }
                for ass, risco, est in token_capacidade.snapshot_anticorpos
            ]
            vetores_brutos = self.selector.selecionar_vetores(
                intel=intel,
                historico_epigenetico=historico_anti,
                llm_adapter=None,
                consultar_llm=False,
            )
            mapa_brutos = {v.nome: v for v in vetores_brutos}
            vetores_priorizados: List[VetorPrioritizado] = [
                mapa_brutos[nome_aut]
                for nome_aut in token_capacidade.vetores_autorizados
                if nome_aut in mapa_brutos and nome_aut != "REPORTAR_AO_OPERADOR"
            ]
            if not vetores_priorizados:
                vetores_priorizados = [
                    mapa_brutos.get("REPORTAR_AO_OPERADOR")
                    or VetorPrioritizado(
                        nome="REPORTAR_AO_OPERADOR",
                        confianca_estimada=0.0,
                        justificativa=(
                            "Todos os vetores do TokenCapacidadeMissao foram vetados pelo "
                            "snapshot epigenético ou defesas ativas."
                        ),
                        requer_cfg_registro=intel.cfg_ativo,
                        compativel_com_acg=True,
                    )
                ]
        else:
            if self.db_conn:
                historico_anti = self.epigenetica_updater.carregar_anticorpos_relevantes(
                    pid, intel.nome_processo, self.db_conn, db_lock=self.db_lock
                )

            vetores_priorizados = self.selector.selecionar_vetores(
                intel=intel,
                historico_epigenetico=historico_anti,
                llm_adapter=self.llm_adapter,
            )

        nomes_vetores = [v.nome for v in vetores_priorizados]
        self.telemetria.emitir(
            NivelTelemetria.VETOR,
            f"Vetores selecionados em cascata: {nomes_vetores}",
            {"vetores": nomes_vetores},
        )

        # =====================================================================
        # FASE 3: EXECUÇÃO AUTÔNOMA COM FALLBACK EM CASCATA
        # =====================================================================
        # HIVEMIND-HOTL-EPIGEN: Fila dinâmica de vetores com drenagem de sinais Human-on-the-Loop
        fila_vetores: List[VetorPrioritizado] = list(vetores_priorizados)
        if not fila_vetores:
            if self._processar_sinais_operador(
                pid=pid,
                intel=intel,
                paranoia_atual=paranoia_atual,
                vetores_tentados=vetores_tentados,
                fila_vetores=fila_vetores,
                timeout_primeiro_ms=5,
            ):
                kill_switch = True
                erro_final = "Missão interrompida por sinal manual do operador (ABORT)."
                self.telemetria.emitir(NivelTelemetria.ABORT, erro_final)

        while fila_vetores:
            # 1. Drena todos os sinais pendentes de intervenção humana (STATUS, OVERRIDE, ABORT)
            abortar = self._processar_sinais_operador(
                pid=pid,
                intel=intel,
                paranoia_atual=paranoia_atual,
                vetores_tentados=vetores_tentados,
                fila_vetores=fila_vetores,
                timeout_primeiro_ms=5,
            )
            if abortar:
                kill_switch = True
                erro_final = "Missão interrompida por sinal manual do operador (ABORT)."
                self.telemetria.emitir(NivelTelemetria.ABORT, erro_final)
                break

            if not fila_vetores:
                break

            vetor = fila_vetores.pop(0)

            if vetor.nome == "REPORTAR_AO_OPERADOR":
                erro_final = vetor.justificativa
                self.telemetria.emitir(NivelTelemetria.AVISO, f"Aviso de segurança: {vetor.justificativa}")
                break

            vetores_tentados.append(vetor.nome)
            self.telemetria.emitir(
                NivelTelemetria.EXEC,
                f"[T1055] Acionando vetor '{vetor.nome}' (Confiança: {vetor.confianca_estimada:.2f})",
                {"vetor": vetor.nome},
            )

            res_swap = self._executar_vetor_escolhido(
                vetor=vetor,
                pid=pid,
                intel=intel,
                nome_funcao=nome_funcao,
                valor_original=valor_original,
                valor_assimilado=valor_assimilado,
            )

            if res_swap.sucesso:
                sucesso_missao = True
                vetor_vencedor = vetor.nome
                self.telemetria.emitir(
                    NivelTelemetria.SUCESSO,
                    f"Vetor '{vetor.nome}' assimilou o PID {pid} com sucesso! "
                    f"Página: {hex(res_swap.endereco_shadow_page)} | Bytes: {res_swap.bytes_escritos}",
                    {"resultado": res_swap},
                )
                break
            else:
                erro_atual = res_swap.erro or "Falha de execução desconhecida"
                self.telemetria.emitir(
                    NivelTelemetria.FALHA,
                    f"Vetor '{vetor.nome}' falhou: {erro_atual}. Acionando aprendizado epigenético...",
                )

                # Gera e enfileira anticorpo
                anticorpo = self._gerar_anticorpo(vetor.nome, intel, erro_atual)
                anticorpos.append(anticorpo)
                self.telemetria.emitir(
                    NivelTelemetria.EPIGEN,
                    f"Anticorpo registrado: {anticorpo['assinatura']} (Risco: {anticorpo['risco_estimado']:.2f})",
                    {"anticorpo": anticorpo},
                )

                # Eleva paranoia após falha de execução
                paranoia_atual = self._atualizar_paranoia(paranoia_atual, erro_atual)
                if paranoia_atual >= limiar_efetivo:
                    kill_switch = True
                    erro_final = f"Limiar de paranoia atingido durante falhas ({paranoia_atual:.2f} >= {limiar_efetivo:.2f})"
                    self.telemetria.emitir(NivelTelemetria.ABORT, f"KILL SWITCH: {erro_final}")
                    break

        # =====================================================================
        # FASE 4: APRENDIZADO E PERSISTÊNCIA (EpigeneticaUpdater)
        # =====================================================================
        duracao = (time.perf_counter() - t_inicio) * 1000.0
        relatorio = (
            f"Missão PID {pid} ({intel.nome_processo}) concluída em {duracao:.2f}ms. "
            f"Sucesso: {sucesso_missao} | Vetor Vencedor: {vetor_vencedor} | "
            f"Tentados: {vetores_tentados} | Anticorpos Gerados: {len(anticorpos)} | "
            f"Kill Switch: {kill_switch}"
        )

        resultado_final = ResultadoMissao(
            sucesso=sucesso_missao,
            pid_alvo=pid,
            vetores_tentados=vetores_tentados,
            vetor_vencedor=vetor_vencedor,
            anticorpos_gerados=anticorpos,
            duracao_total_ms=duracao,
            kill_switch_ativado=kill_switch,
            relatorio_completo=relatorio,
            erro_final=erro_final if not sucesso_missao else "",
        )

        if self.db_conn and not modo_plano_rapido:
            try:
                self.epigenetica_updater.registrar_missao_completa(
                    resultado=resultado_final,
                    intel=intel,
                    db_conn=self.db_conn,
                    training_pipeline=self.training_pipeline,
                    db_lock=self.db_lock,
                )
            except Exception as e:
                logger.warning("Erro ao persistir missão epigenética: %s", e)

        return resultado_final

    def _executar_vetor_escolhido(
        self,
        vetor: VetorPrioritizado,
        pid: int,
        intel: IntelReport,
        nome_funcao: str,
        valor_original: str,
        valor_assimilado: str,
    ) -> ResultadoHotSwap:
        """Despacha a execução para o módulo concreto correspondente."""
        try:
            if vetor.nome == "3B_python":
                return self._executar_vetor_3b(
                    pid=pid,
                    intel=intel,
                    nome_funcao=nome_funcao,
                    valor_original=valor_original,
                    valor_assimilado=valor_assimilado,
                )
            elif vetor.nome == "3A_nativo":
                return self._executar_vetor_3a(
                    pid=pid,
                    intel=intel,
                    nome_funcao=nome_funcao,
                    valor_assimilado=valor_assimilado,
                )
            elif vetor.nome == "3C_aob":
                return self._executar_vetor_3c_e_3a(
                    pid=pid,
                    intel=intel,
                    nome_funcao=nome_funcao,
                    valor_assimilado=valor_assimilado,
                )
            else:
                return ResultadoHotSwap(
                    sucesso=False,
                    pid_alvo=pid,
                    endereco_shadow_page=0,
                    bytes_escritos=0,
                    erro=f"Vetor não suportado: {vetor.nome}",
                )
        except Exception as exc:
            logger.debug("Exceção na execução do vetor %s: %s", vetor.nome, exc)
            return ResultadoHotSwap(
                sucesso=False,
                pid_alvo=pid,
                endereco_shadow_page=0,
                bytes_escritos=0,
                erro=str(exc),
            )

    def _executar_vetor_3a(
        self,
        pid: int,
        intel: IntelReport,
        nome_funcao: str,
        valor_assimilado: str,
    ) -> ResultadoHotSwap:
        """Executa AssimiladorNativo (Degrau 3A)."""
        with self._init_skill_lock:
            if self.assimilador_nativo is None:
                # Import dinâmico tardio caso não tenha sido injetado
                try:
                    from Skills.assimilador_nativo import AssimiladorNativo
                    self.assimilador_nativo = AssimiladorNativo(resolver=self.hivemind_resolver)
                except Exception as e:
                    return ResultadoHotSwap(False, pid, 0, 0, f"AssimiladorNativo indisponível: {e}")

        # Se CFG estiver ativo, notifica no log a exigência de compatibilidade
        if intel.cfg_ativo:
            self.telemetria.emitir(
                NivelTelemetria.AVISO,
                "CFG ativo detectado no alvo: aplicando procedimento com bitmap de targets válidos.",
            )

        # HIVEMIND-HARDENING-CICLO: Repassa o caminho real do arquivo .pid localizado pelo IntelligenceGatherer
        caminho_pid = getattr(intel, "caminho_pid_file", "") or "vitima_nativa.pid"
        return self.assimilador_nativo.assimilar_nativo(
            pid=pid,
            nome_modulo=intel.nome_processo,
            nome_funcao=nome_funcao,
            string_assimilada=valor_assimilado,
            usar_pid_file=intel.tem_pid_file,
            caminho_pid_file=caminho_pid,
            registrar_cfg=intel.cfg_ativo,
        )

    def _executar_vetor_3b(
        self,
        pid: int,
        intel: IntelReport,
        nome_funcao: str,
        valor_original: str,
        valor_assimilado: str,
    ) -> ResultadoHotSwap:
        """Executa AssimiladorPython (Degrau 3B)."""
        with self._init_skill_lock:
            if self.assimilador_python is None:
                try:
                    from Skills.assimilador_python import AssimiladorPython
                    self.assimilador_python = AssimiladorPython()
                except Exception as e:
                    return ResultadoHotSwap(False, pid, 0, 0, f"AssimiladorPython indisponível: {e}")

        return self.assimilador_python.assimilar_python(
            pid=pid,
            nome_funcao=nome_funcao,
            valor_original=valor_original,
            valor_assimilado=valor_assimilado,
        )

    def _executar_vetor_3c_e_3a(
        self,
        pid: int,
        intel: IntelReport,
        nome_funcao: str,
        valor_assimilado: str,
    ) -> ResultadoHotSwap:
        """Combinação 3C (Pattern Scanner AOB) + 3A (Patch Trampoline)."""
        try:
            from Skills.assimilador_nativo import AssimiladorNativo
            from Core.hivemind_resolver import HivemindResolver
        except Exception as e:
            return ResultadoHotSwap(False, pid, 0, 0, f"Componentes 3C/3A indisponíveis: {e}")

        with self._init_skill_lock:
            resolver_3c = self.hivemind_resolver or HivemindResolver()
            if self.assimilador_nativo is None:
                self.assimilador_nativo = AssimiladorNativo(resolver=resolver_3c)
            elif not isinstance(getattr(self.assimilador_nativo, "resolver", None), HivemindResolver):
                # HIVEMIND-HARDENING-CICLO: Garante upgrade do resolver para HivemindResolver no fallback 3A -> 3C
                self.assimilador_nativo.resolver = resolver_3c

        return self.assimilador_nativo.assimilar_nativo(
            pid=pid,
            nome_modulo=intel.nome_processo,
            nome_funcao=nome_funcao,
            string_assimilada=valor_assimilado,
            usar_pid_file=False,
            registrar_cfg=intel.cfg_ativo,
        )

    # HIVEMIND-DSU-ROLLBACK: Orquestração soberana de reversão de hot-swap nativo
    def reverter_missao(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        token_capacidade: Optional[TokenCapacidadeMissao] = None,
        chave_feromonio: Optional[bytes] = None,
    ) -> Any:
        """
        Reverte transacionalmente um hot-swap nativo ativo no PID alvo,
        revalidando TokenCapacidadeMissao (HMAC/TTL/anti-PID-reuse) quando fornecido,
        restaurando os opcodes originais do prólogo e liberando as páginas remotas.
        """
        from Skills.assimilador_nativo import ResultadoDesassimilacao

        if token_capacidade is not None:
            erro_token = self._validar_token_pre_despacho(
                pid=pid,
                token_capacidade=token_capacidade,
                chave_feromonio=chave_feromonio,
                modo_esperado=ModoOperacaoSpore.BLUE_CONTER_REVERTER,
            )
            if erro_token:
                self.telemetria.emitir(NivelTelemetria.ABORT, erro_token, {"pid": pid})
                return ResultadoDesassimilacao(
                    sucesso=False,
                    pid_alvo=pid,
                    nome_funcao=nome_funcao,
                    endereco_funcao=0,
                    bytes_restaurados=0,
                    paginas_liberadas=0,
                    erro=erro_token,
                )

        if self.assimilador_nativo is None or not hasattr(self.assimilador_nativo, "desassimilar_nativo"):
            erro_msg = f"AssimiladorNativo sem suporte ou não inicializado para reverter PID {pid}."
            self.telemetria.emitir(NivelTelemetria.FALHA, erro_msg)
            return ResultadoDesassimilacao(
                sucesso=False,
                pid_alvo=pid,
                nome_funcao=nome_funcao,
                endereco_funcao=0,
                bytes_restaurados=0,
                paginas_liberadas=0,
                erro=erro_msg,
            )

        self.telemetria.emitir(
            NivelTelemetria.EXEC,
            f"Iniciando rollback transacional DSU no PID {pid} (função '{nome_funcao}')",
            {"pid": pid, "funcao": nome_funcao},
        )
        if token_capacidade is not None:
            res = self.assimilador_nativo.desassimilar_nativo(
                pid=pid,
                nome_funcao=nome_funcao,
                creation_time_esperado_100ns=token_capacidade.processo_creation_time_100ns,
            )
        else:
            res = self.assimilador_nativo.desassimilar_nativo(pid=pid, nome_funcao=nome_funcao)
        if res.sucesso:
            self.telemetria.emitir(
                NivelTelemetria.SUCESSO,
                f"Rollback DSU concluído no PID {pid}: {res.bytes_restaurados} bytes restaurados, "
                f"{res.paginas_liberadas} páginas liberadas.",
                {"resultado": res},
            )
        else:
            self.telemetria.emitir(
                NivelTelemetria.FALHA,
                f"Falha no rollback DSU no PID {pid}: {res.erro}",
                {"resultado": res},
            )
        return res

    # HIVEMIND-HOTL-EPIGEN: Processamento determinístico de múltiplos sinais (ABORT, STATUS, OVERRIDE)
    def _processar_sinais_operador(
        self,
        pid: int,
        intel: IntelReport,
        paranoia_atual: float,
        vetores_tentados: List[str],
        fila_vetores: List[VetorPrioritizado],
        timeout_primeiro_ms: int = 5,
    ) -> bool:
        """
        Drena a fila de sinais do operador humano (Human-on-the-Loop).
        Retorna True se o comando ABORT foi recebido, ou False caso contrário.
        """
        sinal = self.telemetria.aguardar_sinal_operador(timeout_ms=timeout_primeiro_ms)
        while sinal is not None:
            cmd = sinal.strip().upper()

            if cmd == "ABORT":
                return True

            if cmd == "STATUS":
                restantes = [v.nome for v in fila_vetores]
                hooks_ativos = [k for k, v in intel.hooks_ntdll.items() if v]
                self.telemetria.emitir(
                    NivelTelemetria.INFO,
                    (
                        f"[STATUS] PID {pid} ({intel.nome_processo}) | "
                        f"Paranoia: {paranoia_atual:.2f} | "
                        f"Tentados: {vetores_tentados} | "
                        f"Restantes: {restantes} | "
                        f"Hooks: {len(hooks_ativos)}"
                    ),
                    {
                        "pid": pid,
                        "nome_processo": intel.nome_processo,
                        "paranoia_atual": paranoia_atual,
                        "vetores_tentados": list(vetores_tentados),
                        "vetores_restantes": restantes,
                        "hooks_ativos": hooks_ativos,
                    },
                )
            elif cmd.startswith("OVERRIDE"):
                partes = cmd.split(None, 1)
                alvo_raw = partes[1].strip() if len(partes) > 1 else ""
                vetor_canonico = self.MAPA_OVERRIDE_VETOR.get(alvo_raw)
                if vetor_canonico:
                    fila_vetores[:] = [
                        v
                        for v in fila_vetores
                        if v.nome not in (vetor_canonico, "REPORTAR_AO_OPERADOR")
                    ]
                    fila_vetores.insert(
                        0,
                        VetorPrioritizado(
                            nome=vetor_canonico,
                            confianca_estimada=1.0,
                            justificativa=f"Override manual soberano do operador ({cmd})",
                            requer_cfg_registro=intel.cfg_ativo,
                            compativel_com_acg=False,
                        ),
                    )
                    self.telemetria.emitir(
                        NivelTelemetria.VETOR,
                        f"[OVERRIDE] Operador forçou priorização imediata do vetor '{vetor_canonico}'.",
                        {"override": vetor_canonico, "comando": cmd},
                    )
                else:
                    self.telemetria.emitir(
                        NivelTelemetria.AVISO,
                        f"[OVERRIDE] Vetor desconhecido ignorado: '{alvo_raw}'.",
                        {"comando": cmd},
                    )

            sinal = self.telemetria.aguardar_sinal_operador(timeout_ms=0)

        return False

    def _gerar_anticorpo(self, vetor: str, intel: IntelReport, erro: str) -> Dict[str, Any]:
        """Estrutura o anticorpo epigenético com base nas mitigações e falhas observadas."""
        proc_sanitizado = intel.nome_processo.replace(".", "_")
        assinatura = f"FALHA_{vetor.upper()}_{proc_sanitizado}"

        # HIVEMIND-HOTL-EPIGEN: Extração de anomalias profundas de 24 bytes (DiagnosticoStub)
        anomalias_stubs: Dict[str, Dict[str, Any]] = {}
        for nome_fn, diag in (getattr(intel, "diagnosticos_stubs", None) or {}).items():
            if getattr(diag, "hook_detectado", False):
                anomalias_stubs[nome_fn] = {
                    "modulo": getattr(diag, "modulo", ""),
                    "ssn": getattr(diag, "ssn", None),
                    "offset_anomalia": getattr(diag, "offset_anomalia", None),
                    "motivo": getattr(diag, "motivo", ""),
                }

        risco = 0.50
        erro_up = erro.upper()
        classe_causa = ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value

        if intel.acg_ativo or "ARBITRARY CODE GUARD" in erro_up or "ACG_ATIVO" in erro_up:
            assinatura += "_HARD_ACG"
            risco = 0.95
            classe_causa = ClassificacaoCausaEpigenetica.HARD_KERNEL_DEFENSE.value
        elif (
            "MODULENOTFOUND" in erro_up
            or "IMPORTERROR" in erro_up
            or "SYNTAXERROR" in erro_up
            or "TIMEOUT" in erro_up
            or "TRANSIENT" in erro_up
            or "INDISPONÍVEL" in erro_up
        ):
            assinatura += "_TRANSIENT_LOCAL"
            risco = 0.30
            classe_causa = ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value
        elif "ACCESS_DENIED" in erro or "código: 5" in erro.lower() or "código win32: 5" in erro.lower():
            assinatura += "_ACCESS_DENIED"
            risco = 0.85
        elif "CFG" in erro_up or intel.cfg_ativo:
            assinatura += "_CFG_RESTRICTION"
            risco = 0.80
        elif "SYMBOLNOTFOUND" in erro_up or "não encontrado" in erro.lower():
            assinatura += "_SYMBOL_ABSENT"
            risco = 0.60
        elif anomalias_stubs or "HOOK" in erro_up:
            assinatura += "_NTDLL_HOOK"
            risco = max(risco, 0.75)

        return {
            "assinatura": assinatura,
            "vetor_falhado": vetor,
            "classe_causa": classe_causa,
            "protecoes_ativas": {
                "cfg": intel.cfg_ativo,
                "acg": intel.acg_ativo,
                "hooks": intel.hooks_ntdll,
                "anomalias_stubs": anomalias_stubs,
            },
            "pid_alvo": intel.pid,
            "processo": intel.nome_processo,
            "erro_tecnico": erro,
            "risco_estimado": risco,
            "timestamp": datetime.now().isoformat(),
        }

    def _atualizar_paranoia(self, paranoia_atual: float, erro: str) -> float:
        """Eleva a paranoia em resposta a eventos hostis durante o ciclo."""
        incremento = 0.10
        if "ACCESS_DENIED" in erro or "privilégio" in erro.lower():
            incremento = 0.20
        elif "HOOK" in erro.upper():
            incremento = 0.15

        nova_paranoia = min(1.0, paranoia_atual + incremento)
        return round(nova_paranoia, 3)
