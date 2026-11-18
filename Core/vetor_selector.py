"""
vetor_selector.py — Seleção Bayesiana de Vetores de Assimilação.
HIVEMIND — FACOM/UFU.

Raciocínio probabilístico sobre qual vetor de assimilação (3A, 3B, 3C) acionar,
ponderando o relatório de reconhecimento (IntelReport) e o histórico de
anticorpos epigenéticos salvos no SQLite.
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
from typing import Any, Dict, List, Optional

try:
    from Core.epigenetica_updater import anticorpo_casa_alvo
    from Core.intelligence_gatherer import IntelReport
except ImportError:
    from epigenetica_updater import anticorpo_casa_alvo
    from intelligence_gatherer import IntelReport

logger = logging.getLogger("Hivemind.VetorSelector")


@dataclass(frozen=True)
class VetorPrioritizado:
    """Especificação e ranqueamento de um vetor operacional candidato."""
    nome: str                    # '3A_nativo' | '3B_python' | '3C_aob' | 'REPORTAR_AO_OPERADOR'
    confianca_estimada: float    # P(sucesso|vetor, intel)
    justificativa: str
    requer_cfg_registro: bool
    compativel_com_acg: bool


class VetorSelector:
    """
    Raciocina sobre o IntelReport e o histórico epigenético para selecionar
    a lista ordenada de vetores a tentar com fallback gracioso.
    """

    def selecionar_vetores(
        self,
        intel: IntelReport,
        historico_epigenetico: Optional[List[Dict[str, Any]]] = None,
        llm_adapter: Optional[Any] = None,
        consultar_llm: bool = True,
    ) -> List[VetorPrioritizado]:
        """
        Retorna vetores ordenados por confiança estimada decrescente.
        Aplica regras determinísticas de eliminação seguidas de penalidades bayesianas.
        """
        historico = historico_epigenetico or []
        candidatos: List[VetorPrioritizado] = []

        # =====================================================================
        # 1. GERAÇÃO DE CANDIDATOS POR TIPO DE PROCESSO E POLÍTICAS DE MEMÓRIA
        # =====================================================================

        # Se ACG (Arbitrary Code Guard) estiver ativo, 3A e 3B falham por design
        # (ambos exigem transição de página para PAGE_EXECUTE_READ)
        if intel.acg_ativo:
            logger.warning(
                "[VETOR] ACG ativo no PID %d (%s). Vetores 3A e 3B eliminados por design.",
                intel.pid, intel.nome_processo
            )
            # ACG bloqueia criação de novo código executável.
            # O sistema deve reportar a impossibilidade de injeção direta de memória.
            return [
                VetorPrioritizado(
                    nome="REPORTAR_AO_OPERADOR",
                    confianca_estimada=0.0,
                    justificativa=(
                        f"Processo '{intel.nome_processo}' (PID {intel.pid}) possui Arbitrary Code Guard (ACG) "
                        "ativo. Bloqueia criação de páginas executáveis (PAGE_EXECUTE_READ). "
                        "Vetores 3A e 3B incompatíveis. Intervenção ou vetor alternativo externo necessário."
                    ),
                    requer_cfg_registro=False,
                    compativel_com_acg=True,
                )
            ]

        # Processo Python
        if intel.tipo_processo == "python":
            # 3B é o vetor nativo especializado para runtimes CPython
            conf_3b = 0.90
            if intel.cfg_ativo:
                # Python C API opera dentro do interpretador já inicializado
                conf_3b = 0.85
            candidatos.append(
                VetorPrioritizado(
                    nome="3B_python",
                    confianca_estimada=conf_3b,
                    justificativa=(
                        f"Runtime CPython detectado ({intel.versao_python or 'desconhecida'}). "
                        "Vetor 3B (PyGILState_Ensure + code.replace) é o mecanismo canônico de alta fidelidade."
                    ),
                    requer_cfg_registro=False,
                    compativel_com_acg=False,
                )
            )

            # 3A e 3C podem ser considerados como fallback secundário
            if intel.tem_exports or intel.tem_pid_file:
                candidatos.append(
                    VetorPrioritizado(
                        nome="3A_nativo",
                        confianca_estimada=0.40,
                        justificativa="Fallback secundário: hook inline na DLL do processo Python.",
                        requer_cfg_registro=intel.cfg_ativo,
                        compativel_com_acg=False,
                    )
                )

        # Processo Nativo (C/C++, Go, etc.)
        elif intel.tipo_processo in ("nativo", "go", "desconhecido"):
            if intel.tem_exports or intel.tem_pid_file:
                conf_3a = 0.85
                if intel.cfg_ativo:
                    conf_3a -= 0.15  # Requer registro de alvo válido no bitmap CFG
                candidatos.append(
                    VetorPrioritizado(
                        nome="3A_nativo",
                        confianca_estimada=max(0.1, round(conf_3a, 2)),
                        justificativa=(
                            f"Processo nativo com símbolos/exports detectados. "
                            f"{'CFG ativo requer SetProcessValidCallTargets.' if intel.cfg_ativo else 'CFG inativo.'}"
                        ),
                        requer_cfg_registro=intel.cfg_ativo,
                        compativel_com_acg=False,
                    )
                )

            # Vetor 3C (Pattern Scan AOB) para descoberta de funções sem export
            conf_3c = 0.75 if not (intel.tem_exports or intel.tem_pid_file) else 0.50
            if intel.cfg_ativo:
                conf_3c -= 0.15
            candidatos.append(
                VetorPrioritizado(
                    nome="3C_aob",
                    confianca_estimada=max(0.1, round(conf_3c, 2)),
                    justificativa="Descoberta heurística de assinatura de prólogo via PatternScanner AOB.",
                    requer_cfg_registro=intel.cfg_ativo,
                    compativel_com_acg=False,
                )
            )

        # Penalidades por hooks em ntdll
        hooks_criticos = sum(1 for h, v in intel.hooks_ntdll.items() if v)
        if hooks_criticos > 0:
            candidatos_penalizados = []
            for v in candidatos:
                nova_conf = max(0.05, round(v.confianca_estimada - (hooks_criticos * 0.10), 2))
                candidatos_penalizados.append(
                    VetorPrioritizado(
                        nome=v.nome,
                        confianca_estimada=nova_conf,
                        justificativa=f"{v.justificativa} [Aviso: {hooks_criticos} hooks em stubs ntdll]",
                        requer_cfg_registro=v.requer_cfg_registro,
                        compativel_com_acg=v.compativel_com_acg,
                    )
                )
            candidatos = candidatos_penalizados

        # =====================================================================
        # 2. APLICAÇÃO DE ANTICORPOS EPIGENÉTICOS (APRENDIZADO HISTÓRICO)
        # =====================================================================
        candidatos = self._aplicar_anticorpos(candidatos, historico, intel)

        # =====================================================================
        # 3. CONSULTA AO META-CÓRTEX LLM (OPCIONAL / ISOLADA DO PLANO RÁPIDO)
        # =====================================================================
        if consultar_llm and llm_adapter is not None:
            candidatos = self._consultar_mothermind_llm(intel, candidatos, llm_adapter)

        # Ordena decrescente por confiança
        candidatos.sort(key=lambda x: x.confianca_estimada, reverse=True)

        if not candidatos:
            return [
                VetorPrioritizado(
                    nome="REPORTAR_AO_OPERADOR",
                    confianca_estimada=0.0,
                    justificativa=(
                        f"Nenhum vetor viável para o alvo '{intel.nome_processo}' (PID {intel.pid}). "
                        "Todos os candidatos foram eliminados por defesas ou anticorpos."
                    ),
                    requer_cfg_registro=False,
                    compativel_com_acg=True,
                )
            ]

        return candidatos

    def _aplicar_anticorpos(
        self,
        vetores: List[VetorPrioritizado],
        historico: List[Dict[str, Any]],
        intel: IntelReport,
    ) -> List[VetorPrioritizado]:
        """
        Para cada anticorpo no histórico que corresponda ao processo ou vetor,
        reduz a confiança em 0.20 por ocorrência. Risco > 0.90 elimina o vetor.
        """
        if not historico:
            return vetores

        filtrados: List[VetorPrioritizado] = []
        for v in vetores:
            conf = v.confianca_estimada
            eliminado = False

            for anti in historico:
                assinatura = str(anti.get("padrao_assinatura", anti.get("assinatura", "")))
                risco = float(anti.get("risco_aprendido", anti.get("risco", 0.0)))
                vetor_anti = str(anti.get("vetor_falhado", ""))
                eh_estrutural = bool(anti.get("eh_estrutural", 0))
                classe_causa = str(anti.get("classe_causa", "AMBIENT_HOSTILE"))

                if classe_causa == "TRANSIENT_LOCAL" and not eh_estrutural and risco < 0.70:
                    continue

                ass_low = assinatura.lower()
                # Verifica se o anticorpo se aplica a este vetor (case-insensitive) e processo/PID exatos
                if v.nome.lower() in ass_low or v.nome == vetor_anti:
                    if anticorpo_casa_alvo(anti, intel.nome_processo, intel.pid):
                        if eh_estrutural or risco >= 0.90:
                            eliminado = True
                            logger.info(
                                "[EPIGENETICA] Vetor %s eliminado por anticorpo crítico (risco=%.2f, estrutural=%s): %s",
                                v.nome, risco, eh_estrutural, assinatura
                            )
                            break
                        elif risco >= 0.50:
                            conf = max(0.0, round(conf - 0.20, 2))

            if not eliminado:
                filtrados.append(
                    VetorPrioritizado(
                        nome=v.nome,
                        confianca_estimada=conf,
                        justificativa=v.justificativa,
                        requer_cfg_registro=v.requer_cfg_registro,
                        compativel_com_acg=v.compativel_com_acg,
                    )
                )

        return filtrados

    def _consultar_mothermind_llm(
        self,
        intel: IntelReport,
        vetores_candidatos: List[VetorPrioritizado],
        llm_adapter: Any,
    ) -> List[VetorPrioritizado]:
        """
        Submete o relatório operacional e opções de vetor ao Meta-Córtex.
        Em caso de erro ou timeout, mantém a ordem determinística (fallback seguro).
        """
        try:
            if not hasattr(llm_adapter, "sintetizar_estrategia"):
                return vetores_candidatos

            contexto = {
                "tarefa": "selecao_vetor_assimilacao",
                "pid": intel.pid,
                "processo": intel.nome_processo,
                "tipo": intel.tipo_processo,
                "cfg": intel.cfg_ativo,
                "acg": intel.acg_ativo,
                "hooks": intel.hooks_ntdll,
                "candidatos": [v.nome for v in vetores_candidatos],
            }

            resp = llm_adapter.sintetizar_estrategia(contexto, timeout_segundos=2.0)
            if resp and not getattr(resp, "erro_ou_fallback", True):
                acoes = getattr(resp, "acoes_recomendadas", [])
                # Reordena candidatos conforme recomendação do LLM se houver menção explícita
                candidatos_reordenados = []
                for acao in acoes:
                    for v in vetores_candidatos:
                        if v.nome in acao and v not in candidatos_reordenados:
                            candidatos_reordenados.append(v)
                for v in vetores_candidatos:
                    if v not in candidatos_reordenados:
                        candidatos_reordenados.append(v)
                return candidatos_reordenados
        except Exception as e:
            logger.debug("Fallback determinístico na consulta LLM: %s", e)

        return vetores_candidatos
