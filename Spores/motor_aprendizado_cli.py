import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .rede_micelial_tcp import ClienteSporeTCP

try:
    from Core.policy_engine import avaliar_politica_fail_closed
    from Core.terminal_harness import TerminalToolHarness
except ImportError:
    from policy_engine import avaliar_politica_fail_closed  # type: ignore
    from terminal_harness import TerminalToolHarness  # type: ignore


@dataclass
class TentativaExecucaoCLI:
    """Registro empírico de uma execução real de subprocesso no terminal do SO."""
    iteracao: int
    comando_executado: List[str]
    returncode: int
    stdout: str
    stderr: str
    diagnostico_yuki: str


@dataclass
class RelatorioImpasseRegra4:
    """
    Registro formal da Regra 4 (Honestidade Epistêmica & Anti-Alucinação):
    Emitido quando a Yuki detecta que uma ferramenta CLI não possui capacidade real
    para cumprir o objetivo ou falha após o limite de tentativas, proibindo a IA
    de forjar/simular um falso sucesso e convocando o operador humano.
    """
    status_epistemico: str
    ferramenta: str
    causa_raiz: str
    evidencia_terminal: str
    tentativas_executadas: int
    acao_humana_requerida: str


@dataclass
class ConhecimentoFerramentaCLI:
    """Memória sintática que a Yuki constrói sozinha lendo stderr e --help."""
    nome_binario: str
    flags_banidas: Set[str] = field(default_factory=set)
    flags_descobertas: List[str] = field(default_factory=list)
    escolhas_por_flag: Dict[str, List[str]] = field(default_factory=dict)
    sintaxe_dominada: Optional[List[str]] = None
    abortado_regra_4: bool = False
    relatorio_regra_4: Optional[RelatorioImpasseRegra4] = None


class OrquestradorAprendizadoCLI:
    """
    Ciclo de Aprendizado Autônomo de Ferramentas CLI (Yuki & Nythral):
    1. Executa ferramenta via `TerminalToolHarness` (`shell=False`) respeitando `PolicyEngine` (sem trava hardcoded).
    2. Se returncode != 0, Yuki lê o `stderr`, identifica qual flag causou o erro e a bane.
    3. Dispara `<ferramenta> --help`, extrai flags reais e conjuntos `{a,b,c}` com anti-injection.
    4. Remonta o comando corrigido e reexecuta aceitando JSON ou saída texto (`exigir_json=False`).
    """

    def __init__(
        self,
        policy_engine: Optional[Any] = None,
        harness: Optional[TerminalToolHarness] = None,
    ) -> None:
        self.base_conhecimento: Dict[str, ConhecimentoFerramentaCLI] = {}
        self.policy_engine = policy_engine
        self.harness = harness or TerminalToolHarness(policy_engine=policy_engine)

    def validar_escopo_seguranca(
        self,
        host_alvo: str,
        ferramenta: str = "*",
        porta: Optional[int] = None,
        consumir_cota: bool = False,
    ) -> None:
        """
        Avalia escopo de forma estritamente fail-closed via `PolicyEngine` (ADR-041).
        """
        if not host_alvo or any(c in str(host_alvo) for c in ("\x00", "\n", "\r")):
            raise ValueError(f"Alvo inválido: {host_alvo!r}")
        permitido, motivo, dec = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=host_alvo,
            ferramenta=ferramenta,
            porta=porta,
            modo="cli",
            consumir_cota=bool(consumir_cota),
            auditar_negacao=True,
            acao_auditoria="APRENDIZADO_CLI_BLOQUEADO",
            origem="OrquestradorAprendizadoCLI.validar_escopo_seguranca",
        )
        if not permitido:
            regra_txt = getattr(dec, "regra_aplicada", None) or "PDP"
            raise PermissionError(
                f"Escopo bloqueado pelo PolicyEngine ({regra_txt}): {motivo}"
            )

    def _executar_subprocesso_real(
        self,
        cmd: List[str],
        timeout: float = 5.0,
        *,
        alvo_recurso: str = "local",
        porta: Optional[int] = None,
        consumir_cota: bool = False,
    ) -> Tuple[int, str, str]:
        raiz_projeto = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        res = self.harness.executar_comando(
            cmd,
            timeout_s=timeout,
            cwd=raiz_projeto,
            alvo_recurso=alvo_recurso,
            porta=porta,
            consumir_cota=bool(consumir_cota),
        )
        if getattr(res, "bloqueado_por_politica", False):
            raise PermissionError(res.stderr or f"Execução vetada pelo PolicyEngine: {res.motivo_politica}")
        rc = res.returncode if res.returncode is not None else -1
        return rc, res.stdout.strip(), res.stderr.strip()

    @staticmethod
    def _extrair_flag_invalida_stderr(stderr_texto: str) -> List[str]:
        """Extrai do stderr quais flags foram rejeitadas pelo parser da ferramenta CLI."""
        banidas: List[str] = []
        # Padrão argparse/getopt: "unrecognized arguments: --flag1 --flag2" ou "unknown option --flag"
        match_unrec = re.search(r"unrecognized arguments:\s*(.+)$", stderr_texto, re.MULTILINE)
        if match_unrec:
            tokens = match_unrec.group(1).strip().split()
            for t in tokens:
                if t.startswith("-"):
                    banidas.append(t)
        return banidas

    @staticmethod
    def _parsear_gramatica_help(stdout_help: str) -> Tuple[List[str], Dict[str, List[str]]]:
        """
        Lê o manual `--help` real da ferramenta no stdout e extrai:
        - Todas as flags longas (`--nome-flag`)
        - Todos os conjuntos de escolhas restritas (`--flag {opcao1,opcao2}`)
        """
        flags_longas: List[str] = []
        escolhas_map: Dict[str, List[str]] = {}

        for m in re.finditer(r"(--[a-zA-Z0-9_-]+)(?:\s+\{([^}]+)\})?", stdout_help):
            flag = m.group(1)
            if flag == "--help":
                continue
            if flag not in flags_longas:
                flags_longas.append(flag)
            if m.group(2):
                opcoes = [op.strip() for op in m.group(2).split(",") if op.strip()]
                escolhas_map[flag] = opcoes

        return flags_longas, escolhas_map

    def aprender_ferramenta_por_tentativa_e_erro(
        self,
        comando_base: List[str],
        host_alvo: str,
        porta_alvo: int,
        chute_inicial_flags: List[str],
        max_tentativas: int = 4,
        contexto_encadeado: Optional[Dict[str, str]] = None,
        exigir_json: bool = False,
    ) -> Tuple[ConhecimentoFerramentaCLI, List[TentativaExecucaoCLI]]:
        """
        Executa o ciclo fechado (Action -> Terminal Output -> Error Parsing -> Help Introspection -> Retry).
        Inclui a Trava Epistêmica da Regra 4 e valida políticas de saída (`exigir_json` opcional).
        """
        ferr_base = os.path.basename(comando_base[0]) if comando_base else "*"
        self.validar_escopo_seguranca(
            host_alvo,
            ferramenta=ferr_base,
            porta=porta_alvo,
            consumir_cota=False,
        )
        chave_ferramenta = " ".join(comando_base)
        memoria = ConhecimentoFerramentaCLI(nome_binario=chave_ferramenta)
        self.base_conhecimento[chave_ferramenta] = memoria
        historico: List[TentativaExecucaoCLI] = []

        argumentos_atuais = list(chute_inicial_flags)

        for tentativa in range(1, max_tentativas + 1):
            cmd_completo = comando_base + argumentos_atuais
            retcode, out, err = self._executar_subprocesso_real(
                cmd_completo,
                alvo_recurso=host_alvo,
                porta=porta_alvo,
                consumir_cota=False,
            )

            if retcode == 0:
                if exigir_json:
                    try:
                        payload_json = json.loads(out)
                        if not isinstance(payload_json, dict) or not payload_json:
                            raise ValueError("JSON vazio ou sem telemetria estruturada.")
                    except Exception as exc_json:
                        memoria.abortado_regra_4 = True
                        memoria.relatorio_regra_4 = RelatorioImpasseRegra4(
                            status_epistemico="ABORTO_REGRA_4_SAIDA_INCONSISTENTE",
                            ferramenta=chave_ferramenta,
                            causa_raiz=f"Processo retornou 0, mas stdout não contém JSON válido: {exc_json}",
                            evidencia_terminal=out[:200],
                            tentativas_executadas=tentativa,
                            acao_humana_requerida="Verificar integridade do binário CLI e formato de saída.",
                        )
                        break

                memoria.sintaxe_dominada = list(argumentos_atuais)
                historico.append(
                    TentativaExecucaoCLI(
                        iteracao=tentativa,
                        comando_executado=cmd_completo,
                        returncode=retcode,
                        stdout=out,
                        stderr=err,
                        diagnostico_yuki="SUCESSO (returncode=0): Sintaxe dominada e saída validada!",
                    )
                )
                break

            # 1. Deu erro no terminal! Yuki analisa o stderr para descobrir o que falhou
            flags_ruins = self._extrair_flag_invalida_stderr(err)
            for f_ruim in flags_ruins:
                memoria.flags_banidas.add(f_ruim)

            # 2. Se a Yuki ainda não conhece a gramática da ferramenta, ela mesma roda `--help`!
            if not memoria.flags_descobertas:
                _, help_out, help_err = self._executar_subprocesso_real(
                    comando_base + ["--help"],
                    alvo_recurso=host_alvo,
                    porta=porta_alvo,
                    consumir_cota=False,
                )
                texto_manual = help_out or help_err
                flags_ok, escolhas_ok = self._parsear_gramatica_help(texto_manual)
                memoria.flags_descobertas = flags_ok
                memoria.escolhas_por_flag = escolhas_ok

            for arg_testado in argumentos_atuais:
                if arg_testado.startswith("-") and arg_testado not in memoria.flags_descobertas:
                    memoria.flags_banidas.add(arg_testado)
                    if arg_testado not in flags_ruins:
                        flags_ruins.append(arg_testado)

            diag = (
                f"ERRO CLI (returncode={retcode}): Banidas={flags_ruins} | "
                f"Extraído do --help: Flags={memoria.flags_descobertas}, Escolhas={memoria.escolhas_por_flag}"
            )
            historico.append(
                TentativaExecucaoCLI(
                    iteracao=tentativa,
                    comando_executado=cmd_completo,
                    returncode=retcode,
                    stdout=out,
                    stderr=err.splitlines()[-1] if err else "",
                    diagnostico_yuki=diag,
                )
            )

            # 3. Yuki sintetiza os novos argumentos com base no que acabou de ler no `--help`
            novos_args: List[str] = []
            impasse_detectado = False
            for flag_valida in memoria.flags_descobertas:
                if flag_valida in memoria.flags_banidas:
                    continue
                if "host" in flag_valida:
                    novos_args.extend([flag_valida, host_alvo])
                elif "porta" in flag_valida or "port" in flag_valida:
                    novos_args.extend([flag_valida, str(porta_alvo)])
                elif flag_valida in memoria.escolhas_por_flag:
                    opcoes = memoria.escolhas_por_flag[flag_valida]
                    if contexto_encadeado and "protocolo" in flag_valida and "protocolo" in contexto_encadeado:
                        proto_alvo = contexto_encadeado["protocolo"]
                        if proto_alvo not in opcoes:
                            # TRAVA DA REGRA 4: Proibido substituir silenciosamente o protocolo exigido
                            # por outro apenas para forçar returncode=0!
                            memoria.abortado_regra_4 = True
                            memoria.relatorio_regra_4 = RelatorioImpasseRegra4(
                                status_epistemico="ABORTO_REGRA_4_IMPASSE_REAL",
                                ferramenta=chave_ferramenta,
                                causa_raiz=(
                                    f"Incompatibilidade real detectada no --help: a flag '{flag_valida}' "
                                    f"suporta apenas {opcoes}, mas o objetivo exige '{proto_alvo}'."
                                ),
                                evidencia_terminal=historico[-1].stderr,
                                tentativas_executadas=tentativa,
                                acao_humana_requerida=(
                                    f"Intervenção solicitada ao operador (Kauan): adicionar suporte ao "
                                    f"protocolo '{proto_alvo}' na ferramenta CLI ou ajustar escopo da missão."
                                ),
                            )
                            impasse_detectado = True
                            break
                        novos_args.extend([flag_valida, proto_alvo])
                    else:
                        escolha_idx = min(len(opcoes) - 1, max(0, tentativa - 2))
                        novos_args.extend([flag_valida, opcoes[escolha_idx]])

            if impasse_detectado:
                break

            argumentos_atuais = novos_args

        if memoria.sintaxe_dominada is None and not memoria.abortado_regra_4:
            memoria.abortado_regra_4 = True
            memoria.relatorio_regra_4 = RelatorioImpasseRegra4(
                status_epistemico="ABORTO_REGRA_4_LIMITE_TENTATIVAS",
                ferramenta=chave_ferramenta,
                causa_raiz=f"A ferramenta não convergiu após {max_tentativas} tentativas reais no terminal.",
                evidencia_terminal=historico[-1].stderr if historico else "Sem stderr",
                tentativas_executadas=len(historico),
                acao_humana_requerida="Revisar binário CLI ou fornecer documentação complementar à Yuki.",
            )

        avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=host_alvo,
            ferramenta=ferr_base,
            porta=porta_alvo,
            modo="cli",
            consumir_cota=True,
            auditar_negacao=False,
            origem="OrquestradorAprendizadoCLI.aprender_ferramenta_por_tentativa_e_erro:cota",
        )
        return memoria, historico

    def executar_pipeline_encadeado_cli(
        self,
        host_alvo: str,
        porta_alvo: int,
        protocolo_override_teste: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Orquestra um Pipeline Multi-Ferramentas real onde o stdout JSON da Ferramenta 1
        (`auditor_sec_ufu`) alimenta dinamicamente os argumentos da Ferramenta 2
        (`verificador_compliance_ufu`), sob supervisão da Trava Anti-Alucinação (Regra 4).
        """
        cmd_scanner = [sys.executable, "-m", "Spores.motor_aprendizado_cli"]
        mem_1, hist_1 = self.aprender_ferramenta_por_tentativa_e_erro(
            comando_base=cmd_scanner,
            host_alvo=host_alvo,
            porta_alvo=porta_alvo,
            chute_inicial_flags=["--alvo-desconhecido", host_alvo],
            exigir_json=True,
        )
        if mem_1.abortado_regra_4 or not hist_1 or hist_1[-1].returncode != 0:
            return {
                "sucesso_pipeline": False,
                "etapa_interrompida": "ETAPA_1_SCANNER",
                "relatorio_regra_4": mem_1.relatorio_regra_4,
                "historico_etapa_1": hist_1,
                "historico_etapa_2": [],
            }

        dados_scanner = json.loads(hist_1[-1].stdout)
        protocolo_descoberto = protocolo_override_teste or str(dados_scanner.get("protocolo_detectado", ""))

        cmd_compliance = [sys.executable, "-m", "Spores.motor_aprendizado_cli", "--ferramenta", "compliance"]
        mem_2, hist_2 = self.aprender_ferramenta_por_tentativa_e_erro(
            comando_base=cmd_compliance,
            host_alvo=host_alvo,
            porta_alvo=porta_alvo,
            chute_inicial_flags=["--checar-tls-invalido", protocolo_descoberto],
            contexto_encadeado={"protocolo": protocolo_descoberto},
            exigir_json=True,
        )
        if mem_2.abortado_regra_4 or not hist_2 or hist_2[-1].returncode != 0:
            return {
                "sucesso_pipeline": False,
                "etapa_interrompida": "ETAPA_2_COMPLIANCE",
                "protocolo_encadeado": protocolo_descoberto,
                "relatorio_regra_4": mem_2.relatorio_regra_4,
                "historico_etapa_1": hist_1,
                "historico_etapa_2": hist_2,
            }

        dados_compliance = json.loads(hist_2[-1].stdout)
        return {
            "sucesso_pipeline": True,
            "protocolo_encadeado": protocolo_descoberto,
            "telemetria_scanner": dados_scanner,
            "auditoria_compliance": dados_compliance,
            "historico_etapa_1": hist_1,
            "historico_etapa_2": hist_2,
            "relatorio_regra_4": None,
        }


def _cli_auditor_interno(argv: Optional[List[str]] = None) -> int:
    """
    Ferramenta CLI 1: Scanner de Auditoria de Segurança Local (executada via subprocesso pelo Nythral).
    Inspeciona um nó ativo (NoServidorTCP) verificando protocolo, página MMU W^X e registrador EAX.
    """
    parser = argparse.ArgumentParser(
        prog="auditor_sec_ufu",
        description="Scanner CLI de Auditoria de Nós e Telemetria MMU do Laboratório Hivemind.",
    )
    parser.add_argument("--host", required=True, help="Endereço local ou pipe do nó alvo")
    parser.add_argument("--porta", type=int, required=True, help="Porta TCP do nó alvo")
    parser.add_argument(
        "--modo",
        choices=["auditoria_completa", "apenas_ping"],
        required=True,
        help="Modo de operação do scanner",
    )
    parser.add_argument(
        "--formato",
        choices=["json", "resumo"],
        default="json",
        help="Formato de saída do relatório",
    )

    args = parser.parse_args(argv)
    resposta, rtt_ms = ClienteSporeTCP.sondar_no_tcp(args.host, args.porta)

    relatorio = {
        "ferramenta": "auditor_sec_ufu",
        "modo": args.modo,
        "rtt_ms": round(rtt_ms, 2),
        "alvo_hostname": resposta.get("hostname"),
        "protocolo_detectado": resposta.get("protocolo"),
        "permissao_mmu": resposta.get("permissao_mmu"),
        "retorno_eax": resposta.get("retorno_cpu"),
    }
    if args.formato == "json":
        print(json.dumps(relatorio, ensure_ascii=False))
    else:
        print(f"[{relatorio['alvo_hostname']}] Proto={relatorio['protocolo_detectado']} RTT={relatorio['rtt_ms']}ms")
    return 0


def _cli_verificador_compliance(argv: Optional[List[str]] = None) -> int:
    """
    Ferramenta CLI 2: Verificador de Conformidade W^X e Protocolo Criptográfico.
    Recebe como entrada os dados descobertos pela Ferramenta 1 e valida a postura defensiva do nó.
    """
    protocolos_suportados = ["HTTPS-TLS1.3", "gRPC-mTLS", "SSH"]
    extras_ast = os.environ.get("HIVEMIND_MOTHER_AST_CHOICES", "")
    if extras_ast:
        for p_extra in extras_ast.split(","):
            if p_extra and p_extra not in protocolos_suportados:
                protocolos_suportados.append(p_extra)

    parser = argparse.ArgumentParser(
        prog="verificador_compliance_ufu",
        description="Verificador CLI de Conformidade W^X MMU e Protocolo do Laboratório Hivemind.",
    )
    parser.add_argument("--host", required=True, help="Endereço local ou pipe do nó alvo")
    parser.add_argument("--porta", type=int, required=True, help="Porta TCP do nó alvo")
    parser.add_argument(
        "--protocolo-esperado",
        choices=protocolos_suportados,
        required=True,
        help="Protocolo esperado na superfície do nó",
    )
    parser.add_argument(
        "--politica-mmu",
        choices=["exigir_wx", "ignorar_wx"],
        required=True,
        help="Política de validação da página de memória executável",
    )

    args = parser.parse_args(argv)
    resposta, rtt_ms = ClienteSporeTCP.sondar_no_tcp(args.host, args.porta)
    proto_real = resposta.get("protocolo")
    perm_mmu = resposta.get("permissao_mmu")

    wx_integro = str(perm_mmu).startswith("R-X") if args.politica_mmu == "exigir_wx" else True
    proto_integro = proto_real == args.protocolo_esperado

    relatorio = {
        "ferramenta": "verificador_compliance_ufu",
        "alvo_hostname": resposta.get("hostname"),
        "rtt_ms": round(rtt_ms, 2),
        "protocolo_validado": proto_real,
        "permissao_mmu": perm_mmu,
        "wx_em_conformidade": wx_integro,
        "status_compliance": "APROVADO" if (wx_integro and proto_integro) else "REPROVADO",
    }
    print(json.dumps(relatorio, ensure_ascii=False))
    return 0


def _main_cli() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--ferramenta" and sys.argv[2] == "compliance":
        return _cli_verificador_compliance(sys.argv[3:])
    return _cli_auditor_interno(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(_main_cli())
