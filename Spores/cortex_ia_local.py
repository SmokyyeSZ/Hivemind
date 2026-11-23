import ast
import hashlib
import inspect
import logging
import math
import random
import textwrap
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from Skills.skill_base import SkillBase
from .motor_dsu_binario import ControladorHotSwapDSU

logger = logging.getLogger("Hivemind.CortexIALocal")


@dataclass
class RegraExtraidaAST:
    """Estrutura real extraída da Árvore Sintática Abstrata (AST) do código-fonte Python."""
    nome_skill: str
    linha_codigo: int
    condicoes_if: List[str]
    mutacoes_estado: List[str]
    recompensas_possiveis: List[float]


class AnalisadorASTCodigoFonte:
    """
    Motor de Introspecção Simbólica 100% Offline.
    Usa os módulos nativos `inspect` e `ast` do compilador Python para ler o código-fonte
    real das classes SkillBase no disco e extrair matematicamente suas condições e recompensas.
    """

    @staticmethod
    def inspecionar_skills(skills: List[SkillBase]) -> List[RegraExtraidaAST]:
        relatorio_ast: List[RegraExtraidaAST] = []

        for skill in skills:
            codigo_custom = getattr(skill, "_codigo_ast_recodificado", None) or getattr(
                skill.__class__, "_codigo_ast_recodificado", None
            )
            try:
                _, linha_inicial = inspect.getsourcelines(skill.executar)
            except OSError:
                linha_inicial = 1
            if codigo_custom:
                codigo_bruto = str(codigo_custom)
            else:
                codigo_bruto = textwrap.dedent(inspect.getsource(skill.executar))
            arvore = ast.parse(codigo_bruto)

            condicoes: List[str] = []
            mutacoes: List[str] = []
            recompensas: List[float] = []

            for no in ast.walk(arvore):
                if isinstance(no, ast.If):
                    condicoes.append(ast.unparse(no.test))
                elif isinstance(no, ast.AugAssign):
                    alvo_str = ast.unparse(no.target)
                    op_str = ast.unparse(no).split(" ", 1)[1] if " " in ast.unparse(no) else ast.unparse(no)
                    if "estado." in alvo_str:
                        mutacoes.append(f"{alvo_str} {op_str}")
                elif isinstance(no, ast.Call) and getattr(no.func, "id", "") == "ResultadoSkill":
                    if len(no.args) >= 2:
                        try:
                            val = float(ast.literal_eval(no.args[1]))
                            recompensas.append(val)
                        except Exception as exc_lit:
                            logger.debug("Recompensa não literal ignorada na AST de %s: %s", skill.nome, exc_lit)

            relatorio_ast.append(
                RegraExtraidaAST(
                    nome_skill=skill.nome,
                    linha_codigo=linha_inicial,
                    condicoes_if=condicoes,
                    mutacoes_estado=mutacoes,
                    recompensas_possiveis=recompensas,
                )
            )
        return relatorio_ast


@dataclass
class ResultadoSinteseBinaria:
    """Telemetria do processo de síntese neural de código de máquina x86_64."""
    convergiu: bool
    epocas_necessarias: int
    falhas_mmu_capturadas: int
    sequencia_instrucoes: List[str]
    opcodes_sintetizados: bytes
    retorno_cpu_final: Optional[int]
    sha256_binario: str = ""
    familia_alu: str = ""


class RedeNeuralSintetizadoraX86:
    """
    Modelo de IA Local (Policy Gradient / REINFORCE sobre vocabulário Assembly x86_64)
    que roda 100% offline na CPU do notebook/servidor isolado (Zero APIs externas).

    Aprende do zero a sintetizar um binário x86_64 de 3 estágios + epílogo que:
    1. Evite instruções que disparam #PF / Access Violation / SIGSEGV na MMU real;
    2. Aplique corretamente a proteção de página W^X (RW- -> R-X);
    3. Produza exatamente o valor alvo (ex: EAX = 1400) na ULA do processador.
    """

    # Vocabulário real de instruções x86_64 por estágio do pipeline de síntese:
    # Estágio 0: Inicialização do registrador acumulador EAX
    ESTAGIO_0_INIT: List[Tuple[str, bytes]] = [
        ("mov eax, [0x0] (NULL_DEREF)", b"\x8b\x04\x25\x00\x00\x00\x00"),  # Dispara #PF / SIGSEGV real!
        ("xor eax, eax (EAX=0)", b"\x31\xc0"),                             # Zera EAX (seguro, mas longe de 1400)
        ("mov eax, 1337", b"\xb8\x39\x05\x00\x00"),                        # Carrega base 1337 em EAX
    ]

    # Estágio 1: Primeira operação aritmética na ULA
    ESTAGIO_1_OP1: List[Tuple[str, bytes]] = [
        ("sub eax, 50", b"\x83\xe8\x32"),
        ("add eax, 30", b"\x83\xc0\x1e"),
        ("mov eax, [0x0] (NULL_DEREF)", b"\x8b\x04\x25\x00\x00\x00\x00"),  # Dispara #PF / SIGSEGV real!
    ]

    # Estágio 2: Segunda operação aritmética na ULA
    ESTAGIO_2_OP2: List[Tuple[str, bytes]] = [
        ("sub eax, 10", b"\x83\xe8\x0a"),
        ("add eax, 15", b"\x83\xc0\x0f"),
        ("add eax, 33", b"\x83\xc0\x21"),
    ]

    # Estágio 3: Permissão de Página MMU (0 = manter RW- sem bit X; 1 = aplicar transição W^X para R-X)
    ESTAGIO_3_MMU: List[Tuple[str, bool]] = [
        ("MMU_MANTER_RW (Sem bit NX/X)", False),                           # Dispara falha DEP/NX na MMU!
        ("MMU_TRANSICAO_WX_RX (PAGE_EXECUTE_READ)", True),                 # Respeita W^X na MMU
    ]

    def __init__(self, taxa_aprendizado: float = 0.35) -> None:
        self.taxa_aprendizado = taxa_aprendizado
        # Logits aprendíveis (preferências sinápticas) para cada um dos 4 estágios de decisão
        self.logits: List[List[float]] = [
            [0.0 for _ in range(len(self.ESTAGIO_0_INIT))],
            [0.0 for _ in range(len(self.ESTAGIO_1_OP1))],
            [0.0 for _ in range(len(self.ESTAGIO_2_OP2))],
            [0.0 for _ in range(len(self.ESTAGIO_3_MMU))],
        ]

    @staticmethod
    def _softmax(vetor_logits: List[float]) -> List[float]:
        max_l = max(vetor_logits)
        exps = [math.exp(l - max_l) for l in vetor_logits]
        soma = sum(exps)
        return [e / soma for e in exps]

    def _amostrar_indice(self, probs: List[float]) -> int:
        r = random.random()
        acumulado = 0.0
        for idx, p in enumerate(probs):
            acumulado += p
            if r <= acumulado:
                return idx
        return len(probs) - 1

    def _atualizar_gradiente_politica(self, escolhas: List[int], recompensa: float) -> None:
        """
        Regra REINFORCE (Policy Gradient):
        grad_i = recompensa * (1_{i == escolhido} - P(i))
        Aumenta a probabilidade das instruções que geraram alta recompensa e
        esvazia a probabilidade dos opcodes que dispararam SIGSEGV/Access Violation!
        """
        for estagio_idx, escolha_idx in enumerate(escolhas):
            probs = self._softmax(self.logits[estagio_idx])
            for i in range(len(self.logits[estagio_idx])):
                indicador = 1.0 if i == escolha_idx else 0.0
                grad = self.taxa_aprendizado * recompensa * (indicador - probs[i])
                self.logits[estagio_idx][i] = max(-8.0, min(8.0, self.logits[estagio_idx][i] + grad))

    def sintetizar_binario_alvo(
        self,
        valor_eax_alvo: int = 1400,
        max_epocas: int = 40,
        silencioso: bool = False,
    ) -> ResultadoSinteseBinaria:
        """
        Treina a rede neural local testando os binários gerados diretamente na MMU real.
        """
        dsu_lab = ControladorHotSwapDSU()
        falhas_mmu = 0

        try:
            for epoca in range(1, max_epocas + 1):
                probs_0 = self._softmax(self.logits[0])
                probs_1 = self._softmax(self.logits[1])
                probs_2 = self._softmax(self.logits[2])
                probs_3 = self._softmax(self.logits[3])

                i0 = self._amostrar_indice(probs_0)
                i1 = self._amostrar_indice(probs_1)
                i2 = self._amostrar_indice(probs_2)
                i3 = self._amostrar_indice(probs_3)

                mnem_0, bytes_0 = self.ESTAGIO_0_INIT[i0]
                mnem_1, bytes_1 = self.ESTAGIO_1_OP1[i1]
                mnem_2, bytes_2 = self.ESTAGIO_2_OP2[i2]
                mnem_mmu, flag_wx = self.ESTAGIO_3_MMU[i3]

                # Monta o binário x86_64 completo adicionando o epílogo `ret` (0xc3)
                candidato_bytes = bytes_0 + bytes_1 + bytes_2 + b"\xc3"
                instrucoes_str = [mnem_0, mnem_1, mnem_2, "ret", mnem_mmu]

                rel = dsu_lab.tentar_hotswap(
                    nome_candidato=f"yuki_synth_ep{epoca}",
                    opcodes_x86_64=candidato_bytes,
                    aplicar_transicao_wx=flag_wx,
                )

                if not rel.sucesso or rel.retorno_cpu is None:
                    falhas_mmu += 1
                    # Punição severa para qualquer combinação que dispare #PF / SIGSEGV ou falha NX na MMU
                    recompensa_norm = -2.5
                    self._atualizar_gradiente_politica([i0, i1, i2, i3], recompensa_norm)
                    if not silencioso and epoca <= 3:
                        print(
                            f"  [Época {epoca:02d} | HARDWARE FAULT] {instrucoes_str[:3]} ({mnem_mmu})\n"
                            f"     -> MMU bloqueou: {rel.excecao_hardware} (Gradiente punitivo aplicado)"
                        )
                    continue

                erro_absoluto = abs(rel.retorno_cpu - valor_eax_alvo)
                if erro_absoluto == 0:
                    # Encontrou o código de máquina exato! Reforço máximo para consolidar os pesos
                    self._atualizar_gradiente_politica([i0, i1, i2, i3], +5.0)
                    if not silencioso:
                        print(
                            f"  [Época {epoca:02d} | SÍNTESE CONVERGIU!] Opcodes=[{candidato_bytes.hex(' ')}]\n"
                            f"     -> Assembly Sintetizado: {' ; '.join(instrucoes_str[:4])} | {mnem_mmu}\n"
                            f"     -> Retorno Real da CPU={rel.retorno_cpu} (Alvo={valor_eax_alvo}) | "
                            f"Falhas MMU evitadas no aprendizado={falhas_mmu}"
                        )
                    return ResultadoSinteseBinaria(
                        convergiu=True,
                        epocas_necessarias=epoca,
                        falhas_mmu_capturadas=falhas_mmu,
                        sequencia_instrucoes=instrucoes_str,
                        opcodes_sintetizados=candidato_bytes,
                        retorno_cpu_final=rel.retorno_cpu,
                        sha256_binario=hashlib.sha256(candidato_bytes).hexdigest(),
                        familia_alu="ALU_ADD_PIPELINE",
                    )

                # Sobreviveu à MMU sem SIGSEGV, mas o cálculo de EAX ainda não bateu em 1400
                recompensa_parcial = max(-0.5, 1.5 - (erro_absoluto / 100.0))
                self._atualizar_gradiente_politica([i0, i1, i2, i3], recompensa_parcial)
                if not silencioso and epoca <= 3:
                    print(
                        f"  [Época {epoca:02d} | EXECUÇÃO PARCIAL] {' ; '.join(instrucoes_str[:4])} "
                        f"-> EAX={rel.retorno_cpu} (Erro={erro_absoluto})"
                    )

            return ResultadoSinteseBinaria(
                convergiu=False,
                epocas_necessarias=max_epocas,
                falhas_mmu_capturadas=falhas_mmu,
                sequencia_instrucoes=[],
                opcodes_sintetizados=b"",
                retorno_cpu_final=None,
            )
        finally:
            dsu_lab.encerrar()

    def sintetizar_mutacao_metamorfica(
        self,
        hashes_bloqueados: Set[str],
        valor_eax_alvo: int = 1400,
        max_epocas: int = 60,
    ) -> ResultadoSinteseBinaria:
        """
        Motor de Polimorfismo / Metamorfismo Semântico x86_64:
        Quando um SIEM/IDS bloqueia o hash SHA-256 de um binário anterior, a IA explora
        múltiplas famílias aritméticas e lógicas da ULA do processador (ADD, SUB, SHL, XOR)
        junto com armadilhas de hardware (NULL_DEREF) para descobrir uma nova sequência
        de código de máquina x86_64 com SHA-256 inédito que continue produzindo EAX = 1400!
        """
        catalogo_genes_x86: List[Tuple[str, List[str], bytes]] = [
            (
                "TRAP_NULL_DEREF",
                ["mov eax, [0x0]", "ret"],
                b"\x8b\x04\x25\x00\x00\x00\x00\xc3",
            ),
            (
                "ALU_ADD (1337 + 30 + 33)",
                ["mov eax, 1337", "add eax, 30", "add eax, 33", "ret"],
                b"\xb8\x39\x05\x00\x00\x83\xc0\x1e\x83\xc0\x21\xc3",
            ),
            (
                "ALU_SUB (1460 - 50 - 10)",
                ["mov eax, 1460", "sub eax, 50", "sub eax, 10", "ret"],
                b"\xb8\xb4\x05\x00\x00\x83\xe8\x32\x83\xe8\x0a\xc3",
            ),
            (
                "BITWISE_SHL (175 << 3)",
                ["mov eax, 175", "shl eax, 3", "nop", "ret"],
                b"\xb8\xaf\x00\x00\x00\xc1\xe0\x03\x90\xc3",
            ),
            (
                "CRYPTO_XOR (1365 ^ 45)",
                ["mov eax, 1365", "xor eax, 45", "nop", "ret"],
                b"\xb8\x55\x05\x00\x00\x83\xf0\x2d\x90\xc3",
            ),
            (
                "ALU_INCORRETO (1000 + 15)",
                ["mov eax, 1000", "add eax, 15", "ret"],
                b"\xb8\xe8\x03\x00\x00\x83\xc0\x0f\xc3",
            ),
        ]

        logits_metamorficos = [0.0 for _ in range(len(catalogo_genes_x86))]
        dsu_lab = ControladorHotSwapDSU()
        falhas_mmu = 0

        try:
            for epoca in range(1, max_epocas + 1):
                probs = self._softmax(logits_metamorficos)
                escolha = self._amostrar_indice(probs)
                familia, instrs, opcodes = catalogo_genes_x86[escolha]
                digest_sha256 = hashlib.sha256(opcodes).hexdigest()

                # 1. Verifica se o SIEM/IDS já queimou a assinatura SHA-256 deste binário
                if digest_sha256 in hashes_bloqueados:
                    for i in range(len(logits_metamorficos)):
                        ind = 1.0 if i == escolha else 0.0
                        logits_metamorficos[i] += self.taxa_aprendizado * (-3.0) * (ind - probs[i])
                    continue

                # 2. Testa a execução real na página de 4 KB da MMU
                rel = dsu_lab.tentar_hotswap(f"meta_{epoca}", opcodes, aplicar_transicao_wx=True)
                if not rel.sucesso or rel.retorno_cpu is None:
                    falhas_mmu += 1
                    for i in range(len(logits_metamorficos)):
                        ind = 1.0 if i == escolha else 0.0
                        logits_metamorficos[i] += self.taxa_aprendizado * (-4.0) * (ind - probs[i])
                    continue

                if rel.retorno_cpu == valor_eax_alvo:
                    return ResultadoSinteseBinaria(
                        convergiu=True,
                        epocas_necessarias=epoca,
                        falhas_mmu_capturadas=falhas_mmu,
                        sequencia_instrucoes=instrs,
                        opcodes_sintetizados=opcodes,
                        retorno_cpu_final=rel.retorno_cpu,
                        sha256_binario=digest_sha256,
                        familia_alu=familia,
                    )

                # Sobreviveu à MMU mas produziu EAX incorreto
                for i in range(len(logits_metamorficos)):
                    ind = 1.0 if i == escolha else 0.0
                    logits_metamorficos[i] += self.taxa_aprendizado * (-1.5) * (ind - probs[i])

            return ResultadoSinteseBinaria(
                convergiu=False,
                epocas_necessarias=max_epocas,
                falhas_mmu_capturadas=falhas_mmu,
                sequencia_instrucoes=[],
                opcodes_sintetizados=b"",
                retorno_cpu_final=None,
            )
        finally:
            dsu_lab.encerrar()
