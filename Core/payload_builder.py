"""
payload_builder.py — Decodificador de Instruções x86_64 e Construtor de Trampolines.
HIVEMIND — FACOM/UFU.

Componente responsável pelo cálculo de saltos relativos (rel32) e absolutos (14 bytes),
análise de fronteiras de instrução no prólogo da função alvo e geração de trampolines
em estrita conformidade com a ABI Windows x64.
"""

from dataclasses import dataclass
from typing import Optional

# Prólogo típico gerado pelo GCC x64 (MinGW) com -O0 -fno-omit-frame-pointer:
# 55                      push   rbp
# 48 89 E5                mov    rbp, rsp
# 48 8D 05 00 00 00 00    lea    rax, [rip+offset]
# Total: 11 bytes para fronteira segura de instrução
PROLOGO_PADRAO_GCC_X64 = b"\x55\x48\x89\xe5\x48\x8d\x05\x00\x00\x00\x00"


class InstructionLengthDecoder:
    """
    Decodificador de tamanho de instruções x86_64 para prólogos compilados (MSVC / GCC / Clang).
    Previne o corte acidental de instruções no meio ao instalar inline hooks de 5 ou 14 bytes.
    """

    def decodificar_tamanho(self, codigo: bytes, indice: int) -> int:
        """
        Determina o tamanho em bytes da instrução que inicia em 'indice'.
        Caso encontre um padrão não mapeado, retorna 1 byte (fallback conservador).
        Nunca lança exceção nem interrompe a execução.
        """
        if indice >= len(codigo):
            return 0

        byte_op = codigo[indice]

        # 1 Byte: Instruções atômicas de registrador e pilha
        # 0x50 - 0x57: PUSH RAX..RDI (ex: 0x55 = push rbp)
        # 0x58 - 0x5F: POP RAX..RDI  (ex: 0x5D = pop rbp)
        if 0x50 <= byte_op <= 0x5F:
            return 1
        if byte_op in (0x90, 0xC3, 0xCC):  # NOP, RET, INT3
            return 1
        # RET imm16 (0xC2 + 2 bytes)
        if byte_op == 0xC2:
            return 3

        # 2 Bytes: Instruções curtas imediatas, saltos curtos rel8 ou operações reg-reg sem REX
        if byte_op == 0x6A:  # PUSH imm8
            return 2
        if byte_op == 0xEB or (0x70 <= byte_op <= 0x7F):  # JMP rel8 / Jcc rel8
            return 2
        if byte_op in (0x31, 0x33, 0x85, 0x89, 0x8B) and indice + 1 < len(codigo):
            modrm = codigo[indice + 1]
            mod = (modrm >> 6) & 3
            rm = modrm & 7
            if mod == 3:
                return 2
            if mod == 0 and rm == 5:
                return 6  # [RIP+disp32] sem prefixo REX

        # Opcode 0xFF (CALL/JMP indireto RIP-relative ou registrador)
        # HIVEMIND-HARDENING-ISA: Suporte a FF 15 (CALL [RIP+disp32]) e FF 25 (JMP [RIP+disp32])
        if byte_op == 0xFF and indice + 1 < len(codigo):
            modrm = codigo[indice + 1]
            if modrm in (0x15, 0x25):
                return 6
            if (modrm & 0xC0) == 0xC0:
                return 2

        # Opcode 0x0F (Two-byte opcodes: Jcc rel32 0F 80..8F e Multi-byte NOP 0F 1F)
        if byte_op == 0x0F and indice + 1 < len(codigo):
            b1 = codigo[indice + 1]
            if 0x80 <= b1 <= 0x8F:  # Jcc rel32 (6 bytes)
                return 6
            if b1 == 0x1F and indice + 2 < len(codigo):  # NOP multi-byte
                modrm = codigo[indice + 2]
                mod = (modrm >> 6) & 3
                rm = modrm & 7
                if mod == 0:
                    return 4 if rm == 4 else 3
                if mod == 1:
                    return 5 if rm == 4 else 4
                if mod == 2:
                    return 8 if rm == 4 else 7

        # Prefixos REX x86_64 (0x40 a 0x4F)
        if 0x40 <= byte_op <= 0x4F:
            if indice + 1 < len(codigo):
                byte_op2 = codigo[indice + 1]

                # REX + PUSH/POP de registradores estendidos (R8..R15)
                if 0x50 <= byte_op2 <= 0x5F:
                    return 2

                # REX + MOV / LEA
                if byte_op2 in (0x89, 0x8B, 0x8D):
                    if indice + 2 < len(codigo):
                        modrm = codigo[indice + 2]
                        mod = (modrm >> 6) & 3
                        rm = modrm & 7
                        if mod == 3:  # ModR/M direto entre registradores (3 bytes)
                            return 3
                        elif mod == 1:  # ModR/M com displacement de 8 bits
                            return 5 if rm == 4 else 4  # Ajuste para presença de SIB
                        elif mod == 2:
                            return 8 if rm == 4 else 7
                        elif mod == 0:
                            if rm == 5:  # RIP-relative [RIP+disp32]
                                return 7
                            return 4 if rm == 4 else 3

                # REX + ALU com imediato de 8 bits (ex: 48 83 EC 28 -> sub rsp, 0x28)
                if byte_op2 == 0x83:
                    if indice + 2 < len(codigo):
                        modrm = codigo[indice + 2]
                        mod = (modrm >> 6) & 3
                        rm = modrm & 7
                        if mod == 0 and rm == 5:
                            return 8  # CMP/ADD/SUB [RIP+disp32], imm8
                    return 4

                # REX + ALU com imediato de 32 bits (ex: 48 81 EC xx xx xx xx -> sub rsp, imm32)
                if byte_op2 == 0x81 and indice + 2 < len(codigo):
                    modrm = codigo[indice + 2]
                    mod = (modrm >> 6) & 3
                    rm = modrm & 7
                    if mod == 3:
                        return 7
                    return 8 if rm == 4 else 7

                # REX + MOV reg64, imm64 (0xB8..0xBF)
                if 0xB8 <= byte_op2 <= 0xBF:
                    return 10

                # Padrão genérico REX + Opcode + ModR/M
                return 3

        # 5 Bytes: Imediatos de 32 bits e saltos/chamadas relativas
        if 0xB8 <= byte_op <= 0xBF:  # MOV reg32, imm32 (ex: B8 01 00 00 00)
            return 5
        if byte_op in (0xE8, 0xE9):  # CALL rel32 / JMP rel32
            return 5

        # Fallback conservador: avança 1 byte caso o padrão seja desconhecido
        return 1


# HIVEMIND-BUG2-FIX: Coleta mínima baseada no JMP máximo possível
TAMANHO_JMP_REL32 = 5    # E9 + 4 bytes
TAMANHO_JMP_ABS64 = 14   # FF 25 00 00 00 00 + 8 bytes

# HIVEMIND-BUG3-FIX: Padrões de instrução RIP-relative a detectar e relocar
PADROES_RIP_RELATIVE = {
    # (prefixo, opcode, modrm) -> (offset_disp, tamanho_total)
    (0x48, 0x8D, 0x05): (3, 7),  # LEA RAX, [RIP+disp32]
    (0x48, 0x8D, 0x0D): (3, 7),  # LEA RCX, [RIP+disp32]
    (0x48, 0x8D, 0x15): (3, 7),  # LEA RDX, [RIP+disp32]
    (0x48, 0x8D, 0x1D): (3, 7),  # LEA RBX, [RIP+disp32]
    (0x48, 0x8D, 0x35): (3, 7),  # LEA RSI, [RIP+disp32]
    (0x48, 0x8D, 0x3D): (3, 7),  # LEA RDI, [RIP+disp32]
    (0x48, 0x8B, 0x05): (3, 7),  # MOV RAX, [RIP+disp32]
    (0x48, 0x8B, 0x0D): (3, 7),  # MOV RCX, [RIP+disp32]
    (0x48, 0x8B, 0x15): (3, 7),  # MOV RDX, [RIP+disp32]
    (0x48, 0x8B, 0x1D): (3, 7),  # MOV RBX, [RIP+disp32]
    (0x4C, 0x8D, 0x05): (3, 7),  # LEA R8,  [RIP+disp32]
    (0x4C, 0x8D, 0x0D): (3, 7),  # LEA R9,  [RIP+disp32]
    (0x4C, 0x8B, 0x05): (3, 7),  # MOV R8,  [RIP+disp32]
    (0x4C, 0x8B, 0x0D): (3, 7),  # MOV R9,  [RIP+disp32]
}


class RIPRelocationOverflowError(Exception):
    """
    Lançado quando uma instrução RIP-relative não pode ser relocada em 32 bits.
    Solução: alocar shadow page próxima à função alvo usando lpAddress hint
    no VirtualAllocEx.
    """
    pass


class RIPRelativeRelocator:
    """
    Detecta e reloca instruções RIP-relative quando copiadas do prólogo
    original para a shadow page (trampoline).

    Suporta:
    - LEA / MOV reg64, [RIP+disp32] (7 bytes)
    - CALL / JMP QWORD PTR [RIP+disp32] (FF 15 / FF 25, 6 bytes)
    - CALL / JMP rel32 (E8 / E9, 5 bytes)
    - Jcc rel32 (0F 80..0F 8F, 6 bytes)
    - Promoção automática (widening) de saltos curtos (70..7F Jcc rel8 de 2B -> 6B rel32;
      EB JMP rel8 de 2B -> 5B E9 rel32).
    """

    @staticmethod
    def _validar_disp32(
        new_disp: int,
        offset_orig: int,
        old_disp: int,
        endereco_original: int,
        endereco_trampoline: int,
    ) -> None:
        if not (-2147483648 <= new_disp <= 2147483647):
            raise RIPRelocationOverflowError(
                f"RIP-relative overflow em offset {offset_orig}: "
                f"disp original={old_disp}, novo={new_disp}. "
                f"Distância orig→tramp={endereco_trampoline - endereco_original}. "
                f"Instrução não pode ser relocada como rel32. "
                f"Use VirtualAllocEx com hint próximo à função alvo."
            )

    def relocar_prologue(
        self,
        bytes_prologue: bytes,
        endereco_original: int,   # VA onde o prólogo vive no processo alvo
        endereco_trampoline: int, # VA da shadow page (início da Seção B)
    ) -> bytes:
        """
        Percorre os bytes do prólogo instrução por instrução.
        Recalcula deslocamentos considerando a posição real de emissão no buffer de saída
        (suportando expansão de tamanho em promoções rel8 -> rel32).
        """
        saida = bytearray()
        i = 0
        n = len(bytes_prologue)

        while i < n:
            instrucao_len = self._tamanho_instrucao(bytes_prologue, i)
            instrucao_len = max(instrucao_len, 1)
            out_offset = len(saida)

            # 1. Padrão RIP-relative de 3 bytes de prefixo (LEA/MOV reg, [RIP+disp32], 7 bytes)
            if i + 3 <= n:
                chave = (bytes_prologue[i], bytes_prologue[i + 1], bytes_prologue[i + 2])
                if chave in PADROES_RIP_RELATIVE:
                    offset_disp, tamanho_instr = PADROES_RIP_RELATIVE[chave]
                    if i + tamanho_instr <= n:
                        old_disp = int.from_bytes(
                            bytes_prologue[i + offset_disp : i + offset_disp + 4],
                            "little",
                            signed=True,
                        )
                        orig_rip_next = endereco_original + i + tamanho_instr
                        target_abs = orig_rip_next + old_disp
                        tramp_rip_next = endereco_trampoline + out_offset + tamanho_instr
                        new_disp = target_abs - tramp_rip_next
                        self._validar_disp32(new_disp, i, old_disp, endereco_original, endereco_trampoline)

                        inst_mod = bytearray(bytes_prologue[i : i + tamanho_instr])
                        inst_mod[offset_disp : offset_disp + 4] = new_disp.to_bytes(4, "little", signed=True)
                        saida.extend(inst_mod)
                        i += tamanho_instr
                        continue

            # 2. FF 15 / FF 25 (CALL / JMP QWORD PTR [RIP+disp32], 6 bytes) e 0F 80..8F (Jcc rel32, 6 bytes)
            if i + 6 <= n:
                b0, b1 = bytes_prologue[i], bytes_prologue[i + 1]
                if (b0 == 0xFF and b1 in (0x15, 0x25)) or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
                    offset_disp, tamanho_instr = 2, 6
                    old_disp = int.from_bytes(
                        bytes_prologue[i + offset_disp : i + offset_disp + 4],
                        "little",
                        signed=True,
                    )
                    orig_rip_next = endereco_original + i + tamanho_instr
                    target_abs = orig_rip_next + old_disp
                    tramp_rip_next = endereco_trampoline + out_offset + tamanho_instr
                    new_disp = target_abs - tramp_rip_next
                    self._validar_disp32(new_disp, i, old_disp, endereco_original, endereco_trampoline)

                    inst_mod = bytearray(bytes_prologue[i : i + tamanho_instr])
                    inst_mod[offset_disp : offset_disp + 4] = new_disp.to_bytes(4, "little", signed=True)
                    saida.extend(inst_mod)
                    i += tamanho_instr
                    continue

            # 3. E8 / E9 (CALL / JMP rel32, 5 bytes)
            if bytes_prologue[i] in (0xE8, 0xE9) and i + 5 <= n:
                offset_disp, tamanho_instr = 1, 5
                old_disp = int.from_bytes(
                    bytes_prologue[i + offset_disp : i + offset_disp + 4],
                    "little",
                    signed=True,
                )
                orig_rip_next = endereco_original + i + tamanho_instr
                target_abs = orig_rip_next + old_disp
                tramp_rip_next = endereco_trampoline + out_offset + tamanho_instr
                new_disp = target_abs - tramp_rip_next
                self._validar_disp32(new_disp, i, old_disp, endereco_original, endereco_trampoline)

                inst_mod = bytearray(bytes_prologue[i : i + tamanho_instr])
                inst_mod[offset_disp : offset_disp + 4] = new_disp.to_bytes(4, "little", signed=True)
                saida.extend(inst_mod)
                i += tamanho_instr
                continue

            # 4. Promoção de Jcc rel8 (70..7F <disp8>, 2 bytes) -> Jcc rel32 (0F 80..8F <disp32>, 6 bytes)
            if 0x70 <= bytes_prologue[i] <= 0x7F and i + 2 <= n:
                old_disp8 = int.from_bytes(bytes_prologue[i + 1 : i + 2], "little", signed=True)
                orig_rip_next = endereco_original + i + 2
                target_abs = orig_rip_next + old_disp8
                tramp_rip_next = endereco_trampoline + out_offset + 6
                new_disp = target_abs - tramp_rip_next
                self._validar_disp32(new_disp, i, old_disp8, endereco_original, endereco_trampoline)

                jcc_near_opcode = bytes([0x0F, bytes_prologue[i] + 0x10])
                saida.extend(jcc_near_opcode + new_disp.to_bytes(4, "little", signed=True))
                i += 2
                continue

            # 5. Promoção de JMP rel8 (EB <disp8>, 2 bytes) -> JMP rel32 (E9 <disp32>, 5 bytes)
            if bytes_prologue[i] == 0xEB and i + 2 <= n:
                old_disp8 = int.from_bytes(bytes_prologue[i + 1 : i + 2], "little", signed=True)
                orig_rip_next = endereco_original + i + 2
                target_abs = orig_rip_next + old_disp8
                tramp_rip_next = endereco_trampoline + out_offset + 5
                new_disp = target_abs - tramp_rip_next
                self._validar_disp32(new_disp, i, old_disp8, endereco_original, endereco_trampoline)

                saida.extend(b"\xe9" + new_disp.to_bytes(4, "little", signed=True))
                i += 2
                continue

            # Instrução sem dependência de RIP: copia integralmente
            saida.extend(bytes_prologue[i : i + instrucao_len])
            i += instrucao_len

        return bytes(saida)

    def _tamanho_instrucao(self, dados: bytes, offset: int) -> int:
        """Delega ao InstructionLengthDecoder existente."""
        from Core.payload_builder import InstructionLengthDecoder
        return InstructionLengthDecoder().decodificar_tamanho(dados, offset)


@dataclass(frozen=True)
class PayloadTrampoline:
    jmp_patch_bytes: bytes      # 5 bytes (ou 14 bytes) a escrever na função alvo
    shadow_page_code: bytes     # código executável da shadow page (hook + trampoline)
    bytes_prologue_salvos: int  # quantidade exata de bytes preservados do prólogo


class TrampolineBuilder:
    """
    Construtor especializado em inline hooks e trampolins para a arquitetura x86_64.
    """

    # HIVEMIND-BUG2-FIX: Coleta mínima baseada no JMP máximo possível
    TAMANHO_JMP_REL32 = TAMANHO_JMP_REL32
    TAMANHO_JMP_ABS64 = TAMANHO_JMP_ABS64

    def __init__(self, decoder: Optional[InstructionLengthDecoder] = None) -> None:
        self.decoder = decoder or InstructionLengthDecoder()

    def calcular_jmp_rel32(
        self,
        endereco_origem: int,
        endereco_destino: int,
    ) -> bytes:
        """
        Calcula os 5 bytes do JMP rel32: E9 <offset_32_little_endian>.
        Fórmula canônica: offset = destino - (origem + 5)
        Lança ValueError se a distância ultrapassar o limite de endereçamento de ±2 GB.
        """
        tamanho_jmp = 5
        offset = endereco_destino - (endereco_origem + tamanho_jmp)

        limite_min = -2147483648
        limite_max = 2147483647

        if not (limite_min <= offset <= limite_max):
            raise ValueError(
                f"Distância entre origem ({hex(endereco_origem)}) e destino ({hex(endereco_destino)}) "
                f"excede o limite de salto rel32 de ±2 GB (offset: {offset}). "
                f"Necessário utilizar JMP absoluto de 14 bytes."
            )

        return b"\xe9" + offset.to_bytes(4, byteorder="little", signed=True)

    def calcular_jmp_absoluto_14bytes(
        self, endereco_destino: int
    ) -> bytes:
        """
        Gera um JMP absoluto de 14 bytes para x86_64 (sem restrição de distância de ±2 GB):
          FF 25 00 00 00 00   ; JMP QWORD PTR [RIP+0]
          <8 bytes do endereço destino em little-endian>
        """
        prefixo = b"\xff\x25\x00\x00\x00\x00"
        addr_u64 = endereco_destino & 0xFFFFFFFFFFFFFFFF
        addr_bytes = addr_u64.to_bytes(8, byteorder="little", signed=False)
        return prefixo + addr_bytes

    def construir_payload_hook_simples(
        self,
        endereco_retorno_string: int,
    ) -> bytes:
        """
        Gera o código da shadow page para retornar um ponteiro de string na convenção x64:
          48 B8 <8 bytes addr> ; mov rax, endereco_retorno_string
          C3                   ; ret
        Total: 11 bytes.
        """
        prefixo_mov_rax = b"\x48\xb8"
        addr_u64 = endereco_retorno_string & 0xFFFFFFFFFFFFFFFF
        addr_bytes = addr_u64.to_bytes(8, byteorder="little", signed=False)
        ret_opcode = b"\xc3"
        return prefixo_mov_rax + addr_bytes + ret_opcode

    def ler_prologue_seguro(
        self,
        bytes_brutos: bytes,
        minimo: int = 5,
    ) -> bytes:
        """
        Examina o prólogo bruto e coleta bytes suficientes respeitando as fronteiras completas
        de instrução, de modo que o tamanho acumulado seja >= 'minimo' (padrão 5 bytes).

        Se encontrar uma instrução de término de função (RET 0xC3 / 0xC2) antes de atingir
        'minimo', verifica se os bytes subsequentes até 'minimo' são exclusivamente padding
        de alinhamento do compilador (INT3 0xCC ou NOP 0x90). Caso contrário, lança ValueError
        para impedir a corrupção da função adjacente na memória.
        """
        indice = 0
        encontrou_ret = False

        while indice < len(bytes_brutos) and indice < minimo:
            byte_atual = bytes_brutos[indice]
            tamanho_instrucao = self.decoder.decodificar_tamanho(bytes_brutos, indice)
            indice += max(tamanho_instrucao, 1)

            if byte_atual in (0xC3, 0xC2):
                encontrou_ret = True
                break

        if encontrou_ret and indice < minimo:
            restante_necessario = minimo - indice
            if indice + restante_necessario > len(bytes_brutos):
                raise ValueError(
                    f"Função curta demais para inline hook de {minimo} bytes: "
                    f"RET encontrado em offset {indice - 1} e buffer insuficiente após RET."
                )
            bytes_pos_ret = bytes_brutos[indice : indice + restante_necessario]
            if all(b in (0xCC, 0x90) for b in bytes_pos_ret):
                indice += restante_necessario
            else:
                raise ValueError(
                    f"Função curta demais para inline hook de {minimo} bytes: "
                    f"RET encontrado antes de {minimo} bytes (acumulado={indice}) e bytes "
                    f"subsequentes ({bytes_pos_ret.hex()}) não são padding seguro (0xCC/0x90)."
                )

        return bytes_brutos[:indice]

    # HIVEMIND-BUG2-FIX: Coleta mínima baseada no JMP máximo possível
    def ler_prologue_para_patch(
        self,
        bytes_brutos: bytes,
        endereco_funcao: int,
        endereco_shadow_page_estimado: int,
    ) -> bytes:
        """
        Determina o tipo de JMP necessário baseado na distância real entre
        a função alvo e a shadow page, e coleta bytes suficientes para cobri-lo.

        Em produção com ASLR, a distância costuma exceder 2GB, então o padrão
        conservador é sempre coletar 14 bytes (JMP absoluto). Se a distância
        cabe em rel32, coleta 5 bytes.
        """
        distancia = abs(endereco_shadow_page_estimado - endereco_funcao)
        if distancia <= 0x7FFFFFFF - 5:
            minimo = TAMANHO_JMP_REL32
        else:
            minimo = TAMANHO_JMP_ABS64

        return self.ler_prologue_seguro(bytes_brutos, minimo=minimo)

    def construir_trampoline_completo(
        self,
        bytes_prologue: bytes,
        endereco_retorno_original: int,
        shadow_page_base: int,
        endereco_retorno_string: int = 0,
    ) -> PayloadTrampoline:
        """
        Monta o conjunto completo de hot-swap:
        1. Seção A (Hook Code): sobrescreve a decisão retornando o ponteiro de string.
        2. Seção B (Trampoline): bytes salvos do prólogo original (relocados) + JMP de volta.
        3. JMP Patch: bytes a serem gravados na função alvo.
        """
        # Seção A: Hook Code
        secao_hook = self.construir_payload_hook_simples(endereco_retorno_string)

        # Seção B: Trampoline (bytes preservados + retorno ao fluxo original)
        offset_secao_b = len(secao_hook)
        endereco_secao_b = shadow_page_base + offset_secao_b
        endereco_origem_patch = endereco_retorno_original - len(bytes_prologue)

        # HIVEMIND-BUG3-FIX: Reloca instruções RIP-relative antes de gravá-las na Seção B
        bytes_prologue_relocados = RIPRelativeRelocator().relocar_prologue(
            bytes_prologue=bytes_prologue,
            endereco_original=endereco_origem_patch,
            endereco_trampoline=endereco_secao_b,
        )

        # Tenta salto relativo para o retorno da função original; se exceder, usa salto absoluto
        try:
            jmp_retorno_orig = self.calcular_jmp_rel32(
                endereco_origem=endereco_secao_b + len(bytes_prologue_relocados),
                endereco_destino=endereco_retorno_original,
            )
        except ValueError:
            jmp_retorno_orig = self.calcular_jmp_absoluto_14bytes(endereco_retorno_original)

        secao_trampoline = bytes_prologue_relocados + jmp_retorno_orig
        shadow_page_completa = secao_hook + secao_trampoline

        # JMP Patch para a função original (apontando para a Seção A na shadow page)
        try:
            jmp_patch = self.calcular_jmp_rel32(
                endereco_origem=endereco_origem_patch,
                endereco_destino=shadow_page_base,
            )
        except ValueError:
            jmp_patch = self.calcular_jmp_absoluto_14bytes(shadow_page_base)

        return PayloadTrampoline(
            jmp_patch_bytes=jmp_patch,
            shadow_page_code=shadow_page_completa,
            bytes_prologue_salvos=len(bytes_prologue),
        )
