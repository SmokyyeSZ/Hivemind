"""
python_shellcode_builder.py — Gerador de Bytecode x86_64 para Injeção na Python C API.
HIVEMIND — FACOM/UFU.

Constrói:
1. O payload executável canônico de 81 bytes (PyGILState_Ensure + PyRun_SimpleString + PyGILState_Release).
2. O payload PEP 788 para CPython 3.15+ (PyInterpreterView_FromMain + PyThreadState_EnsureFromView +
   PyRun_SimpleString + PyThreadState_Release + PyInterpreterView_Close), com verificação de
   ponteiros nulos em finalização (retornando código de saída != 0 sem invocar Py_FatalError).

Respeita estritamente a convenção de chamada Microsoft x64 (shadow space de 32 bytes,
alinhamento de RSP em múltiplo de 16 antes de chamadas CALL, 1º argumento em RCX e retorno em RAX).
"""

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class PythonInjectionPayload:
    shadow_page_bytes: bytes    # Conteúdo completo da shadow page (4096 bytes)
    shellcode_size: int         # Tamanho do shellcode em bytes (81 bytes ou PEP 788 <= 256 bytes)
    code_string_offset: int     # Offset do código Python na shadow page (0x100)
    gstate_offset: int          # Offset do gstate_storage na shadow page (0x900)


class PythonShellcodeBuilder:
    """
    Construtor de shellcode x86_64 e empacotador de shadow page para injeção CPython.
    """

    def construir_movabs_rax(self, addr: int) -> bytes:
        """
        Gera instrução 'movabs rax, imm64'.
        Opcode: 48 B8 seguido de 8 bytes little-endian.
        Total: 10 bytes.
        """
        return b"\x48\xb8" + (addr & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")

    def construir_movabs_rcx(self, addr: int) -> bytes:
        """
        Gera instrução 'movabs rcx, imm64'.
        Opcode: 48 B9 seguido de 8 bytes little-endian.
        Total: 10 bytes.
        """
        return b"\x48\xb9" + (addr & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")

    def construir_shellcode(
        self,
        addr_gilstate_ensure: int,
        addr_pyrun_simplestring: int,
        addr_gilstate_release: int,
        addr_code_string: int,
        addr_gstate: int,
    ) -> bytes:
        """
        Gera o shellcode completo em bytes (exatos 81 bytes) para a ABI Microsoft x64.
        """
        partes = [
            # 1. sub rsp, 40 (4 bytes: 32 bytes shadow space + 8 bytes de alinhamento para pilha de 16 bytes na chamada)
            b"\x48\x83\xec\x28",
            # 2. movabs rax, <addr_gilstate_ensure> (10 bytes)
            self.construir_movabs_rax(addr_gilstate_ensure),
            # 3. call rax (2 bytes: invoca PyGILState_Ensure; EAX recebe o enum/int do gstate)
            b"\xff\xd0",
            # 4. movabs rcx, <addr_gstate> (10 bytes: armazena endereço de destino do gstate)
            self.construir_movabs_rcx(addr_gstate),
            # 5. mov [rcx], eax (2 bytes: grava gstate no buffer reservado de 4 bytes)
            b"\x89\x01",
            # 6. movabs rcx, <addr_code_string> (10 bytes: primeiro argumento RCX = string de código Python)
            self.construir_movabs_rcx(addr_code_string),
            # 7. movabs rax, <addr_pyrun_simplestring> (10 bytes)
            self.construir_movabs_rax(addr_pyrun_simplestring),
            # 8. call rax (2 bytes: invoca PyRun_SimpleString(rcx))
            b"\xff\xd0",
            # 9. movabs rax, <addr_gstate> (10 bytes: endereço do gstate salvo)
            self.construir_movabs_rax(addr_gstate),
            # 10. mov ecx, [rax] (2 bytes: primeiro argumento RCX/ECX = gstate para liberar)
            b"\x8b\x08",
            # 11. movabs rax, <addr_gilstate_release> (10 bytes)
            self.construir_movabs_rax(addr_gilstate_release),
            # 12. call rax (2 bytes: invoca PyGILState_Release(ecx))
            b"\xff\xd0",
            # 13. add rsp, 40 (4 bytes: restaura alinhamento de RSP)
            b"\x48\x83\xc4\x28",
            # 14. xor eax, eax (2 bytes: código de saída 0)
            b"\x31\xc0",
            # 15. ret (1 byte: encerra execução da thread)
            b"\xc3",
        ]
        sc = b"".join(partes)
        if len(sc) != 81:
            raise ValueError(f"Tamanho do shellcode x86_64 inconsistente: {len(sc)} bytes (esperado exatamente 81).")
        return sc

    def construir_shellcode_pep788(
        self,
        addr_view_from_main: int,
        addr_tstate_ensure_from_view: int,
        addr_pyrun_simplestring: int,
        addr_tstate_release: int,
        addr_view_close: int,
        addr_code_string: int,
    ) -> bytes:
        """
        Gera shellcode x86_64 PEP 788 (CPython 3.15+) seguro contra finalização do interpretador.
        ABI Microsoft x64:
          Na entrada da thread: RSP % 16 == 8.
          push rbx; push rsi; push rdi (24 bytes) -> RSP % 16 == 0.
          sub rsp, 0x20 (32 bytes shadow space) -> RSP % 16 == 0 antes de qualquer CALL.
        Retorno EAX:
          0 -> sucesso completo
          1 -> PyInterpreterView_FromMain() retornou NULL (interpretador ausente/finalizando)
          2 -> PyThreadState_EnsureFromView(view) retornou NULL (finalização em curso)
          3 -> PyRun_SimpleString() retornou erro (!= 0)
        """
        codigo = bytearray()
        # Prólogo: push rbx; push rsi; push rdi; sub rsp, 0x20
        codigo += b"\x53\x56\x57\x48\x83\xec\x20"

        # 1. PyInterpreterView_FromMain() -> RAX = view
        codigo += self.construir_movabs_rax(addr_view_from_main)
        codigo += b"\xff\xd0"          # call rax
        codigo += b"\x48\x85\xc0"      # test rax, rax
        jcc_view_null_pos = len(codigo)
        codigo += b"\x0f\x84\x00\x00\x00\x00"  # jz fail_view_null
        codigo += b"\x48\x89\xc3"      # mov rbx, rax

        # 2. PyThreadState_EnsureFromView(view) -> RAX = token
        codigo += b"\x48\x89\xd9"      # mov rcx, rbx
        codigo += self.construir_movabs_rax(addr_tstate_ensure_from_view)
        codigo += b"\xff\xd0"          # call rax
        codigo += b"\x48\x85\xc0"      # test rax, rax
        jcc_tstate_null_pos = len(codigo)
        codigo += b"\x0f\x84\x00\x00\x00\x00"  # jz fail_tstate_null
        codigo += b"\x48\x89\xc6"      # mov rsi, rax

        # 3. PyRun_SimpleString(code_string) -> EAX (0 sucesso, -1 erro)
        codigo += self.construir_movabs_rcx(addr_code_string)
        codigo += self.construir_movabs_rax(addr_pyrun_simplestring)
        codigo += b"\xff\xd0"          # call rax
        codigo += b"\x31\xff"          # xor edi, edi
        codigo += b"\x85\xc0"          # test eax, eax
        codigo += b"\x74\x05"          # jz +5
        codigo += b"\xbf\x03\x00\x00\x00"  # mov edi, 3

        # 4. PyThreadState_Release(token)
        codigo += b"\x48\x89\xf1"      # mov rcx, rsi
        codigo += self.construir_movabs_rax(addr_tstate_release)
        codigo += b"\xff\xd0"          # call rax

        # 5. PyInterpreterView_Close(view)
        codigo += b"\x48\x89\xd9"      # mov rcx, rbx
        codigo += self.construir_movabs_rax(addr_view_close)
        codigo += b"\xff\xd0"          # call rax

        codigo += b"\x89\xf8"          # mov eax, edi
        jmp_epilogue_ok_pos = len(codigo)
        codigo += b"\xe9\x00\x00\x00\x00"

        # fail_tstate_null: fecha view antes de retornar código 2
        fail_tstate_null_off = len(codigo)
        codigo += b"\x48\x89\xd9"      # mov rcx, rbx
        codigo += self.construir_movabs_rax(addr_view_close)
        codigo += b"\xff\xd0"          # call rax
        codigo += b"\xb8\x02\x00\x00\x00"  # mov eax, 2
        jmp_epilogue_tstate_pos = len(codigo)
        codigo += b"\xe9\x00\x00\x00\x00"

        # fail_view_null: retorna código 1
        fail_view_null_off = len(codigo)
        codigo += b"\xb8\x01\x00\x00\x00"  # mov eax, 1

        # Epílogo: add rsp, 0x20; pop rdi; pop rsi; pop rbx; ret
        epilogue_off = len(codigo)
        codigo += b"\x48\x83\xc4\x20\x5f\x5e\x5b\xc3"

        def _patch_rel32(pos_instr: int, instr_len: int, target_off: int) -> None:
            rel = target_off - (pos_instr + instr_len)
            codigo[pos_instr + instr_len - 4 : pos_instr + instr_len] = rel.to_bytes(
                4, "little", signed=True
            )

        _patch_rel32(jcc_view_null_pos, 6, fail_view_null_off)
        _patch_rel32(jcc_tstate_null_pos, 6, fail_tstate_null_off)
        _patch_rel32(jmp_epilogue_ok_pos, 5, epilogue_off)
        _patch_rel32(jmp_epilogue_tstate_pos, 5, epilogue_off)

        sc = bytes(codigo)
        if len(sc) > 256:
            raise ValueError(f"Shellcode PEP 788 excede 256 bytes ({len(sc)}B), colide com offset 0x100.")
        return sc

    def montar_shadow_page(
        self,
        shellcode: bytes,
        codigo_python: str,
        shadow_page_base: int,
        addr_gilstate_ensure: int,
        addr_pyrun_simplestring: int,
        addr_gilstate_release: int,
        data_page_base: Optional[int] = None,
        addr_view_from_main: int = 0,
        addr_tstate_ensure_from_view: int = 0,
        addr_tstate_release: int = 0,
        addr_view_close: int = 0,
        usar_pep788: bool = False,
    ) -> PythonInjectionPayload:
        """
        Monta a Shadow Page de 4096 bytes:
        - [0x000]: Shellcode x86_64 com endereços absolutos embutidos (81B legado ou <=256B PEP 788).
        - [0x100]: Código Python null-terminated codificado em UTF-8.
        - [0x900]: Buffer gstate_storage de 4 bytes (zerado).
        """
        ref_data_base = data_page_base if data_page_base is not None else shadow_page_base
        addr_code_string = ref_data_base + 0x100
        addr_gstate = ref_data_base + 0x900

        if (
            usar_pep788
            and addr_view_from_main > 0
            and addr_tstate_ensure_from_view > 0
            and addr_tstate_release > 0
            and addr_view_close > 0
        ):
            sc = self.construir_shellcode_pep788(
                addr_view_from_main=addr_view_from_main,
                addr_tstate_ensure_from_view=addr_tstate_ensure_from_view,
                addr_pyrun_simplestring=addr_pyrun_simplestring,
                addr_tstate_release=addr_tstate_release,
                addr_view_close=addr_view_close,
                addr_code_string=addr_code_string,
            )
        else:
            sc = self.construir_shellcode(
                addr_gilstate_ensure=addr_gilstate_ensure,
                addr_pyrun_simplestring=addr_pyrun_simplestring,
                addr_gilstate_release=addr_gilstate_release,
                addr_code_string=addr_code_string,
                addr_gstate=addr_gstate,
            )

        page_buffer = bytearray(4096)
        page_buffer[0 : len(sc)] = sc

        code_bytes = codigo_python.encode("utf-8") + b"\x00"
        if len(code_bytes) > (0x900 - 0x100):
            raise ValueError(
                f"Código Python excede o espaço reservado na shadow page: {len(code_bytes)} bytes "
                f"(máximo permitido: {0x900 - 0x100} bytes)."
            )

        page_buffer[0x100 : 0x100 + len(code_bytes)] = code_bytes

        return PythonInjectionPayload(
            shadow_page_bytes=bytes(page_buffer),
            shellcode_size=len(sc),
            code_string_offset=0x100,
            gstate_offset=0x900,
        )
