import ctypes
import sys
from dataclasses import dataclass
from typing import Optional

# Constantes reais do Kernel Windows (winnt.h) para Gerenciamento de Memória Virtual (MMU)
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000

PAGE_READONLY = 0x02       # R-- (Apenas leitura)
PAGE_READWRITE = 0x04      # RW- (Leitura e Escrita; bit NX/DEP ativo -> proibido executar)
PAGE_EXECUTE_READ = 0x20   # R-X (Leitura e Execução; escrita bloqueada -> W^X estrito)


@dataclass
class RelatorioTransacaoDSU:
    """Telemetria real de hardware gerada pelo protocolo de Dynamic Software Updating (DSU)."""
    sucesso: bool
    nome_modulo: str
    endereco_pagina_hex: str
    permissao_mmu: str
    opcodes_hex: str
    retorno_cpu: Optional[int]
    excecao_hardware: Optional[str]
    rollback_acionado: bool


class PaginaMemoriaMMU:
    """
    Representa uma página real de 4096 bytes (4 KB) alocada diretamente no Kernel do SO.
    Impõe a política de hardware W^X (Write XOR Execute).
    """

    TAMANHO_PAGINA = 4096

    def __init__(self) -> None:
        self.endereco: Optional[int] = None
        self._k32 = None
        self.permissao_atual: str = "NAO_ALOCADA"
        self.tamanho_codigo: int = 0
        if sys.platform != "win32":
            raise NotImplementedError("Este driver MMU usa a API nativa Win32 (VirtualAlloc/VirtualProtect).")

        self._k32 = ctypes.windll.kernel32
        self._k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
        self._k32.VirtualAlloc.restype = ctypes.c_void_p

        self._k32.VirtualProtect.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        self._k32.VirtualProtect.restype = ctypes.c_int

        self._k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
        self._k32.VirtualFree.restype = ctypes.c_int

        # Aloca página de 4 KB inicialmente como RW- (escrita liberada, execução bloqueada pelo NX bit)
        self.endereco: Optional[int] = self._k32.VirtualAlloc(
            None, self.TAMANHO_PAGINA, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
        )
        if not self.endereco:
            raise MemoryError("Falha ao alocar página virtual de 4 KB no Kernel.")

        self.permissao_atual: str = "RW- (PAGE_READWRITE)"
        self.tamanho_codigo: int = 0

    def escrever_opcodes(self, machine_code: bytes) -> None:
        """Copia bytes de código de máquina x86_64 para a página virtual."""
        if not self.endereco:
            raise RuntimeError("Página de memória já foi liberada.")
        if len(machine_code) > self.TAMANHO_PAGINA:
            raise ValueError("Payload excede o limite de 4 KB da página da MMU.")

        ctypes.memmove(self.endereco, machine_code, len(machine_code))
        self.tamanho_codigo = len(machine_code)

    def aplicar_wx_execucao(self) -> None:
        """
        Transição W^X na tabela de páginas da MMU:
        Remove o bit de Escrita (W) e ativa o bit de Execução (X) -> PAGE_EXECUTE_READ (R-X).
        """
        if not self.endereco:
            raise RuntimeError("Página de memória já foi liberada.")

        protecao_antiga = ctypes.c_ulong(0)
        ok = self._k32.VirtualProtect(
            ctypes.c_void_p(self.endereco),
            self.TAMANHO_PAGINA,
            PAGE_EXECUTE_READ,
            ctypes.byref(protecao_antiga),
        )
        if not ok:
            raise OSError("Kernel recusou transição VirtualProtect para PAGE_EXECUTE_READ.")
        self.permissao_atual = "R-X (PAGE_EXECUTE_READ)"

    def executar_na_cpu(self) -> int:
        """Aponta o registrador RIP da CPU para o início da página e retorna EAX."""
        if not self.endereco:
            raise RuntimeError("Página de memória inválida.")
        PrototipoFuncaoNativa = ctypes.CFUNCTYPE(ctypes.c_int)
        ponteiro_funcao = PrototipoFuncaoNativa(self.endereco)
        return int(ponteiro_funcao())

    def liberar(self) -> None:
        """Devolve a página de 4 KB ao Kernel do Sistema Operacional."""
        if getattr(self, "endereco", None) and getattr(self, "_k32", None) is not None:
            self._k32.VirtualFree(ctypes.c_void_p(self.endereco), 0, MEM_RELEASE)
            self.endereco = None
            self.permissao_atual = "LIBERADA"

    def __del__(self) -> None:
        self.liberar()


class ControladorHotSwapDSU:
    """
    Motor de Atualização Dinâmica de Software (DSU) Tolerante a Falhas.
    Mantém um ponteiro para a página binária ativa e realiza testes em Shadow Page
    antes de comutar o código em execução, impedindo que falhas SIGSEGV/Access Violation
    derrubem o nó hospedeiro.
    """

    # Catálogo real de opcodes x86_64 (arquitetura Intel/AMD 64-bits):
    # 1. mov eax, 100 (b8 64 00 00 00) ; ret (c3) -> Retorna 100
    OPCODES_NATIVO_V1 = b"\xb8\x64\x00\x00\x00\xc3"

    # 2. mov eax, dword ptr [0x0] (8b 04 25 00 00 00 00) ; ret (c3) -> Desreferencia NULL (0x0), dispara #PF / SIGSEGV real!
    OPCODES_DEFEITUOSO_NULL_DEREF = b"\x8b\x04\x25\x00\x00\x00\x00\xc3"

    # 3. mov eax, 1337 (b8 39 05 00 00) ; add eax, 63 (83 c0 3f) ; ret (c3) -> Retorna 1400 (Lógica da Colônia)
    OPCODES_COLONIA_V2 = b"\xb8\x39\x05\x00\x00\x83\xc0\x3f\xc3"

    def __init__(self) -> None:
        self.pagina_ativa = PaginaMemoriaMMU()
        self.pagina_ativa.escrever_opcodes(self.OPCODES_NATIVO_V1)
        self.pagina_ativa.aplicar_wx_execucao()
        self.versao_ativa: str = "v1_nativo_original"
        self.historico_transacoes: list[RelatorioTransacaoDSU] = []

    def executar_servico_atual(self) -> int:
        """Executa o código de máquina atualmente apontado pelo serviço."""
        return self.pagina_ativa.executar_na_cpu()

    def tentar_hotswap(
        self,
        nome_candidato: str,
        opcodes_x86_64: bytes,
        aplicar_transicao_wx: bool = True,
    ) -> RelatorioTransacaoDSU:
        """
        Aloca uma Shadow Page na RAM, carrega o binário candidato e executa em quarentena.
        Se a MMU disparar Access Violation (falha de página #PF / NX bit / ponteiro nulo),
        captura a exceção de hardware, descarta a Shadow Page e preserva a página ativa intacta!
        """
        shadow_page = PaginaMemoriaMMU()
        endereco_hex = hex(shadow_page.endereco or 0)
        opcodes_hex = opcodes_x86_64.hex(" ")

        try:
            shadow_page.escrever_opcodes(opcodes_x86_64)
            if aplicar_transicao_wx:
                shadow_page.aplicar_wx_execucao()

            # Estágio de Quarentena: a CPU salta para a Shadow Page
            retorno_teste = shadow_page.executar_na_cpu()

            # Passou no teste de hardware! Troca atômica da referência de página ativa
            pagina_antiga = self.pagina_ativa
            self.pagina_ativa = shadow_page
            self.versao_ativa = nome_candidato
            pagina_antiga.liberar()

            relatorio = RelatorioTransacaoDSU(
                sucesso=True,
                nome_modulo=nome_candidato,
                endereco_pagina_hex=endereco_hex,
                permissao_mmu=shadow_page.permissao_atual,
                opcodes_hex=opcodes_hex,
                retorno_cpu=retorno_teste,
                excecao_hardware=None,
                rollback_acionado=False,
            )
            self.historico_transacoes.append(relatorio)
            return relatorio

        except OSError as erro_mmu:
            # A MMU do processador bloqueou a instrução (Access Violation / SIGSEGV equivalente)!
            permissao_no_erro = shadow_page.permissao_atual
            shadow_page.liberar()

            relatorio = RelatorioTransacaoDSU(
                sucesso=False,
                nome_modulo=nome_candidato,
                endereco_pagina_hex=endereco_hex,
                permissao_mmu=permissao_no_erro,
                opcodes_hex=opcodes_hex,
                retorno_cpu=None,
                excecao_hardware=str(erro_mmu),
                rollback_acionado=True,
            )
            self.historico_transacoes.append(relatorio)
            return relatorio

    def encerrar(self) -> None:
        self.pagina_ativa.liberar()

