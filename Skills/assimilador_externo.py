"""
assimilador_externo.py — Sonda BIST (Built-In Self-Test) de Canal MMU Degrau 1 (`ret 1`).
HIVEMIND — FACOM/UFU.

========================================================================================
RECLASSIFICAÇÃO FORMAL — SONDA BIST DEGRAU 1 VS. MOTOR DSU COMPLETO (ATUALIZAÇÃO ACM v1.1):
Este módulo implementa exclusivamente a **Sonda BIST (Built-In Self-Test) de Canal MMU
Degrau 1 (`mov eax, 1; ret` = 6 bytes)** para diagnóstico de conectividade `DriverMMU` /
W^X / ACG / CFG em processos alvo externos. Não realiza inline hooking nem DSU reversível
de prólogos completos, papel que pertence a `Skills/assimilador_nativo.py`.

Fluxo diagnóstico do Canal MMU sob BIST Degrau 1:
1. Resolver PID alvo via `DriverMMUWin32.localizar_pid_por_nome` (Toolhelp32 `PROCESSENTRY32W`).
2. Inspecionar mitigações Win32 (`IntelligenceGatherer`): bloqueio fail-closed sob `ACG=1` e
   registro automático no bitmap CFG (`SetProcessValidCallTargets`) quando `CFG=1`.
3. Obter handle (`OpenProcess`), alocar Shadow Page `PAGE_READWRITE`, gravar bytecode,
   transicionar W^X estrito para `PAGE_EXECUTE_READ`, executar via `CreateRemoteThread`,
   aguardar conclusão e liberar página/handles deterministicamente via `try/finally`.
========================================================================================
"""

import ctypes
import logging
import os
import sys
from ctypes import wintypes
from typing import Optional

try:
    from Core.driver_mmu_base import DriverMMUBase, ResultadoHotSwap
except ImportError:
    from driver_mmu_base import DriverMMUBase, ResultadoHotSwap

try:
    from Core.intelligence_gatherer import IntelligenceGatherer
except ImportError:
    from intelligence_gatherer import IntelligenceGatherer

try:
    from Skills.driver_mmu_win32 import DriverMMUWin32
except ImportError:
    from driver_mmu_win32 import DriverMMUWin32

logger = logging.getLogger("Hivemind.AssimiladorExterno")


class AssimiladorExterno:
    """
    Sonda BIST (Built-In Self-Test) de Canal MMU Degrau 1 (`ret 1`, 6 bytes).
    Valida criação/transição W^X, detecção ACG fail-closed e registro CFG opcional
    sem alterar prólogos de funções do alvo (papel exclusivo de `AssimiladorNativo`).
    """

    # Bytecode x86_64 mínimo para validação de execução remota no Degrau 1:
    # Retorna 1 na convenção de chamada x64 (EAX/RAX = 1; RET)
    # Detalhamento byte a byte:
    # \xb8       -> Opcode Intel x86_64: MOV EAX, imm32 (carrega valor imediato de 32 bits no registrador EAX)
    # \x01\x00\x00\x00 -> Imediato little-endian 0x00000001 (1 = ASSIMILADO / Sucesso)
    # \xc3       -> Opcode Intel x86_64: RET (desempilha o endereço de retorno e transfere controle ao chamador)
    BYTECODE_DEGRAU_1 = b"\xb8\x01\x00\x00\x00\xc3"

    def __init__(
        self,
        driver: Optional[DriverMMUBase] = None,
        pipeline: Optional[object] = None,
    ) -> None:
        self.driver = driver or DriverMMUWin32()
        self.pipeline = pipeline

    @classmethod
    def construir_bytecode_degrau1(cls) -> bytes:
        """
        Retorna o bytecode x86_64 canônico do Degrau 1.
        Bytecode: mov eax, 1; ret
        Opcodes: b'\\xb8\\x01\\x00\\x00\\x00\\xc3' (6 bytes).
        """
        return cls.BYTECODE_DEGRAU_1

    @staticmethod
    def localizar_pid(nome_alvo: str = "vitima_laboratorio.py") -> Optional[int]:
        """
        Localiza o PID do processo alvo de forma determinística:
        1. Tenta biblioteca psutil se instalada.
        2. Verifica o arquivo 'vitima.pid' caso gerado pelo laboratório.
        3. Realiza varredura na tabela de processos via API Win32 Toolhelp32 (CreateToolhelp32Snapshot).
        """
        # 1. Estratégia psutil (se disponível)
        try:
            import psutil  # type: ignore
            for proc in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    cmdline = proc.info.get("cmdline") or []
                    cmd_str = " ".join(cmdline).lower()
                    if nome_alvo.lower() in cmd_str:
                        return int(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except ImportError as exc_imp:
            logger.debug("psutil indisponível; prosseguindo via PID file / Toolhelp32: %s", exc_imp)

        # 2. Estratégia vitima.pid (no diretório atual e na raiz do projeto)
        caminhos_pid = [
            "vitima.pid",
            os.path.join(os.path.dirname(__file__), "..", "vitima.pid"),
            os.path.join(os.path.dirname(__file__), "vitima.pid"),
        ]
        for pid_file in caminhos_pid:
            if os.path.exists(pid_file):
                try:
                    with open(pid_file, "r", encoding="utf-8") as f:
                        conteudo = f.read().strip()
                        if conteudo.isdigit():
                            candidato_pid = int(conteudo)
                            if AssimiladorExterno._processo_esta_vivo(candidato_pid):
                                return candidato_pid
                except Exception as exc_pid:
                    logger.debug("Falha ao consultar arquivo PID '%s': %s", pid_file, exc_pid)

        # 3. Estratégia nativa Win32 (Toolhelp32Snapshot)
        if sys.platform == "win32":
            pid_win32 = AssimiladorExterno._localizar_pid_toolhelp(nome_alvo)
            if pid_win32:
                return pid_win32

        return None

    @staticmethod
    def _processo_esta_vivo(pid: int) -> bool:
        """Verifica se um PID ainda existe e responde no sistema operacional."""
        if sys.platform != "win32":
            return False
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            exit_code = wintypes.DWORD()
            k32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            k32.CloseHandle(handle)
            STILL_ACTIVE = 259
            return exit_code.value == STILL_ACTIVE

        erro = ctypes.get_last_error()
        ERROR_ACCESS_DENIED = 5
        # Se retornou ERROR_ACCESS_DENIED, o processo existe e está ativo
        return erro == ERROR_ACCESS_DENIED

    @staticmethod
    def _localizar_pid_toolhelp(nome_alvo: str) -> Optional[int]:
        """Enumera processos via Toolhelp32 tipado Win64 (`DriverMMUWin32.localizar_pid_por_nome`)."""
        if sys.platform != "win32":
            return None
        return DriverMMUWin32().localizar_pid_por_nome(nome_alvo)

    def assimilar(
        self,
        pid: Optional[int] = None,
        bytecode: Optional[bytes] = None,
        argumento: int = 0,
        timeout_ms: int = 5000,
        nome_processo: str = "notepad.exe",
        verificar_mitigacoes: bool = True,
        registrar_cfg: Optional[bool] = None,
    ) -> ResultadoHotSwap:
        """
        Executa a sonda BIST Degrau 1 (`ret 1`) no canal MMU contra o processo alvo.
        Se `verificar_mitigacoes=True`, bloqueia fail-closed sob `ACG=1` antes de alocar
        memória remota e ativa `registrar_cfg=True` automaticamente quando `CFG=1`.
        """
        pid_resolvido = pid if pid is not None else self.localizar_pid(nome_processo)
        if pid_resolvido is None or pid_resolvido <= 0:
            return ResultadoHotSwap(
                sucesso=False,
                pid_alvo=int(pid_resolvido or 0),
                endereco_shadow_page=0,
                bytes_escritos=0,
                erro=f"[BIST-DEGRAU1] PID alvo não localizado ou inválido para '{nome_processo}'.",
            )

        usar_cfg = bool(registrar_cfg) if registrar_cfg is not None else False
        if verificar_mitigacoes and sys.platform == "win32":
            intel = IntelligenceGatherer().analisar_alvo(pid_resolvido)
            if intel.acg_ativo:
                msg_veto = (
                    "[VETO-ACG] Processo alvo protegido por Arbitrary Code Guard; "
                    "BIST Degrau 1 bloqueado fail-closed."
                )
                logger.warning("%s PID=%d", msg_veto, pid_resolvido)
                return ResultadoHotSwap(
                    sucesso=False,
                    pid_alvo=pid_resolvido,
                    endereco_shadow_page=0,
                    bytes_escritos=0,
                    erro=msg_veto,
                )
            if registrar_cfg is None:
                usar_cfg = bool(intel.cfg_ativo)

        codigo = bytecode or self.construir_bytecode_degrau1()
        logger.info(
            "[BIST-DEGRAU1] Sondando canal MMU em PID=%d (%d bytes, registrar_cfg=%s)",
            pid_resolvido,
            len(codigo),
            usar_cfg,
        )
        resultado = self.driver.hot_swap_completo(
            pid=pid_resolvido,
            bytecode=codigo,
            argumento=argumento,
            timeout_ms=timeout_ms,
            registrar_cfg=usar_cfg,
        )

        # Registro opcional no pipeline de treinamento para enriquecimento epistêmico
        if self.pipeline and hasattr(self.pipeline, "registrar_interacao"):
            try:
                self.pipeline.registrar_interacao(
                    tipo_chamada="assimilacao_interprocesso_dsu",
                    contexto={
                        "pid_alvo": pid_resolvido,
                        "tamanho_bytecode": len(codigo),
                        "degrau": 1,
                        "modo": "BIST_DEGRAU_1",
                        "registrar_cfg": usar_cfg,
                        "opcodes_hex": codigo.hex(" "),
                    },
                    resposta={
                        "sucesso": resultado.sucesso,
                        "endereco_shadow_page": hex(resultado.endereco_shadow_page),
                        "bytes_escritos": resultado.bytes_escritos,
                        "erro": resultado.erro,
                    },
                    confianca=1.0 if resultado.sucesso else 0.0,
                )
            except Exception as err:
                logger.warning("Falha ao registrar telemetria no TrainingPipeline: %s", err)

        return resultado
