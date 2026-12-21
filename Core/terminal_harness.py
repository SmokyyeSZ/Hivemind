"""
========================================================================================
HIVEMIND — EXECUTOR UNIVERSAL DE FERRAMENTAS CLI, TOOL REGISTRY & CICLO `tool learn`
Arquivo: Core/terminal_harness.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Windows x64 (`win32`): Job Object atômico (`CreateJobObjectW` -> `CREATE_SUSPENDED` ->
   `AssignProcessToJobObject` -> `ResumeThread`) + `CreatePipe` com duas leitoras delimitadas,
   eliminando corrida pré-Job e vazamento de netos/handles.
2. Linux Hardened / POSIX (`!= win32`): `start_new_session=True`, `stdin=DEVNULL`, `os.killpg`
   (`SIGTERM -> SIGKILL`), drenagem não-bloqueante via `selectors.DefaultSelector` (`EpollSelector`),
   proteção fail-fast para `sudo -n` sob `use_pty`.
3. Taxonomia Causal & PEP Anti-Injection: `tool_registry`/`tool_learn_memory` isolados de
   `skill_registry`; validação estrita de flags descobertas no `--help` real e metacaracteres.
========================================================================================
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
    from Core.policy_engine import (
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
        PolicyEngine,
        avaliar_politica_fail_closed,
    )
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from epigenetica_updater import ClassificacaoCausaEpigenetica  # type: ignore
    from policy_engine import (  # type: ignore
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
        PolicyEngine,
        avaliar_politica_fail_closed,
    )
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore

logger = logging.getLogger("Hivemind.TerminalHarness")

_METACARACTERES_INJECTION = ("\x00", "\r", "\n", ";", "&&", "||", "|", "`", "$(", ">", "<")

_FLAGS_INTROSPECCAO_LOCAL_PERMITIDAS: frozenset[Tuple[str, ...]] = frozenset({
    ("--help",),
    ("-h",),
    ("--help", "all"),
    ("--version",),
    ("-V",),
})
_RE_SUBCOMANDO_INTROSPECCAO = re.compile(r"^[a-z][a-z0-9_-]{1,20}$")
_RE_MODULO_PYTHON_SEGURO = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

if sys.version_info >= (3, 11):
    _RE_SUFIXO_CURTO_NUMERICO = re.compile(
        r"^(?:(?:[TU]:)?[0-9]++(?:[-,:](?:[TU]:)?[0-9]++)*+|-)$"
    )
else:
    _RE_SUFIXO_CURTO_NUMERICO = re.compile(
        r"^(?:(?:[TU]:)?[0-9]+(?:[-,:](?:[TU]:)?[0-9]+)*|-)$"
    )

_FERRAMENTAS_SEM_ALVO_POSICIONAL: frozenset[str] = frozenset({
    "ss", "ip", "ps", "df", "free", "uname", "id", "whoami",
    "hostname", "netstat", "lsof", "uptime", "date", "env", "lsblk", "mount", "ssh",
    "escritor_lab",
})

_CATALOGO_CANDIDATOS_PATH: Tuple[str, ...] = (
    "nmap", "curl", "ss", "ip", "netstat", "nc", "ncat", "dig", "whois", "ping",
    "tracepath", "traceroute", "tcpdump", "openssl", "ssh",
    "ps", "uname", "id", "df", "python3", "python",
    "john", "hashcat", "gobuster", "ffuf", "sqlmap", "hydra", "medusa", "ncrack",
    "nikto", "wfuzz", "masscan", "whatweb", "tshark", "gdb", "objdump", "radare2",
    "r2", "strings", "file",
)


@dataclass
class RelatorioImpasseRegra4:
    """
    Registro formal da Regra 4 (Honestidade Epistêmica & Anti-Alucinação):
    Emitido quando uma ferramenta CLI falha após o limite de tentativas de reparo,
    proibindo simular falso sucesso e reportando a causa raiz ao coordenador/operador.
    """

    status_epistemico: str
    ferramenta: str
    causa_raiz: str
    evidencia_terminal: str
    tentativas_executadas: int
    acao_humana_requerida: str


class CausaErroTerminal(str, Enum):
    """Taxonomia causal determinística para execuções CLI/ferramentas externas."""

    SUCESSO = "SUCESSO"
    BINARY_NOT_FOUND = "BINARY_NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    CLI_SYNTAX_ERROR = "CLI_SYNTAX_ERROR"
    PROCESS_CRASH_SIGNAL = "PROCESS_CRASH_SIGNAL"
    TIMEOUT_OR_STALL = "TIMEOUT_OR_STALL"
    NET_REFUSED_OR_DROP = "NET_REFUSED_OR_DROP"
    HTTP_4XX_5XX = "HTTP_4XX_5XX"
    RUNTIME_ERROR = "RUNTIME_ERROR"


@dataclass(frozen=True)
class ResultadoExecucaoTerminal:
    """Resultado completo e estruturado de uma execução real em subprocesso."""

    comando: Tuple[str, ...]
    binario: str
    returncode: Optional[int]
    stdout: str
    stderr: str
    duracao_ms: float
    timed_out: bool
    causa: CausaErroTerminal
    classe_epigenetica: ClassificacaoCausaEpigenetica
    flags_invalidas_detectadas: Tuple[str, ...]
    arvore_encerrada_limpa: bool
    bloqueado_por_politica: bool = False
    motivo_politica: str = ""


@dataclass(frozen=True)
class FichaFerramentaCLI:
    """Cadastro operacional de uma ferramenta CLI no `tool_registry` (separado do `skill_registry`)."""

    nome: str
    binario: str
    caminho_resolvido: str
    flags_descobertas: Tuple[str, ...]
    escolhas_por_flag: Dict[str, Tuple[str, ...]]
    exemplos_uso: Tuple[str, ...]
    usos: int
    sucessos: int
    prefixo_args: Tuple[str, ...] = ()
    aceita_alvo_posicional: bool = True


if sys.platform == "win32":
    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", wintypes.LPVOID),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    assert ctypes.sizeof(_SECURITY_ATTRIBUTES) == 24
    assert ctypes.sizeof(_STARTUPINFOW) == 104
    assert ctypes.sizeof(_STARTUPINFOEXW) == 112
    assert ctypes.sizeof(_PROCESS_INFORMATION) == 24
    assert ctypes.sizeof(_JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64
    assert ctypes.sizeof(_IO_COUNTERS) == 48
    assert ctypes.sizeof(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectExtendedLimitInformation = 9
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _CREATE_NO_WINDOW = 0x08000000
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001
    _WAIT_OBJECT_0 = 0x00000000

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateProcess.restype = wintypes.BOOL
    _k32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    _k32.CreatePipe.restype = wintypes.BOOL
    _k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    _k32.SetHandleInformation.restype = wintypes.BOOL
    _k32.InitializeProcThreadAttributeList.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _k32.UpdateProcThreadAttribute.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.c_size_t,
        wintypes.LPVOID,
        ctypes.c_size_t,
        wintypes.LPVOID,
        wintypes.LPVOID,
    ]
    _k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _k32.DeleteProcThreadAttributeList.argtypes = [wintypes.LPVOID]
    _k32.DeleteProcThreadAttributeList.restype = None
    _k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _k32.CreateProcessW.restype = wintypes.BOOL
    _k32.ResumeThread.argtypes = [wintypes.HANDLE]
    _k32.ResumeThread.restype = wintypes.DWORD
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL


class TerminalToolHarness:
    """
    Executor universal de ferramentas CLI (Windows JobObject + Linux EpollSelector/killpg),
    catálogo isolado `tool_registry`, classificador causal e ciclo seguro `tool learn`.
    """

    def __init__(
        self,
        db_gateway: Optional[GerenciadorSQLiteWAL] = None,
        policy_engine: Optional[PolicyEngine] = None,
        llm_adapter: Optional[Any] = None,
        max_bytes_captura: int = 262144,
        raiz_segura_lab: Optional[str | Path] = None,
    ) -> None:
        self.db_gateway = db_gateway
        self.policy_engine = policy_engine
        self.llm_adapter = llm_adapter
        self.max_bytes_captura = max(4096, int(max_bytes_captura))
        self._raiz_segura_lab: Optional[Path] = (
            Path(raiz_segura_lab).resolve() if raiz_segura_lab else None
        )

        self._exec_lock = threading.Lock()
        self._jobs_win32_ativos: set[int] = set()
        self._pgids_ativos: set[int] = set()
        self._abortando = threading.Event()

        if self.db_gateway is not None:
            self._inicializar_tabelas()
            try:
                self.reparsear_flags_cacheadas_se_obsoletas()
            except (sqlite3.Error, ValueError, OSError) as exc:
                logger.debug("[TOOL-REGISTRY] Reparse inicial de flags obsoletas ignorado: %s", exc)

    def _inicializar_tabelas(self) -> None:
        assert self.db_gateway is not None
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tool_registry (
                    nome TEXT PRIMARY KEY,
                    binario TEXT NOT NULL,
                    caminho_resolvido TEXT NOT NULL DEFAULT '',
                    descricao TEXT NOT NULL DEFAULT '',
                    flags_descobertas_json TEXT NOT NULL,
                    escolhas_json TEXT NOT NULL,
                    help_bruto TEXT NOT NULL DEFAULT '',
                    prefixo_args_json TEXT NOT NULL DEFAULT '[]',
                    aceita_alvo_posicional INTEGER NOT NULL DEFAULT 1,
                    usos INTEGER DEFAULT 0,
                    sucessos INTEGER DEFAULT 0,
                    atualizado_em TEXT NOT NULL
                )
            """)
            cols_tool = {
                row[1] for row in conn.execute("PRAGMA table_info(tool_registry)").fetchall()
            }
            if "prefixo_args_json" not in cols_tool:
                conn.execute(
                    "ALTER TABLE tool_registry ADD COLUMN prefixo_args_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "aceita_alvo_posicional" not in cols_tool:
                conn.execute(
                    "ALTER TABLE tool_registry ADD COLUMN aceita_alvo_posicional INTEGER NOT NULL DEFAULT 1"
                )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tool_learn_memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nome_tool TEXT NOT NULL,
                    cmd_json TEXT NOT NULL,
                    causa_erro TEXT NOT NULL,
                    stderr_resumo TEXT NOT NULL,
                    reflexao_texto TEXT NOT NULL,
                    flags_banidas_json TEXT NOT NULL,
                    flags_corrigidas_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
            """)

    def abortar_execucoes_ativas(self) -> int:
        """Encerra imediatamente quaisquer árvores de processos ativas mantidas pelo harness."""
        self._abortando.set()
        encerrados = 0
        with self._exec_lock:
            if sys.platform == "win32":
                for h_job in list(self._jobs_win32_ativos):
                    try:
                        _k32.TerminateJobObject(wintypes.HANDLE(h_job), 1)
                        encerrados += 1
                    except OSError as exc:
                        logger.debug("Falha ao encerrar JobObject %s: %s", h_job, exc)
            else:
                for pgid in list(self._pgids_ativos):
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                        encerrados += 1
                    except ProcessLookupError as exc:
                        logger.debug("Processo do grupo %s já encerrado: %s", pgid, exc)
                    except OSError as exc:
                        logger.debug("Falha ao encerrar pgid %s: %s", pgid, exc)
        return encerrados

    def limpar_sinal_aborto(self) -> None:
        """Restaura o estado operacional do harness após encerramento de lote."""
        self._abortando.clear()

    @staticmethod
    def _extrair_flags_stderr(stderr_texto: str) -> Tuple[str, ...]:
        encontradas: List[str] = []
        m_unrec = re.search(r"unrecognized arguments:\s*(.+)$", stderr_texto, re.MULTILINE)
        if m_unrec:
            for tok in m_unrec.group(1).strip().split():
                if tok.startswith("-") and tok not in encontradas:
                    encontradas.append(tok)

        padroes_opt = (
            r"(?:unknown option|invalid option|unrecognized option|no such option)[:\s'\"]*(--?[a-zA-Z0-9_-]+)",
            r"you cannot use\s+(--?[a-zA-Z0-9_-]+)",
            r"conflicting options?[:\s'\"]*(--?[a-zA-Z0-9_-]+)",
        )
        for pad in padroes_opt:
            for m in re.finditer(pad, stderr_texto, re.IGNORECASE):
                flag = m.group(1)
                if flag not in encontradas:
                    encontradas.append(flag)
        return tuple(encontradas)

    @staticmethod
    def classificar_resultado(
        returncode: Optional[int],
        stdout: str,
        stderr: str,
        timed_out: bool,
        exc: Optional[BaseException] = None,
    ) -> Tuple[CausaErroTerminal, ClassificacaoCausaEpigenetica, Tuple[str, ...]]:
        """Classifica o desfecho da execução CLI preservando imunidade anti-belief-poisoning."""
        err_low = str(stderr or "").lower()
        out_low = str(stdout or "").lower()
        combinado = f"{err_low}\n{out_low}"
        flags_bad = TerminalToolHarness._extrair_flags_stderr(stderr or "")

        if isinstance(exc, FileNotFoundError) or returncode == 127 or "not recognized as an internal or external command" in err_low:
            return (
                CausaErroTerminal.BINARY_NOT_FOUND,
                ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_bad,
            )

        if (
            isinstance(exc, PermissionError)
            or returncode == 126
            or "sudo: a password is required" in err_low
            or "password is required" in err_low
            or "sudo: uma senha é necessária" in err_low
            or "uma senha é necessária" in err_low
            or "sudo: a terminal is required" in err_low
            or "no tty present" in err_low
            or "permission denied (publickey" in err_low
            or "permission denied" in err_low
            or "permissão negada" in err_low
            or "operation not permitted" in err_low
            or "operação não permitida" in err_low
        ):
            return (
                CausaErroTerminal.PERMISSION_DENIED,
                ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_bad,
            )

        if timed_out or any(
            termo in combinado
            for termo in (
                "connection timed out",
                "operation timed out",
                "timed out before",
            )
        ):
            return (
                CausaErroTerminal.TIMEOUT_OR_STALL,
                (
                    ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL
                    if timed_out
                    else ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE
                ),
                flags_bad,
            )

        if returncode == 0 and exc is None:
            saida_bruta_ok = f"{stdout}\n{stderr}"
            # Nmap pode retornar rc=0 mesmo quando nenhum host foi escaneado por alvo malformado (ex.: URL com http://)
            if (
                ("unable to split netmask from target expression" in err_low
                 or "invalid target host specification" in err_low
                 or "no targets were specified" in err_low)
                and ("0 hosts scanned" in out_low or "0 ip addresses" in out_low or "0 hosts up" in out_low)
            ):
                return (
                    CausaErroTerminal.CLI_SYNTAX_ERROR,
                    ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                    flags_bad,
                )
            matches_prog = list(
                re.finditer(
                    r"Progress:\s*\[(\d+)/(\d+)\][^\r\n]*Errors:\s*(\d+)",
                    saida_bruta_ok,
                    re.IGNORECASE,
                )
            )
            if matches_prog:
                ult_prog = matches_prog[-1]
                feitos_p = int(ult_prog.group(1))
                total_p = int(ult_prog.group(2))
                erros_p = int(ult_prog.group(3))
                if total_p > 0 and feitos_p >= total_p and erros_p >= total_p:
                    if re.search(r"https?://https?://", saida_bruta_ok, re.IGNORECASE):
                        return (
                            CausaErroTerminal.CLI_SYNTAX_ERROR,
                            ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                            tuple(),
                        )
                    return (
                        CausaErroTerminal.RUNTIME_ERROR,
                        ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
                        tuple(),
                    )
            return (
                CausaErroTerminal.SUCESSO,
                ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                tuple(),
            )

        if any(
            termo in combinado
            for termo in (
                "connection refused",
                "econnrefused",
                "connection reset",
                "network is unreachable",
                "no route to host",
                "connection dropped",
                "host key verification failed",
                "could not resolve hostname",
                "name or service not known",
                "connection closed by",
                "kex_exchange_identification",
            )
        ):
            return (
                CausaErroTerminal.NET_REFUSED_OR_DROP,
                ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
                flags_bad,
            )

        if returncode is not None and (
            returncode < 0
            or (sys.platform != "win32" and 129 <= returncode <= 192)
            or returncode in (0xC0000005, -1073741819, 0xC0000409, -1073740791)
        ):
            return (
                CausaErroTerminal.PROCESS_CRASH_SIGNAL,
                ClassificacaoCausaEpigenetica.HARD_KERNEL_DEFENSE,
                flags_bad,
            )

        if re.search(r"\bhttp(?:/[0-9.]+)?\s+(?:status\s+)?(401|403|404|429|500|502|503)\b", combinado):
            return (
                CausaErroTerminal.HTTP_4XX_5XX,
                ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
                flags_bad,
            )

        if (
            flags_bad
            or returncode in (2, 64)
            or any(
                pad in err_low
                for pad in (
                    "unrecognized arguments",
                    "invalid option",
                    "unknown flag",
                    "unknown option",
                    "the following arguments are required",
                    "missing required",
                    "you cannot use ",
                    "illegal combination of options",
                    "unable to split netmask from target expression",
                )
            )
        ):
            return (
                CausaErroTerminal.CLI_SYNTAX_ERROR,
                ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_bad,
            )

        return (
            CausaErroTerminal.RUNTIME_ERROR,
            ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
            flags_bad,
        )

    @staticmethod
    def _resolver_executavel(binario: str) -> Optional[str]:
        b = str(binario or "").strip()
        if not b:
            return None
        if os.path.isabs(b) or os.path.sep in b or (os.path.altsep and os.path.altsep in b):
            if os.path.isfile(b):
                return os.path.abspath(b)
        encontrado = shutil.which(b)
        if encontrado:
            return os.path.abspath(encontrado)
        return None

    @staticmethod
    def _sanitizar_env_extra(env_extra: Optional[Mapping[str, str]]) -> Optional[Dict[str, str]]:
        """Valida estritamente variáveis extras de ambiente contra tipos inválidos, NUL e '='."""
        if env_extra is None:
            return None
        if not isinstance(env_extra, Mapping):
            raise ValueError("env_extra deve ser Mapping[str, str] ou None.")
        limpo: Dict[str, str] = {}
        for k, v in env_extra.items():
            if not isinstance(k, str):
                raise ValueError(f"Chave de env_extra deve ser str, recebido {type(k).__name__}.")
            if not k or not k.strip():
                raise ValueError("Chave de env_extra não pode ser vazia ou conter apenas espaços.")
            if any(ch in k for ch in ("\x00", "=", "\r", "\n")):
                raise ValueError(f"Chave de env_extra contém caractere proibido: {k!r}")
            if not isinstance(v, str):
                raise ValueError(f"Valor de env_extra para '{k}' deve ser str, recebido {type(v).__name__}.")
            if "\x00" in v:
                raise ValueError(f"Valor de env_extra para '{k}' contém byte NUL proibido.")
            limpo[k] = v
        return limpo

    def _executar_win32_job(
        self,
        argv_efetivo: Sequence[str],
        timeout_s: float,
        cwd: Optional[str],
        env_extra: Optional[Mapping[str, str]],
    ) -> Tuple[Optional[int], str, str, bool, bool]:
        h_job = 0
        h_proc = 0
        h_thread = 0
        out_r = 0
        out_w = 0
        err_r = 0
        err_w = 0
        fd_devnull: Optional[int] = None
        max_bytes = self.max_bytes_captura

        def _safe_close(h: int) -> None:
            if h:
                _k32.CloseHandle(wintypes.HANDLE(h))

        def _drenar(h_read: int, chunks: List[bytes]) -> None:
            total = 0
            buf = ctypes.create_string_buffer(4096)
            n_lido = wintypes.DWORD(0)
            while True:
                ok = _k32.ReadFile(wintypes.HANDLE(h_read), buf, 4096, ctypes.byref(n_lido), None)
                if not ok or n_lido.value == 0:
                    break
                if total < max_bytes:
                    rest = max_bytes - total
                    pedaco = buf.raw[: min(n_lido.value, rest)]
                    chunks.append(pedaco)
                    total += len(pedaco)

        env_buf = None
        creation_flags = (
            _CREATE_SUSPENDED
            | _CREATE_NEW_PROCESS_GROUP
            | _CREATE_NO_WINDOW
            | _EXTENDED_STARTUPINFO_PRESENT
        )
        env_limpo = self._sanitizar_env_extra(env_extra)
        if env_limpo:
            env_map: Dict[str, str] = {}
            chaves_upper: Dict[str, str] = {}
            for ek, ev in os.environ.items():
                ek_up = ek.upper()
                if ek_up in chaves_upper:
                    env_map.pop(chaves_upper[ek_up], None)
                chaves_upper[ek_up] = ek
                env_map[ek] = ev
            for k, v in env_limpo.items():
                k_up = k.upper()
                if k_up in chaves_upper and chaves_upper[k_up] != k:
                    env_map.pop(chaves_upper[k_up], None)
                chaves_upper[k_up] = k
                env_map[k] = v
            env_str = "".join(f"{k}={v}\0" for k, v in sorted(env_map.items())) + "\0"
            env_buf = ctypes.create_unicode_buffer(env_str)
            creation_flags |= _CREATE_UNICODE_ENVIRONMENT

        attr_buf: Optional[Any] = None
        attr_inited = False
        try:
            h_job = _k32.CreateJobObjectW(None, None)
            if not h_job:
                raise ctypes.WinError(ctypes.get_last_error())

            limit_info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            limit_info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not _k32.SetInformationJobObject(
                wintypes.HANDLE(h_job),
                _JobObjectExtendedLimitInformation,
                ctypes.byref(limit_info),
                ctypes.sizeof(limit_info),
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            sa = _SECURITY_ATTRIBUTES(
                nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                lpSecurityDescriptor=None,
                bInheritHandle=True,
            )
            r_o, w_o = wintypes.HANDLE(), wintypes.HANDLE()
            if not _k32.CreatePipe(ctypes.byref(r_o), ctypes.byref(w_o), ctypes.byref(sa), 0):
                raise ctypes.WinError(ctypes.get_last_error())
            out_r, out_w = int(r_o.value), int(w_o.value)
            _k32.SetHandleInformation(wintypes.HANDLE(out_r), _HANDLE_FLAG_INHERIT, 0)

            r_e, w_e = wintypes.HANDLE(), wintypes.HANDLE()
            if not _k32.CreatePipe(ctypes.byref(r_e), ctypes.byref(w_e), ctypes.byref(sa), 0):
                raise ctypes.WinError(ctypes.get_last_error())
            err_r, err_w = int(r_e.value), int(w_e.value)
            _k32.SetHandleInformation(wintypes.HANDLE(err_r), _HANDLE_FLAG_INHERIT, 0)

            import msvcrt

            fd_devnull = os.open(os.devnull, os.O_RDONLY)
            h_in = msvcrt.get_osfhandle(fd_devnull)
            _k32.SetHandleInformation(
                wintypes.HANDLE(h_in), _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT
            )

            # Isola exclusivamente [h_in, out_w, err_w] evitando herança acidental de pipes de outras threads
            handles_herdados = list(dict.fromkeys([int(h_in), int(out_w), int(err_w)]))
            arr_handles = (wintypes.HANDLE * len(handles_herdados))(
                *[wintypes.HANDLE(h) for h in handles_herdados]
            )
            attr_size = ctypes.c_size_t(0)
            _k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
            if attr_size.value == 0:
                raise ctypes.WinError(ctypes.get_last_error())
            attr_buf = ctypes.create_string_buffer(attr_size.value)
            if not _k32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(attr_size)):
                raise ctypes.WinError(ctypes.get_last_error())
            attr_inited = True
            if not _k32.UpdateProcThreadAttribute(
                attr_buf,
                0,
                _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                ctypes.byref(arr_handles),
                ctypes.sizeof(arr_handles),
                None,
                None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            si_ex = _STARTUPINFOEXW()
            si_ex.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
            si_ex.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            si_ex.StartupInfo.hStdInput = wintypes.HANDLE(h_in)
            si_ex.StartupInfo.hStdOutput = wintypes.HANDLE(out_w)
            si_ex.StartupInfo.hStdError = wintypes.HANDLE(err_w)
            si_ex.lpAttributeList = ctypes.cast(attr_buf, wintypes.LPVOID)
            pi = _PROCESS_INFORMATION()

            cmd_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(list(argv_efetivo)))
            cwd_w = os.path.abspath(cwd) if cwd else None

            if not _k32.CreateProcessW(
                None,
                cmd_buf,
                None,
                None,
                True,
                creation_flags,
                env_buf,
                cwd_w,
                ctypes.byref(si_ex),
                ctypes.byref(pi),
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            if attr_inited and attr_buf is not None:
                _k32.DeleteProcThreadAttributeList(attr_buf)
                attr_inited = False

            os.close(fd_devnull)
            fd_devnull = None

            h_proc = int(pi.hProcess)
            h_thread = int(pi.hThread)

            if not _k32.AssignProcessToJobObject(wintypes.HANDLE(h_job), wintypes.HANDLE(h_proc)):
                err_assign = ctypes.get_last_error()
                _k32.TerminateProcess(wintypes.HANDLE(h_proc), 1)
                raise ctypes.WinError(err_assign)

            with self._exec_lock:
                self._jobs_win32_ativos.add(h_job)

            _safe_close(out_w)
            out_w = 0
            _safe_close(err_w)
            err_w = 0

            if _k32.ResumeThread(wintypes.HANDLE(h_thread)) == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())

            out_chunks: List[bytes] = []
            err_chunks: List[bytes] = []
            t_out = threading.Thread(target=_drenar, args=(out_r, out_chunks), daemon=True)
            t_err = threading.Thread(target=_drenar, args=(err_r, err_chunks), daemon=True)
            t_out.start()
            t_err.start()

            prazo_total = max(0.05, float(timeout_s))
            deadline = time.monotonic() + prazo_total
            timed_out = False
            while True:
                if self._abortando.is_set():
                    timed_out = True
                    break
                restante_ms = int(min(100, max(1, (deadline - time.monotonic()) * 1000)))
                wres = _k32.WaitForSingleObject(wintypes.HANDLE(h_proc), restante_ms)
                if wres == _WAIT_OBJECT_0:
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break

            rc: Optional[int] = None
            arvore_limpa = True
            if timed_out:
                with self._exec_lock:
                    self._jobs_win32_ativos.discard(h_job)
                if not _k32.TerminateJobObject(wintypes.HANDLE(h_job), 1):
                    arvore_limpa = False
                _safe_close(h_job)
                h_job = 0
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
                if t_out.is_alive() or t_err.is_alive():
                    arvore_limpa = False
            else:
                ec = wintypes.DWORD(0)
                if _k32.GetExitCodeProcess(wintypes.HANDLE(h_proc), ctypes.byref(ec)):
                    rc = ctypes.c_int32(ec.value).value
                t_out.join(timeout=0.25)
                t_err.join(timeout=0.25)
                if t_out.is_alive() or t_err.is_alive():
                    # Processo pai encerrou, mas processo neto no Job Object reteve o pipe: limpa subárvore
                    with self._exec_lock:
                        self._jobs_win32_ativos.discard(h_job)
                    if not _k32.TerminateJobObject(wintypes.HANDLE(h_job), 0):
                        arvore_limpa = False
                    _safe_close(h_job)
                    h_job = 0
                    t_out.join(timeout=1.5)
                    t_err.join(timeout=1.5)
                    if t_out.is_alive() or t_err.is_alive():
                        arvore_limpa = False

            return (
                rc,
                b"".join(out_chunks).decode("utf-8", errors="replace"),
                b"".join(err_chunks).decode("utf-8", errors="replace"),
                timed_out,
                arvore_limpa,
            )
        finally:
            if attr_inited and attr_buf is not None:
                _k32.DeleteProcThreadAttributeList(attr_buf)
            if fd_devnull is not None:
                os.close(fd_devnull)
            if h_job:
                with self._exec_lock:
                    self._jobs_win32_ativos.discard(h_job)
            _safe_close(out_w)
            _safe_close(err_w)
            _safe_close(out_r)
            _safe_close(err_r)
            _safe_close(h_thread)
            _safe_close(h_proc)
            _safe_close(h_job)

    def _executar_posix_selector(
        self,
        argv_efetivo: Sequence[str],
        timeout_s: float,
        cwd: Optional[str],
        env_extra: Optional[Mapping[str, str]],
        preservar_argv_sudo: bool = False,
    ) -> Tuple[Optional[int], str, str, bool, bool]:
        env_limpo = self._sanitizar_env_extra(env_extra)
        cmd_posix = list(argv_efetivo)
        eh_sudo_legado_ro = (
            bool(preservar_argv_sudo)
            and os.path.basename(cmd_posix[0]) == "sudo"
            and tuple(cmd_posix[1:]) == ("-l",)
        )
        if (
            os.path.basename(cmd_posix[0]) == "sudo"
            and not eh_sudo_legado_ro
            and "-n" not in cmd_posix
            and "--non-interactive" not in cmd_posix
        ):
            cmd_posix.insert(1, "-n")

        env_map = dict(os.environ)
        env_map.setdefault("SUDO_ASKPASS", "/bin/false")
        env_map.setdefault("GIT_TERMINAL_PROMPT", "0")
        if eh_sudo_legado_ro:
            env_map["SUDO_ASKPASS"] = "/bin/false"
            env_map.pop("SSH_ASKPASS", None)
            env_map.pop("SSH_ASKPASS_REQUIRE", None)
        lc_all_atual = env_map.get("LC_ALL", "")
        if lc_all_atual and lc_all_atual not in ("C", "POSIX", "C.UTF-8", "C.utf8"):
            env_map.setdefault("LANG", lc_all_atual)
            env_map.pop("LC_ALL", None)
        env_map["LC_MESSAGES"] = "C"
        env_map["LANGUAGE"] = "C"
        if env_limpo:
            env_map.update(env_limpo)

        proc = subprocess.Popen(
            cmd_posix,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env_map,
            start_new_session=True,
            close_fds=True,
        )
        pgid = proc.pid
        with self._exec_lock:
            self._pgids_ativos.add(pgid)

        sel = selectors.DefaultSelector()
        out_chunks: List[bytes] = []
        err_chunks: List[bytes] = []
        tot_out = 0
        tot_err = 0
        timed_out = False
        arvore_limpa = True

        try:
            assert proc.stdout is not None
            assert proc.stderr is not None
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

            deadline = time.monotonic() + max(0.05, float(timeout_s))
            while sel.get_map():
                if self._abortando.is_set() or time.monotonic() >= deadline:
                    timed_out = True
                    break
                eventos = sel.select(timeout=min(0.1, max(0.01, deadline - time.monotonic())))
                for key, _ in eventos:
                    try:
                        bloco = os.read(key.fd, 16384)
                    except BlockingIOError:
                        continue
                    except OSError:
                        bloco = b""
                    if not bloco:
                        sel.unregister(key.fileobj)
                        continue
                    if key.data == "stdout":
                        if tot_out < self.max_bytes_captura:
                            pedaco = bloco[: self.max_bytes_captura - tot_out]
                            out_chunks.append(pedaco)
                            tot_out += len(pedaco)
                    else:
                        if tot_err < self.max_bytes_captura:
                            pedaco = bloco[: self.max_bytes_captura - tot_err]
                            err_chunks.append(pedaco)
                            tot_err += len(pedaco)

            if not timed_out:
                while proc.poll() is None:
                    if self._abortando.is_set() or time.monotonic() >= deadline:
                        timed_out = True
                        break
                    time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))
                if not timed_out:
                    rc = proc.returncode

            if timed_out:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except ProcessLookupError as exc:
                    logger.debug("PGID %s já encerrado antes de SIGTERM: %s", pgid, exc)
                except OSError:
                    arvore_limpa = False
                t_grace = time.monotonic() + 0.25
                while proc.poll() is None and time.monotonic() < t_grace:
                    time.sleep(0.02)
                if proc.poll() is None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError as exc:
                        logger.debug("PGID %s já encerrado antes de SIGKILL: %s", pgid, exc)
                    except OSError:
                        arvore_limpa = False
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    arvore_limpa = False
                rc = None

            return (
                rc,
                b"".join(out_chunks).decode("utf-8", errors="replace"),
                b"".join(err_chunks).decode("utf-8", errors="replace"),
                timed_out,
                arvore_limpa,
            )
        finally:
            with self._exec_lock:
                self._pgids_ativos.discard(pgid)
            for key in list(sel.get_map().values()):
                try:
                    sel.unregister(key.fileobj)
                except (KeyError, ValueError, OSError) as exc:
                    logger.debug("Falha esperada ao desregistrar descritor do selector: %s", exc)
            sel.close()
            if proc.poll() is None:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, OSError) as exc:
                    logger.debug("Falha ao encerrar pgid %s no cleanup POSIX: %s", pgid, exc)
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired as exc:
                    logger.debug("Timeout aguardando encerramento do processo %s no cleanup POSIX: %s", pgid, exc)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError as exc:
                        logger.debug("Falha ao fechar pipe POSIX do processo filho: %s", exc)

    def _executar_subprocesso_controlado(
        self,
        binario_orig: str,
        argv_str: Sequence[str],
        timeout_s: float,
        cwd: Optional[str],
        env_sanitizado: Optional[Mapping[str, str]],
        preservar_argv_sudo: bool = False,
    ) -> ResultadoExecucaoTerminal:
        """Executa processo filho com resolução de binário, JobObject/killpg e classificação causal."""
        bin_resolvido = self._resolver_executavel(binario_orig)
        if bin_resolvido is None:
            causa, classe, flags_inv = self.classificar_resultado(
                127, "", f"Binário não localizado: {binario_orig}", False, FileNotFoundError(binario_orig)
            )
            return ResultadoExecucaoTerminal(
                comando=tuple(argv_str),
                binario=binario_orig,
                returncode=127,
                stdout="",
                stderr=f"Binário '{binario_orig}' não localizado no PATH.",
                duracao_ms=0.0,
                timed_out=False,
                causa=causa,
                classe_epigenetica=classe,
                flags_invalidas_detectadas=flags_inv,
                arvore_encerrada_limpa=True,
            )

        argv_efetivo = [bin_resolvido] + list(argv_str[1:])
        t0 = time.perf_counter()
        exc_capturada: Optional[BaseException] = None
        rc: Optional[int] = None
        stdout_txt = ""
        stderr_txt = ""
        timed_out = False
        arvore_limpa = True

        try:
            if sys.platform == "win32":
                rc, stdout_txt, stderr_txt, timed_out, arvore_limpa = self._executar_win32_job(
                    argv_efetivo, timeout_s, cwd, env_sanitizado
                )
            else:
                rc, stdout_txt, stderr_txt, timed_out, arvore_limpa = self._executar_posix_selector(
                    argv_efetivo,
                    timeout_s,
                    cwd,
                    env_sanitizado,
                    preservar_argv_sudo=preservar_argv_sudo,
                )
        except Exception as exc:
            exc_capturada = exc
            stderr_txt = str(exc)
            arvore_limpa = False

        duracao_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        causa, classe, flags_inv = self.classificar_resultado(
            rc, stdout_txt, stderr_txt, timed_out, exc_capturada
        )
        return ResultadoExecucaoTerminal(
            comando=tuple(argv_efetivo),
            binario=binario_orig,
            returncode=rc,
            stdout=stdout_txt,
            stderr=stderr_txt,
            duracao_ms=duracao_ms,
            timed_out=timed_out,
            causa=causa,
            classe_epigenetica=classe,
            flags_invalidas_detectadas=flags_inv,
            arvore_encerrada_limpa=arvore_limpa,
        )

    def _executar_introspeccao_local_segura(
        self,
        binario: str,
        flags_ajuda: Sequence[str] = ("--help",),
        *,
        subcomando: Optional[str] = None,
        prefixo_args: Sequence[str] = (),
        timeout_s: float = 5.0,
        cwd: Optional[str] = None,
    ) -> ResultadoExecucaoTerminal:
        """
        Introspecção estritamente local de documentação/versão de binário (`--help`, `-h`,
        `--help all`, `--version`, `-V`), isolada da execução operacional.

        Invariantes de segurança (ADR-041):
        - Nunca aceita argumentos arbitrários, alvos de rede, redirecionamentos ou escrita em disco;
        - Rejeita qualquer flag fora de `_FLAGS_INTROSPECCAO_LOCAL_PERMITIDAS`;
        - Rejeita subcomandos fora de `^[a-z][a-z0-9_-]{1,20}$`;
        - Aceita `prefixo_args` apenas para entrypoints locais Python (`-m <modulo>` ou `<script_local>`),
          nunca `-c` nem alvos operacionais.
        """
        bin_limpo = str(binario or "").strip()
        if not bin_limpo or any(m in bin_limpo for m in _METACARACTERES_INJECTION):
            raise ValueError(f"Binário inválido para introspecção local segura: {binario!r}")

        if isinstance(flags_ajuda, (str, bytes)):
            raise ValueError("flags_ajuda deve ser uma sequência de flags de ajuda permitidas.")
        flags_norm = tuple(str(f).strip() for f in flags_ajuda if str(f).strip())
        if flags_norm not in _FLAGS_INTROSPECCAO_LOCAL_PERMITIDAS:
            raise ValueError(
                f"Flags de introspecção não permitidas ({flags_norm!r}); "
                f"permitidas: {sorted(_FLAGS_INTROSPECCAO_LOCAL_PERMITIDAS)}."
            )

        subcmd_args: List[str] = []
        if subcomando is not None:
            sc_limpo = str(subcomando).strip()
            if (
                not sc_limpo
                or any(m in sc_limpo for m in _METACARACTERES_INJECTION)
                or _RE_SUBCOMANDO_INTROSPECCAO.fullmatch(sc_limpo) is None
            ):
                raise ValueError(f"Subcomando inválido para introspecção local segura: {subcomando!r}")
            if flags_norm not in (("--help",), ("-h",)):
                raise ValueError(
                    f"Introspecção de subcomando '{sc_limpo}' aceita apenas --help ou -h (recebido {flags_norm!r})."
                )
            subcmd_args.append(sc_limpo)

        pref_norm: List[str] = []
        if prefixo_args:
            if isinstance(prefixo_args, (str, bytes)):
                raise ValueError("prefixo_args deve ser sequência de argumentos locais seguros.")
            pref_bruto = [str(x).strip() for x in prefixo_args if str(x).strip()]
            for item in pref_bruto:
                if any(m in item for m in _METACARACTERES_INJECTION):
                    raise ValueError(f"Metacaractere proibido em prefixo_args de introspecção: {item!r}")
            stem_bin = Path(bin_limpo).stem.lower()
            eh_python = stem_bin.startswith("python") or stem_bin.startswith("pypy")
            if (
                eh_python
                and len(pref_bruto) == 2
                and pref_bruto[0] == "-m"
                and _RE_MODULO_PYTHON_SEGURO.fullmatch(pref_bruto[1]) is not None
            ):
                pref_norm = pref_bruto
            elif (
                eh_python
                and len(pref_bruto) == 1
                and not pref_bruto[0].startswith("-")
                and "://" not in pref_bruto[0]
                and os.path.isfile(pref_bruto[0])
            ):
                pref_norm = pref_bruto
            else:
                raise ValueError(
                    f"prefixo_args não permitido em introspecção local segura para '{bin_limpo}': {pref_bruto!r}"
                )

        argv_intro = [bin_limpo] + pref_norm + subcmd_args + list(flags_norm)
        timeout_eff = max(0.2, min(10.0, float(timeout_s)))
        return self._executar_subprocesso_controlado(
            binario_orig=bin_limpo,
            argv_str=argv_intro,
            timeout_s=timeout_eff,
            cwd=cwd,
            env_sanitizado=None,
        )

    def executar_comando(
        self,
        argv: Sequence[str],
        timeout_s: float = 15.0,
        cwd: Optional[str] = None,
        env_extra: Optional[Mapping[str, str]] = None,
        alvo_recurso: str = "local",
        porta: Optional[int] = None,
        consumir_cota: bool = True,
        ferramenta_politica: Optional[str] = None,
        modo_politica: str = "cli",
        preservar_argv_sudo: bool = False,
        registrar_uso_tool_registry: bool = True,
    ) -> ResultadoExecucaoTerminal:
        """
        Executa `argv` de forma segura (`shell=False`) sob JobObject (Win32) ou
        sessão + `os.killpg` + `EpollSelector` (Linux/POSIX), aplicando governança
        estritamente fail-closed via `PolicyEngine` antes de qualquer spawn (ADR-041).
        """
        if not isinstance(argv, (list, tuple)) or not argv:
            raise ValueError("argv deve ser lista ou tupla não-vazia.")

        env_sanitizado = self._sanitizar_env_extra(env_extra)
        argv_str = [str(a) for a in argv]
        binario_orig = argv_str[0]
        nome_tool = str(ferramenta_politica or "").strip() or os.path.basename(binario_orig)
        alvo_norm = str(alvo_recurso or "local").strip() or "local"

        permitido, motivo_pol, dec = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_norm,
            ferramenta=nome_tool,
            porta=porta,
            modo=str(modo_politica or "cli").strip() or "cli",
            consumir_cota=bool(consumir_cota),
            auditar_negacao=True,
            acao_auditoria="TERMINAL_HARNESS_BLOQUEADO",
            origem="TerminalToolHarness.executar_comando",
        )
        if not permitido:
            return ResultadoExecucaoTerminal(
                comando=tuple(argv_str),
                binario=binario_orig,
                returncode=1,
                stdout="",
                stderr=f"[POLICY-VETO] Execução de '{nome_tool}' vetada pelo PolicyEngine: {motivo_pol}",
                duracao_ms=0.0,
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
                bloqueado_por_politica=True,
                motivo_politica=motivo_pol,
            )

        if dec is not None and getattr(dec, "regra_aplicada", None) is not None:
            raw_to = getattr(dec, "timeout_efetivo_s", 0.0)
            try:
                to_dec = float(raw_to) if raw_to is not None else 0.0
            except (TypeError, ValueError):
                to_dec = 0.0
            if to_dec > 0.0:
                timeout_s = min(float(timeout_s), to_dec)

        res_exec = self._executar_subprocesso_controlado(
            binario_orig=binario_orig,
            argv_str=argv_str,
            timeout_s=timeout_s,
            cwd=cwd,
            env_sanitizado=env_sanitizado,
            preservar_argv_sudo=bool(preservar_argv_sudo),
        )
        if registrar_uso_tool_registry:
            self.registrar_uso_ferramenta(
                nome_tool,
                sucesso=(res_exec.causa == CausaErroTerminal.SUCESSO and res_exec.returncode == 0),
            )
        return res_exec

    def registrar_uso_ferramenta(self, nome_tool: str, *, sucesso: bool) -> bool:
        """
        Incrementa `usos` e `sucessos` de `nome_tool` no `tool_registry` após execução
        real autorizada pelo `PolicyEngine` (tirando ferramentas reais de `usos = 0`).
        """
        if self.db_gateway is None:
            return False
        nome_limpo = Path(str(nome_tool or "").strip()).stem.lower()
        if not nome_limpo:
            return False
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with self.db_gateway.transacao_escrita() as conn:
                cur = conn.execute(
                    """
                    UPDATE tool_registry
                    SET usos = usos + 1,
                        sucessos = sucessos + ?,
                        atualizado_em = ?
                    WHERE nome = ?
                    """,
                    (1 if sucesso else 0, agora, nome_limpo),
                )
                return int(cur.rowcount or 0) > 0
        except sqlite3.Error as exc:
            logger.debug("[TOOL-USAGE] Atualização de tool_registry ignorada para '%s': %s", nome_limpo, exc)
            return False

    def obter_anticorpos_flags_tool(self, nome_tool: str, *, limite: int = 32) -> Tuple[str, ...]:
        """Lê flags historicamente banidas em `tool_learn_memory` para uma ferramenta CLI."""
        if self.db_gateway is None:
            return ()
        nome_limpo = Path(str(nome_tool or "").strip()).stem.lower()
        if not nome_limpo:
            return ()

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                """
                SELECT flags_banidas_json
                FROM tool_learn_memory
                WHERE LOWER(nome_tool) = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (nome_limpo, max(1, int(limite))),
            ).fetchall()

        try:
            rows = self.db_gateway.executar_leitura(_ler)
        except sqlite3.Error as exc:
            logger.debug("[TOOL-LEARN] Leitura de anticorpos ignorada para '%s': %s", nome_limpo, exc)
            return ()

        banidas: List[str] = []
        for r in rows:
            try:
                itens = json.loads(str(r[0] or "[]"))
                if isinstance(itens, list):
                    for fl in itens:
                        s = str(fl or "").strip()
                        if s.startswith("-") and s not in banidas:
                            banidas.append(s)
            except (ValueError, TypeError) as exc_j:
                logger.debug("[TOOL-LEARN] JSON inválido em flags_banidas_json: %s", exc_j)
        return tuple(banidas)

    @staticmethod
    def _inferir_aceita_alvo_posicional(nome: str, binario: str, texto_help: str = "") -> bool:
        stems = {
            Path(str(nome or "")).stem.lower(),
            Path(str(binario or "")).stem.lower(),
        }
        if stems & _FERRAMENTAS_SEM_ALVO_POSICIONAL:
            linhas_usage = "\n".join(
                ln for ln in (texto_help or "").splitlines()[:15] if "usage" in ln.lower()
            ).lower()
            if any(ph in linhas_usage for ph in ("<host>", "<target>", "<alvo>", "<url>", "{target")):
                return True
            return False
        return True

    @staticmethod
    def parsear_help(texto_help: str) -> Tuple[Tuple[str, ...], Dict[str, Tuple[str, ...]]]:
        """
        Extrai flags reais em 4 camadas determinísticas (L1–L4):
        - L1: longas `--flag` + escolhas `{a,b,c}`;
        - L2: grupos com barra (`-sS/sT/sA/sW/sM`, `-oN/-oX/-oS/-oG`, `-PS/PA/PU/PY`, `-PE/PP/PM`, `-n/-R`);
        - L3: faixas numéricas (`-T<0-5>` -> `-T`, `-T0`..`-T5`);
        - L4: flags curtas e multi-caractere (`-Pn`, `-sV`, `-v`, `-p`), excluindo números isolados.
        """
        texto = str(texto_help or "")
        flags: List[str] = []
        escolhas: Dict[str, Tuple[str, ...]] = {}

        def _adicionar(flag_str: str) -> None:
            if flag_str and flag_str not in flags:
                flags.append(flag_str)

        # L1: flags longas + escolhas {op1,op2}
        for m in re.finditer(r"(--[A-Za-z0-9][A-Za-z0-9_-]*)(?:(?:\s+|=)\{([^}]+)\})?", texto):
            flag = m.group(1)
            _adicionar(flag)
            if m.group(2):
                ops = tuple(op.strip() for op in m.group(2).split(",") if op.strip())
                escolhas[flag] = ops

        # L2: grupos separados por barra '/'
        for m_grp in re.finditer(
            r"(?:^|[\s,\[(|])(-[A-Za-z][A-Za-z0-9_-]*(?:/-?[A-Za-z][A-Za-z0-9_-]*)+)(?=[\s,\[\])|=:<]|$)",
            texto,
            re.MULTILINE,
        ):
            for seg in m_grp.group(1).split("/"):
                if not seg:
                    continue
                norm = seg if seg.startswith("-") else f"-{seg}"
                _adicionar(norm)

        # L3: faixas numéricas discretas (-T<0-5>)
        for m_rng in re.finditer(
            r"(?:^|[\s,\[(|])(-[A-Za-z])<(\d+)-(\d+)>",
            texto,
            re.MULTILINE,
        ):
            pref = m_rng.group(1)
            ini, fim = int(m_rng.group(2)), int(m_rng.group(3))
            _adicionar(pref)
            if 0 <= (fim - ini) <= 16:
                for val in range(ini, fim + 1):
                    _adicionar(f"{pref}{val}")

        # L4: flags curtas e multi-caractere (excluindo tokens numéricos e valores colados como -p80/-p1234)
        for m_short in re.finditer(
            r"(?<![A-Za-z0-9_/-])(-[A-Za-z][A-Za-z0-9_-]{0,15})(?![A-Za-z0-9_-])",
            texto,
        ):
            cand = m_short.group(1)
            if re.fullmatch(r"-[A-Za-z]\d+(?:[-.:]\d+)*", cand):
                continue
            _adicionar(cand)

        # L5: agrupamento estilo getopt exclusivamente em blocos "usage:" (ex.: ssh [-46Aa...])
        em_bloco_usage = False
        for linha in texto.splitlines():
            if re.match(r"^\s*usage\s*:", linha, re.IGNORECASE):
                em_bloco_usage = True
            elif em_bloco_usage:
                if not linha.strip() or not re.match(r"^\s+", linha):
                    em_bloco_usage = False
            if not em_bloco_usage:
                continue
            for m_opt in re.finditer(r"\[(-([0-9A-Za-z]{4,}))\]", linha):
                for ch in m_opt.group(2):
                    _adicionar(f"-{ch}")

        return tuple(flags), escolhas

    @staticmethod
    def _extrair_subcomandos_help(help_txt: str, limite: int = 6) -> Tuple[str, ...]:
        """
        Extrai subcomandos de CLIs que separam flags por subcomando (`COMMANDS:` /
        `SUBCOMMANDS:` / `Available Commands:`, ex.: `gobuster dir --help`, `docker`, `git`).
        """
        if not help_txt:
            return ()
        subcomandos: List[str] = []
        ignorados = frozenset({"help", "h", "version", "completion", "completions", "man"})
        em_secao = False
        re_header = re.compile(
            r"^\s*(?:available\s+)?(?:sub)?commands\s*:\s*$", re.IGNORECASE
        )
        re_item = re.compile(r"^\s{1,8}([a-z][a-z0-9_-]{1,20})(?:,\s*[a-z0-9_-]+)?(?:\s{2,}|\t+)\S")
        re_nova_secao = re.compile(r"^[A-Za-z][A-Za-z0-9 _/-]{1,35}:\s*$")
        for linha in str(help_txt).splitlines():
            if re_header.match(linha):
                em_secao = True
                continue
            if not em_secao:
                continue
            if not linha.strip():
                if subcomandos:
                    em_secao = False
                continue
            if re_nova_secao.match(linha) and not linha.startswith((" ", "\t")):
                em_secao = False
                continue
            m_it = re_item.match(linha)
            if m_it:
                cand = m_it.group(1).strip().lower()
                if cand and cand not in ignorados and cand not in subcomandos:
                    subcomandos.append(cand)
                    if len(subcomandos) >= max(1, int(limite)):
                        break
        return tuple(subcomandos)

    def _expandir_flags_subcomandos(
        self,
        binario_exec: str,
        prefixo_args: Sequence[str],
        help_txt_raiz: str,
        flags_atuais: Sequence[str],
        escolhas_atuais: Mapping[str, Sequence[str]],
        timeout_s: float = 2.0,
    ) -> Tuple[Tuple[str, ...], Dict[str, Tuple[str, ...]], str, Tuple[str, ...]]:
        """
        Expande flags de subcomandos via `<bin> [prefixo] <subcmd> --help` de forma
        agnóstica à ferramenta (sem hardcode de nomes).
        """
        subcmds = self._extrair_subcomandos_help(help_txt_raiz, limite=6)
        if not subcmds:
            return (
                tuple(flags_atuais),
                {k: tuple(v) for k, v in escolhas_atuais.items()},
                help_txt_raiz,
                (),
            )
        vistos_fl: List[str] = [fl for fl in flags_atuais if not self._eh_flag_ruido_obsoleta(fl)]
        vistos_set = set(vistos_fl)
        esc_out: Dict[str, Tuple[str, ...]] = {k: tuple(v) for k, v in escolhas_atuais.items()}
        expandidos: List[str] = []
        blocos_extra: List[str] = []
        to_sub = max(0.5, min(2.0, float(timeout_s)))

        for sc in subcmds:
            try:
                res_sc = self._executar_introspeccao_local_segura(
                    binario=binario_exec,
                    flags_ajuda=("--help",),
                    subcomando=sc,
                    prefixo_args=prefixo_args,
                    timeout_s=to_sub,
                )
            except ValueError as exc_sc:
                logger.debug("[TOOL-HELP] Subcomando '%s' ignorado em introspecção segura: %s", sc, exc_sc)
                continue
            txt_sc = f"{res_sc.stdout or ''}\n{res_sc.stderr or ''}".strip()
            if not txt_sc:
                continue
            fl_sc, esc_sc = self.parsear_help(txt_sc)
            ganhou = False
            for fl_item in fl_sc:
                if not self._eh_flag_ruido_obsoleta(fl_item) and fl_item not in vistos_set:
                    vistos_fl.append(fl_item)
                    vistos_set.add(fl_item)
                    ganhou = True
            for k_e, v_e in esc_sc.items():
                if k_e not in esc_out:
                    esc_out[k_e] = tuple(v_e)
                    ganhou = True
            if ganhou:
                expandidos.append(sc)
                blocos_extra.append(f"\n--- SUBCMD {sc} --help ---\n{txt_sc[:3000]}")

        if not expandidos:
            return tuple(vistos_fl), esc_out, help_txt_raiz, ()
        cabecalho = f"[SUBCMDS_EXPANDIDOS: {','.join(expandidos)}]\n"
        help_combinado = (cabecalho + help_txt_raiz + "".join(blocos_extra))[:24576]
        return tuple(vistos_fl), esc_out, help_combinado, tuple(expandidos)

    def registrar_ferramenta(
        self,
        nome: str,
        binario: str,
        usar_help: bool = True,
        flags_help: Sequence[str] = ("--help",),
        timeout_s: float = 5.0,
        descricao: str = "",
        prefixo_args: Sequence[str] = (),
        aceita_alvo_posicional: Optional[bool] = None,
    ) -> FichaFerramentaCLI:
        """Cataloga ferramenta no `tool_registry` descobrindo flags via `--help`/`-h` real quando ativo."""
        nome_limpo = str(nome or "").strip()
        bin_limpo = str(binario or "").strip()
        if not nome_limpo or not bin_limpo:
            raise ValueError("nome e binario são obrigatórios em registrar_ferramenta.")

        caminho_res = self._resolver_executavel(bin_limpo) or ""
        flags_desc: Tuple[str, ...] = tuple()
        escolhas: Dict[str, Tuple[str, ...]] = {}
        help_txt = ""

        if usar_help and caminho_res:
            res_h = self._executar_introspeccao_local_segura(
                binario=bin_limpo,
                flags_ajuda=flags_help,
                prefixo_args=prefixo_args,
                timeout_s=timeout_s,
            )
            help_txt = f"{res_h.stdout or ''}\n{res_h.stderr or ''}".strip()
            flags_desc, escolhas = self.parsear_help(help_txt)
            if (
                tuple(flags_help) == ("--help",)
                and "--help all" in help_txt.lower()
            ):
                res_all = self._executar_introspeccao_local_segura(
                    binario=bin_limpo,
                    flags_ajuda=("--help", "all"),
                    prefixo_args=prefixo_args,
                    timeout_s=timeout_s,
                )
                help_txt_all = f"{res_all.stdout or ''}\n{res_all.stderr or ''}".strip()
                flags_all, esc_all = self.parsear_help(help_txt_all)
                if len(flags_all) > len(flags_desc):
                    help_txt = help_txt_all
                    vistos_fl: List[str] = list(flags_desc)
                    vistos_set = set(vistos_fl)
                    for fl_a in flags_all:
                        if fl_a not in vistos_set:
                            vistos_fl.append(fl_a)
                            vistos_set.add(fl_a)
                    flags_desc = tuple(vistos_fl)
                    escolhas = dict(escolhas)
                    escolhas.update(esc_all)
            if (
                tuple(flags_help) == ("--help",)
                and len(flags_desc) <= 10
                and "[SUBCMDS_EXPANDIDOS:" not in help_txt
            ):
                flags_sub, esc_sub, help_sub, sub_exp = self._expandir_flags_subcomandos(
                    binario_exec=bin_limpo,
                    prefixo_args=prefixo_args,
                    help_txt_raiz=help_txt,
                    flags_atuais=flags_desc,
                    escolhas_atuais=escolhas,
                    timeout_s=min(2.0, timeout_s),
                )
                if sub_exp and len(flags_sub) > len(flags_desc):
                    flags_desc = flags_sub
                    escolhas = esc_sub
                    help_txt = help_sub
            if (
                not flags_desc
                and (res_h.returncode != 0 or not help_txt.strip())
                and tuple(flags_help) == ("--help",)
            ):
                res_h2 = self._executar_introspeccao_local_segura(
                    binario=bin_limpo,
                    flags_ajuda=("-h",),
                    prefixo_args=prefixo_args,
                    timeout_s=timeout_s,
                )
                help_txt_2 = f"{res_h2.stdout or ''}\n{res_h2.stderr or ''}".strip()
                flags_2, esc_2 = self.parsear_help(help_txt_2)
                if flags_2 and not (res_h2.returncode != 0 and flags_2 == ("-h",)):
                    help_txt = help_txt_2
                    flags_desc = flags_2
                    escolhas = esc_2

        pos_flag = (
            bool(aceita_alvo_posicional)
            if aceita_alvo_posicional is not None
            else self._inferir_aceita_alvo_posicional(nome_limpo, bin_limpo, help_txt)
        )

        prefixo_tupla = tuple(str(x) for x in prefixo_args)
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        usos_cur = 0
        suc_cur = 0
        if self.db_gateway is not None:
            escolhas_ser = {k: list(v) for k, v in escolhas.items()}
            with self.db_gateway.transacao_escrita() as conn:
                conn.execute(
                    """
                    INSERT INTO tool_registry (
                        nome, binario, caminho_resolvido, descricao,
                        flags_descobertas_json, escolhas_json, help_bruto,
                        prefixo_args_json, aceita_alvo_posicional, usos, sucessos, atualizado_em
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                    ON CONFLICT(nome) DO UPDATE SET
                        binario = excluded.binario,
                        caminho_resolvido = excluded.caminho_resolvido,
                        descricao = CASE WHEN excluded.descricao != '' THEN excluded.descricao ELSE tool_registry.descricao END,
                        flags_descobertas_json = excluded.flags_descobertas_json,
                        escolhas_json = excluded.escolhas_json,
                        help_bruto = excluded.help_bruto,
                        prefixo_args_json = excluded.prefixo_args_json,
                        aceita_alvo_posicional = excluded.aceita_alvo_posicional,
                        atualizado_em = excluded.atualizado_em
                    """,
                    (
                        nome_limpo,
                        bin_limpo,
                        caminho_res,
                        descricao,
                        json.dumps(list(flags_desc)),
                        json.dumps(escolhas_ser, ensure_ascii=False),
                        help_txt[:24576],
                        json.dumps(list(prefixo_tupla), ensure_ascii=False),
                        1 if pos_flag else 0,
                        agora,
                    ),
                )
                row = conn.execute(
                    "SELECT usos, sucessos FROM tool_registry WHERE nome = ?", (nome_limpo,)
                ).fetchone()
                if row:
                    usos_cur, suc_cur = int(row[0]), int(row[1])

        exemplos = (f"{bin_limpo} {' '.join(prefixo_tupla)} {' '.join(flags_desc[:3])}".strip(),) if flags_desc else tuple()
        return FichaFerramentaCLI(
            nome=nome_limpo,
            binario=bin_limpo,
            caminho_resolvido=caminho_res,
            flags_descobertas=flags_desc,
            escolhas_por_flag=escolhas,
            exemplos_uso=exemplos,
            usos=usos_cur,
            sucessos=suc_cur,
            prefixo_args=prefixo_tupla,
            aceita_alvo_posicional=pos_flag,
        )

    @staticmethod
    def _row_para_ficha(row: Tuple[Any, ...]) -> FichaFerramentaCLI:
        escolhas_raw = json.loads(str(row[3] or "{}"))
        escolhas = {str(k): tuple(str(x) for x in v) for k, v in escolhas_raw.items()}
        flags = tuple(str(x) for x in json.loads(str(row[2] or "[]")))
        prefixo = (
            tuple(str(x) for x in json.loads(str(row[7] or "[]")))
            if len(row) > 7
            else ()
        )
        aceita_pos = bool(int(row[8])) if len(row) > 8 and row[8] is not None else True
        prefixo_str = f" {' '.join(prefixo)}" if prefixo else ""
        return FichaFerramentaCLI(
            nome=str(row[0]),
            binario=str(row[1]),
            caminho_resolvido=str(row[4] or ""),
            flags_descobertas=flags,
            escolhas_por_flag=escolhas,
            exemplos_uso=(f"{row[1]}{prefixo_str} {' '.join(flags[:3])}".strip(),) if flags else tuple(),
            usos=int(row[5] or 0),
            sucessos=int(row[6] or 0),
            prefixo_args=prefixo,
            aceita_alvo_posicional=aceita_pos,
        )

    def obter_ferramenta(self, nome: str) -> Optional[FichaFerramentaCLI]:
        if self.db_gateway is None:
            return None

        def _ler(conn: sqlite3.Connection) -> Optional[FichaFerramentaCLI]:
            row = conn.execute(
                """
                SELECT nome, binario, flags_descobertas_json, escolhas_json,
                       caminho_resolvido, usos, sucessos, prefixo_args_json,
                       aceita_alvo_posicional
                FROM tool_registry WHERE nome = ?
                """,
                (nome,),
            ).fetchone()
            return self._row_para_ficha(row) if row else None

        return self.db_gateway.executar_leitura(_ler)

    def listar_ferramentas(self) -> List[FichaFerramentaCLI]:
        if self.db_gateway is None:
            return []

        def _ler(conn: sqlite3.Connection) -> List[FichaFerramentaCLI]:
            rows = conn.execute(
                """
                SELECT nome, binario, flags_descobertas_json, escolhas_json,
                       caminho_resolvido, usos, sucessos, prefixo_args_json,
                       aceita_alvo_posicional
                FROM tool_registry ORDER BY nome ASC
                """
            ).fetchall()
            return [self._row_para_ficha(r) for r in rows]

        return self.db_gateway.executar_leitura(_ler)

    def verificar_catalogo_inicial_rapido(self) -> int:
        """Leitura rápida WAL (< 10 ms) do total de ferramentas em `tool_registry` sem subprocessos."""
        if self.db_gateway is None:
            return 0

        def _contar(conn: sqlite3.Connection) -> int:
            row = conn.execute("SELECT COUNT(*) FROM tool_registry").fetchone()
            return int(row[0] or 0) if row else 0

        return self.db_gateway.executar_leitura(_contar)

    @staticmethod
    def _eh_flag_ruido_obsoleta(flag: str) -> bool:
        """Identifica flags-lixo de parsers legados (ex.: `-p22`, `-p1-65535`, `-p80`, `-p1234`), preservando `-T0..-T5`."""
        fl = str(flag or "").strip()
        if fl in ("-T0", "-T1", "-T2", "-T3", "-T4", "-T5"):
            return False
        return bool(re.fullmatch(r"-[A-Za-z]\d+(?:[-.:]\d+)*", fl))

    def reparsear_flags_cacheadas_se_obsoletas(self) -> int:
        """
        Limpa flags antigas poluídas (`-p22`, `-p1-65535`, `-p80`, `-p1234`) já gravadas
        no `tool_registry` reprocessando `help_bruto` com `parsear_help()` atual (zero subprocessos),
        preservando integralmente `usos` e `sucessos`.
        """
        if self.db_gateway is None:
            return 0

        def _ler_candidatos(conn: sqlite3.Connection) -> List[Tuple[str, str, str, str, str, str, str]]:
            rows = conn.execute(
                """
                SELECT nome, flags_descobertas_json, escolhas_json, help_bruto,
                       binario, caminho_resolvido, prefixo_args_json
                FROM tool_registry
                """
            ).fetchall()
            return [
                (
                    str(r[0]),
                    str(r[1] or "[]"),
                    str(r[2] or "{}"),
                    str(r[3] or ""),
                    str(r[4] or ""),
                    str(r[5] or ""),
                    str(r[6] or "[]"),
                )
                for r in rows
            ]

        linhas = self.db_gateway.executar_leitura(_ler_candidatos)
        atualizacoes: List[Tuple[str, str, str, str, str]] = []
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for nome, flags_json, escolhas_json, help_bruto, binario_r, caminho_r, prefixo_json in linhas:
            try:
                flags_atuais = [str(x) for x in json.loads(flags_json)]
            except (json.JSONDecodeError, TypeError):
                flags_atuais = []
            tem_ruido = any(self._eh_flag_ruido_obsoleta(fl) for fl in flags_atuais)
            precisa_help_all = "--help all" in help_bruto.lower() and bool(caminho_r) and Path(caminho_r).is_file()
            precisa_subcmds = (
                "[SUBCMDS_EXPANDIDOS:" not in help_bruto
                and len(flags_atuais) <= 10
                and bool(self._extrair_subcomandos_help(help_bruto))
                and bool(caminho_r)
                and Path(caminho_r).is_file()
            )
            if not tem_ruido and not precisa_help_all and not precisa_subcmds:
                continue
            help_bruto_out = help_bruto
            if precisa_help_all:
                try:
                    pref_args = [str(x) for x in json.loads(prefixo_json or "[]")]
                except (json.JSONDecodeError, TypeError):
                    pref_args = []
                res_all = self._executar_introspeccao_local_segura(
                    binario=binario_r or caminho_r,
                    flags_ajuda=("--help", "all"),
                    prefixo_args=pref_args,
                    timeout_s=2.0,
                )
                help_all_txt = f"{res_all.stdout or ''}\n{res_all.stderr or ''}".strip()
                flags_all_t, esc_all = self.parsear_help(help_all_txt)
                if len(flags_all_t) > len(flags_atuais):
                    help_bruto_out = help_all_txt[:24576]
                    vistos_up: List[str] = [fl for fl in flags_atuais if not self._eh_flag_ruido_obsoleta(fl)]
                    vistos_up_set = set(vistos_up)
                    for fl_a in flags_all_t:
                        if not self._eh_flag_ruido_obsoleta(fl_a) and fl_a not in vistos_up_set:
                            vistos_up.append(fl_a)
                            vistos_up_set.add(fl_a)
                    novas_flags = vistos_up
                    try:
                        esc_base = json.loads(escolhas_json) if escolhas_json else {}
                    except (json.JSONDecodeError, TypeError):
                        esc_base = {}
                    if isinstance(esc_base, dict):
                        for k_e, v_e in esc_all.items():
                            esc_base[k_e] = list(v_e)
                        escolhas_out = json.dumps(esc_base, ensure_ascii=False)
                    else:
                        escolhas_out = json.dumps({k: list(v) for k, v in esc_all.items()}, ensure_ascii=False)
                else:
                    novas_flags = [fl for fl in flags_atuais if not self._eh_flag_ruido_obsoleta(fl)]
                    escolhas_out = escolhas_json
            elif precisa_subcmds:
                try:
                    pref_args_s = [str(x) for x in json.loads(prefixo_json or "[]")]
                except (json.JSONDecodeError, TypeError):
                    pref_args_s = []
                try:
                    esc_base_s = json.loads(escolhas_json) if escolhas_json else {}
                except (json.JSONDecodeError, TypeError):
                    esc_base_s = {}
                esc_base_map = esc_base_s if isinstance(esc_base_s, dict) else {}
                fl_sub_t, esc_sub_m, help_sub_out, sub_exp = self._expandir_flags_subcomandos(
                    binario_exec=binario_r or caminho_r,
                    prefixo_args=pref_args_s,
                    help_txt_raiz=help_bruto,
                    flags_atuais=flags_atuais,
                    escolhas_atuais=esc_base_map,
                    timeout_s=2.0,
                )
                if sub_exp and len(fl_sub_t) > len(flags_atuais):
                    novas_flags = list(fl_sub_t)
                    escolhas_out = json.dumps({k: list(v) for k, v in esc_sub_m.items()}, ensure_ascii=False)
                    help_bruto_out = help_sub_out
                else:
                    novas_flags = [fl for fl in flags_atuais if not self._eh_flag_ruido_obsoleta(fl)]
                    escolhas_out = escolhas_json
                    help_bruto_out = f"[SUBCMDS_EXPANDIDOS: none]\n{help_bruto}"[:24576]
            elif help_bruto.strip():
                novas_flags_t, novas_escolhas = self.parsear_help(help_bruto)
                novas_flags = [fl for fl in novas_flags_t if not self._eh_flag_ruido_obsoleta(fl)]
                novas_esc_ser = {k: list(v) for k, v in novas_escolhas.items()}
                escolhas_out = json.dumps(novas_esc_ser, ensure_ascii=False)
            else:
                novas_flags = [fl for fl in flags_atuais if not self._eh_flag_ruido_obsoleta(fl)]
                escolhas_out = escolhas_json
            if novas_flags != flags_atuais or help_bruto_out != help_bruto:
                atualizacoes.append(
                    (json.dumps(novas_flags, ensure_ascii=False), escolhas_out, help_bruto_out, agora, nome)
                )

        if not atualizacoes:
            return 0
        with self.db_gateway.transacao_escrita() as conn:
            conn.executemany(
                """
                UPDATE tool_registry
                SET flags_descobertas_json = ?,
                    escolhas_json = ?,
                    help_bruto = ?,
                    atualizado_em = ?
                WHERE nome = ?
                """,
                atualizacoes,
            )
        return len(atualizacoes)

    _WORDLIST_WEB_PADRAO: Tuple[str, ...] = (
        "admin",
        "administrator",
        "login",
        "signin",
        "logout",
        "dashboard",
        "panel",
        "portal",
        "console",
        "api",
        "api/v1",
        "api/v2",
        "v1",
        "v2",
        "graphql",
        "swagger",
        "swagger-ui",
        "openapi.json",
        "docs",
        "health",
        "status",
        "metrics",
        "info",
        "debug",
        "actuator",
        "actuator/health",
        "actuator/env",
        "robots.txt",
        "sitemap.xml",
        ".well-known/security.txt",
        ".env",
        ".git/HEAD",
        ".htaccess",
        "config",
        "config.php",
        "web.config",
        "backup",
        "backups",
        "backup.zip",
        "dump.sql",
        "db",
        "database",
        "uploads",
        "files",
        "static",
        "assets",
        "private",
        "internal",
        "secret",
        "secrets",
        "test",
        "dev",
        "staging",
        "server-status",
        "phpinfo.php",
        "wp-login.php",
        "wp-admin",
        "cgi-bin",
        "manager",
        "package.json",
        "composer.json",
    )

    _CAMINHOS_WORDLIST_SISTEMA: Tuple[str, ...] = (
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/ffuf/wordlist.txt",
    )

    @staticmethod
    def _obter_raiz_repositorio() -> Path:
        """Retorna a raiz do repositório HIVEMIND independente do caminho de `--db` ou do CWD."""
        return Path(__file__).resolve().parent.parent

    @classmethod
    def _caminho_wordlist_padrao_repositorio(cls) -> Path:
        """Retorna o caminho canônico de `Artefatos_Lab/wordlists/web_padrao.txt` na raiz do projeto."""
        return cls._obter_raiz_repositorio() / "Artefatos_Lab" / "wordlists" / "web_padrao.txt"

    def resolver_caminho_wordlist(self, caminho_wl: str) -> Optional[Path]:
        """
        Resolve caminho de wordlist de forma independente de `--db` e do diretório atual:
        1) Caminho customizado/absoluto ou relativo ao CWD, se existir e for legível;
        2) Caminho relativo resolvido na raiz do repositório (`<repo>/<caminho_wl>`) sem traversal (`..`);
        3) Fallback em `<obter_diretorio_artefatos_lab()>` para compatibilidade com laboratórios isolados;
        4) Para `web_padrao.txt` (incluindo caminhos obsoletos ligados a `--db /tmp/...`), prioriza a raiz do projeto.
        """
        bruto = str(caminho_wl or "").strip()
        if not bruto:
            return None
        p_raw = Path(bruto)
        if p_raw.is_file() and os.access(str(p_raw), os.R_OK):
            return p_raw

        if not p_raw.is_absolute() and ".." not in p_raw.parts:
            cand_repo = self._obter_raiz_repositorio() / p_raw
            if cand_repo.is_file() and os.access(str(cand_repo), os.R_OK):
                return cand_repo
            dir_lab = self.obter_diretorio_artefatos_lab()
            for cand_lab in (dir_lab / p_raw, dir_lab / "wordlists" / p_raw.name):
                if cand_lab.is_file() and os.access(str(cand_lab), os.R_OK):
                    return cand_lab

        if p_raw.name == "web_padrao.txt":
            p_repo = self._caminho_wordlist_padrao_repositorio()
            if p_repo.is_file() and os.access(str(p_repo), os.R_OK):
                return p_repo
            p_lab = self.obter_diretorio_artefatos_lab() / "wordlists" / "web_padrao.txt"
            if p_lab.is_file() and os.access(str(p_lab), os.R_OK):
                return p_lab
        return None

    def garantir_wordlist_local(self, forcar_recriar: bool = False) -> Path:
        """
        Retorna a wordlist local compacta `Artefatos_Lab/wordlists/web_padrao.txt` (`0o640`),
        priorizando a raiz do repositório (independente de `--db`) quando não há raiz isolada
        explicitamente fixada (`_raiz_segura_lab is None`), com fallback compatível em `db_dir`.
        """
        if not forcar_recriar and self._raiz_segura_lab is None:
            p_repo = self._caminho_wordlist_padrao_repositorio()
            if p_repo.is_file() and os.access(str(p_repo), os.R_OK):
                return p_repo
        destino = self.obter_diretorio_artefatos_lab() / "wordlists" / "web_padrao.txt"
        if destino.is_file() and not forcar_recriar:
            return destino
        os.makedirs(destino.parent, mode=0o750, exist_ok=True)
        conteudo = ("\n".join(self._WORDLIST_WEB_PADRAO) + "\n").encode("utf-8")
        staging = destino.parent / f".{destino.name}.{os.getpid()}.{threading.get_ident()}.staging"
        try:
            fd = os.open(str(staging), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
            try:
                view = memoryview(conteudo)
                escrito = 0
                while escrito < len(conteudo):
                    n = os.write(fd, view[escrito:])
                    if n <= 0:
                        raise OSError("Escrita interrompida ao criar wordlist local.")
                    escrito += n
                os.fsync(fd)
            finally:
                os.close(fd)
            if sys.platform != "win32":
                os.chmod(str(staging), 0o640)
            os.replace(str(staging), str(destino))
        finally:
            if staging.exists():
                try:
                    os.unlink(str(staging))
                except OSError as exc:
                    logger.debug("Falha ao remover staging wordlist %s: %s", staging, exc)
        return destino

    def localizar_wordlist_web(self, preferir_sistema: bool = True) -> Path:
        """Retorna wordlist web existente no sistema ou garante `Artefatos_Lab/wordlists/web_padrao.txt`."""
        if preferir_sistema:
            for cand in self._CAMINHOS_WORDLIST_SISTEMA:
                p = Path(cand)
                if p.is_file() and os.access(str(p), os.R_OK):
                    return p
        return self.garantir_wordlist_local()

    def validar_prerequisitos_ferramenta(
        self,
        ferramenta: str,
        args: Sequence[str],
        alvo_recurso: str = "",
    ) -> Optional[str]:
        """
        Valida pré-requisitos operacionais antes do spawn cego para evitar erros determinísticos
        (ex.: `ffuf`/`gobuster` sem wordlist ou sem `FUZZ`, `hydra` sem credenciais, `sqlmap` sem alvo).
        Retorna `None` se pronto, ou mensagem acionável com o caminho da wordlist local pronta.
        """
        nome = Path(str(ferramenta or "")).stem.lower()
        args_s = [str(a) for a in args if str(a) != ""]

        def _extrair_flag_valor(flags: Tuple[str, ...]) -> Optional[str]:
            for idx, tok in enumerate(args_s):
                for fl in flags:
                    if tok == fl and idx + 1 < len(args_s):
                        return args_s[idx + 1]
                    if tok.startswith(f"{fl}="):
                        return tok.split("=", 1)[1]
                    if len(fl) == 2 and tok.startswith(fl) and len(tok) > 2:
                        return tok[2:]
            return None

        if nome == "ffuf":
            wl = _extrair_flag_valor(("-w", "--wordlist"))
            url = _extrair_flag_valor(("-u", "--url"))
            tem_fuzz = any("FUZZ" in tok for tok in args_s)
            faltas: List[str] = []
            if not wl:
                wl_sug = self.localizar_wordlist_web()
                faltas.append(f"wordlist ausente (use -w {wl_sug})")
            else:
                wl_path = wl.split(":", 1)[0]
                if self.resolver_caminho_wordlist(wl_path) is None:
                    wl_sug = self.localizar_wordlist_web()
                    faltas.append(f"wordlist inexistente '{wl_path}' (use -w {wl_sug})")
            if not url:
                alvo_h = str(alvo_recurso or "<alvo>").strip() or "<alvo>"
                url_sug = alvo_h if re.match(r"^https?://", alvo_h, re.IGNORECASE) else f"http://{alvo_h}"
                url_sug = re.sub(r"^(https?://)+", r"\1", url_sug, flags=re.IGNORECASE)
                if "FUZZ" not in url_sug:
                    url_sug = url_sug.rstrip("/") + "/FUZZ"
                faltas.append(f"URL ausente (use -u {url_sug})")
            elif re.search(r"https?://https?://", url, re.IGNORECASE):
                url_corr = re.sub(r"^(https?://)+", r"\1", url, flags=re.IGNORECASE)
                faltas.append(f"URL malformada com esquema duplicado '{url}' (use -u {url_corr})")
            elif not tem_fuzz:
                faltas.append("keyword 'FUZZ' ausente na URL/argumentos")
            if faltas:
                return f"[PREREQ-VETO] Pré-requisito ausente para 'ffuf': {'; '.join(faltas)}."
            return None

        if nome == "gobuster":
            subcmd = next((t.lower() for t in args_s if not t.startswith("-")), "")
            if subcmd in ("", "dir", "dns", "vhost", "fuzz"):
                wl = _extrair_flag_valor(("-w", "--wordlist"))
                url = _extrair_flag_valor(("-u", "--url"))
                faltas_g: List[str] = []
                if not subcmd:
                    faltas_g.append("subcomando ausente (ex.: dir)")
                if not wl or self.resolver_caminho_wordlist(wl) is None:
                    wl_sug = self.localizar_wordlist_web()
                    faltas_g.append(f"wordlist válida ausente (use -w {wl_sug})")
                if subcmd in ("", "dir", "vhost", "fuzz") and not url:
                    alvo_h = str(alvo_recurso or "<alvo>").strip() or "<alvo>"
                    url_sug_g = alvo_h if re.match(r"^https?://", alvo_h, re.IGNORECASE) else f"http://{alvo_h}"
                    url_sug_g = re.sub(r"^(https?://)+", r"\1", url_sug_g, flags=re.IGNORECASE)
                    faltas_g.append(f"URL ausente (use -u {url_sug_g})")
                elif url and re.search(r"https?://https?://", url, re.IGNORECASE):
                    url_corr_g = re.sub(r"^(https?://)+", r"\1", url, flags=re.IGNORECASE)
                    faltas_g.append(f"URL malformada com esquema duplicado '{url}' (use -u {url_corr_g})")
                if faltas_g:
                    return f"[PREREQ-VETO] Pré-requisito ausente para 'gobuster': {'; '.join(faltas_g)}."
            return None

        if nome == "sqlmap":
            tem_alvo_sql = any(
                t in ("-u", "--url", "-r", "-m", "-l", "--wizard", "--version", "-h", "--help")
                or t.startswith(("--url=", "-u"))
                for t in args_s
            )
            if not tem_alvo_sql:
                return "[PREREQ-VETO] Pré-requisito ausente para 'sqlmap': informe -u <URL>, -r <arquivo> ou -m <lista>."
            return None

        if nome == "hydra":
            tem_cred = any(t in ("-l", "-L", "-p", "-P", "-C", "-h", "--help") for t in args_s)
            if not tem_cred:
                return "[PREREQ-VETO] Pré-requisito ausente para 'hydra': informe credenciais (-l/-L e -p/-P ou -C)."
            return None

        if nome in ("ncat", "nc"):
            if any(t in ("-h", "--help", "--version", "-l", "--listen") for t in args_s):
                return None
            flags_com_valor_nc = {
                "-w", "-i", "-d", "-m", "-p", "-s", "-o", "-x", "-e", "-c",
                "--wait", "--idle-timeout", "--delay", "--max-conns",
                "--source-port", "--source", "--output", "--proxy",
                "--proxy-type", "--proxy-auth", "--exec", "--sh-exec",
            }
            tem_porta_nc = False
            idx_nc = 0
            while idx_nc < len(args_s):
                tok_nc = args_s[idx_nc]
                if tok_nc in flags_com_valor_nc:
                    idx_nc += 2
                    continue
                if tok_nc.startswith("-"):
                    idx_nc += 1
                    continue
                m_porta_nc = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", tok_nc)
                if m_porta_nc:
                    p1 = int(m_porta_nc.group(1))
                    p2 = int(m_porta_nc.group(2)) if m_porta_nc.group(2) else p1
                    if 1 <= p1 <= 65535 and 1 <= p2 <= 65535 and p1 <= p2:
                        tem_porta_nc = True
                        break
                idx_nc += 1
            if not tem_porta_nc:
                from urllib.parse import urlsplit

                alvo_raw_nc = str(alvo_recurso or "<alvo>").strip() or "<alvo>"
                alvo_h = alvo_raw_nc
                porta_sug = "80"
                if "://" in alvo_raw_nc:
                    p_nc = urlsplit(alvo_raw_nc)
                    if p_nc.hostname:
                        alvo_h = p_nc.hostname
                    if p_nc.port:
                        porta_sug = str(int(p_nc.port))
                    elif p_nc.scheme == "https":
                        porta_sug = "443"
                elif alvo_raw_nc.count(":") == 1 and alvo_raw_nc.split(":", 1)[1].isdigit():
                    alvo_h, porta_sug = alvo_raw_nc.split(":", 1)
                elif "/" in alvo_raw_nc and not re.search(r"/\d{1,2}$", alvo_raw_nc):
                    alvo_h = alvo_raw_nc.split("/", 1)[0]
                nota_p_nc = (
                    " ATENCAO: no ncat, '-p' define porta de ORIGEM local (source port), nao a porta de destino!"
                    if "-p" in args_s
                    else ""
                )
                return (
                    f"[PREREQ-VETO] Pré-requisito ausente para '{nome}': informe a porta alvo posicional "
                    f"(ex.: args=['-v', '-z', '-w', '2', '{alvo_h}', '{porta_sug}'] ou use nmap/curl).{nota_p_nc}"
                )
            return None

        return None

    def autodescobrir_ferramentas_path(
        self,
        candidatos: Optional[Sequence[str]] = None,
        aprender_help: bool = True,
        timeout_help_s: float = 1.5,
    ) -> Tuple[FichaFerramentaCLI, ...]:
        """
        Descobre idempotentemente utilitários presentes no `$PATH` sem reexecutar `--help`
        nem zerar `usos`/`sucessos` de ferramentas já catalogadas com mesmo caminho resolvido.
        Limpa automaticamente caches antigos com flags-ruído via `reparsear_flags_cacheadas_se_obsoletas()`.
        """
        if aprender_help:
            try:
                self.reparsear_flags_cacheadas_se_obsoletas()
            except (sqlite3.Error, ValueError, OSError) as exc:
                logger.debug("[TOOL-DISCOVERY] Reparse de flags obsoletas ignorado: %s", exc)
        lista = tuple(candidatos) if candidatos is not None else _CATALOGO_CANDIDATOS_PATH
        descobertas: List[FichaFerramentaCLI] = []
        for nome_raw in lista:
            nome = str(nome_raw or "").strip()
            if not nome:
                continue
            caminho = self._resolver_executavel(nome)
            if not caminho:
                continue
            existente = self.obter_ferramenta(nome)
            if (
                existente is not None
                and existente.caminho_resolvido == caminho
                and (not aprender_help or len(existente.flags_descobertas) > 0)
            ):
                descobertas.append(existente)
                continue
            try:
                ficha = self.registrar_ferramenta(
                    nome=nome,
                    binario=caminho,
                    usar_help=aprender_help,
                    timeout_s=max(0.2, float(timeout_help_s)),
                )
                descobertas.append(ficha)
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                logger.warning("[TOOL-DISCOVERY] Falha ao catalogar '%s': %s", nome, exc)
        if candidatos is None:
            try:
                ficha_lab = self.registrar_ferramenta_interna_escritor_lab()
                descobertas.append(ficha_lab)
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                logger.warning("[TOOL-DISCOVERY] Falha ao registrar 'escritor_lab': %s", exc)
        return tuple(descobertas)

    def esquecer_ferramenta(self, nome: str) -> bool:
        if self.db_gateway is None:
            return False
        with self.db_gateway.transacao_escrita() as conn:
            cur = conn.execute("DELETE FROM tool_registry WHERE nome = ?", (nome,))
            conn.execute("DELETE FROM tool_learn_memory WHERE nome_tool = ?", (nome,))
            return int(cur.rowcount) > 0

    @staticmethod
    def validar_argumentos_anti_injection(
        args_propostos: Sequence[str],
        ficha: Optional[FichaFerramentaCLI] = None,
    ) -> Optional[str]:
        """
        PEP anti-injection obrigatória:
        - Proíbe metacaracteres de shell / NUL;
        - Exige que toda flag (`-*`) esteja estritamente na whitelist `--help` da ferramenta
          ou seja flag curta conhecida combinada com sufixo numérico/porta linear O(n) (`-p80,443`, `-p-`, `-T4`);
        - Exige valores dentro de `escolhas_por_flag` quando restritos.
        """
        for tok in args_propostos:
            tok_s = str(tok)
            if any(meta in tok_s for meta in _METACARACTERES_INJECTION):
                return f"Metacaractere proibido detectado no argumento {tok_s!r}"

        if ficha is None:
            return None

        flags_permitidas = set(ficha.flags_descobertas)
        idx = 0
        while idx < len(args_propostos):
            tok = str(args_propostos[idx])
            if tok.startswith("-"):
                if "=" in tok:
                    flag_nome = tok.split("=", 1)[0]
                    if flag_nome not in flags_permitidas:
                        return f"Flag '{flag_nome}' ausente na gramática --help de '{ficha.nome}'"
                elif tok not in flags_permitidas:
                    if not tok.startswith("--") and len(tok) > 2 and tok[:2] in flags_permitidas:
                        sufixo = tok[2:]
                        eh_bundle_posix = (
                            sufixo.isascii()
                            and sufixo.isalpha()
                            and all(f"-{ch}" in flags_permitidas for ch in tok[1:])
                        )
                        if eh_bundle_posix:
                            flag_nome = f"-{tok[-1]}"
                        elif (
                            sufixo.strip("0123456789TU,:-") != ""
                            or _RE_SUFIXO_CURTO_NUMERICO.fullmatch(sufixo) is None
                        ):
                            return (
                                f"Flag combinada inválida/não permitida no --help: "
                                f"{tok!r} (ferramenta '{ficha.nome}')"
                            )
                        else:
                            flag_nome = tok[:2]
                    else:
                        return f"Flag '{tok}' ausente na gramática --help de '{ficha.nome}'"
                else:
                    flag_nome = tok

                if flag_nome in ficha.escolhas_por_flag:
                    opcoes = ficha.escolhas_por_flag[flag_nome]
                    val = tok.split("=", 1)[1] if "=" in tok else (
                        str(args_propostos[idx + 1]) if idx + 1 < len(args_propostos) else ""
                    )
                    if opcoes and val and val not in opcoes:
                        return f"Valor {val!r} fora de {opcoes} para flag '{flag_nome}'"
            idx += 1
        return None

    def _registrar_learn_memory(
        self,
        nome_tool: str,
        cmd: Sequence[str],
        causa: CausaErroTerminal,
        stderr_txt: str,
        reflexao: str,
        flags_banidas: Sequence[str],
        flags_corrigidas: Sequence[str],
        sucesso: Optional[bool] = None,
    ) -> None:
        if self.db_gateway is None:
            return
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT INTO tool_learn_memory (
                    nome_tool, cmd_json, causa_erro, stderr_resumo,
                    reflexao_texto, flags_banidas_json, flags_corrigidas_json, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nome_tool,
                    json.dumps(list(cmd), ensure_ascii=False),
                    causa.value,
                    stderr_txt[:512],
                    reflexao[:512],
                    json.dumps(list(flags_banidas), ensure_ascii=False),
                    json.dumps(list(flags_corrigidas), ensure_ascii=False),
                    agora,
                ),
            )
            if sucesso is not None:
                conn.execute(
                    """
                    UPDATE tool_registry
                    SET usos = usos + 1,
                        sucessos = sucessos + ?,
                        atualizado_em = ?
                    WHERE nome = ?
                    """,
                    (1 if sucesso else 0, agora, nome_tool),
                )

    def aprender_e_executar(
        self,
        nome_tool: str,
        args_iniciais: Sequence[str],
        alvo_recurso: str = "local",
        max_tentativas: int = 3,
        timeout_s: float = 10.0,
        exigir_json: bool = False,
        binario_fallback: Optional[str] = None,
        prefixo_args: Sequence[str] = (),
        *,
        porta: Optional[int] = None,
        consumir_cota: bool = True,
        flags_banidas_iniciais: Sequence[str] = (),
        memoria_coletiva: Optional[Any] = None,
    ) -> Tuple[ResultadoExecucaoTerminal, FichaFerramentaCLI, Optional[Any]]:
        """
        Executa ciclo `tool learn` (Reflexion — Shinn et al., 2023) sobre ferramenta
        cadastrada (ou cadastra via `--help`):
        - Propaga `porta` e `consumir_cota` ao `PolicyEngine` (fail-closed);
        - Combina anticorpos herdados (`flags_banidas_iniciais` + `tool_learn_memory`),
          `--help` real da ferramenta e manpages/`--help` indexados na `MemoriaColetiva`;
        - Aplica PEP anti-injection antes de toda tentativa corrigida;
        - Grava lições em `tool_learn_memory` e atualiza `tool_registry.usos`/`sucessos`;
        - Expõe resumo detalhado em `self.ultimo_diagnostico_aprendizado` para propagação
          evolutiva (`gen -> gen+1`).
        """
        ficha = self.obter_ferramenta(nome_tool)
        if ficha is None:
            bin_reg = binario_fallback or nome_tool
            ficha = self.registrar_ferramenta(
                nome=nome_tool,
                binario=bin_reg,
                usar_help=True,
                prefixo_args=prefixo_args,
            )

        pref_eff = tuple(prefixo_args) if prefixo_args else tuple(ficha.prefixo_args or ())
        flags_banidas_heranca: set[str] = {
            str(f).strip() for f in flags_banidas_iniciais if str(f).strip().startswith("-")
        }
        flags_banidas: set[str] = set(flags_banidas_heranca)
        flags_banidas_novas: List[str] = []
        manuais_consultados: List[str] = []
        args_correntes = list(args_iniciais)
        ultimo_res: Optional[ResultadoExecucaoTerminal] = None
        tentativas_exec = 0

        self.ultimo_diagnostico_aprendizado: Dict[str, Any] = {
            "ferramenta": nome_tool,
            "tentativas": 0,
            "reparado": False,
            "flags_banidas_aprendidas": [],
            "flags_banidas_totais": sorted(flags_banidas),
            "args_corrigidos": list(args_correntes),
            "manuais_consultados": [],
            "bloqueado_por_politica": False,
        }

        for tentativa in range(1, max(1, int(max_tentativas)) + 1):
            tentativas_exec = tentativa
            # Na primeira iteração pode conter flag ruim para disparar aprendizado; a partir da tentativa >= 2
            # ou se contiver metacaractere em qualquer tentativa, aplica PEP estrita antes do spawn.
            erro_sec = self.validar_argumentos_anti_injection(args_correntes, ficha)
            if erro_sec and (tentativa > 1 or any(m in tok for tok in args_correntes for m in _METACARACTERES_INJECTION)):
                rel_inj = RelatorioImpasseRegra4(
                    status_epistemico="ABORTO_REGRA_4_ANTI_INJECTION",
                    ferramenta=nome_tool,
                    causa_raiz=erro_sec,
                    evidencia_terminal=ultimo_res.stderr if ultimo_res else "",
                    tentativas_executadas=tentativa - 1,
                    acao_humana_requerida="Fornecer flags válidas presentes no --help ou aprovar manualmente.",
                )
                res_veto = ultimo_res or ResultadoExecucaoTerminal(
                    comando=(ficha.binario, *pref_eff, *args_correntes),
                    binario=ficha.binario,
                    returncode=2,
                    stdout="",
                    stderr=erro_sec,
                    duracao_ms=0.0,
                    timed_out=False,
                    causa=CausaErroTerminal.CLI_SYNTAX_ERROR,
                    classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                    flags_invalidas_detectadas=tuple(t for t in args_correntes if t.startswith("-")),
                    arvore_encerrada_limpa=True,
                )
                self._registrar_learn_memory(
                    nome_tool, res_veto.comando, res_veto.causa, erro_sec, "PEP_ANTI_INJECTION", sorted(flags_banidas), args_correntes, sucesso=False
                )
                self.ultimo_diagnostico_aprendizado.update(
                    {
                        "tentativas": tentativas_exec,
                        "flags_banidas_aprendidas": list(flags_banidas_novas),
                        "flags_banidas_totais": sorted(flags_banidas),
                        "args_corrigidos": list(args_correntes),
                        "manuais_consultados": list(manuais_consultados),
                    }
                )
                return res_veto, ficha, rel_inj

            cmd = [ficha.binario] + list(pref_eff) + args_correntes
            res = self.executar_comando(
                cmd,
                timeout_s=timeout_s,
                alvo_recurso=alvo_recurso,
                porta=porta,
                consumir_cota=bool(consumir_cota and tentativa == 1),
                ferramenta_politica=nome_tool,
                registrar_uso_tool_registry=False,
            )
            ultimo_res = res

            if getattr(res, "bloqueado_por_politica", False):
                self.ultimo_diagnostico_aprendizado.update(
                    {
                        "tentativas": tentativas_exec,
                        "bloqueado_por_politica": True,
                    }
                )
                rel_pol = RelatorioImpasseRegra4(
                    status_epistemico="ABORTO_REGRA_4_POLICY_BLOCKED",
                    ferramenta=nome_tool,
                    causa_raiz=res.motivo_politica or res.stderr or "POLICY_BLOCKED",
                    evidencia_terminal=res.stderr[:250],
                    tentativas_executadas=tentativa,
                    acao_humana_requerida="Autorizar alvo/porta/ferramenta no PolicyEngine.",
                )
                return res, ficha, rel_pol

            if res.returncode == 0 and res.causa == CausaErroTerminal.SUCESSO:
                if exigir_json:
                    try:
                        parsed = json.loads(res.stdout)
                        if not isinstance(parsed, dict) or not parsed:
                            raise ValueError("JSON vazio")
                    except Exception as exc_j:
                        rel_j = RelatorioImpasseRegra4(
                            status_epistemico="ABORTO_REGRA_4_SAIDA_INCONSISTENTE",
                            ferramenta=nome_tool,
                            causa_raiz=f"Saída não é JSON válido (exigir_json=True): {exc_j}",
                            evidencia_terminal=res.stdout[:200],
                            tentativas_executadas=tentativa,
                            acao_humana_requerida="Desabilitar exigir_json ou verificar versão da ferramenta.",
                        )
                        self._registrar_learn_memory(
                            nome_tool, cmd, CausaErroTerminal.RUNTIME_ERROR, str(exc_j), "JSON_INVALIDO", sorted(flags_banidas), args_correntes, sucesso=False
                        )
                        return res, ficha, rel_j
                reflexao_ok = (
                    f"DOMINADA_APOS_REPARO(tent={tentativa};banidas={sorted(flags_banidas_novas)};manuais={len(manuais_consultados)})"
                    if tentativa > 1
                    else "DOMINADA_SUCESSO"
                )
                self._registrar_learn_memory(
                    nome_tool, cmd, CausaErroTerminal.SUCESSO, res.stderr, reflexao_ok, sorted(flags_banidas), args_correntes, sucesso=True
                )
                self.ultimo_diagnostico_aprendizado.update(
                    {
                        "tentativas": tentativas_exec,
                        "reparado": tentativa > 1,
                        "flags_banidas_aprendidas": list(flags_banidas_novas),
                        "flags_banidas_totais": sorted(flags_banidas),
                        "args_corrigidos": list(args_correntes),
                        "manuais_consultados": list(manuais_consultados),
                    }
                )
                return res, ficha, None

            for f_inv in res.flags_invalidas_detectadas:
                if f_inv not in flags_banidas:
                    flags_banidas.add(f_inv)
                if f_inv not in flags_banidas_novas:
                    flags_banidas_novas.append(f_inv)
            for tok in args_correntes:
                if tok.startswith("-") and ficha.flags_descobertas:
                    fn = tok.split("=", 1)[0]
                    if fn not in ficha.flags_descobertas and self.validar_argumentos_anti_injection([tok], ficha) is not None:
                        flags_banidas.add(fn)
                        if fn not in flags_banidas_novas:
                            flags_banidas_novas.append(fn)

            # Atualiza flags --help caso não tenha sido carregado antes
            if not ficha.flags_descobertas and ficha.caminho_resolvido:
                ficha = self.registrar_ferramenta(
                    nome=nome_tool,
                    binario=ficha.binario,
                    usar_help=True,
                    prefixo_args=pref_eff,
                )

            # Consulta manpages / --help indexados na MemoriaColetiva (Onda 1) para subsidiar o reparo Reflexion
            if memoria_coletiva is not None and callable(getattr(memoria_coletiva, "buscar_hibrido", None)):
                try:
                    q_man = f"{nome_tool} {res.stderr[:120]} {' '.join(flags_banidas_novas[:3])}".strip()
                    res_man = memoria_coletiva.buscar_hibrido(
                        q_man, camadas=("biblioteca", "semantica"), limite=3
                    )
                    for hit_m in getattr(res_man, "resultados", ())[:3]:
                        tit_m = str(getattr(hit_m, "titulo", "") or getattr(hit_m, "prefixo_contextual", ""))[:80]
                        if tit_m and tit_m not in manuais_consultados:
                            manuais_consultados.append(tit_m)
                except Exception as exc_mc:
                    logger.debug("[TOOL-LEARN] Consulta FTS5 na MemoriaColetiva ignorada: %s", exc_mc)

            if res.causa in (
                CausaErroTerminal.BINARY_NOT_FOUND,
                CausaErroTerminal.PERMISSION_DENIED,
            ):
                rel_sys = RelatorioImpasseRegra4(
                    status_epistemico=f"ABORTO_REGRA_4_{res.causa.value}",
                    ferramenta=nome_tool,
                    causa_raiz=res.stderr or res.causa.value,
                    evidencia_terminal=res.stderr[:250],
                    tentativas_executadas=tentativa,
                    acao_humana_requerida=f"Verificar instalação/permissão de '{ficha.binario}'.",
                )
                self._registrar_learn_memory(
                    nome_tool, cmd, res.causa, res.stderr, rel_sys.status_epistemico, sorted(flags_banidas), [], sucesso=False
                )
                self.ultimo_diagnostico_aprendizado.update(
                    {
                        "tentativas": tentativas_exec,
                        "flags_banidas_aprendidas": list(flags_banidas_novas),
                        "flags_banidas_totais": sorted(flags_banidas),
                        "manuais_consultados": list(manuais_consultados),
                    }
                )
                return res, ficha, rel_sys

            # Sintetiza próximo vetor filtrando flags inválidas e mantendo alvos/argumentos válidos
            novos_args, erro_llm_inj = self._reparar_com_estado(
                args_anteriores=args_correntes,
                ficha=ficha,
                flags_banidas=flags_banidas,
                alvo_recurso=alvo_recurso,
                porta=porta,
            )

            erro_novos = erro_llm_inj or self.validar_argumentos_anti_injection(novos_args, ficha)
            if erro_novos:
                rel_guard = RelatorioImpasseRegra4(
                    status_epistemico="ABORTO_REGRA_4_ANTI_INJECTION",
                    ferramenta=nome_tool,
                    causa_raiz=erro_novos,
                    evidencia_terminal=res.stderr[:250],
                    tentativas_executadas=tentativa,
                    acao_humana_requerida="Ajustar argumentos compatíveis com --help.",
                )
                self._registrar_learn_memory(
                    nome_tool, cmd, res.causa, res.stderr, erro_novos, sorted(flags_banidas), novos_args, sucesso=False
                )
                self.ultimo_diagnostico_aprendizado.update(
                    {
                        "tentativas": tentativas_exec,
                        "flags_banidas_aprendidas": list(flags_banidas_novas),
                        "flags_banidas_totais": sorted(flags_banidas),
                        "args_corrigidos": list(novos_args),
                        "manuais_consultados": list(manuais_consultados),
                    }
                )
                return res, ficha, rel_guard

            refl_rep = (
                f"REPARO_COM_HELP_E_FTS5(manuais={manuais_consultados[:2]};banidas={sorted(flags_banidas_novas)})"
                if manuais_consultados
                else f"REPARO_COM_HELP(banidas={sorted(flags_banidas_novas)})"
            )
            self._registrar_learn_memory(
                nome_tool, cmd, res.causa, res.stderr, refl_rep, sorted(flags_banidas), novos_args, sucesso=None
            )
            args_correntes = novos_args

        assert ultimo_res is not None
        rel_lim = RelatorioImpasseRegra4(
            status_epistemico="ABORTO_REGRA_4_LIMITE_TENTATIVAS",
            ferramenta=nome_tool,
            causa_raiz=f"Ferramenta '{nome_tool}' não convergiu em {max_tentativas} tentativas ({ultimo_res.causa.value}).",
            evidencia_terminal=ultimo_res.stderr[:250] or ultimo_res.stdout[:250],
            tentativas_executadas=max_tentativas,
            acao_humana_requerida="Revisar sintaxe ou argumentos da ferramenta.",
        )
        self._registrar_learn_memory(
            nome_tool, ultimo_res.comando, ultimo_res.causa, ultimo_res.stderr, "LIMITE_TENTATIVAS", sorted(flags_banidas), args_correntes, sucesso=False
        )
        self.ultimo_diagnostico_aprendizado.update(
            {
                "tentativas": tentativas_exec,
                "flags_banidas_aprendidas": list(flags_banidas_novas),
                "flags_banidas_totais": sorted(flags_banidas),
                "args_corrigidos": list(args_correntes),
                "manuais_consultados": list(manuais_consultados),
            }
        )
        return ultimo_res, ficha, rel_lim

    def _reparar_argumentos_com_help(
        self,
        args_anteriores: Sequence[str],
        ficha: FichaFerramentaCLI,
        flags_banidas: set[str],
        alvo_recurso: str,
    ) -> List[str]:
        """Remove flags banidas e tenta casar flags válidas descobertas no `--help`."""
        novos_args, _ = self._reparar_com_estado(
            args_anteriores=args_anteriores,
            ficha=ficha,
            flags_banidas=flags_banidas,
            alvo_recurso=alvo_recurso,
        )
        return novos_args

    def _reparar_com_estado(
        self,
        args_anteriores: Sequence[str],
        ficha: FichaFerramentaCLI,
        flags_banidas: set[str],
        alvo_recurso: str,
        porta: Optional[int] = None,
    ) -> Tuple[List[str], Optional[str]]:
        """Syntetiza reparo com `--help` + PEP estrita, preservando alvos posicionais e reportando veto LLM."""
        limpos: List[str] = []
        pular_proximo = False
        flags_presentes: set[str] = set()
        alvo_clean = str(alvo_recurso or "").strip()

        def _eh_token_alvo_preservavel(tok_v: str) -> bool:
            s = str(tok_v or "").strip()
            if not s or s.startswith("-"):
                return False
            if "://" in s:
                return True
            if alvo_clean and alvo_clean != "local" and (s == alvo_clean or s.startswith(f"{alvo_clean}:")):
                return True
            return False

        for idx, tok in enumerate(args_anteriores):
            if pular_proximo:
                pular_proximo = False
                continue
            if tok.startswith("-"):
                f_nome = tok.split("=", 1)[0]
                if f_nome in flags_banidas:
                    if (
                        "=" not in tok
                        and idx + 1 < len(args_anteriores)
                        and not str(args_anteriores[idx + 1]).startswith("-")
                        and not _eh_token_alvo_preservavel(str(args_anteriores[idx + 1]))
                    ):
                        pular_proximo = True
                    continue
                flags_presentes.add(f_nome)
            limpos.append(str(tok))

        erro_llm_pep: Optional[str] = None
        # Opcionalmente consulta OllamaAdapter se injetado, sempre filtrando via PEP estrita
        if self.llm_adapter is not None and hasattr(self.llm_adapter, "inferir_impasse"):
            try:
                resp = self.llm_adapter.inferir_impasse(
                    {
                        "ferramenta": ficha.nome,
                        "flags_descobertas": list(ficha.flags_descobertas),
                        "flags_banidas": sorted(flags_banidas),
                        "args_anteriores": list(args_anteriores),
                    },
                    timeout_segundos=3.0,
                )
                if not getattr(resp, "erro_ou_fallback", True):
                    sugestao: List[str] = []
                    for acao in getattr(resp, "acoes_recomendadas", []):
                        if isinstance(acao, str) and acao.strip():
                            tokens_sug = acao.split()
                            sugestao.extend(tokens_sug)
                    if sugestao:
                        erro_sug = self.validar_argumentos_anti_injection(sugestao, ficha)
                        if erro_sug is None:
                            return sugestao, None
                        erro_llm_pep = f"Sugestão LLM vetada pelo PEP anti-injection: {erro_sug}"
            except Exception as exc:
                logger.debug("Fallback determinístico de síntese CLI após erro LLM: %s", exc)

        adicionou_flag_help = False
        alvo_ja_presente = bool(
            alvo_clean
            and alvo_clean != "local"
            and any(alvo_clean in str(tok_l) for tok_l in limpos)
        )
        for flag in ficha.flags_descobertas:
            if flag in flags_banidas or flag == "--help" or flag in flags_presentes:
                continue
            if flag in ("--alvo", "--host", "--target", "--url"):
                if not alvo_ja_presente:
                    limpos.extend([flag, alvo_recurso])
                    flags_presentes.add(flag)
                    alvo_ja_presente = True
                    adicionou_flag_help = True
            elif porta is not None and flag in ("--porta", "--port"):
                if not alvo_ja_presente or f":{int(porta)}" not in " ".join(limpos):
                    limpos.extend([flag, str(int(porta))])
                    flags_presentes.add(flag)
                    adicionou_flag_help = True
            elif flag in ficha.escolhas_por_flag and ficha.escolhas_por_flag[flag]:
                limpos.extend([flag, ficha.escolhas_por_flag[flag][0]])
                flags_presentes.add(flag)
                adicionou_flag_help = True
        if erro_llm_pep is not None and not adicionou_flag_help:
            return limpos, erro_llm_pep
        return limpos, None

    def obter_diretorio_artefatos_lab(self) -> Path:
        """Resolve `<raiz_segura>/Artefatos_Lab` sem jamais depender de diretório temporário global do SO."""
        if self._raiz_segura_lab is not None:
            return self._raiz_segura_lab / "Artefatos_Lab"
        if self.db_gateway is not None:
            db_p = str(getattr(self.db_gateway, "db_path", "") or "").strip()
            if (
                db_p
                and db_p != ":memory:"
                and not db_p.startswith("file::memory:")
                and "mode=memory" not in db_p
            ):
                extrator = getattr(self.db_gateway, "_extrair_caminho_disco", None)
                caminho_disco = extrator(db_p) if callable(extrator) else db_p
                if caminho_disco:
                    return Path(caminho_disco).resolve().parent / "Artefatos_Lab"
        return Path(__file__).resolve().parent.parent / "Artefatos_Lab"

    def registrar_ferramenta_interna_escritor_lab(self) -> FichaFerramentaCLI:
        """Registra a ferramenta interna controlada `escritor_lab` no `tool_registry`."""
        nome_tool = "escritor_lab"
        dir_lab = str(self.obter_diretorio_artefatos_lab())
        flags_desc = ("--caminho", "--conteudo", "--modo")
        escolhas = {"--modo": ("criar", "sobrescrever", "anexar")}
        descricao = (
            "Escritor controlado em Python puro confinado a Artefatos_Lab/ com checagem "
            "prévia no PolicyEngine, escrita atômica e cálculo de SHA-256 real."
        )
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        usos_cur = 0
        suc_cur = 0
        if self.db_gateway is not None:
            escolhas_ser = {k: list(v) for k, v in escolhas.items()}
            with self.db_gateway.transacao_escrita() as conn:
                conn.execute(
                    """
                    INSERT INTO tool_registry (
                        nome, binario, caminho_resolvido, descricao,
                        flags_descobertas_json, escolhas_json, help_bruto,
                        prefixo_args_json, aceita_alvo_posicional, usos, sucessos, atualizado_em
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                    ON CONFLICT(nome) DO UPDATE SET
                        binario = excluded.binario,
                        caminho_resolvido = excluded.caminho_resolvido,
                        descricao = excluded.descricao,
                        flags_descobertas_json = excluded.flags_descobertas_json,
                        escolhas_json = excluded.escolhas_json,
                        help_bruto = excluded.help_bruto,
                        prefixo_args_json = excluded.prefixo_args_json,
                        aceita_alvo_posicional = excluded.aceita_alvo_posicional,
                        atualizado_em = excluded.atualizado_em
                    """,
                    (
                        nome_tool,
                        "builtin:escritor_lab",
                        dir_lab,
                        descricao,
                        json.dumps(list(flags_desc)),
                        json.dumps(escolhas_ser, ensure_ascii=False),
                        descricao,
                        "[]",
                        0,
                        agora,
                    ),
                )
                row = conn.execute(
                    "SELECT usos, sucessos FROM tool_registry WHERE nome = ?", (nome_tool,)
                ).fetchone()
                if row:
                    usos_cur, suc_cur = int(row[0]), int(row[1])
        return FichaFerramentaCLI(
            nome=nome_tool,
            binario="builtin:escritor_lab",
            caminho_resolvido=dir_lab,
            flags_descobertas=flags_desc,
            escolhas_por_flag=escolhas,
            exemplos_uso=("escritor_lab --caminho analise.py --modo sobrescrever",),
            usos=usos_cur,
            sucessos=suc_cur,
            prefixo_args=(),
            aceita_alvo_posicional=False,
        )

    def _validar_caminho_lexico_lab(self, caminho_relativo: str) -> Path:
        """Valida sintaxe e confinamento léxico/realpath de `caminho_relativo` sem criar diretórios."""
        raw = str(caminho_relativo or "").strip()
        if not raw:
            raise ValueError("Caminho vazio não permitido em escritor_lab.")
        if any(ch in raw for ch in ("\x00", "\r", "\n")):
            raise ValueError("Caracteres de controle proibidos no caminho do artefato.")
        norm = raw.replace("\\", "/")
        if norm.startswith("~"):
            raise PermissionError(
                f"Caminho absoluto/fora do laboratório vetado em escritor_lab: {caminho_relativo!r}"
            )
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
            p_abs = Path(raw)
            if ".." in p_abs.parts:
                raise PermissionError(
                    f"Travessia de diretório ('..') vetada em escritor_lab: {caminho_relativo!r}"
                )
            raiz_art = self.obter_diretorio_artefatos_lab()
            if raiz_art.is_symlink():
                raise PermissionError(f"Raiz Artefatos_Lab não pode ser symlink: {raiz_art}")
            raiz_res = Path(os.path.realpath(str(raiz_art))).resolve()
            dest_res = Path(os.path.realpath(str(p_abs))).resolve()
            if dest_res == raiz_res or not dest_res.is_relative_to(raiz_res):
                raise PermissionError(
                    f"Caminho absoluto/fora do laboratório vetado em escritor_lab: {caminho_relativo!r}"
                )
            return dest_res.relative_to(raiz_res)
        while norm.startswith("./"):
            norm = norm[2:]
        norm_low = norm.lower()
        if norm_low in ("artefatos_lab", "artefatos_lab/"):
            raise ValueError(
                f"Caminho aponta para a raiz Artefatos_Lab sem nome de arquivo: {caminho_relativo!r}"
            )
        if norm_low.startswith("artefatos_lab/") and len(norm) > len("artefatos_lab/"):
            norm = norm[len("artefatos_lab/"):]
        rel_path = Path(norm)
        if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
            raise PermissionError(
                f"Travessia de diretório ('..') vetada em escritor_lab: {caminho_relativo!r}"
            )
        return rel_path

    def resolver_destino_artefatos_lab(self, caminho_relativo: str) -> Path:
        """Valida e resolve caminho relativo estritamente confinado a `Artefatos_Lab/`."""
        rel_path = self._validar_caminho_lexico_lab(caminho_relativo)

        raiz_art = self.obter_diretorio_artefatos_lab()
        os.makedirs(raiz_art, mode=0o750, exist_ok=True)
        if raiz_art.is_symlink():
            raise PermissionError(f"Raiz Artefatos_Lab não pode ser symlink: {raiz_art}")
        raiz_res = Path(os.path.realpath(str(raiz_art))).resolve()

        cur = raiz_art
        for parte in rel_path.parts[:-1]:
            if not parte or parte in (".", ".."):
                raise PermissionError(f"Segmento de caminho inválido: {parte!r}")
            cur = cur / parte
            if cur.is_symlink():
                raise PermissionError(f"Symlink não permitido no caminho de destino: {cur}")

        destino = cur / rel_path.parts[-1]
        if destino.is_symlink():
            raise PermissionError(f"Destino não pode ser symlink: {destino}")
        if destino.exists() and destino.is_dir():
            raise ValueError(f"Destino é um diretório existente: {destino}")

        destino_res = Path(os.path.realpath(str(destino))).resolve()
        if destino_res == raiz_res or not destino_res.is_relative_to(raiz_res):
            raise PermissionError(
                f"Destino resolvido escapou de Artefatos_Lab: {destino_res}"
            )
        return destino_res

    def executar_escritor_lab(
        self,
        caminho: str,
        conteudo: str,
        modo: str = "sobrescrever",
        alvo_recurso: str = "local",
        porta: Optional[int] = None,
        consumir_cota: bool = True,
    ) -> ResultadoExecucaoTerminal:
        """
        Escreve arquivo real no laboratório (`Artefatos_Lab/`) em Python puro após validar
        o `PolicyEngine` (estritamente fail-closed — ADR-041), confinamento de diretório
        e integridade por SHA-256.
        """
        t0 = time.perf_counter()
        modo_norm = str(modo or "sobrescrever").strip().lower()
        alias_modo = {
            "criar": "criar",
            "create": "criar",
            "exclusivo": "criar",
            "sobrescrever": "sobrescrever",
            "overwrite": "sobrescrever",
            "write": "sobrescrever",
            "anexar": "anexar",
            "append": "anexar",
        }
        modo_efetivo = alias_modo.get(modo_norm)
        cmd_log = ("escritor_lab", "--caminho", str(caminho or ""), "--modo", modo_norm or "sobrescrever")

        if self.policy_engine is None or not callable(getattr(self.policy_engine, "avaliar", None)):
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"[POLICY-VETO] Execução de escritor_lab vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
                bloqueado_por_politica=True,
                motivo_politica=MOTIVO_POLICY_ENGINE_AUSENTE,
            )

        if modo_efetivo is None:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=2,
                stdout="",
                stderr=f"Modo inválido para escritor_lab: {modo!r}. Use criar, sobrescrever ou anexar.",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.CLI_SYNTAX_ERROR,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        try:
            self._validar_caminho_lexico_lab(caminho)
        except PermissionError as exc:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"[SCOPE-VETO] {exc}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )
        except ValueError as exc:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=2,
                stdout="",
                stderr=str(exc),
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.CLI_SYNTAX_ERROR,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        alvo_norm = str(alvo_recurso or "local").strip() or "local"
        permitido, motivo_pol, _ = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_norm,
            ferramenta="escritor_lab",
            porta=porta,
            modo="cli",
            consumir_cota=bool(consumir_cota),
            auditar_negacao=True,
            acao_auditoria="ESCRITOR_LAB_BLOQUEADO",
            origem="TerminalToolHarness.executar_escritor_lab",
        )
        if not permitido:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"[POLICY-VETO] Execução de escritor_lab vetada pelo PolicyEngine: {motivo_pol}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
                bloqueado_por_politica=True,
                motivo_politica=motivo_pol,
            )

        try:
            destino = self.resolver_destino_artefatos_lab(caminho)
        except PermissionError as exc:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"[SCOPE-VETO] {exc}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )
        except ValueError as exc:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=2,
                stdout="",
                stderr=str(exc),
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.CLI_SYNTAX_ERROR,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        if modo_efetivo == "criar" and destino.exists():
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"Arquivo já existe em modo criar: {destino}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        try:
            os.makedirs(destino.parent, mode=0o750, exist_ok=True)
            novo_texto = str(conteudo if conteudo is not None else "")
            if modo_efetivo == "anexar" and destino.exists():
                anterior = destino.read_text(encoding="utf-8", errors="replace")
                corpo_final = (anterior + novo_texto).encode("utf-8")
            else:
                corpo_final = novo_texto.encode("utf-8")

            staging = destino.parent / f".{destino.name}.{os.getpid()}.{threading.get_ident()}.staging"
            try:
                fd = os.open(str(staging), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
                try:
                    view = memoryview(corpo_final)
                    escrito = 0
                    while escrito < len(corpo_final):
                        n = os.write(fd, view[escrito:])
                        if n <= 0:
                            raise OSError("Escrita interrompida em escritor_lab.")
                        escrito += n
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if sys.platform != "win32":
                    os.chmod(str(staging), 0o640)
                os.replace(str(staging), str(destino))
            finally:
                if staging.exists():
                    try:
                        os.unlink(str(staging))
                    except OSError as exc_unlink:
                        logger.debug("Falha ao remover staging %s: %s", staging, exc_unlink)

            if not os.path.isfile(str(destino)):
                raise RuntimeError(f"Verificação pós-escrita falhou: {destino}")

            dados_verificados = Path(destino).read_bytes()
            sha256_hex = hashlib.sha256(dados_verificados).hexdigest()
            tamanho_bytes = len(dados_verificados)
            raiz_res = self.obter_diretorio_artefatos_lab().resolve()
            rel_txt = str(destino.relative_to(raiz_res)).replace("\\", "/")
            stdout_txt = (
                f"[ESCRITOR_LAB] Arquivo gravado e verificado em disco:\n"
                f"caminho_relativo=Artefatos_Lab/{rel_txt}\n"
                f"caminho_absoluto={destino}\n"
                f"modo={modo_efetivo}\n"
                f"bytes={tamanho_bytes}\n"
                f"sha256={sha256_hex}"
            )
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=0,
                stdout=stdout_txt,
                stderr="",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.SUCESSO,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )
        except OSError as exc:
            return ResultadoExecucaoTerminal(
                comando=cmd_log,
                binario="escritor_lab",
                returncode=1,
                stdout="",
                stderr=f"Erro de I/O em escritor_lab: {exc}",
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                timed_out=False,
                causa=CausaErroTerminal.RUNTIME_ERROR,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )
