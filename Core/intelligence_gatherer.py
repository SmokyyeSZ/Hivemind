"""
intelligence_gatherer.py — Reconhecimento e Introspecção de Processos Alvo.
HIVEMIND — FACOM/UFU.

Módulo de análise estritamente não invasiva (apenas leitura).
Detecta tipo de runtime (Python, .NET, Go, Nativo), políticas de mitigação do Windows
(CFG, ACG) e presença de ganchos/hooks em stubs de chamadas de sistema.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
import logging
import os
import re
import shutil
import socket
import sys
from typing import Any, Dict, Optional, Sequence, Tuple
import urllib.parse

try:
    from Core.epigenetica_updater import anticorpo_casa_alvo
except ImportError:
    try:
        from epigenetica_updater import anticorpo_casa_alvo  # type: ignore
    except ImportError:
        anticorpo_casa_alvo = None  # type: ignore

logger = logging.getLogger("Hivemind.IntelligenceGatherer")


# HIVEMIND-NTDLL-INTROSPECTION: Telemetria estruturada de integridade de stub de 24 bytes
TAMANHO_STUB_NTDLL = 24


@dataclass(frozen=True)
class DiagnosticoStub:
    """Diagnóstico detalhado de integridade dos primeiros 24 bytes de uma rotina crítica."""
    nome_funcao: str
    modulo: str
    endereco: int
    bytes_lidos: bytes
    hook_detectado: bool
    ssn: Optional[int] = None
    offset_anomalia: Optional[int] = None
    motivo: str = "Integro"


@dataclass(frozen=True)
class IntelReport:
    """Relatório estruturado de reconhecimento estático e de runtime do processo alvo."""
    pid: int
    nome_processo: str
    tipo_processo: str          # 'python' | 'nativo' | 'dotnet' | 'go' | 'desconhecido'
    versao_python: Optional[str]
    tem_exports: bool
    tem_pid_file: bool
    cfg_ativo: bool
    acg_ativo: bool
    hooks_ntdll: Dict[str, bool]  # nome_func -> True se hookada
    nivel_paranoia_inicial: float  # 0.0–1.0 baseado nas proteções detectadas
    timestamp: str
    erro_reconhecimento: str = ""
    caminho_pid_file: str = ""  # HIVEMIND-HARDENING-CICLO: Caminho real do arquivo .pid localizado
    diagnosticos_stubs: Dict[str, DiagnosticoStub] = field(default_factory=dict)  # HIVEMIND-NTDLL-INTROSPECTION


@dataclass(frozen=True)
class SinaisCampoAlvo:
    """Sinais reais de contramedida/atrito coletados em campo (HTTP/Rede/SSH/LSM)."""

    chave_recurso: str
    http_status: int = 0
    http_403_count: int = 0
    http_429_count: int = 0
    http_503_count: int = 0
    waf_detectado: bool = False
    portas_filtradas: int = 0
    portas_abertas: int = 0
    timeouts_rede: int = 0
    recusas_rede: int = 0
    ssh_rejeitado: bool = False
    sudo_negado: bool = False
    apparmor_ativo: bool = False
    selinux_enforcing: bool = False
    yama_hardened: bool = False
    auditd_ou_fail2ban: bool = False
    latencia_ms: float = 0.0
    latencia_baseline_ms: float = 0.0
    erros_sucessivos: int = 0
    sucesso_limpo: bool = False
    detalhe: str = ""


# Estruturas e constantes Win32 para verificação de mitigações
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010

ProcessControlFlowGuardPolicy = 7
ProcessDynamicCodePolicy = 2


class PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]


class PROCESS_MITIGATION_DYNAMIC_CODE_POLICY(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]


class IntelligenceGatherer:
    """
    Motor de introspecção passiva de processos no Windows x64.
    Executa exclusivamente operações de leitura em memória e chamadas de telemetria Win32.
    """

    # HIVEMIND-NTDLL-INTROSPECTION: Expansão do conjunto de stubs críticos de 24 bytes
    FUNCOES_CRITICAS = [
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtWriteVirtualMemory",
        "NtCreateThreadEx",
        "NtQueryVirtualMemory",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
    ]

    def __init__(self) -> None:
        self.k32 = None
        self.ntdll = None
        self.psapi = None

        if sys.platform == "win32":
            try:
                self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                self.ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
                self.psapi = ctypes.WinDLL("psapi", use_last_error=True)

                self._configurar_prototipos()
            except Exception as e:
                logger.warning("Falha ao inicializar DLLs Win32: %s", e)

    def _configurar_prototipos(self) -> None:
        if not self.k32:
            return

        self.k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.k32.OpenProcess.restype = wintypes.HANDLE

        self.k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.k32.CloseHandle.restype = wintypes.BOOL

        self.k32.GetModuleHandleA.argtypes = [ctypes.c_char_p]
        self.k32.GetModuleHandleA.restype = wintypes.HMODULE

        self.k32.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
        self.k32.GetProcAddress.restype = ctypes.c_void_p

        self.k32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.k32.ReadProcessMemory.restype = wintypes.BOOL

        if hasattr(self.k32, "GetProcessMitigationPolicy"):
            self.k32.GetProcessMitigationPolicy.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            self.k32.GetProcessMitigationPolicy.restype = wintypes.BOOL

        if self.psapi:
            if hasattr(self.psapi, "EnumProcessModules"):
                self.psapi.EnumProcessModules.argtypes = [
                    wintypes.HANDLE,
                    ctypes.c_void_p,
                    wintypes.DWORD,
                    ctypes.POINTER(wintypes.DWORD),
                ]
                self.psapi.EnumProcessModules.restype = wintypes.BOOL

            if hasattr(self.psapi, "GetModuleFileNameExA"):
                self.psapi.GetModuleFileNameExA.argtypes = [
                    wintypes.HANDLE,
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    wintypes.DWORD,
                ]
                self.psapi.GetModuleFileNameExA.restype = wintypes.DWORD

            if hasattr(self.psapi, "GetProcessImageFileNameA"):
                self.psapi.GetProcessImageFileNameA.argtypes = [
                    wintypes.HANDLE,
                    ctypes.c_char_p,
                    wintypes.DWORD,
                ]
                self.psapi.GetProcessImageFileNameA.restype = wintypes.DWORD

    def _localizar_arquivo_pid(self, pid: int) -> Tuple[bool, str]:
        """
        Localiza arquivos .pid cooperativos suportando tanto formato numérico puro
        ('1234') quanto formato chave=valor ('PID=1234\\nADDR=0x...').
        Retorna (tem_pid_file, caminho_encontrado).
        """
        nomes_candidatos = ["vitima.pid", "vitima_nativa.pid", "vitima_v2.pid", f"{pid}.pid"]
        diretorios_busca = [
            "",
            "laboratorio",
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "laboratorio"),
        ]

        for dir_base in diretorios_busca:
            for nome_base in nomes_candidatos:
                pid_file = os.path.join(dir_base, nome_base) if dir_base else nome_base
                if not os.path.exists(pid_file):
                    continue
                try:
                    with open(pid_file, "r", encoding="utf-8") as pf:
                        conteudo = pf.read().strip()
                    if conteudo == str(pid):
                        return True, os.path.abspath(pid_file)
                    for linha in conteudo.splitlines():
                        linha_limpa = linha.strip()
                        if linha_limpa.upper().startswith("PID="):
                            valor_pid = linha_limpa.split("=", 1)[1].strip()
                            if valor_pid == str(pid):
                                return True, os.path.abspath(pid_file)
                except Exception as exc:
                    logger.debug("Falha ao ler arquivo PID %s: %s", pid_file, exc)
        return False, ""

    def analisar_alvo(self, pid: int) -> IntelReport:
        """
        Reconhecimento completo do alvo. Apenas operações de leitura —
        zero modificação do processo. Tolerante a falhas parciais.
        """
        timestamp = datetime.now().isoformat()
        nome_proc = f"pid_{pid}.exe"
        tipo_proc = "desconhecido"
        versao_py = None
        tem_exp = False
        tem_pid, caminho_pid_encontrado = self._localizar_arquivo_pid(pid)
        cfg = False
        acg = False
        hooks = {f: False for f in self.FUNCOES_CRITICAS}
        erro_recon = ""

        if sys.platform != "win32" or not self.k32:
            # Introspecção POSIX/Linux passiva via /proc sem invocar ptrace (respeita yama.ptrace_scope=1)
            tipo_posix = "desconhecido"
            py_ver: Optional[str] = None
            erro_posix = ""
            if sys.platform.startswith("linux"):
                proc_dir = f"/proc/{pid}"
                try:
                    with open(f"{proc_dir}/comm", "r", encoding="utf-8", errors="replace") as f_comm:
                        nome_comm = f_comm.read().strip()
                        if nome_comm:
                            nome_proc = nome_comm
                    with open(f"{proc_dir}/cmdline", "rb") as f_cmd:
                        raw_cmd = f_cmd.read().replace(b"\x00", b" ").decode("utf-8", errors="replace")
                    if "python" in nome_proc.lower() or "python" in raw_cmd.lower():
                        tipo_posix = "python"
                        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}" if pid == os.getpid() else None
                    else:
                        tipo_posix = "nativo"
                except FileNotFoundError:
                    erro_posix = f"PID {pid} ausente em /proc (processo encerrado)."
                except PermissionError as exc:
                    erro_posix = f"Acesso restrito a /proc/{pid} (ptrace/permissão): {exc}"
                except OSError as exc:
                    erro_posix = f"Falha ao ler /proc/{pid}: {exc}"
            else:
                tipo_posix = "python" if pid == os.getpid() else "desconhecido"
                py_ver = f"{sys.version_info.major}.{sys.version_info.minor}" if pid == os.getpid() else None
                erro_posix = "Sistema não-Win32 sem /proc"

            return IntelReport(
                pid=pid,
                nome_processo=nome_proc,
                tipo_processo=tipo_posix,
                versao_python=py_ver,
                tem_exports=False,
                tem_pid_file=tem_pid,
                cfg_ativo=False,
                acg_ativo=False,
                hooks_ntdll=hooks,
                nivel_paranoia_inicial=0.0,
                timestamp=timestamp,
                erro_reconhecimento=erro_posix,
                caminho_pid_file=caminho_pid_encontrado,
            )

        # 1. Obtém nome e módulos do processo
        try:
            h_proc_info = self.k32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                False,
                pid,
            )
            if not h_proc_info:
                # Tenta pelo menos LIMITED_INFORMATION
                h_proc_info = self.k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        except Exception as e:
            h_proc_info = None
            erro_recon = f"OpenProcess falhou: {e}"

        if h_proc_info:
            try:
                # Detecta nome do executável
                buf_name = ctypes.create_string_buffer(260)
                if self.psapi and hasattr(self.psapi, "GetProcessImageFileNameA"):
                    if self.psapi.GetProcessImageFileNameA(h_proc_info, buf_name, 260):
                        nome_completo = buf_name.value.decode("latin1", errors="ignore")
                        nome_proc = os.path.basename(nome_completo)
                elif hasattr(self.k32, "GetProcessImageFileNameA"):
                    if self.k32.GetProcessImageFileNameA(h_proc_info, buf_name, 260):
                        nome_completo = buf_name.value.decode("latin1", errors="ignore")
                        nome_proc = os.path.basename(nome_completo)

                # Verifica mitigações ativas (CFG e ACG)
                cfg = self._verificar_cfg_ativo(h_proc_info)
                acg = self._verificar_acg_ativo(h_proc_info)
            finally:
                self.k32.CloseHandle(h_proc_info)

        # 2. Detecta tipo de runtime do processo e exportações
        try:
            tipo_proc, versao_py, tem_exp = self._detectar_tipo_e_exports(pid)
        except Exception as e:
            logger.debug("Falha ao detectar tipo/exports do PID %d: %s", pid, e)
            if not erro_recon:
                erro_recon = f"Detecção de runtime falhou: {e}"

        # 3. Verifica ganchos (hooks) e diagnósticos de 24 bytes em funções críticas
        diagnosticos_stubs: Dict[str, DiagnosticoStub] = {}
        try:
            # HIVEMIND-NTDLL-INTROSPECTION: Coleta diagnósticos profundos de 24 bytes e deriva mapa booleano
            diagnosticos_stubs = self._inspecionar_stubs_criticos(pid)
            hooks = {
                f: diagnosticos_stubs[f].hook_detectado if f in diagnosticos_stubs else False
                for f in self.FUNCOES_CRITICAS
            }
        except Exception as e:
            logger.debug("Falha na varredura de hooks no PID %d: %s", pid, e)

        # 4. Cálculo da paranoia inicial
        paranoia = self._calcular_paranoia_inicial(cfg, acg, hooks)

        return IntelReport(
            pid=pid,
            nome_processo=nome_proc,
            tipo_processo=tipo_proc,
            versao_python=versao_py,
            tem_exports=tem_exp,
            tem_pid_file=tem_pid,
            cfg_ativo=cfg,
            acg_ativo=acg,
            hooks_ntdll=hooks,
            nivel_paranoia_inicial=paranoia,
            timestamp=timestamp,
            erro_reconhecimento=erro_recon,
            caminho_pid_file=caminho_pid_encontrado,
            diagnosticos_stubs=diagnosticos_stubs,
        )

    def _detectar_tipo_e_exports(self, pid: int) -> Tuple[str, Optional[str], bool]:
        """Varre módulos carregados para classificar runtime e exports do executável principal."""
        if not self.k32 or not self.psapi:
            if pid == os.getpid():
                return "python", f"{sys.version_info.major}.{sys.version_info.minor}", False
            return "desconhecido", None, False

        h_proc = self.k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_proc:
            return "desconhecido", None, False

        tipo_encontrado = "desconhecido"
        versao_python: Optional[str] = None
        tem_exports = False

        try:
            h_mods = (wintypes.HMODULE * 1024)()
            cb_needed = wintypes.DWORD()
            ok = self.psapi.EnumProcessModules(
                h_proc, ctypes.cast(h_mods, ctypes.c_void_p), ctypes.sizeof(h_mods), ctypes.byref(cb_needed)
            )
            if not ok:
                return "desconhecido", None, False

            total = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
            nomes_modulos: list[str] = []
            h_main = h_mods[0] if total > 0 else None

            for i in range(total):
                mod = h_mods[i]
                buf = ctypes.create_string_buffer(260)
                self.psapi.GetModuleFileNameExA(h_proc, ctypes.c_void_p(int(mod)), buf, 260)
                caminho = buf.value.decode("latin1", errors="ignore").lower()
                nome_base = os.path.basename(caminho)
                nomes_modulos.append(nome_base)

                match_py = re.match(r"^python3(\d+)\.dll$", nome_base)
                if match_py:
                    tipo_encontrado = "python"
                    digitos = match_py.group(1)
                    versao_python = f"3.{digitos}" if len(digitos) <= 2 else f"3.{digitos[:2]}"

                if "clr.dll" in nome_base or "coreclr.dll" in nome_base:
                    if tipo_encontrado != "python":
                        tipo_encontrado = "dotnet"

            if tipo_encontrado == "desconhecido":
                if any("go.dll" in m or "runtime" in m for m in nomes_modulos):
                    tipo_encontrado = "go"
                elif total > 0:
                    tipo_encontrado = "nativo"

            # Inspeciona export table do módulo principal
            if h_main:
                tem_exports = self._modulo_possui_exports(h_proc, int(h_main))

        finally:
            self.k32.CloseHandle(h_proc)

        return tipo_encontrado, versao_python, tem_exports

    def _modulo_possui_exports(self, h_proc: wintypes.HANDLE, base_addr: int) -> bool:
        """Lê cabeçalhos PE para determinar se há IMAGE_EXPORT_DIRECTORY válido."""
        dos_hdr = (ctypes.c_char * 64)()
        lidos = ctypes.c_size_t()
        if not self.k32.ReadProcessMemory(h_proc, ctypes.c_void_p(base_addr), dos_hdr, 64, ctypes.byref(lidos)):
            return False

        if dos_hdr[0:2] != b"MZ":
            return False

        e_lfanew = int.from_bytes(dos_hdr[0x3C:0x40], "little")
        nt_hdr = (ctypes.c_char * 256)()
        if not self.k32.ReadProcessMemory(h_proc, ctypes.c_void_p(base_addr + e_lfanew), nt_hdr, 256, ctypes.byref(lidos)):
            return False

        if nt_hdr[0:4] != b"PE\x00\x00":
            return False

        # No PE32+ (x64), Export DataDirectory inicia no offset 136 (24 + 112)
        export_rva = int.from_bytes(nt_hdr[136:140], "little")
        export_size = int.from_bytes(nt_hdr[140:144], "little")
        return export_rva != 0 and export_size != 0

    # HIVEMIND-NTDLL-INTROSPECTION: Verificação matemática de 24 bytes de stubs Nt* e kernel32
    def analisar_bytes_stub(
        self,
        nome_funcao: str,
        raw: bytes,
        endereco: int = 0,
        modulo: str = "ntdll.dll",
    ) -> DiagnosticoStub:
        """
        Analisa matematicamente os primeiros 24 bytes de uma rotina crítica (ntdll.dll ou kernel32.dll).
        Detecta tanto inline hooks de entrada (offset 0) quanto adulterações profundas no meio
        do stub (offsets 4..20), distinguindo thunks legítimos 48 FF 25 <disp32> da kernel32.dll.
        """
        raw_bytes = bytes(raw)
        if len(raw_bytes) < 12:
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo=f"Leitura incompleta de stub ({len(raw_bytes)} bytes)",
            )

        # 1. Padrões universais de inline hook no offset 0
        if raw_bytes[0] == 0xE9:
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook JMP rel32 (0xE9) no offset 0",
            )

        if raw_bytes[0] == 0xEB:
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook JMP rel8 (0xEB) no offset 0",
            )

        if raw_bytes[0:6] == b"\xff\x25\x00\x00\x00\x00":
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook JMP abs64 (FF 25 00 00 00 00) no offset 0",
            )

        if (
            raw_bytes[0:2] == b"\x48\xb8"
            and (
                raw_bytes[10:12] in (b"\xff\xe0", b"\xff\xd0")
                or (len(raw_bytes) > 10 and raw_bytes[10] == 0xC3)
            )
        ):
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook MOV RAX, imm64 + JMP/RET no offset 0",
            )

        if raw_bytes[0] == 0x68 and 0xC3 in raw_bytes[5:14]:
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook PUSH + RET no offset 0",
            )

        if raw_bytes[0] == 0xCC:
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Breakpoint INT3 (0xCC) no offset 0",
            )

        # 2. Verificação específica de stubs de syscall Nt* (ntdll.dll)
        if nome_funcao.startswith("Nt"):
            if raw_bytes[0:4] != b"\x4c\x8b\xd1\xb8":
                return DiagnosticoStub(
                    nome_funcao=nome_funcao,
                    modulo=modulo,
                    endereco=endereco,
                    bytes_lidos=raw_bytes,
                    hook_detectado=True,
                    ssn=None,
                    offset_anomalia=0,
                    motivo="Prólogo de syscall Nt* desfigurado (esperado 4C 8B D1 B8)",
                )

            if raw_bytes[6:8] != b"\x00\x00":
                return DiagnosticoStub(
                    nome_funcao=nome_funcao,
                    modulo=modulo,
                    endereco=endereco,
                    bytes_lidos=raw_bytes,
                    hook_detectado=True,
                    ssn=None,
                    offset_anomalia=6,
                    motivo="Bytes superiores do SSN corrompidos no offset 6 (esperado 00 00)",
                )

            ssn = int.from_bytes(raw_bytes[4:6], "little", signed=False)
            if not (0 <= ssn <= 0x1FFF):
                return DiagnosticoStub(
                    nome_funcao=nome_funcao,
                    modulo=modulo,
                    endereco=endereco,
                    bytes_lidos=raw_bytes,
                    hook_detectado=True,
                    ssn=ssn,
                    offset_anomalia=4,
                    motivo=f"SSN fora da faixa válida NT x64: 0x{ssn:04X}",
                )

            if len(raw_bytes) < 21:
                return DiagnosticoStub(
                    nome_funcao=nome_funcao,
                    modulo=modulo,
                    endereco=endereco,
                    bytes_lidos=raw_bytes,
                    hook_detectado=True,
                    ssn=ssn,
                    offset_anomalia=len(raw_bytes),
                    motivo=f"Stub Nt* truncado ({len(raw_bytes)} bytes, mínimo 21)",
                )

            # Forma A: Windows 10/11 com SharedUserData!SystemCallStub (offsets 8..20)
            forma_a = (
                raw_bytes[8:18] == b"\xf6\x04\x25\x08\x03\xfe\x7f\x01\x75\x03"
                and raw_bytes[18:21] == b"\x0f\x05\xc3"
            )
            # Forma B: Stub direto syscall; ret logo após mov eax, ssn (offsets 8..10)
            forma_b = raw_bytes[8:11] == b"\x0f\x05\xc3"

            if not (forma_a or forma_b):
                padrao_w10 = b"\xf6\x04\x25\x08\x03\xfe\x7f\x01\x75\x03\x0f\x05\xc3"
                offset_anom = 8
                for idx_b, (b_lido, b_esp) in enumerate(zip(raw_bytes[8:21], padrao_w10)):
                    if b_lido != b_esp:
                        offset_anom = 8 + idx_b
                        break
                return DiagnosticoStub(
                    nome_funcao=nome_funcao,
                    modulo=modulo,
                    endereco=endereco,
                    bytes_lidos=raw_bytes,
                    hook_detectado=True,
                    ssn=ssn,
                    offset_anomalia=offset_anom,
                    motivo=(
                        f"Anomalia profunda no corpo do stub Nt* no offset {offset_anom} "
                        "(syscall 0F 05 C3 ausente ou adulterado)"
                    ),
                )

            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=False,
                ssn=ssn,
                offset_anomalia=None,
                motivo="Integro",
            )

        # 3. Verificação para funções não-Nt* (kernel32.dll, ex: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread)
        # Nota: 48 FF 25 <disp32> (com disp32 != 0) na kernel32.dll é um import thunk legítimo para kernelbase.dll
        if raw_bytes[0:7] == b"\x48\xff\x25\x00\x00\x00\x00":
            return DiagnosticoStub(
                nome_funcao=nome_funcao,
                modulo=modulo,
                endereco=endereco,
                bytes_lidos=raw_bytes,
                hook_detectado=True,
                ssn=None,
                offset_anomalia=0,
                motivo="Hook JMP abs64 (48 FF 25 00 00 00 00) no offset 0",
            )

        return DiagnosticoStub(
            nome_funcao=nome_funcao,
            modulo=modulo,
            endereco=endereco,
            bytes_lidos=raw_bytes,
            hook_detectado=False,
            ssn=None,
            offset_anomalia=None,
            motivo="Integro",
        )

    # HIVEMIND-NTDLL-INTROSPECTION: Leitura real de 24 bytes via ReadProcessMemory em endereço arbitrário
    def inspecionar_memoria_stub(
        self,
        pid: int,
        endereco: int,
        nome_funcao: str = "NtCustomStub",
        modulo: str = "ntdll.dll",
    ) -> DiagnosticoStub:
        """
        Abre o processo alvo com PROCESS_VM_READ, lê TAMANHO_STUB_NTDLL (24) bytes
        do endereço informado via ReadProcessMemory e executa analisar_bytes_stub.
        """
        if not self.k32:
            raise RuntimeError("API Win32 kernel32.dll indisponível para inspeção de stub.")

        h_proc = self.k32.OpenProcess(PROCESS_VM_READ, False, pid)
        if not h_proc:
            err = ctypes.get_last_error()
            raise RuntimeError(f"OpenProcess(PROCESS_VM_READ, pid={pid}) falhou com erro Win32 {err}.")

        try:
            buf = (ctypes.c_char * TAMANHO_STUB_NTDLL)()
            lidos = ctypes.c_size_t(0)
            ok = self.k32.ReadProcessMemory(
                h_proc,
                ctypes.c_void_p(endereco),
                buf,
                TAMANHO_STUB_NTDLL,
                ctypes.byref(lidos),
            )
            if not ok or lidos.value == 0:
                err = ctypes.get_last_error()
                raise RuntimeError(
                    f"ReadProcessMemory(pid={pid}, addr=0x{endereco:X}) falhou com erro Win32 {err}."
                )
            raw_lido = buf.raw[: lidos.value]
            return self.analisar_bytes_stub(
                nome_funcao=nome_funcao,
                raw=raw_lido,
                endereco=endereco,
                modulo=modulo,
            )
        finally:
            self.k32.CloseHandle(h_proc)

    # HIVEMIND-NTDLL-INTROSPECTION: Inspeção profunda de 24 bytes em todos os FUNCOES_CRITICAS
    def _inspecionar_stubs_criticos(self, pid: int) -> Dict[str, DiagnosticoStub]:
        """
        Lê os primeiros 24 bytes (TAMANHO_STUB_NTDLL) de cada função em FUNCOES_CRITICAS
        no processo alvo e retorna o mapa completo de DiagnosticoStub.
        """
        diagnosticos: Dict[str, DiagnosticoStub] = {}
        if not self.k32:
            return diagnosticos

        h_proc = self.k32.OpenProcess(PROCESS_VM_READ, False, pid)
        if not h_proc:
            return diagnosticos

        try:
            h_ntdll = self.k32.GetModuleHandleA(b"ntdll.dll")
            h_k32 = self.k32.GetModuleHandleA(b"kernel32.dll")

            for func_nome in self.FUNCOES_CRITICAS:
                func_bytes = func_nome.encode("ascii")
                addr = None
                modulo_origem = "ntdll.dll"

                # Procura primeiro em ntdll, depois em kernel32
                if h_ntdll:
                    addr = self.k32.GetProcAddress(h_ntdll, func_bytes)
                    if addr:
                        modulo_origem = "ntdll.dll"
                if not addr and h_k32:
                    addr = self.k32.GetProcAddress(h_k32, func_bytes)
                    if addr:
                        modulo_origem = "kernel32.dll"

                if not addr:
                    continue

                buf = (ctypes.c_char * TAMANHO_STUB_NTDLL)()
                lidos = ctypes.c_size_t(0)
                ok = self.k32.ReadProcessMemory(
                    h_proc,
                    ctypes.c_void_p(addr),
                    buf,
                    TAMANHO_STUB_NTDLL,
                    ctypes.byref(lidos),
                )
                if not ok or lidos.value < 4:
                    continue

                raw_lido = buf.raw[: lidos.value]
                diagnosticos[func_nome] = self.analisar_bytes_stub(
                    nome_funcao=func_nome,
                    raw=raw_lido,
                    endereco=int(addr),
                    modulo=modulo_origem,
                )
        finally:
            self.k32.CloseHandle(h_proc)

        return diagnosticos

    def _verificar_hooks_ntdll(self, pid: int) -> Dict[str, bool]:
        """
        Lê os primeiros 24 bytes de cada função crítica no processo alvo
        via _inspecionar_stubs_criticos e retorna o mapa booleano de detecção de hooks.
        """
        resultado = {f: False for f in self.FUNCOES_CRITICAS}
        diagnosticos = self._inspecionar_stubs_criticos(pid)
        for nome, diag in diagnosticos.items():
            resultado[nome] = diag.hook_detectado
        return resultado

    def _verificar_cfg_ativo(self, h_proc: wintypes.HANDLE) -> bool:
        """Verifica ControlFlowGuardPolicy no processo alvo."""
        if not self.k32 or not hasattr(self.k32, "GetProcessMitigationPolicy"):
            return False

        try:
            cfg_pol = PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY()
            ok = self.k32.GetProcessMitigationPolicy(
                h_proc,
                ProcessControlFlowGuardPolicy,
                ctypes.byref(cfg_pol),
                ctypes.sizeof(cfg_pol),
            )
            if ok:
                # EnableControlFlowGuard é o bit 0 de Flags
                return bool(cfg_pol.Flags & 1)
        except Exception as e:
            logger.debug("Erro ao consultar CFG: %s", e)
        return False

    def _verificar_acg_ativo(self, h_proc: wintypes.HANDLE) -> bool:
        """Verifica ProcessDynamicCodePolicy (Arbitrary Code Guard)."""
        if not self.k32 or not hasattr(self.k32, "GetProcessMitigationPolicy"):
            return False

        try:
            acg_pol = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY()
            ok = self.k32.GetProcessMitigationPolicy(
                h_proc,
                ProcessDynamicCodePolicy,
                ctypes.byref(acg_pol),
                ctypes.sizeof(acg_pol),
            )
            if ok:
                # ProhibitDynamicCode é o bit 0 de Flags
                return bool(acg_pol.Flags & 1)
        except Exception as e:
            logger.debug("Erro ao consultar ACG: %s", e)
        return False

    def _calcular_paranoia_inicial(
        self, cfg: bool, acg: bool, hooks: Dict[str, bool]
    ) -> float:
        """
        Calcula o índice de paranoia inicial:
        - Cada hook confirmado: +0.10
        - CFG ativo: +0.15
        - ACG ativo: +0.25
        - 3+ hooks: +0.10 adicional
        Clamp em [0.0, 0.75].
        """
        paranoia = 0.0
        total_hooks = sum(1 for h in hooks.values() if h)

        paranoia += total_hooks * 0.10
        if cfg:
            paranoia += 0.15
        if acg:
            paranoia += 0.25
        if total_hooks >= 3:
            paranoia += 0.10

        return max(0.0, min(0.75, round(paranoia, 3)))

    @staticmethod
    def _extrair_host_porta_recurso(
        recurso: str, porta: Optional[int]
    ) -> Tuple[str, int]:
        rec = str(recurso or "").strip()
        porta_def = int(porta) if porta is not None else 80
        if "://" in rec:
            parsed = urllib.parse.urlparse(rec)
            host_u = (parsed.hostname or "").strip()
            porta_u = parsed.port or porta or (443 if parsed.scheme.lower() == "https" else 80)
            if host_u:
                return host_u, int(porta_u)
        if rec.startswith("["):
            parsed_b = urllib.parse.urlparse(f"//{rec}")
            host_b = (parsed_b.hostname or "").strip()
            if host_b:
                return host_b, int(parsed_b.port or porta_def)
        try:
            ipaddress.ip_address(rec)
            return rec, porta_def
        except ValueError as exc:
            logger.debug("Alvo de rede '%s' não é endereço IP direto: %s", rec, exc)
        if rec.count(":") == 1:
            h_cand, p_cand = rec.split(":", 1)
            if h_cand and p_cand.isdigit():
                return h_cand.strip(), int(porta or int(p_cand))
        return rec.split(":", 1)[0], porta_def

    def analisar_recurso_portatil(
        self,
        alvo_recurso: str,
        porta: Optional[int] = None,
        tipo_recurso: str = "rede",
        ferramenta: Optional[str] = None,
        historico_epigenetico: Optional[Sequence[Dict[str, Any]]] = None,
        circuit_breaker_aberto: bool = False,
        modo_contingencia_hac: bool = False,
    ) -> IntelReport:
        """
        Reconhecimento passivo multiplataforma (Windows/Linux Hardened) para alvos CLI/Rede.
        Resolve nomes exclusivamente via sistema (`socket.getaddrinfo AF_INET`, zero DNS cru 53/853),
        valida binário via `shutil.which` e calcula `nivel_paranoia_inicial` real em [0.0, 0.95]
        a partir de erro de resolução/binário, anticorpos hostis, Circuit Breaker e HAC.
        """
        timestamp = datetime.now().isoformat()
        recurso = str(alvo_recurso or "local").strip() or "local"
        recurso_com_porta = f"{recurso}:{int(porta)}" if porta is not None else recurso
        erro_msg = ""
        tipo_det = tipo_recurso

        ferr_low_chk = str(ferramenta or "").strip().lower()
        eh_cap_interna = ferr_low_chk in (
            "tcp_sonda",
            "probe",
            "escritor_lab",
            "web_sonda",
            "tls_sonda",
            "http_sonda",
            "conector_interno",
        )
        if ferramenta and not eh_cap_interna:
            bin_res = shutil.which(ferramenta)
            if bin_res is None and not os.path.isfile(ferramenta):
                erro_msg = f"Binário '{ferramenta}' não localizado no PATH."
            tipo_det = "cli"
        elif tipo_recurso == "rede" and recurso not in ("local", "localhost"):
            host_puro, porta_efetiva = self._extrair_host_porta_recurso(recurso, porta)
            try:
                socket.getaddrinfo(
                    host_puro,
                    porta_efetiva,
                    family=socket.AF_INET,
                    type=socket.SOCK_STREAM,
                )
            except OSError as exc:
                erro_msg = f"Resolução AF_INET indisponível para '{host_puro}': {exc}"

        paranoia = 0.0
        if erro_msg:
            paranoia += 0.20

        if historico_epigenetico:
            max_risco = 0.0
            tem_estrutural = False
            alvo_low = recurso.lower()
            alvo_porta_low = recurso_com_porta.lower()
            ferr_low = str(ferramenta or "").strip().lower()
            for anti in historico_epigenetico:
                classe = str(anti.get("classe_causa", "AMBIENT_HOSTILE"))
                eh_est = bool(anti.get("eh_estrutural", 0))
                if classe == "TRANSIENT_LOCAL" and not eh_est:
                    continue
                risco_a = float(anti.get("risco_aprendido", anti.get("risco", 0.0)) or 0.0)
                bate = False
                if anticorpo_casa_alvo is not None:
                    proc_q = ferr_low if (ferr_low or anti.get("alvo_recurso")) else alvo_low
                    bate = bool(
                        anticorpo_casa_alvo(anti, proc_q, 0, alvo_recurso=recurso_com_porta)
                        or anticorpo_casa_alvo(anti, proc_q, 0, alvo_recurso=recurso)
                    )
                else:
                    ass_low = str(anti.get("padrao_assinatura", anti.get("assinatura", "")) or "").lower()
                    rec_a = str(anti.get("alvo_recurso", "") or "").lower().strip()
                    proc_a = str(anti.get("processo", "") or "").lower().strip()
                    if rec_a and rec_a not in (alvo_porta_low, alvo_low):
                        bate = False
                    elif proc_a and proc_a not in (ferr_low, alvo_low, alvo_porta_low):
                        bate = False
                    else:
                        bate = bool(
                            (alvo_porta_low and (alvo_porta_low == rec_a or alvo_porta_low in ass_low))
                            or (alvo_low and (alvo_low == rec_a or alvo_low in ass_low))
                            or (ferr_low and (ferr_low == proc_a or ferr_low in ass_low))
                        )
                if bate:
                    if risco_a > max_risco:
                        max_risco = risco_a
                    if eh_est:
                        tem_estrutural = True
            if max_risco > 0.0:
                paranoia += 0.35 * min(1.0, max_risco)
            if tem_estrutural:
                paranoia += 0.25

        if circuit_breaker_aberto:
            paranoia += 0.30
        if modo_contingencia_hac:
            paranoia += 0.25

        paranoia_final = max(0.0, min(0.95, round(paranoia, 3)))

        return IntelReport(
            pid=0,
            nome_processo=recurso,
            tipo_processo=tipo_det,
            versao_python=None,
            tem_exports=False,
            tem_pid_file=False,
            cfg_ativo=False,
            acg_ativo=False,
            hooks_ntdll={},
            nivel_paranoia_inicial=paranoia_final,
            timestamp=timestamp,
            erro_reconhecimento=erro_msg,
        )

    @staticmethod
    def calcular_delta_paranoia_ruido_campo(
        sinais: SinaisCampoAlvo,
        paranoia_atual: float = 0.0,
        ruido_atual: float = 0.0,
    ) -> Tuple[float, float, Dict[str, Any]]:
        """
        Calcula atualização real de paranoia e ruído a partir de telemetria
        adversarial/defensiva observada em campo (HTTP 403/429/WAF, portas DROP,
        SSH/sudo negados, AppArmor/SELinux/Yama/auditd e latência anômala).
        """
        delta_p = 0.0
        delta_r = 0.0
        fatores: list[str] = []

        c429 = max(int(sinais.http_429_count), 1 if int(sinais.http_status) == 429 else 0)
        if c429 > 0:
            inc_p = min(0.30, 0.14 * c429)
            inc_r = min(0.35, 0.18 * c429)
            delta_p += inc_p
            delta_r += inc_r
            fatores.append(f"HTTP_429x{c429}")

        if sinais.waf_detectado:
            delta_p += 0.18
            delta_r += 0.15
            fatores.append("WAF")

        c403 = max(int(sinais.http_403_count), 1 if int(sinais.http_status) == 403 else 0)
        if c403 > 0:
            delta_p += min(0.18, 0.05 * c403)
            delta_r += min(0.16, 0.04 * c403)
            fatores.append(f"HTTP_403x{c403}")

        c503 = max(int(sinais.http_503_count), 1 if int(sinais.http_status) == 503 else 0)
        if c503 > 0:
            delta_p += min(0.12, 0.06 * c503)
            delta_r += min(0.14, 0.07 * c503)
            fatores.append(f"HTTP_503x{c503}")

        if int(sinais.portas_filtradas) > 0:
            pf = int(sinais.portas_filtradas)
            delta_p += min(0.20, 0.04 * pf)
            delta_r += min(0.15, 0.03 * pf)
            fatores.append(f"FILT_DROPx{pf}")

        if int(sinais.timeouts_rede) > 0:
            tm = int(sinais.timeouts_rede)
            delta_p += min(0.24, 0.10 * tm)
            delta_r += min(0.16, 0.08 * tm)
            fatores.append(f"TIMEOUTx{tm}")

        if int(sinais.recusas_rede) > 0:
            rc = int(sinais.recusas_rede)
            delta_p += min(0.15, 0.07 * rc)
            delta_r += min(0.12, 0.06 * rc)
            fatores.append(f"NET_REFUSEDx{rc}")

        if sinais.ssh_rejeitado:
            delta_p += 0.16
            delta_r += 0.18
            fatores.append("SSH_REJECT")

        if sinais.sudo_negado:
            delta_p += 0.08
            delta_r += 0.10
            fatores.append("SUDO_DENIED")

        lsms = (
            (1 if sinais.apparmor_ativo else 0)
            + (1 if sinais.selinux_enforcing else 0)
            + (1 if sinais.yama_hardened else 0)
        )
        piso_lsm = min(0.12, 0.04 * lsms) if lsms > 0 else 0.0
        if lsms > 0:
            fatores.append(f"LSMx{lsms}")
        if sinais.auditd_ou_fail2ban:
            delta_p += 0.10
            delta_r += 0.08
            fatores.append("AUDITD_F2B")

        lat = float(sinais.latencia_ms or 0.0)
        base = float(sinais.latencia_baseline_ms or 0.0)
        if (base > 0.0 and lat > max(250.0, base * 3.0)) or (base <= 0.0 and lat > 800.0):
            delta_p += 0.08
            delta_r += 0.08
            fatores.append("LAT_ANOM")

        if int(sinais.erros_sucessivos) >= 2:
            delta_p += min(0.20, 0.04 * int(sinais.erros_sucessivos))
            fatores.append(f"ERR_SEQx{int(sinais.erros_sucessivos)}")

        p0 = max(0.0, min(0.95, float(paranoia_atual or 0.0)))
        r0 = max(0.0, min(1.0, float(ruido_atual or 0.0)))

        if delta_p == 0.0 and delta_r == 0.0 and sinais.sucesso_limpo:
            p_novo = max(piso_lsm, round(p0 * 0.88 - 0.015, 4))
            r_novo = max(0.0, round(r0 * 0.85 - 0.02, 4))
            fatores.append("OK_LIMPO")
        else:
            p_novo = max(piso_lsm, min(0.95, round(p0 * 0.96 + delta_p, 4)))
            r_novo = max(0.0, min(1.0, round(r0 * 0.94 + delta_r, 4)))

        meta = {
            "delta_paranoia": round(p_novo - p0, 4),
            "delta_ruido": round(r_novo - r0, 4),
            "fatores": tuple(fatores),
            "portas_abertas": int(sinais.portas_abertas),
        }
        return p_novo, r_novo, meta
