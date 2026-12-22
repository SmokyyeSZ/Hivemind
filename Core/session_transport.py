"""
========================================================================================
HIVEMIND — TRANSPORTE DE SESSÃO ADMINISTRATIVA PERSISTENTE (PORTS & ADAPTERS — ETAPA 2)
Arquivo: Core/session_transport.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Define o protocolo estrutural `SessionTransport` e duas implementações 100% Python stdlib
para sessões administrativas persistentes controladas (auditoria e remediação Blue Team):

  - `SessaoPTYLocal`: sessão persistente `/bin/sh` sobre pseudo-terminal POSIX (`pty.openpty`),
    mantendo `cwd`, `uid`, `gid` e variáveis de ambiente entre comandos consecutivos;
  - `SessaoSSHPersistente`: sessão persistente OpenSSH (`ssh -T`, validada via
    `validar_spec_conexao_ssh()` com suporte a chave privada `IdentitiesOnly=yes` ou
    `SSH_ASKPASS` efêmero `0o700` limpo em `finally`).

Invariantes de Segurança e Operação:
- 100% governado por `PolicyEngine` fail-closed (`avaliar_politica_fail_closed`);
- Protocolo determinístico de framing com nonce criptográfico de 128 bits (`secrets.token_hex(16)`)
  e argumentos escapados estritamente com `shlex.quote` (nunca shell livre sem escape);
- Propagação contínua de `DeadlineContext` com cancelamento cooperativo (`os.killpg`) em `< 1s`;
- Redação OPSEC obrigatória em `stdout_redigido`/`stderr_redigido` via `OPSEC_REDACTOR_CANONICO`;
- Zero `NotImplementedError`, zero `except: pass`, zero `'/tmp'` fixo, zero `ResourceWarning`;
- Preserva intacto o transporte one-shot (`ConectorInternoServidor` / `HostProbeRunner`).
========================================================================================
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import errno
import hashlib
import logging
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

if os.name == "posix":
    import pty
    import termios
else:  # pragma: no cover
    pty = None  # type: ignore[assignment]
    termios = None  # type: ignore[assignment]

try:
    from Core.analisador_servidor import ConfigConexaoSSH, validar_spec_conexao_ssh
    from Core.deadline_context import DeadlineContext
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
    from Core.policy_engine import avaliar_politica_fail_closed
except ImportError:
    from analisador_servidor import ConfigConexaoSSH, validar_spec_conexao_ssh  # type: ignore
    from deadline_context import DeadlineContext  # type: ignore
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore
    from policy_engine import avaliar_politica_fail_closed  # type: ignore

logger = logging.getLogger("Hivemind.SessionTransport")

TIMEOUT_COMANDO_SESSAO_PADRAO_S: float = 15.0
TIMEOUT_ABERTURA_SESSAO_PADRAO_S: float = 10.0
MAX_BYTES_LEITURA_ARQUIVO_PADRAO: int = 1024 * 1024  # 1 MiB
_POLL_SLICE_S: float = 0.05

_RE_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", re.DOTALL)
_RE_MODO_OCTAL_VALIDO = re.compile(r"^0?[0-7]{3,4}$")
_RE_BINARIO_SEGURO = re.compile(r"^[A-Za-z0-9._/@+-]+$")


@dataclass(frozen=True)
class EstadoSessaoHost:
    """Snapshot imutável do estado atual da sessão administrativa persistente."""

    sessao_id: str
    tipo_transporte: str  # PTY_LOCAL | SSH_PERSISTENTE
    aberta: bool
    alvo: str
    porta: Optional[int]
    cwd: str
    uid: Optional[int]
    gid: Optional[int]
    usuario: str
    env_chaves: Tuple[str, ...]
    comandos_executados: int
    ultima_atividade_ts: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sessao_id": self.sessao_id,
            "tipo_transporte": self.tipo_transporte,
            "aberta": bool(self.aberta),
            "alvo": self.alvo,
            "porta": self.porta,
            "cwd": self.cwd,
            "uid": self.uid,
            "gid": self.gid,
            "usuario": self.usuario,
            "env_chaves": list(self.env_chaves),
            "comandos_executados": int(self.comandos_executados),
            "ultima_atividade_ts": round(float(self.ultima_atividade_ts), 3),
        }


@dataclass(frozen=True)
class ResultadoComandoSessao:
    """Resultado estruturado e OPSEC-redigido de um comando em `SessionTransport`."""

    sucesso: bool
    returncode: int
    argv: Tuple[str, ...]
    stdout_redigido: str
    stderr_redigido: str
    duracao_ms: float
    cwd_pos: str
    cancelado: bool = False
    timeout_excedido: bool = False
    erro: str = ""
    stdout_bruto: str = field(default="", repr=False)

    def to_dict(self) -> Dict[str, Any]:
        """Serializa resultado sem jamais expor `stdout_bruto`."""
        return {
            "sucesso": bool(self.sucesso),
            "returncode": int(self.returncode),
            "argv": list(self.argv),
            "stdout_redigido": self.stdout_redigido,
            "stderr_redigido": self.stderr_redigido,
            "duracao_ms": round(float(self.duracao_ms), 2),
            "cwd_pos": self.cwd_pos,
            "cancelado": bool(self.cancelado),
            "timeout_excedido": bool(self.timeout_excedido),
            "erro": self.erro,
        }


@runtime_checkable
class SessionTransport(Protocol):
    """Protocolo estrutural Ports & Adapters para sessões administrativas persistentes."""

    sessao_id: str
    tipo_transporte: str

    def abrir(self, *, deadline: Optional[DeadlineContext] = None) -> EstadoSessaoHost:
        """Abre a sessão persistente validada por PolicyEngine e inicializa estado (`cwd`/`uid`)."""
        ...

    def executar(
        self,
        argv: Sequence[str],
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
        cwd: Optional[str] = None,
        redigir_saida: bool = True,
    ) -> ResultadoComandoSessao:
        """Executa comando estruturado `argv` na sessão persistente sob `DeadlineContext` e OPSEC."""
        ...

    def ler_arquivo_bytes(
        self,
        caminho: str,
        *,
        max_bytes: int = MAX_BYTES_LEITURA_ARQUIVO_PADRAO,
        deadline: Optional[DeadlineContext] = None,
    ) -> Tuple[bytes, Dict[str, Any]]:
        """Lê bytes brutos + metadados `stat` + `sha256` em memória para snapshot/auditoria."""
        ...

    def escrever_arquivo_atomico(
        self,
        caminho: str,
        conteudo: bytes,
        *,
        modo_octal: Optional[str] = None,
        deadline: Optional[DeadlineContext] = None,
    ) -> ResultadoComandoSessao:
        """Grava arquivo atomicamente via temporário no mesmo diretório + `chmod` + `mv -f`."""
        ...

    def estado_atual(self) -> EstadoSessaoHost:
        """Retorna snapshot imutável do estado atual da sessão."""
        ...

    def fechar(self) -> None:
        """Encerra processo/canal e libera todos os descritores de arquivo sem `ResourceWarning`."""
        ...


def _validar_caminho_sessao(caminho: str) -> str:
    txt = str(caminho or "").strip()
    if not txt or not txt.startswith("/"):
        raise ValueError(f"Caminho de arquivo deve ser absoluto: {caminho!r}.")
    if any(ch in txt for ch in ("\x00", "\n", "\r")):
        raise ValueError("Caminho contém caractere de controle proibido.")
    partes = [p for p in txt.split("/") if p]
    if ".." in partes:
        raise ValueError(f"Path traversal proibido no caminho: {caminho!r}.")
    return "/" + "/".join(partes)


def _formatar_comando_posix(argv: Sequence[str], cwd: Optional[str] = None) -> Tuple[str, Tuple[str, ...]]:
    itens = tuple(str(a) for a in (argv or ()))
    if not itens or not itens[0].strip():
        raise ValueError("argv não pode ser vazio.")
    prog = itens[0].strip()
    if any(ch in prog for ch in ("\x00", "\n", "\r", ";", "|", "&", "`", "$")):
        raise ValueError(f"Programa inválido em argv[0]: {prog!r}.")

    if prog == "cd":
        if len(itens) != 2 or not itens[1].strip():
            raise ValueError("Builtin 'cd' exige exatamente 1 argumento de diretório.")
        cmd = f"cd -- {shlex.quote(itens[1])}"
    elif prog == "export":
        if len(itens) < 2:
            raise ValueError("Builtin 'export' exige ao menos 1 atribuição CHAVE=VALOR.")
        pares: List[str] = []
        for item in itens[1:]:
            if not _RE_ENV_ASSIGN.match(item):
                raise ValueError(f"Atribuição inválida em export: {item!r}.")
            chave, val = item.split("=", 1)
            pares.append(f"{chave}={shlex.quote(val)}")
        cmd = "export " + " ".join(pares)
    elif prog == "unset":
        if len(itens) < 2:
            raise ValueError("Builtin 'unset' exige ao menos 1 variável.")
        for nome in itens[1:]:
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", nome):
                raise ValueError(f"Nome de variável inválido em unset: {nome!r}.")
        cmd = "unset " + " ".join(itens[1:])
    else:
        if not _RE_BINARIO_SEGURO.match(prog):
            raise ValueError(f"Binário fora do padrão seguro em argv[0]: {prog!r}.")
        cmd = " ".join(shlex.quote(tok) for tok in itens)

    if cwd is not None and str(cwd).strip():
        cwd_limpo = str(cwd).strip()
        if any(ch in cwd_limpo for ch in ("\x00", "\n", "\r")):
            raise ValueError("cwd contém caractere de controle proibido.")
        cmd = f"cd -- {shlex.quote(cwd_limpo)} && {cmd}"

    return cmd, itens


class _BaseSessaoFraming:
    """
    Núcleo compartilhado de framing por nonce criptográfico, leitura multiplexada via
    `selectors`, timeout/cancelamento cooperativo (`DeadlineContext`), redação OPSEC e
    operações atômicas de arquivo sobre sessões POSIX/SSH.
    """

    def __init__(
        self,
        *,
        tipo_transporte: str,
        alvo: str,
        porta: Optional[int],
        policy_engine: Any,
        modo_policy: str = "blue_remediation",
        timeout_padrao_s: float = TIMEOUT_COMANDO_SESSAO_PADRAO_S,
        sessao_id: Optional[str] = None,
    ) -> None:
        self.sessao_id: str = str(sessao_id or "").strip() or f"SESS-{secrets.token_hex(6).upper()}"
        self.tipo_transporte: str = str(tipo_transporte)
        self._alvo: str = str(alvo or "127.0.0.1").strip()
        self._porta: Optional[int] = porta
        self._policy_engine = policy_engine
        self._modo_policy: str = str(modo_policy or "blue_remediation")
        self._timeout_padrao_s: float = max(0.5, float(timeout_padrao_s))

        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._read_fd: Optional[int] = None
        self._write_fd: Optional[int] = None
        self._same_rw_fd: bool = False
        self._aberta: bool = False
        self._cwd: str = ""
        self._uid: Optional[int] = None
        self._gid: Optional[int] = None
        self._usuario: str = ""
        self._env_chaves: Tuple[str, ...] = ()
        self._comandos_executados: int = 0
        self._ultima_atividade_ts: float = time.time()
        self._buffer_sobra: bytes = b""
        self._temp_dirs: List[Path] = []

    def _verificar_policy(self, ferramenta: str, *, consumir_cota: bool, origem: str) -> None:
        ok, mot, _ = avaliar_politica_fail_closed(
            self._policy_engine,
            alvo_recurso=self._alvo,
            ferramenta=ferramenta,
            porta=self._porta,
            modo=self._modo_policy,
            consumir_cota=consumir_cota,
            auditar_negacao=True,
            acao_auditoria="SESSION_TRANSPORT_BLOQUEADO_POLICY",
            origem=origem,
        )
        if not ok:
            raise PermissionError(f"PolicyEngine bloqueou sessão '{self.sessao_id}' ({origem}): {mot}")

    def _escrever_todos_bytes(self, dados: bytes, prazo: float, deadline: Optional[DeadlineContext]) -> None:
        if self._write_fd is None:
            raise RuntimeError(f"Sessão '{self.sessao_id}' sem descritor de escrita aberto.")
        view = memoryview(dados)
        total = len(view)
        enviados = 0
        while enviados < total:
            if deadline is not None and deadline.cancelado():
                raise InterruptedError("Cancelamento cooperativo durante envio de comando à sessão.")
            if time.monotonic() >= prazo:
                raise TimeoutError("Timeout ao escrever comando na sessão persistente.")
            bloco = view[enviados : min(total, enviados + 512)]
            try:
                n = os.write(self._write_fd, bloco)
                if n <= 0:
                    raise OSError("Escrita de 0 bytes no canal da sessão.")
                enviados += n
            except BlockingIOError:
                self._drenar_disponivel_nao_bloqueante()
                time.sleep(0.01)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    self._drenar_disponivel_nao_bloqueante()
                    time.sleep(0.01)
                    continue
                raise

    def _drenar_disponivel_nao_bloqueante(self) -> None:
        if self._read_fd is None:
            return
        try:
            chunk = os.read(self._read_fd, 4096)
            if chunk:
                self._buffer_sobra += chunk
        except (BlockingIOError, OSError):
            return

    def _interromper_processo_sessao(self) -> None:
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            if os.name == "posix":
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGINT)
                os.killpg(pgid, signal.SIGHUP)
                time.sleep(0.03)
                if proc.poll() is None:
                    os.killpg(pgid, signal.SIGTERM)
            else:  # pragma: no cover
                proc.terminate()
        except (ProcessLookupError, PermissionError, OSError) as exc:
            logger.debug("[SESSION] Falha ao sinalizar grupo de processo %s: %s", self.sessao_id, exc)

    def _executar_bloco_enquadrado(
        self,
        bloco_shell: str,
        *,
        argv_ref: Tuple[str, ...],
        timeout_s: Optional[float],
        deadline: Optional[DeadlineContext],
        redigir_saida: bool,
    ) -> ResultadoComandoSessao:
        if not self._aberta or self._proc is None or self._read_fd is None or self._write_fd is None:
            raise RuntimeError(f"Sessão '{self.sessao_id}' não está aberta.")
        if self._proc.poll() is not None:
            self._aberta = False
            raise RuntimeError(
                f"Sessão '{self.sessao_id}' encerrada inesperadamente (rc={self._proc.returncode})."
            )

        t0 = time.monotonic()
        to_base = self._timeout_padrao_s if timeout_s is None else max(0.2, float(timeout_s))
        if deadline is not None:
            if deadline.cancelado():
                return ResultadoComandoSessao(
                    sucesso=False,
                    returncode=-1,
                    argv=argv_ref,
                    stdout_redigido="",
                    stderr_redigido="",
                    duracao_ms=0.0,
                    cwd_pos=self._cwd,
                    cancelado=True,
                    erro="ABORTADO_PELO_OPERADOR",
                )
            to_eff = deadline.timeout_efetivo_s(to_base, piso_s=0.1)
            if to_eff <= 0.0:
                return ResultadoComandoSessao(
                    sucesso=False,
                    returncode=-1,
                    argv=argv_ref,
                    stdout_redigido="",
                    stderr_redigido="",
                    duracao_ms=0.0,
                    cwd_pos=self._cwd,
                    timeout_excedido=True,
                    erro="DEADLINE_EXPIRADO",
                )
        else:
            to_eff = to_base

        prazo = t0 + to_eff
        nonce = secrets.token_hex(16)
        marcador_ini = f"__HM_S_{nonce}__"
        marcador_fim_pref = f"__HM_E_{nonce}:"

        script = (
            f"printf '%s\\n' '{marcador_ini}'\n"
            f"{bloco_shell}\n"
            f"__hm_rc=$?\n"
            f"printf '\\n{marcador_fim_pref}%s:%s__\\n' \"$__hm_rc\" \"$(pwd)\"\n"
        )

        sel = selectors.DefaultSelector()
        try:
            self._escrever_todos_bytes(script.encode("utf-8"), prazo, deadline)
            sel.register(self._read_fd, selectors.EVENT_READ)
            acum = bytearray(self._buffer_sobra)
            self._buffer_sobra = b""
            re_fim = re.compile(
                re.escape(marcador_fim_pref) + r"(-?\d+):([^\r\n]*?)__"
            )

            while True:
                if deadline is not None and deadline.cancelado():
                    self._interromper_processo_sessao()
                    self.fechar()
                    return ResultadoComandoSessao(
                        sucesso=False,
                        returncode=-1,
                        argv=argv_ref,
                        stdout_redigido="",
                        stderr_redigido="",
                        duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        cwd_pos=self._cwd,
                        cancelado=True,
                        erro="ABORTADO_PELO_OPERADOR",
                    )

                texto_atual = acum.decode("utf-8", errors="replace")
                idx_ini = texto_atual.find(marcador_ini)
                if idx_ini >= 0:
                    pos_corpo = idx_ini + len(marcador_ini)
                    if pos_corpo < len(texto_atual) and texto_atual[pos_corpo] == "\r":
                        pos_corpo += 1
                    if pos_corpo < len(texto_atual) and texto_atual[pos_corpo] == "\n":
                        pos_corpo += 1
                    m_fim = re_fim.search(texto_atual, pos_corpo)
                    if m_fim is not None:
                        corpo_bruto = texto_atual[pos_corpo : m_fim.start()]
                        if corpo_bruto.endswith("\r\n"):
                            corpo_bruto = corpo_bruto[:-2]
                        elif corpo_bruto.endswith("\n"):
                            corpo_bruto = corpo_bruto[:-1]
                        rc_cmd = int(m_fim.group(1))
                        cwd_novo = m_fim.group(2).strip()
                        if cwd_novo:
                            self._cwd = cwd_novo
                        sobra_str = texto_atual[m_fim.end() :].lstrip("\r\n")
                        self._buffer_sobra = sobra_str.encode("utf-8", errors="ignore")
                        self._comandos_executados += 1
                        self._ultima_atividade_ts = time.time()
                        stdout_red = OPSEC_REDACTOR_CANONICO.redigir_texto(corpo_bruto)
                        return ResultadoComandoSessao(
                            sucesso=(rc_cmd == 0),
                            returncode=rc_cmd,
                            argv=argv_ref,
                            stdout_redigido=stdout_red,
                            stderr_redigido="",
                            duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                            cwd_pos=self._cwd,
                            stdout_bruto="" if redigir_saida else corpo_bruto,
                        )

                rest = prazo - time.monotonic()
                if rest <= 0.0:
                    self._interromper_processo_sessao()
                    self.fechar()
                    return ResultadoComandoSessao(
                        sucesso=False,
                        returncode=-1,
                        argv=argv_ref,
                        stdout_redigido=OPSEC_REDACTOR_CANONICO.redigir_texto(
                            acum.decode("utf-8", errors="replace")[:2048]
                        ),
                        stderr_redigido="",
                        duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        cwd_pos=self._cwd,
                        timeout_excedido=True,
                        erro=f"TIMEOUT_SESSAO_EXCEDIDO ({to_eff:.2f}s)",
                    )

                eventos = sel.select(timeout=min(_POLL_SLICE_S, rest))
                if eventos:
                    try:
                        bloco = os.read(self._read_fd, 8192)
                        if not bloco:
                            self._aberta = False
                            return ResultadoComandoSessao(
                                sucesso=False,
                                returncode=self._proc.poll() if self._proc.poll() is not None else -1,
                                argv=argv_ref,
                                stdout_redigido=OPSEC_REDACTOR_CANONICO.redigir_texto(
                                    acum.decode("utf-8", errors="replace")[:2048]
                                ),
                                stderr_redigido="",
                                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                                cwd_pos=self._cwd,
                                erro="EOF_SESSAO_ENCERRADA",
                            )
                        acum.extend(bloco)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            continue
                        if exc.errno == errno.EIO:
                            self._aberta = False
                            return ResultadoComandoSessao(
                                sucesso=False,
                                returncode=self._proc.poll() if self._proc.poll() is not None else -1,
                                argv=argv_ref,
                                stdout_redigido=OPSEC_REDACTOR_CANONICO.redigir_texto(
                                    acum.decode("utf-8", errors="replace")[:2048]
                                ),
                                stderr_redigido="",
                                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                                cwd_pos=self._cwd,
                                erro="SESSAO_PTY_EIO_ENCERRADA",
                            )
                        raise
        except InterruptedError as exc_int:
            self._interromper_processo_sessao()
            self.fechar()
            return ResultadoComandoSessao(
                sucesso=False,
                returncode=-1,
                argv=argv_ref,
                stdout_redigido="",
                stderr_redigido="",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                cwd_pos=self._cwd,
                cancelado=True,
                erro=str(exc_int),
            )
        except TimeoutError as exc_to:
            self._interromper_processo_sessao()
            self.fechar()
            return ResultadoComandoSessao(
                sucesso=False,
                returncode=-1,
                argv=argv_ref,
                stdout_redigido="",
                stderr_redigido="",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                cwd_pos=self._cwd,
                timeout_excedido=True,
                erro=str(exc_to),
            )
        finally:
            try:
                sel.close()
            except Exception as exc_sel:
                logger.debug("[SESSION] Falha ao fechar selector em %s: %s", self.sessao_id, exc_sel)

    def _sondar_identidade_inicial(self, deadline: Optional[DeadlineContext]) -> None:
        res_id = self._executar_bloco_enquadrado(
            "printf '%s|%s|%s|%s\\n' \"$(id -u)\" \"$(id -g)\" \"$(id -un)\" \"$(pwd)\"",
            argv_ref=("id",),
            timeout_s=min(self._timeout_padrao_s, TIMEOUT_ABERTURA_SESSAO_PADRAO_S),
            deadline=deadline,
            redigir_saida=False,
        )
        if not res_id.sucesso:
            raise RuntimeError(
                f"Falha ao inicializar identidade da sessão '{self.sessao_id}': "
                f"{res_id.erro or res_id.stdout_redigido}"
            )
        linha = (res_id.stdout_bruto.strip().splitlines() or [""])[-1]
        partes = linha.split("|", 3)
        if len(partes) == 4:
            self._uid = int(partes[0]) if partes[0].isdigit() else None
            self._gid = int(partes[1]) if partes[1].isdigit() else None
            self._usuario = partes[2].strip()
            if partes[3].strip():
                self._cwd = partes[3].strip()

    def executar(
        self,
        argv: Sequence[str],
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
        cwd: Optional[str] = None,
        redigir_saida: bool = True,
    ) -> ResultadoComandoSessao:
        cmd_str, argv_tuple = _formatar_comando_posix(argv, cwd=cwd)
        ferr_pol = Path(argv_tuple[0]).name
        self._verificar_policy(ferr_pol, consumir_cota=True, origem=f"{self.tipo_transporte}.executar")
        res = self._executar_bloco_enquadrado(
            cmd_str,
            argv_ref=argv_tuple,
            timeout_s=timeout_s,
            deadline=deadline,
            redigir_saida=redigir_saida,
        )
        if argv_tuple[0] == "export" and res.sucesso:
            chaves_set = set(self._env_chaves)
            for item in argv_tuple[1:]:
                chaves_set.add(item.split("=", 1)[0])
            self._env_chaves = tuple(sorted(chaves_set))
        elif argv_tuple[0] == "unset" and res.sucesso:
            chaves_set = set(self._env_chaves)
            for item in argv_tuple[1:]:
                chaves_set.discard(item)
            self._env_chaves = tuple(sorted(chaves_set))
        return res

    def ler_arquivo_bytes(
        self,
        caminho: str,
        *,
        max_bytes: int = MAX_BYTES_LEITURA_ARQUIVO_PADRAO,
        deadline: Optional[DeadlineContext] = None,
    ) -> Tuple[bytes, Dict[str, Any]]:
        cam_norm = _validar_caminho_sessao(caminho)
        limite = max(1, int(max_bytes))
        self._verificar_policy("stat", consumir_cota=False, origem=f"{self.tipo_transporte}.ler_arquivo_bytes")
        q_cam = shlex.quote(cam_norm)

        res_stat = self._executar_bloco_enquadrado(
            f"stat -c '%a|%u|%g|%s|%F' -- {q_cam}",
            argv_ref=("stat", "-c", "%a|%u|%g|%s|%F", "--", cam_norm),
            timeout_s=min(self._timeout_padrao_s, 10.0),
            deadline=deadline,
            redigir_saida=False,
        )
        if not res_stat.sucesso:
            raise FileNotFoundError(
                f"Falha ao obter stat de '{cam_norm}' na sessão '{self.sessao_id}': "
                f"{res_stat.erro or res_stat.stdout_redigido}"
            )
        linha_st = (res_stat.stdout_bruto.strip().splitlines() or [""])[-1]
        partes = linha_st.split("|", 4)
        if len(partes) != 5 or not partes[3].isdigit():
            raise RuntimeError(f"Saída inesperada de stat para '{cam_norm}': {linha_st!r}")
        modo_raw, uid_s, gid_s, tam_s, tipo_arq = partes
        tam_int = int(tam_s)
        if tam_int > limite:
            raise ValueError(
                f"Arquivo '{cam_norm}' excede o limite de leitura ({tam_int} > {limite} bytes)."
            )
        modo_octal = modo_raw.zfill(4) if modo_raw.isdigit() else modo_raw

        res_b64 = self._executar_bloco_enquadrado(
            f"base64 -- {q_cam}",
            argv_ref=("base64", "--", cam_norm),
            timeout_s=max(self._timeout_padrao_s, 15.0),
            deadline=deadline,
            redigir_saida=False,
        )
        if not res_b64.sucesso:
            raise PermissionError(
                f"Falha ao ler conteúdo de '{cam_norm}' na sessão '{self.sessao_id}': "
                f"{res_b64.erro or res_b64.stdout_redigido}"
            )
        b64_limpo = "".join(res_b64.stdout_bruto.split())
        try:
            dados_bytes = base64.b64decode(b64_limpo.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise RuntimeError(f"Falha ao decodificar base64 de '{cam_norm}': {exc}") from exc

        sha256_hex = hashlib.sha256(dados_bytes).hexdigest()
        metadados = {
            "caminho_alvo": cam_norm,
            "modo_octal": modo_octal,
            "owner_group": f"{uid_s}:{gid_s}",
            "uid_arquivo": int(uid_s) if uid_s.isdigit() else None,
            "gid_arquivo": int(gid_s) if gid_s.isdigit() else None,
            "tamanho_bytes": len(dados_bytes),
            "tipo_arquivo": tipo_arq,
            "sha256": sha256_hex,
            "uid_execucao": self._uid,
        }
        return dados_bytes, metadados

    def escrever_arquivo_atomico(
        self,
        caminho: str,
        conteudo: bytes,
        *,
        modo_octal: Optional[str] = None,
        deadline: Optional[DeadlineContext] = None,
    ) -> ResultadoComandoSessao:
        cam_norm = _validar_caminho_sessao(caminho)
        if not isinstance(conteudo, (bytes, bytearray)):
            raise TypeError("conteudo deve ser bytes.")
        if modo_octal is not None:
            modo_str = str(modo_octal).strip()
            if not _RE_MODO_OCTAL_VALIDO.match(modo_str):
                raise ValueError(f"modo_octal inválido para escrita atômica: {modo_octal!r}.")
        else:
            modo_str = ""

        self._verificar_policy(
            "remediacao_blue",
            consumir_cota=False,
            origem=f"{self.tipo_transporte}.escrever_arquivo_atomico",
        )

        p_alvo = Path(cam_norm)
        dir_pai = str(p_alvo.parent)
        nonce_tmp = secrets.token_hex(8)
        cam_tmp = f"{dir_pai.rstrip('/')}/.hm_patch_{nonce_tmp}.tmp"
        eof_tag = f"__HM_B64_EOF_{nonce_tmp}__"
        b64_linhas = base64.encodebytes(bytes(conteudo)).decode("ascii").rstrip("\n")

        q_tmp = shlex.quote(cam_tmp)
        q_dest = shlex.quote(cam_norm)
        bloco_lines = [
            f"base64 -d << '{eof_tag}' > {q_tmp}",
        ]
        if b64_linhas:
            bloco_lines.append(b64_linhas)
        bloco_lines.append(eof_tag)
        bloco_lines.append("__hm_wrc=$?")
        if modo_str:
            bloco_lines.append(
                f"if [ \"$__hm_wrc\" -eq 0 ]; then chmod {shlex.quote(modo_str)} -- {q_tmp}; __hm_wrc=$?; fi"
            )
        bloco_lines.append(
            f"if [ \"$__hm_wrc\" -eq 0 ]; then mv -f -- {q_tmp} {q_dest}; __hm_wrc=$?; else rm -f -- {q_tmp}; fi"
        )
        bloco_lines.append("(exit $__hm_wrc)")

        return self._executar_bloco_enquadrado(
            "\n".join(bloco_lines),
            argv_ref=("escrever_arquivo_atomico", cam_norm),
            timeout_s=max(self._timeout_padrao_s, 15.0),
            deadline=deadline,
            redigir_saida=True,
        )

    def estado_atual(self) -> EstadoSessaoHost:
        if self._proc is not None and self._proc.poll() is not None:
            self._aberta = False
        return EstadoSessaoHost(
            sessao_id=self.sessao_id,
            tipo_transporte=self.tipo_transporte,
            aberta=bool(self._aberta),
            alvo=self._alvo,
            porta=self._porta,
            cwd=self._cwd,
            uid=self._uid,
            gid=self._gid,
            usuario=self._usuario,
            env_chaves=self._env_chaves,
            comandos_executados=self._comandos_executados,
            ultima_atividade_ts=self._ultima_atividade_ts,
        )

    def fechar(self) -> None:
        self._aberta = False
        proc = self._proc
        self._proc = None

        if proc is not None:
            if proc.poll() is None:
                try:
                    if os.name == "posix":
                        pgid = os.getpgid(proc.pid)
                        os.killpg(pgid, signal.SIGHUP)
                        os.killpg(pgid, signal.SIGTERM)
                    else:  # pragma: no cover
                        proc.terminate()
                    proc.wait(timeout=0.35)
                except subprocess.TimeoutExpired:
                    try:
                        if os.name == "posix":
                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        else:  # pragma: no cover
                            proc.kill()
                        proc.wait(timeout=1.0)
                    except (ProcessLookupError, PermissionError, OSError, subprocess.TimeoutExpired) as exc_k:
                        logger.debug("[SESSION] Encerramento forçado de %s: %s", self.sessao_id, exc_k)
                except (ProcessLookupError, PermissionError, OSError) as exc_t:
                    logger.debug("[SESSION] Processo %s já encerrado: %s", self.sessao_id, exc_t)
            else:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired as exc_w:
                    logger.debug("[SESSION] Wait final de %s expirado: %s", self.sessao_id, exc_w)

            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError as exc_st:
                        logger.debug("[SESSION] Fechamento de stream em %s: %s", self.sessao_id, exc_st)

        if self._read_fd is not None:
            try:
                os.close(self._read_fd)
            except OSError as exc_r:
                logger.debug("[SESSION] Fechamento de read_fd em %s: %s", self.sessao_id, exc_r)
            self._read_fd = None

        if self._write_fd is not None:
            if not self._same_rw_fd:
                try:
                    os.close(self._write_fd)
                except OSError as exc_w:
                    logger.debug("[SESSION] Fechamento de write_fd em %s: %s", self.sessao_id, exc_w)
            self._write_fd = None

        while self._temp_dirs:
            td = self._temp_dirs.pop()
            try:
                shutil.rmtree(td, ignore_errors=True)
            except OSError as exc_rm:
                logger.debug("[SESSION] Limpeza de diretório temporário %s: %s", td, exc_rm)

    def __enter__(self) -> "_BaseSessaoFraming":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.fechar()


class SessaoPTYLocal(_BaseSessaoFraming):
    """
    Sessão administrativa persistente local baseada em pseudo-terminal POSIX (`pty.openpty`).
    Mantém `cwd`, `uid`, `gid` e variáveis de ambiente entre comandos consecutivos.
    """

    def __init__(
        self,
        *,
        policy_engine: Any,
        alvo: str = "127.0.0.1",
        porta: Optional[int] = None,
        cwd_inicial: Optional[str | Path] = None,
        env_extra: Optional[Mapping[str, str]] = None,
        shell_bin: str = "/bin/sh",
        timeout_padrao_s: float = TIMEOUT_COMANDO_SESSAO_PADRAO_S,
        modo_policy: str = "blue_remediation",
        sessao_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            tipo_transporte="PTY_LOCAL",
            alvo=alvo,
            porta=porta,
            policy_engine=policy_engine,
            modo_policy=modo_policy,
            timeout_padrao_s=timeout_padrao_s,
            sessao_id=sessao_id,
        )
        self._cwd_inicial: Optional[str] = (
            str(Path(cwd_inicial).expanduser().resolve()) if cwd_inicial is not None else None
        )
        self._env_extra: Dict[str, str] = {
            str(k): str(v) for k, v in (env_extra or {}).items() if str(k).strip()
        }
        self._shell_bin: str = str(shell_bin or "/bin/sh").strip() or "/bin/sh"

    def abrir(self, *, deadline: Optional[DeadlineContext] = None) -> EstadoSessaoHost:
        if os.name != "posix" or pty is None or termios is None:
            raise RuntimeError("SessaoPTYLocal requer ambiente POSIX (Linux) com suporte a pty/termios.")
        if self._aberta:
            return self.estado_atual()

        self._verificar_policy("session_pty_local", consumir_cota=False, origem="SessaoPTYLocal.abrir")

        master_fd, slave_fd = pty.openpty()
        try:
            attrs = termios.tcgetattr(slave_fd)
            attrs[1] = attrs[1] & ~termios.OPOST  # Preserva \n sem converter para \r\n
            attrs[3] = attrs[3] & ~(termios.ECHO | termios.ECHONL)  # Sem eco de entrada no stdout
            termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

            env_proc = {
                "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                "HOME": os.environ.get("HOME", os.getcwd()),
                "LANG": "C",
                "LC_ALL": "C",
                "TERM": "dumb",
                "PS1": "",
                "PS2": "",
            }
            env_proc.update(self._env_extra)

            proc = subprocess.Popen(
                [self._shell_bin],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=self._cwd_inicial,
                env=env_proc,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1
            os.set_blocking(master_fd, False)

            self._proc = proc
            self._read_fd = master_fd
            self._write_fd = master_fd
            self._same_rw_fd = True
            self._aberta = True
            self._env_chaves = tuple(sorted(self._env_extra.keys()))
            self._sondar_identidade_inicial(deadline=deadline)
            return self.estado_atual()
        except Exception:
            if slave_fd >= 0:
                try:
                    os.close(slave_fd)
                except OSError as exc_s:
                    logger.debug("[SESSION] Fechamento de slave_fd após erro: %s", exc_s)
            if self._read_fd is None:
                try:
                    os.close(master_fd)
                except OSError as exc_m:
                    logger.debug("[SESSION] Fechamento de master_fd após erro: %s", exc_m)
            self.fechar()
            raise


class SessaoSSHPersistente(_BaseSessaoFraming):
    """
    Sessão administrativa persistente via OpenSSH (`ssh -T`) sobre pipe duplex não-bloqueante,
    validada por `validar_spec_conexao_ssh()` com suporte a chave privada (`IdentitiesOnly=yes`)
    e `SSH_ASKPASS` efêmero (`0o700`, limpo em `finally`). Preserva intacto o transporte one-shot.
    """

    def __init__(
        self,
        *,
        ssh_config: ConfigConexaoSSH,
        policy_engine: Any,
        ssh_bin: str = "ssh",
        timeout_padrao_s: float = TIMEOUT_COMANDO_SESSAO_PADRAO_S,
        modo_policy: str = "blue_remediation",
        sessao_id: Optional[str] = None,
    ) -> None:
        cfg_validada = validar_spec_conexao_ssh(ssh_config)
        super().__init__(
            tipo_transporte="SSH_PERSISTENTE",
            alvo=cfg_validada.host,
            porta=cfg_validada.porta,
            policy_engine=policy_engine,
            modo_policy=modo_policy,
            timeout_padrao_s=timeout_padrao_s,
            sessao_id=sessao_id,
        )
        self._ssh_config: ConfigConexaoSSH = cfg_validada
        self._ssh_bin: str = str(ssh_bin or "ssh").strip() or "ssh"

    def _preparar_ambiente_ssh(self) -> Dict[str, str]:
        env_proc = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "HOME": os.environ.get("HOME", os.getcwd()),
            "LANG": "C",
            "LC_ALL": "C",
        }
        cfg = self._ssh_config
        usa_askpass = bool(
            (cfg.senha_ssh is not None or cfg.senha_arquivo is not None)
            and not cfg.chave_privada
        )
        if not usa_askpass:
            return env_proc

        senha_val = cfg.senha_ssh
        if senha_val is None and cfg.senha_arquivo is not None:
            p_sen = Path(cfg.senha_arquivo).expanduser().resolve()
            senha_val = p_sen.read_text(encoding="utf-8").splitlines()[0]
        if senha_val is None:
            raise ValueError("Autenticação SSH por senha configurada sem valor de senha válido.")

        td = Path(tempfile.mkdtemp(prefix="hm_ssh_askpass_"))
        os.chmod(td, 0o700)
        self._temp_dirs.append(td)
        script_ask = td / "askpass.sh"
        arq_seg = td / "secret.txt"
        arq_seg.write_text(str(senha_val), encoding="utf-8")
        os.chmod(arq_seg, 0o600)
        script_ask.write_text(
            f"#!/bin/sh\ncat -- {shlex.quote(str(arq_seg))}\n",
            encoding="utf-8",
        )
        os.chmod(script_ask, 0o700)

        env_proc["SSH_ASKPASS"] = str(script_ask)
        env_proc["SSH_ASKPASS_REQUIRE"] = "force"
        env_proc["DISPLAY"] = ":0"
        return env_proc

    def montar_argv_ssh_sessao(self) -> Tuple[str, ...]:
        """Monta argv OpenSSH determinístico para sessão interativa sem PTY remoto (`ssh -T`)."""
        cfg = self._ssh_config
        usa_askpass = bool(
            (cfg.senha_ssh is not None or cfg.senha_arquivo is not None)
            and not cfg.chave_privada
        )
        argv: List[str] = [
            self._ssh_bin,
            "-T",
            "-o",
            "LogLevel=ERROR",
            "-o",
            f"ConnectTimeout={int(cfg.connect_timeout_s)}",
            "-o",
            f"StrictHostKeyChecking={cfg.hostkey_policy}",
            "-o",
            "ControlMaster=no",
        ]
        if usa_askpass:
            argv.extend(
                [
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "PreferredAuthentications=password,keyboard-interactive",
                    "-o",
                    "NumberOfPasswordPrompts=1",
                ]
            )
        else:
            argv.extend(["-o", "BatchMode=yes", "-o", "NumberOfPasswordPrompts=0"])
        if cfg.known_hosts_file:
            argv.extend(["-o", f"UserKnownHostsFile={cfg.known_hosts_file}"])
        if cfg.chave_privada:
            argv.extend(["-o", "IdentitiesOnly=yes", "-i", cfg.chave_privada])
        if cfg.ssh_legado:
            argv.extend(
                [
                    "-o",
                    "HostKeyAlgorithms=+ssh-rsa",
                    "-o",
                    "PubkeyAcceptedAlgorithms=+ssh-rsa",
                ]
            )
        argv.extend(["-p", str(int(cfg.porta))])
        destino = f"{cfg.usuario}@{cfg.host}" if cfg.usuario else cfg.host
        argv.append(destino)
        argv.append("/bin/sh")
        return tuple(argv)

    def abrir(self, *, deadline: Optional[DeadlineContext] = None) -> EstadoSessaoHost:
        if self._aberta:
            return self.estado_atual()
        self._verificar_policy("ssh", consumir_cota=False, origem="SessaoSSHPersistente.abrir")

        argv_ssh = list(self.montar_argv_ssh_sessao())
        env_proc = self._preparar_ambiente_ssh()
        try:
            proc = subprocess.Popen(
                argv_ssh,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env_proc,
                start_new_session=True,
                close_fds=True,
            )
            assert proc.stdin is not None and proc.stdout is not None
            r_fd = os.dup(proc.stdout.fileno())
            w_fd = os.dup(proc.stdin.fileno())
            os.set_blocking(r_fd, False)
            os.set_blocking(w_fd, False)

            self._proc = proc
            self._read_fd = r_fd
            self._write_fd = w_fd
            self._same_rw_fd = False
            self._aberta = True
            self._sondar_identidade_inicial(deadline=deadline)
            return self.estado_atual()
        except Exception:
            self.fechar()
            raise


__all__ = [
    "EstadoSessaoHost",
    "MAX_BYTES_LEITURA_ARQUIVO_PADRAO",
    "ResultadoComandoSessao",
    "SessaoPTYLocal",
    "SessaoSSHPersistente",
    "SessionTransport",
    "TIMEOUT_ABERTURA_SESSAO_PADRAO_S",
    "TIMEOUT_COMANDO_SESSAO_PADRAO_S",
]
