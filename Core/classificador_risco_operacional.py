"""
========================================================================================
HIVEMIND — CLASSIFICADOR DETERMINÍSTICO DE RISCO OPERACIONAL (FASE 2 — ETAPA 1)
Arquivo: Core/classificador_risco_operacional.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Classifica operações administrativas, de auditoria e de remediação Blue Team em 3 classes
determinísticas estritas, 100% fora da autoridade do LLM e em política fail-closed:

  - `SEGURO_NAO_DESTRUTIVO`: leitura/auditoria pura ou hardening cirúrgico reversível por
    snapshot (ex.: restrição de bits de escrita `chmod`, drop-in validado com sintaxe);
  - `INSTAVEL_OU_DESTRUTIVO`: mutação de arquivos críticos raiz do sistema (`/etc/passwd`,
    `/etc/shadow`, `/etc/sudoers`, binários em `/usr/bin`), reinício/parada de serviços,
    firewall ou deleção de arquivos (nunca executada automaticamente sem autorização
    explícita no `EnvelopeMandatoMissao` selado por `SHA-256`);
  - `DESCONHECIDO`: qualquer operação, alvo, flag ou padrão fora da whitelist determinística
    (bloqueio incondicional fail-closed).

Conformidade:
- 100% Python stdlib, zero dependências de LLM/ML/SQLite, zero mocks.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable


class ClasseRiscoOperacional(str, Enum):
    """Classificação determinística de risco operacional (fora da autoridade do LLM)."""

    SEGURO_NAO_DESTRUTIVO = "SEGURO_NAO_DESTRUTIVO"
    INSTAVEL_OU_DESTRUTIVO = "INSTAVEL_OU_DESTRUTIVO"
    DESCONHECIDO = "DESCONHECIDO"


_ORDEM_CLASSE_RISCO: Dict[ClasseRiscoOperacional, int] = {
    ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO: 0,
    ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO: 1,
    ClasseRiscoOperacional.DESCONHECIDO: 2,
}


def ordem_classe_risco(classe: ClasseRiscoOperacional | str) -> int:
    """Retorna ordem monotônica (`SEGURO_NAO_DESTRUTIVO < INSTAVEL_OU_DESTRUTIVO < DESCONHECIDO`)."""
    if isinstance(classe, ClasseRiscoOperacional):
        return _ORDEM_CLASSE_RISCO[classe]
    txt = str(classe or "").strip().upper()
    try:
        return _ORDEM_CLASSE_RISCO[ClasseRiscoOperacional(txt)]
    except ValueError as exc:
        raise ValueError(
            f"ClasseRiscoOperacional inválida: {classe!r} "
            f"(permitidas: {[c.value for c in ClasseRiscoOperacional]})."
        ) from exc


@dataclass(frozen=True)
class AvaliacaoRiscoOperacional:
    """Resultado determinístico imutável de classificação de risco operacional."""

    classe: ClasseRiscoOperacional
    categoria_operacao: str  # AUDITORIA_RO | HARDENING_PERMISSAO | HARDENING_CONFIG_VALIDADO | SERVICO_SISTEMA | NAO_CLASSIFICADO
    reversivel_por_snapshot: bool
    validador_sintaxe_argv: Tuple[str, ...]
    impacto_operacional: str
    motivo_classificacao: str
    permite_execucao_automatica: bool  # True exclusivamente para SEGURO_NAO_DESTRUTIVO

    def to_dict(self) -> Dict[str, Any]:
        return {
            "classe": self.classe.value,
            "categoria_operacao": self.categoria_operacao,
            "reversivel_por_snapshot": bool(self.reversivel_por_snapshot),
            "validador_sintaxe_argv": list(self.validador_sintaxe_argv),
            "impacto_operacional": self.impacto_operacional,
            "motivo_classificacao": self.motivo_classificacao,
            "permite_execucao_automatica": bool(self.permite_execucao_automatica),
        }


@runtime_checkable
class RegraClassificacaoRisco(Protocol):
    """
    Hook extensível determinístico (Ports & Adapters) para classificação de novas categorias
    de operação sem alterar o núcleo do classificador.

    Invariante fail-closed: regras de extensão nunca são invocadas quando houver
    metacaractere proibido, path traversal (`..`) ou alvo em pseudo-filesystem (`/proc`, `/sys`, `/dev`).
    """

    nome_regra: str

    def avaliar(
        self,
        *,
        tipo_operacao: str,
        caminho_alvo: str,
        modo_destino: Optional[str],
        validador_sintaxe_argv: Tuple[str, ...],
        categoria_achado: str,
        parametros: Mapping[str, Any],
    ) -> Optional[AvaliacaoRiscoOperacional]:
        """Retorna `AvaliacaoRiscoOperacional` se aplicável, ou `None` para seguir avaliação padrão."""
        ...


_METACARACTERES_PROIBIDOS_RISCO: Tuple[str, ...] = (
    "\x00",
    "\r",
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "&",
    "`",
    "$(",
    "$",
    ">",
    "<",
    "(",
    ")",
    "{",
    "}",
    "\\",
)

_PREFIXOS_PSEUDO_FS: Tuple[str, ...] = ("/proc", "/sys", "/dev")

_CAMINHOS_CRITICOS_SISTEMA: frozenset[str] = frozenset(
    {
        "/etc/passwd",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/fstab",
        "/etc/inittab",
        "/etc/hosts.deny",
        "/etc/ssh/sshd_config",
    }
)

_PREFIXOS_CRITICOS_SISTEMA: Tuple[str, ...] = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/boot/",
    "/etc/pam.d/",
)

# Modos estritamente restritivos (jamais adicionam bits de escrita de grupo/outros ou SUID/SGID)
MODOS_HARDENING_PERMISSAO_SEGUROS: frozenset[str] = frozenset(
    {
        "0400",
        "0440",
        "0444",
        "0600",
        "0640",
        "0644",
        "0700",
        "0750",
        "0755",
        "400",
        "440",
        "444",
        "600",
        "640",
        "644",
        "700",
        "750",
        "755",
        "o-w",
        "go-w",
        "a-w",
        "o-rwx",
        "go-rwx",
    }
)

_BINARIOS_AUDITORIA_RO: frozenset[str] = frozenset(
    {
        "id",
        "uname",
        "find",
        "getcap",
        "ls",
        "stat",
        "cat",
        "ss",
        "ps",
        "systemctl",
        "crontab",
        "env",
        "sudo",
        "visudo",
        "sshd",
    }
)

_BINARIOS_DESTRUTIVOS_OU_INSTAVEIS: frozenset[str] = frozenset(
    {
        "rm",
        "unlink",
        "shred",
        "mkfs",
        "dd",
        "iptables",
        "ip6tables",
        "nft",
        "ufw",
        "firewall-cmd",
        "userdel",
        "usermod",
        "groupdel",
        "passwd",
        "chpasswd",
        "reboot",
        "shutdown",
        "poweroff",
        "kill",
        "killall",
        "pkill",
    }
)

_FIND_FLAGS_MUTANTES: frozenset[str] = frozenset(
    {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
)

_SYSTEMCTL_SUBCOMANDOS_RO: frozenset[str] = frozenset(
    {"status", "list-units", "list-unit-files", "list-timers", "list-sockets", "cat", "show", "is-active", "is-enabled"}
)

_SYSTEMCTL_SUBCOMANDOS_MUTANTES: frozenset[str] = frozenset(
    {"start", "stop", "restart", "reload", "disable", "enable", "mask", "unmask", "daemon-reload", "kill"}
)

_RE_NOME_DROPIN_SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RE_MODO_OCTAL_4 = re.compile(r"^0?[0-7]{3}$")

_VALIDADORES_SINTAXE_ALLOWLIST: frozenset[str] = frozenset(
    {"visudo", "sshd", "nginx", "apachectl", "systemd-analyze", "python3", "sh", "grep", "stat"}
)


def _contem_metacaractere_perigoso(texto: str) -> Optional[str]:
    s = str(texto or "")
    for meta in _METACARACTERES_PROIBIDOS_RISCO:
        if meta in s:
            return meta
    return None


def _validar_caminho_absoluto_seguro(caminho: str) -> Tuple[bool, str, str]:
    """Valida que `caminho` é absoluto, sem traversal (`..`), sem metacaractere e fora de pseudo-FS."""
    bruto = str(caminho or "").strip()
    if not bruto:
        return False, "", "caminho_alvo vazio"
    meta = _contem_metacaractere_perigoso(bruto)
    if meta is not None:
        return False, "", f"metacaractere proibido no caminho ({meta!r})"
    if not bruto.startswith("/"):
        return False, "", "caminho_alvo deve ser absoluto"
    partes = [p for p in bruto.split("/") if p]
    if ".." in partes or "." in partes:
        return False, "", "path traversal detectado em caminho_alvo"
    normalizado = "/" + "/".join(partes)
    for pref in _PREFIXOS_PSEUDO_FS:
        if normalizado == pref or normalizado.startswith(pref + "/"):
            return False, normalizado, f"pseudo-filesystem bloqueado ({pref})"
    return True, normalizado, "OK"


def _validar_validador_sintaxe_argv(argv: Sequence[str]) -> Tuple[bool, Tuple[str, ...], str]:
    """Valida que `validador_sintaxe_argv` contém apenas verificadores de sintaxe somente leitura."""
    itens = tuple(str(x).strip() for x in (argv or ()) if str(x).strip())
    if not itens:
        return True, (), "sem_validador"
    for tok in itens:
        meta = _contem_metacaractere_perigoso(tok)
        if meta is not None:
            return False, (), f"metacaractere proibido no validador ({meta!r})"
        if "/../" in tok or tok == ".." or tok.startswith("../") or tok.endswith("/.."):
            return False, (), "path traversal no validador de sintaxe"
    bin_base = Path(itens[0]).name
    if bin_base not in _VALIDADORES_SINTAXE_ALLOWLIST:
        return False, (), f"validador '{bin_base}' fora da allowlist de sintaxe"
    if bin_base == "visudo":
        if "-cf" not in itens[1:] and not ("-c" in itens[1:] and "-f" in itens[1:]):
            return False, (), "visudo exige flags somente leitura '-cf'"
    elif bin_base == "sshd":
        if "-t" not in itens[1:]:
            return False, (), "sshd exige flag somente leitura '-t'"
    elif bin_base == "nginx":
        if "-t" not in itens[1:]:
            return False, (), "nginx exige flag somente leitura '-t'"
    elif bin_base == "apachectl":
        if "-t" not in itens[1:]:
            return False, (), "apachectl exige flag somente leitura '-t'"
    elif bin_base == "systemd-analyze":
        if len(itens) < 2 or itens[1] != "verify":
            return False, (), "systemd-analyze exige subcomando 'verify'"
    elif bin_base == "sh":
        if len(itens) < 3 or itens[1] != "-n":
            return False, (), "sh como validador exige estritamente '-n <arquivo>'"
    elif bin_base == "python3":
        if len(itens) < 4 or itens[1] != "-m" or itens[2] not in ("json.tool", "py_compile", "ast"):
            return False, (), "python3 como validador exige '-m json.tool|py_compile|ast'"
    elif bin_base == "grep":
        if any(tok in ("-f", "--file") for tok in itens[1:]):
            return False, (), "grep -f não permitido como validador"
    return True, itens, "OK"


class ClassificadorRiscoOperacional:
    """
    Classificador determinístico de risco operacional (Ports & Adapters).
    Opera 100% fora da autoridade do LLM e aplica política fail-closed (`DESCONHECIDO`)
    para qualquer operação não reconhecida explicitamente.
    """

    def __init__(
        self,
        *,
        regras_extensao: Sequence[RegraClassificacaoRisco] = (),
    ) -> None:
        self._regras_extensao: List[RegraClassificacaoRisco] = []
        for regra in regras_extensao:
            self.registrar_regra(regra)

    def registrar_regra(self, regra: RegraClassificacaoRisco) -> None:
        """Registra regra determinística adicional para novas categorias de operação."""
        if not isinstance(regra, RegraClassificacaoRisco):
            raise TypeError(
                "regra deve implementar o protocolo RegraClassificacaoRisco (nome_regra + avaliar)."
            )
        self._regras_extensao.append(regra)

    @property
    def regras_registradas(self) -> Tuple[str, ...]:
        return tuple(str(r.nome_regra) for r in self._regras_extensao)

    def classificar_comando_ro(self, argv: Sequence[str]) -> AvaliacaoRiscoOperacional:
        """Classifica deterministicamente um comando estruturado (`argv`) de auditoria/administração."""
        itens = [str(a).strip() for a in (argv or ()) if str(a).strip()]
        if not itens:
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.DESCONHECIDO,
                categoria_operacao="NAO_CLASSIFICADO",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=(),
                impacto_operacional="Desconhecido (argv vazio).",
                motivo_classificacao="argv vazio (fail-closed).",
                permite_execucao_automatica=False,
            )

        for tok in itens:
            meta = _contem_metacaractere_perigoso(tok)
            if meta is not None:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Bloqueado por metacaractere de shell.",
                    motivo_classificacao=f"metacaractere proibido em argv ({meta!r}).",
                    permite_execucao_automatica=False,
                )
            if tok == ".." or "/../" in tok or tok.startswith("../") or tok.endswith("/.."):
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Bloqueado por path traversal.",
                    motivo_classificacao="path traversal detectado em argv.",
                    permite_execucao_automatica=False,
                )

        bin_nome = Path(itens[0]).name
        args = itens[1:]

        if bin_nome in _BINARIOS_DESTRUTIVOS_OU_INSTAVEIS:
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                categoria_operacao="SERVICO_SISTEMA",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=(),
                impacto_operacional=f"Binário '{bin_nome}' pode destruir arquivos, alterar rede ou indisponibilizar serviços.",
                motivo_classificacao=f"binario '{bin_nome}' classificado como INSTAVEL_OU_DESTRUTIVO.",
                permite_execucao_automatica=False,
            )

        if bin_nome == "systemctl":
            sub = args[0] if args else ""
            if sub in _SYSTEMCTL_SUBCOMANDOS_MUTANTES:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                    categoria_operacao="SERVICO_SISTEMA",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional=f"systemctl {sub} altera disponibilidade de serviço do host.",
                    motivo_classificacao=f"subcomando mutante systemctl '{sub}'.",
                    permite_execucao_automatica=False,
                )
            if sub in _SYSTEMCTL_SUBCOMANDOS_RO:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    categoria_operacao="AUDITORIA_RO",
                    reversivel_por_snapshot=True,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Somente leitura (inspeção de unidades systemd).",
                    motivo_classificacao=f"systemctl '{sub}' na whitelist read-only.",
                    permite_execucao_automatica=True,
                )

        if bin_nome == "chmod":
            if len(args) >= 2:
                modo = args[0]
                alvo_c = args[-1]
                if "u-s" in modo or "g-s" in modo or "a-s" in modo:
                    return AvaliacaoRiscoOperacional(
                        classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                        categoria_operacao="SERVICO_SISTEMA",
                        reversivel_por_snapshot=False,
                        validador_sintaxe_argv=(),
                        impacto_operacional="Remoção de SUID/SGID pode quebrar utilitários do SO.",
                        motivo_classificacao="alteração de bits SUID/SGID classificada como INSTAVEL_OU_DESTRUTIVO.",
                        permite_execucao_automatica=False,
                    )
                return self.classificar_operacao_remediacao(
                    tipo_operacao="PERMISSAO",
                    caminho_alvo=alvo_c,
                    modo_destino=modo,
                )

        if bin_nome in _BINARIOS_AUDITORIA_RO:
            if bin_nome == "find" and any(a in _FIND_FLAGS_MUTANTES for a in args):
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Flag mutante em find proibida.",
                    motivo_classificacao="find com flag perigosa (-exec/-delete/-ok).",
                    permite_execucao_automatica=False,
                )
            if bin_nome == "env" and args:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="env com subcomando não autorizado.",
                    motivo_classificacao="env com argumentos bloqueado (fail-closed).",
                    permite_execucao_automatica=False,
                )
            if bin_nome == "crontab" and args != ["-l"]:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                    categoria_operacao="SERVICO_SISTEMA",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Edição ou remoção de crontab altera tarefas agendadas.",
                    motivo_classificacao="crontab fora do modo somente leitura '-l'.",
                    permite_execucao_automatica=False,
                )
            if bin_nome == "sudo" and args != ["-n", "-l"]:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Execução arbitrária via sudo fora da auditoria read-only.",
                    motivo_classificacao="sudo fora de '-n -l' (fail-closed).",
                    permite_execucao_automatica=False,
                )
            if bin_nome == "visudo" and ("-cf" not in args and not ("-c" in args and "-f" in args)):
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="visudo sem '-cf' pode abrir edição interativa.",
                    motivo_classificacao="visudo sem flag '-cf'.",
                    permite_execucao_automatica=False,
                )
            if bin_nome == "sshd" and "-t" not in args:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="sshd sem '-t' não é checagem sintática.",
                    motivo_classificacao="sshd sem flag '-t'.",
                    permite_execucao_automatica=False,
                )
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                categoria_operacao="AUDITORIA_RO",
                reversivel_por_snapshot=True,
                validador_sintaxe_argv=(),
                impacto_operacional="Operação estritamente somente leitura sem mutação em disco.",
                motivo_classificacao=f"binario '{bin_nome}' na whitelist de auditoria read-only.",
                permite_execucao_automatica=True,
            )

        return AvaliacaoRiscoOperacional(
            classe=ClasseRiscoOperacional.DESCONHECIDO,
            categoria_operacao="NAO_CLASSIFICADO",
            reversivel_por_snapshot=False,
            validador_sintaxe_argv=(),
            impacto_operacional="Comando fora da whitelist determinística (fail-closed).",
            motivo_classificacao=f"binario '{bin_nome}' não classificado na whitelist determinística.",
            permite_execucao_automatica=False,
        )

    def classificar_operacao_remediacao(
        self,
        *,
        tipo_operacao: str,
        caminho_alvo: str,
        modo_destino: Optional[str] = None,
        validador_sintaxe_argv: Sequence[str] = (),
        categoria_achado: str = "",
        parametros: Optional[Mapping[str, Any]] = None,
    ) -> AvaliacaoRiscoOperacional:
        """
        Classifica deterministicamente uma operação de remediação Blue Team
        (`PERMISSAO`, `CONTEUDO_PATCH`, `SERVICO_SISTEMA` ou extensões registradas).
        """
        tipo_norm = str(tipo_operacao or "").strip().upper()
        cat_norm = str(categoria_achado or "").strip().upper()
        params_map: Mapping[str, Any] = parametros if isinstance(parametros, Mapping) else {}

        ok_cam, cam_norm, mot_cam = _validar_caminho_absoluto_seguro(caminho_alvo)
        if not ok_cam:
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.DESCONHECIDO,
                categoria_operacao="NAO_CLASSIFICADO",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=(),
                impacto_operacional="Caminho alvo inválido ou bloqueado.",
                motivo_classificacao=f"caminho_alvo rejeitado ({mot_cam}).",
                permite_execucao_automatica=False,
            )

        ok_val, val_tuple, mot_val = _validar_validador_sintaxe_argv(validador_sintaxe_argv)
        if not ok_val:
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.DESCONHECIDO,
                categoria_operacao="NAO_CLASSIFICADO",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=(),
                impacto_operacional="Validador de sintaxe fora da allowlist.",
                motivo_classificacao=f"validador_sintaxe_argv rejeitado ({mot_val}).",
                permite_execucao_automatica=False,
            )

        # Arquivos/diretórios críticos do SO exigem classificação INSTAVEL_OU_DESTRUTIVO (nunca auto-executados)
        eh_critico_sistema = cam_norm in _CAMINHOS_CRITICOS_SISTEMA or any(
            cam_norm.startswith(pref) for pref in _PREFIXOS_CRITICOS_SISTEMA
        )

        if tipo_norm == "SERVICO_SISTEMA":
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                categoria_operacao="SERVICO_SISTEMA",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=val_tuple,
                impacto_operacional="Operação em serviço/rede/sistema pode afetar disponibilidade.",
                motivo_classificacao="tipo_operacao=SERVICO_SISTEMA classificado como INSTAVEL_OU_DESTRUTIVO.",
                permite_execucao_automatica=False,
            )

        if eh_critico_sistema:
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO,
                categoria_operacao="SERVICO_SISTEMA",
                reversivel_por_snapshot=(cam_norm in _CAMINHOS_CRITICOS_SISTEMA),
                validador_sintaxe_argv=val_tuple,
                impacto_operacional=(
                    f"Alteração direta em arquivo/binário crítico do SO ('{cam_norm}') pode "
                    "comprometer autenticação, sudoers monolítico ou integridade de pacotes."
                ),
                motivo_classificacao=f"caminho crítico do sistema '{cam_norm}' exige aprovação explícita INSTAVEL_OU_DESTRUTIVO.",
                permite_execucao_automatica=False,
            )

        if tipo_norm == "PERMISSAO":
            modo_str = str(modo_destino or "").strip()
            if modo_str not in MODOS_HARDENING_PERMISSAO_SEGUROS:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.DESCONHECIDO,
                    categoria_operacao="NAO_CLASSIFICADO",
                    reversivel_por_snapshot=False,
                    validador_sintaxe_argv=(),
                    impacto_operacional="Modo de permissão fora da whitelist estritamente restritiva.",
                    motivo_classificacao=f"modo_destino '{modo_str}' não permitido na whitelist de hardening.",
                    permite_execucao_automatica=False,
                )
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                categoria_operacao="HARDENING_PERMISSAO",
                reversivel_por_snapshot=True,
                validador_sintaxe_argv=val_tuple,
                impacto_operacional=f"Restrição cirúrgica de permissão ('{modo_str}') reversível por snapshot 0o600.",
                motivo_classificacao=f"hardening de permissão '{modo_str}' em '{cam_norm}' na whitelist segura.",
                permite_execucao_automatica=True,
            )

        if tipo_norm == "CONTEUDO_PATCH":
            # Drop-in /etc/sudoers.d/<nome>: exige obrigatoriamente visudo -cf
            if cam_norm.startswith("/etc/sudoers.d/"):
                nome_drop = Path(cam_norm).name
                if not _RE_NOME_DROPIN_SEGURO.match(nome_drop):
                    return AvaliacaoRiscoOperacional(
                        classe=ClasseRiscoOperacional.DESCONHECIDO,
                        categoria_operacao="NAO_CLASSIFICADO",
                        reversivel_por_snapshot=False,
                        validador_sintaxe_argv=(),
                        impacto_operacional="Nome de arquivo drop-in sudoers inválido.",
                        motivo_classificacao=f"drop-in sudoers '{nome_drop}' fora do padrão seguro.",
                        permite_execucao_automatica=False,
                    )
                val_sudo = val_tuple if (val_tuple and Path(val_tuple[0]).name == "visudo") else ("visudo", "-cf", cam_norm)
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    categoria_operacao="HARDENING_CONFIG_VALIDADO",
                    reversivel_por_snapshot=True,
                    validador_sintaxe_argv=val_sudo,
                    impacto_operacional="Edição cirúrgica em drop-in /etc/sudoers.d/* validada por visudo -cf com rollback por snapshot.",
                    motivo_classificacao="hardening drop-in sudoers com validação sintática obrigatória.",
                    permite_execucao_automatica=True,
                )

            # Drop-in /etc/ssh/sshd_config.d/*.conf: exige sshd -t -f
            if cam_norm.startswith("/etc/ssh/sshd_config.d/") and cam_norm.endswith(".conf"):
                val_ssh = val_tuple if (val_tuple and Path(val_tuple[0]).name == "sshd") else ("sshd", "-t", "-f", cam_norm)
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    categoria_operacao="HARDENING_CONFIG_VALIDADO",
                    reversivel_por_snapshot=True,
                    validador_sintaxe_argv=val_ssh,
                    impacto_operacional="Edição cirúrgica em drop-in sshd_config.d/*.conf validada por sshd -t -f com rollback por snapshot.",
                    motivo_classificacao="hardening drop-in sshd com validação sintática obrigatória.",
                    permite_execucao_automatica=True,
                )

            # Arquivos de configuração de serviço/laboratório fora de caminhos críticos raiz do SO
            ext_segura = Path(cam_norm).suffix.lower() in (".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".sudoers", ".env")
            cat_permitida = cat_norm in (
                "SUDOERS",
                "SOCKETS_E_PERMISSOES",
                "PERSISTENCIA_AGENDADA",
                "POSTURA_SISTEMA",
                "EXPOSICAO_CREDENCIAIS",
            )
            if ext_segura or cat_permitida:
                return AvaliacaoRiscoOperacional(
                    classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    categoria_operacao="HARDENING_CONFIG_VALIDADO",
                    reversivel_por_snapshot=True,
                    validador_sintaxe_argv=val_tuple,
                    impacto_operacional="Patch cirúrgico atômico em arquivo de configuração reversível por snapshot 0o600.",
                    motivo_classificacao=f"patch declarativo em '{cam_norm}' classificado como SEGURO_NAO_DESTRUTIVO.",
                    permite_execucao_automatica=True,
                )

        # Hook extensível para regras registradas externamente
        for regra in self._regras_extensao:
            res_ext = regra.avaliar(
                tipo_operacao=tipo_norm,
                caminho_alvo=cam_norm,
                modo_destino=modo_destino,
                validador_sintaxe_argv=val_tuple,
                categoria_achado=cat_norm,
                parametros=params_map,
            )
            if isinstance(res_ext, AvaliacaoRiscoOperacional):
                return res_ext

        return AvaliacaoRiscoOperacional(
            classe=ClasseRiscoOperacional.DESCONHECIDO,
            categoria_operacao="NAO_CLASSIFICADO",
            reversivel_por_snapshot=False,
            validador_sintaxe_argv=(),
            impacto_operacional="Operação não reconhecida pela whitelist determinística (fail-closed).",
            motivo_classificacao=f"operação '{tipo_norm}' sobre '{cam_norm}' fora da whitelist determinística.",
            permite_execucao_automatica=False,
        )


__all__ = [
    "AvaliacaoRiscoOperacional",
    "ClasseRiscoOperacional",
    "ClassificadorRiscoOperacional",
    "MODOS_HARDENING_PERMISSAO_SEGUROS",
    "RegraClassificacaoRisco",
    "ordem_classe_risco",
]
