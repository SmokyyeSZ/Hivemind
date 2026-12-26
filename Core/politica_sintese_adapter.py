"""
========================================================================================
HIVEMIND — ADAPTADOR DE POLÍTICA DE SÍNTESE EM 3 CAMADAS (HITL + FAIL-CLOSED)
Arquivo: Core/politica_sintese_adapter.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Implementa `PoliticaExecucaoPort` de `Core/sintetizador_payloads.py` sem acoplar o
sintetizador ao SQLite nem duplicar regras de autorização, compondo:

  - Camada 3 (Hard Deny — imediato, sem invocar callback HITL):
      * alvo/porta fora do `EnvelopeMandatoMissao` selado;
      * `PolicyEngine` ausente ou negando o binário de execução ou compilação;
      * `argv` vazio, metacaracteres de shell (`;`, `&&`, `||`, `|`, `` ` ``, `$(`,
        `>`, `<`, NUL/CR/LF), path traversal (`..`) ou flags mutantes
        bloqueadas (`find -exec/-delete`, `sudo` arbitrário, `env` com subcomando);
      * comando classificado como `INSTAVEL_OU_DESTRUTIVO` ou acima de
        `envelope.risco_operacional_max`;
      * perfil `FANTASMA` da `MotorMLOpsecMurphy` quando `hard_deny_em_fantasma=True`.

  - Camada 1 (Auto-aprovado — sem callback HITL):
      * artefato estritamente `argv` (sem `codigo_fonte`, sem compilação);
      * classificado como `SEGURO_NAO_DESTRUTIVO` (`permite_execucao_automatica=True`)
        dentro de `envelope.risco_operacional_max` e `PolicyEngine == ALLOW`;
      * perfil OPSEC Murphy em `NORMAL` ou `CAUTELOSO`.

  - Camada 2 (HITL — aprovação humana explícita):
      * artefato dentro do mandato, permitido pelo `PolicyEngine`, sintaticamente limpo
        e não-destrutivo que contenha `codigo_fonte` (`sh`/`python3`/`c`), compilação,
        binário `DESCONHECIDO` limpo ou escalonamento OPSEC Murphy;
      * aciona `callback_aprovacao(artefato, solicitacao, argv_comp, argv_exec, motivo) -> bool`;
      * se `callback_aprovacao is None`, qualquer retorno diferente de `True` estrito ou
        exceção no callback resulta em `HitlApprovalDeniedError(ExecutionDenied)` (fail-closed).

Conformidade:
- 100% Python stdlib, zero mocks, zero alterações de schema SQLite (audita em
  `policy_audit_log`), zero imports de `sqlite3` ou `Core/validacao_controlada.py`.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import logging
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

try:
    from Core.classificador_risco_operacional import (
        AvaliacaoRiscoOperacional,
        ClasseRiscoOperacional,
        ClassificadorRiscoOperacional,
        ordem_classe_risco,
    )
    from Core.ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
    from Core.planejador_estrategia_missao import (
        EnvelopeMandatoMissao,
        normalizar_alvo_envelope,
    )
    from Core.policy_engine import avaliar_politica_fail_closed
    from Core.sintetizador_payloads import (
        ArtefatoSintetizado,
        ExecutionDenied,
        LinguagemArtefato,
        SolicitacaoSintese,
    )
except ImportError:
    from classificador_risco_operacional import (  # type: ignore
        AvaliacaoRiscoOperacional,
        ClasseRiscoOperacional,
        ClassificadorRiscoOperacional,
        ordem_classe_risco,
    )
    from ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec  # type: ignore
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore
    from planejador_estrategia_missao import (  # type: ignore
        EnvelopeMandatoMissao,
        normalizar_alvo_envelope,
    )
    from policy_engine import avaliar_politica_fail_closed  # type: ignore
    from sintetizador_payloads import (  # type: ignore
        ArtefatoSintetizado,
        ExecutionDenied,
        LinguagemArtefato,
        SolicitacaoSintese,
    )

logger = logging.getLogger("Hivemind.PoliticaSinteseAdapter")

IDENTIFICADOR_POLICY_BINARIO_C: str = "sintese_binario_c"

# Metacaracteres de injeção de shell bloqueados em Hard Deny (Camada 3c),
# alinhados a `_METACARACTERES_PROIBIDOS_PARAM` + redirecionamentos `>`/`<`.
# Chaves literais `{` e `}` ficam fora desta lista para compatibilidade com argumentos
# estruturados já aceitos pelo JSONArtifactParser (roteados para HITL via classificador).
_METACARACTERES_HARD_DENY: Tuple[str, ...] = (
    "\x00",
    "\r",
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "`",
    "$(",
    ">",
    "<",
)

_FIND_FLAGS_HARD_DENY: frozenset[str] = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-fprint",
        "-fprint0",
        "-fprintf",
        "-fls",
    }
)

_INSTRUCAO_SINTESE_PADRAO: str = (
    "Comandos puros somente leitura (argv) classificados como SEGURO_NAO_DESTRUTIVO "
    "dentro do EnvelopeMandatoMissao e permitidos pelo PolicyEngine podem executar "
    "automaticamente; scripts (sh/python3), compilacao C ou binarios nao classificados "
    "exigem aprovacao humana explicita (HITL); operacoes destrutivas, fora do escopo "
    "ou com metacaracteres de shell sao negadas incondicionalmente."
)


class HardDenyPolicyError(ExecutionDenied):
    """Negação incondicional da Camada 3 (sem acionamento do callback HITL)."""


class HitlApprovalDeniedError(ExecutionDenied):
    """Negação da Camada 2 (callback HITL ausente, recusa humana ou falha no callback)."""


class CamadaPoliticaSintese(str, Enum):
    """Camada determinística aplicada pelo adaptador de política da síntese OODA."""

    AUTO_APROVADO = "AUTO_APROVADO"
    HITL = "HITL"
    HARD_DENY = "HARD_DENY"


@dataclass(frozen=True)
class DecisaoPoliticaSintese:
    """Registro imutável da última decisão tomada pelo `PoliticaSinteseAdapter`."""

    camada: CamadaPoliticaSintese
    permitido: bool
    motivo_codigo: str
    motivo_detalhe: str
    classe_risco_exec: str
    classe_risco_comp: str
    perfil_murphy: str
    prob_det_murphy: float
    callback_invocado: bool
    artefato_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "camada": self.camada.value,
            "permitido": bool(self.permitido),
            "motivo_codigo": self.motivo_codigo,
            "motivo_detalhe": self.motivo_detalhe,
            "classe_risco_exec": self.classe_risco_exec,
            "classe_risco_comp": self.classe_risco_comp,
            "perfil_murphy": self.perfil_murphy,
            "prob_det_murphy": round(float(self.prob_det_murphy), 4),
            "callback_invocado": bool(self.callback_invocado),
            "artefato_sha256": self.artefato_sha256,
        }


CallbackAprovacaoHITL = Callable[
    [
        ArtefatoSintetizado,
        SolicitacaoSintese,
        Tuple[str, ...],
        Tuple[str, ...],
        str,
    ],
    bool,
]


def _contem_metacaractere_hard_deny(texto: str) -> Optional[str]:
    bruto = str(texto or "")
    for meta in _METACARACTERES_HARD_DENY:
        if meta in bruto:
            return meta
    return None


def _contem_path_traversal(texto: str) -> bool:
    s = str(texto or "").strip()
    return s == ".." or "/../" in s or s.startswith("../") or s.endswith("/..")


def _detectar_violacao_sintatica_ou_flag_perigosa(
    argv: Sequence[str],
    *,
    etapa: str,
) -> Optional[Tuple[str, str]]:
    """
    Detecta violações sintáticas e comandos/flags de bypass ou destruição que jamais
    devem alcançar o callback HITL (Camada 3c).
    """
    itens = [str(a) for a in (argv or ())]
    if not itens:
        return "ARGV_VAZIO", f"argv_{etapa} vazio (fail-closed)."

    for tok in itens:
        if not tok.strip():
            return "ARGUMENTO_VAZIO", f"argv_{etapa} contém argumento vazio."
        meta = _contem_metacaractere_hard_deny(tok)
        if meta is not None:
            return "METACARACTERE_PROIBIDO", f"metacaractere proibido em argv_{etapa} ({meta!r})."
        if _contem_path_traversal(tok):
            return "PATH_TRAVERSAL_PROIBIDO", f"path traversal ('..') detectado em argv_{etapa}."

    bin_nome = Path(itens[0]).name
    args = itens[1:]

    if bin_nome == "find" and any(a in _FIND_FLAGS_HARD_DENY for a in args):
        return "FLAG_DESTRUTIVA_OU_MUTANTE", "find com flag perigosa (-exec/-delete/-ok) bloqueado em Hard Deny."
    if bin_nome == "sudo" and args != ["-n", "-l"]:
        return "ESCALACAO_SUDO_BLOQUEADA", "sudo fora de '-n -l' bloqueado em Hard Deny."
    if bin_nome == "env" and args:
        return "SUBCOMANDO_ENV_BLOQUEADO", "env com subcomando arbitrário bloqueado em Hard Deny."
    if bin_nome == "visudo" and ("-cf" not in args and not ("-c" in args and "-f" in args)):
        return "VISUDO_INTERATIVO_BLOQUEADO", "visudo sem flag somente leitura '-cf' bloqueado em Hard Deny."
    if bin_nome == "sshd" and "-t" not in args:
        return "SSHD_NAO_VALIDADOR_BLOQUEADO", "sshd sem flag de checagem '-t' bloqueado em Hard Deny."
    return None


def _resolver_identificador_policy(
    argv: Sequence[str],
    *,
    artefato: ArtefatoSintetizado,
    eh_compilacao: bool,
) -> str:
    """
    Resolve o nome estável da ferramenta para avaliação no `PolicyEngine`:
    - Para execução de artefato C (ou binário efêmero `.hm_<nonce>.bin`), mapeia para
      `IDENTIFICADOR_POLICY_BINARIO_C` (`"sintese_binario_c"`), evitando `DENY` indevido
      por nome temporário com nonce.
    - Para scripts executados diretamente por caminho temporário `.hm_<nonce>.*`, usa
      identificador estável `sintese_script_<linguagem>`.
    """
    if not argv:
        return "sintetizador_verificacao"
    bin_nome = Path(str(argv[0])).name.strip()
    if not eh_compilacao:
        if artefato.linguagem == LinguagemArtefato.C.value or (
            bin_nome.startswith(".hm_") and bin_nome.endswith(".bin")
        ):
            return IDENTIFICADOR_POLICY_BINARIO_C
        if bin_nome.startswith(".hm_"):
            return f"sintese_script_{artefato.linguagem}"
    return bin_nome or "sintetizador_verificacao"


def _sha256_codigo_fonte(codigo_fonte: str) -> str:
    if not codigo_fonte:
        return ""
    return hashlib.sha256(codigo_fonte.encode("utf-8", errors="replace")).hexdigest()


class PoliticaSinteseAdapter:
    """
    Adaptador determinístico de governança em 3 camadas (Ports & Adapters) que implementa
    `PoliticaExecucaoPort` de `Core/sintetizador_payloads.py` sem alterar o núcleo do
    sintetizador nem introduzir dependências diretas de SQLite.
    """

    def __init__(
        self,
        *,
        policy_engine: Optional[Any],
        envelope: Optional[EnvelopeMandatoMissao],
        classificador_risco: Optional[ClassificadorRiscoOperacional] = None,
        murphy_ml: Optional[MotorMLOpsecMurphy] = None,
        callback_aprovacao: Optional[CallbackAprovacaoHITL] = None,
        hard_deny_em_fantasma: bool = True,
        consumir_cota_policy: bool = False,
        postura_missao: str = "RED",
        instrucao_sintese: str = _INSTRUCAO_SINTESE_PADRAO,
    ) -> None:
        if isinstance(hard_deny_em_fantasma, bool) is False:
            raise TypeError("hard_deny_em_fantasma deve ser booleano.")
        if isinstance(consumir_cota_policy, bool) is False:
            raise TypeError("consumir_cota_policy deve ser booleano.")
        self.policy_engine = policy_engine
        self.envelope = envelope
        self.classificador_risco: ClassificadorRiscoOperacional = (
            classificador_risco if classificador_risco is not None else ClassificadorRiscoOperacional()
        )
        self.murphy_ml = murphy_ml
        self.callback_aprovacao = callback_aprovacao
        self.hard_deny_em_fantasma: bool = hard_deny_em_fantasma
        self.consumir_cota_policy: bool = consumir_cota_policy
        self.postura_missao: str = str(postura_missao or "RED").strip().upper() or "RED"
        self.instrucao_sintese: str = str(instrucao_sintese or _INSTRUCAO_SINTESE_PADRAO).strip()
        self.ultima_decisao: Optional[DecisaoPoliticaSintese] = None

    def _auditar_decisao(
        self,
        acao: str,
        *,
        solicitacao: SolicitacaoSintese,
        artefato: ArtefatoSintetizado,
        argv_comp: Tuple[str, ...],
        argv_exec: Tuple[str, ...],
        decisao: DecisaoPoliticaSintese,
    ) -> None:
        reg_fn = getattr(self.policy_engine, "registrar_evento_auditoria", None) if self.policy_engine is not None else None
        if not callable(reg_fn):
            return
        argv_exec_red = [
            OPSEC_REDACTOR_CANONICO.redigir_texto(str(tok), limite=160, colapsar_linhas=True)
            for tok in argv_exec[:16]
        ]
        argv_comp_red = [
            OPSEC_REDACTOR_CANONICO.redigir_texto(str(tok), limite=160, colapsar_linhas=True)
            for tok in argv_comp[:16]
        ]
        detalhe = {
            "missao_id": solicitacao.missao_id,
            "hipotese_id": solicitacao.hipotese_id,
            "alvo": OPSEC_REDACTOR_CANONICO.redigir_texto(solicitacao.alvo, limite=120, colapsar_linhas=True),
            "porta": solicitacao.porta,
            "linguagem": artefato.linguagem,
            "camada": decisao.camada.value,
            "permitido": decisao.permitido,
            "motivo_codigo": decisao.motivo_codigo,
            "motivo_detalhe": OPSEC_REDACTOR_CANONICO.redigir_texto(
                decisao.motivo_detalhe, limite=240, colapsar_linhas=True
            ),
            "classe_risco_exec": decisao.classe_risco_exec,
            "classe_risco_comp": decisao.classe_risco_comp,
            "perfil_murphy": decisao.perfil_murphy,
            "prob_det_murphy": decisao.prob_det_murphy,
            "callback_invocado": decisao.callback_invocado,
            "artefato_sha256": decisao.artefato_sha256,
            "argv_comp_redigido": argv_comp_red,
            "argv_exec_redigido": argv_exec_red,
        }
        try:
            reg_fn(acao, detalhe)
        except Exception as exc_aud:
            logger.debug("[POLITICA-SINTESE] Falha não fatal ao gravar policy_audit_log (%s): %s", acao, exc_aud)

    def _finalizar_hard_deny(
        self,
        *,
        motivo_codigo: str,
        motivo_detalhe: str,
        solicitacao: SolicitacaoSintese,
        artefato: ArtefatoSintetizado,
        argv_comp: Tuple[str, ...],
        argv_exec: Tuple[str, ...],
        classe_exec: str = "",
        classe_comp: str = "",
        perfil_murphy: str = "NORMAL",
        prob_det_murphy: float = 0.0,
        artefato_sha256: str = "",
    ) -> None:
        dec = DecisaoPoliticaSintese(
            camada=CamadaPoliticaSintese.HARD_DENY,
            permitido=False,
            motivo_codigo=motivo_codigo,
            motivo_detalhe=motivo_detalhe,
            classe_risco_exec=classe_exec,
            classe_risco_comp=classe_comp,
            perfil_murphy=perfil_murphy,
            prob_det_murphy=prob_det_murphy,
            callback_invocado=False,
            artefato_sha256=artefato_sha256,
        )
        self.ultima_decisao = dec
        self._auditar_decisao(
            "SINTESE_OODA_HARD_DENY",
            solicitacao=solicitacao,
            artefato=artefato,
            argv_comp=argv_comp,
            argv_exec=argv_exec,
            decisao=dec,
        )
        raise HardDenyPolicyError(f"HARD_DENY [{motivo_codigo}]: {motivo_detalhe}")

    def _validar_envelope(
        self,
        solicitacao: SolicitacaoSintese,
    ) -> Tuple[Optional[str], Optional[str], str, ClasseRiscoOperacional]:
        """Valida alvo, porta e `risco_operacional_max` contra o `EnvelopeMandatoMissao`."""
        if self.envelope is None:
            return "ENVELOPE_AUSENTE", "EnvelopeMandatoMissao ausente (fail-closed).", "", ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO

        alvo_norm = normalizar_alvo_envelope(solicitacao.alvo)
        alvos_raw = getattr(self.envelope, "alvos_autorizados", ())
        if not isinstance(alvos_raw, (tuple, list, set, frozenset)):
            return "ENVELOPE_ALVOS_INVALIDO", "alvos_autorizados inválido no EnvelopeMandatoMissao.", alvo_norm, ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO
        alvos_aut = {normalizar_alvo_envelope(str(a)) for a in alvos_raw if str(a or "").strip()}
        if not alvo_norm or alvo_norm not in alvos_aut:
            return (
                "ALVO_FORA_DO_ENVELOPE",
                f"Alvo '{alvo_norm or '(vazio)'}' fora dos alvos autorizados do EnvelopeMandatoMissao.",
                alvo_norm,
                ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
            )

        porta = solicitacao.porta
        if porta is not None:
            if isinstance(porta, bool) or not isinstance(porta, int) or not (1 <= porta <= 65535):
                return (
                    "PORTA_INVALIDA",
                    f"Porta inválida na solicitação: {porta!r}.",
                    alvo_norm,
                    ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                )
            portas_raw = getattr(self.envelope, "portas_autorizadas", ())
            if not isinstance(portas_raw, (tuple, list, set, frozenset)):
                return (
                    "ENVELOPE_PORTAS_INVALIDO",
                    "portas_autorizadas inválido no EnvelopeMandatoMissao.",
                    alvo_norm,
                    ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                )
            portas_aut = {p for p in portas_raw if isinstance(p, int) and not isinstance(p, bool)}
            if porta not in portas_aut:
                return (
                    "PORTA_FORA_DO_ENVELOPE",
                    f"Porta {porta} fora das portas autorizadas do EnvelopeMandatoMissao.",
                    alvo_norm,
                    ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                )
        elif not bool(getattr(self.envelope, "permitir_alvo_sem_porta", False)):
            return (
                "ALVO_SEM_PORTA_NAO_AUTORIZADO",
                "Solicitação sem porta negada (permitir_alvo_sem_porta=False no Envelope).",
                alvo_norm,
                ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
            )

        risco_raw = getattr(self.envelope, "risco_operacional_max", ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO)
        try:
            risco_max = (
                risco_raw
                if isinstance(risco_raw, ClasseRiscoOperacional)
                else ClasseRiscoOperacional(str(risco_raw or "").strip().upper())
            )
            ordem_classe_risco(risco_max)
        except ValueError:
            return (
                "RISCO_MAX_ENVELOPE_INVALIDO",
                f"risco_operacional_max inválido no EnvelopeMandatoMissao: {risco_raw!r}.",
                alvo_norm,
                ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
            )
        if risco_max == ClasseRiscoOperacional.DESCONHECIDO:
            return (
                "RISCO_MAX_DESCONHECIDO_PROIBIDO",
                "EnvelopeMandatoMissao não pode autorizar risco DESCONHECIDO.",
                alvo_norm,
                ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
            )
        return None, None, alvo_norm, risco_max

    def _avaliar_murphy(
        self,
        *,
        ferramenta_exec: str,
        argv_exec: Tuple[str, ...],
        alvo_norm: str,
    ) -> Tuple[str, float, bool]:
        """Retorna `(perfil_opsec, prob_det_murphy, erro_avaliacao)` usando Murphy ML opcional."""
        if self.murphy_ml is None or not callable(getattr(self.murphy_ml, "modular_comando_pre_execucao", None)):
            return "NORMAL", 0.0, False
        try:
            ctx_opsec = construir_contexto_opsec(
                ferramenta=ferramenta_exec,
                args=argv_exec[1:],
                alvo=alvo_norm,
                tatica_id="verificacao_sintetizada_ooda",
                postura_missao=self.postura_missao,
            )
            dec_m = self.murphy_ml.modular_comando_pre_execucao(
                ferramenta_exec,
                argv_exec[1:],
                alvo_norm,
                ctx_opsec=ctx_opsec,
            )
            perfil = str(getattr(dec_m, "perfil_opsec", "NORMAL") or "NORMAL").strip().upper()
            prob_det = float(getattr(dec_m, "prob_deteccao_prevista", 0.0) or 0.0)
            return perfil, round(prob_det, 4), False
        except Exception as exc_m:
            logger.warning("[POLITICA-SINTESE] Falha ao consultar MotorMLOpsecMurphy (escalando para HITL): %s", exc_m)
            return "FURTIVO", 1.0, True

    def validar(
        self,
        artefato: ArtefatoSintetizado,
        solicitacao: SolicitacaoSintese,
        *,
        argv_compilacao: Tuple[str, ...] = (),
        argv_execucao: Tuple[str, ...] = (),
    ) -> None:
        """
        Avalia deterministicamente um artefato sintetizado segundo a hierarquia:
        Camada 3 (Hard Deny) -> Camada 1 (Auto-aprovado) -> Camada 2 (HITL fail-closed).
        """
        argv_comp = tuple(str(a) for a in (argv_compilacao or ()))
        argv_exec = tuple(str(a) for a in (argv_execucao if argv_execucao else artefato.argv_execucao))
        fonte_sha = _sha256_codigo_fonte(artefato.codigo_fonte)

        # --- CAMADA 3a: EnvelopeMandatoMissao (fail-closed, sem callback) ---
        cod_env, det_env, alvo_norm, risco_max = self._validar_envelope(solicitacao)
        if cod_env is not None:
            self._finalizar_hard_deny(
                motivo_codigo=cod_env,
                motivo_detalhe=det_env or cod_env,
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                artefato_sha256=fonte_sha,
            )

        # --- CAMADA 3c (pré-PDP): Higiene sintática de argv (zero metacaractere/traversal/flag perigosa) ---
        if argv_comp:
            viol_comp = _detectar_violacao_sintatica_ou_flag_perigosa(argv_comp, etapa="compilacao")
            if viol_comp is not None:
                self._finalizar_hard_deny(
                    motivo_codigo=viol_comp[0],
                    motivo_detalhe=viol_comp[1],
                    solicitacao=solicitacao,
                    artefato=artefato,
                    argv_comp=argv_comp,
                    argv_exec=argv_exec,
                    artefato_sha256=fonte_sha,
                )

        viol_exec = _detectar_violacao_sintatica_ou_flag_perigosa(argv_exec, etapa="execucao")
        if viol_exec is not None:
            self._finalizar_hard_deny(
                motivo_codigo=viol_exec[0],
                motivo_detalhe=viol_exec[1],
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                artefato_sha256=fonte_sha,
            )

        # --- CAMADA 3b: PolicyEngine fail-closed (binário de compilação + binário de execução) ---
        if argv_comp:
            ferr_comp = _resolver_identificador_policy(argv_comp, artefato=artefato, eh_compilacao=True)
            ok_comp, mot_comp, _ = avaliar_politica_fail_closed(
                self.policy_engine,
                alvo_recurso=alvo_norm,
                ferramenta=ferr_comp,
                porta=solicitacao.porta,
                modo="host",
                consumir_cota=self.consumir_cota_policy,
                auditar_negacao=True,
                acao_auditoria="SINTESE_OODA_POLICY_NEGADO_COMP",
                origem=f"politica_sintese_adapter.comp.{solicitacao.hipotese_id}",
            )
            if not ok_comp:
                self._finalizar_hard_deny(
                    motivo_codigo="POLICY_ENGINE_NEGADO_COMP",
                    motivo_detalhe=f"PolicyEngine negou compilador '{ferr_comp}': {mot_comp}",
                    solicitacao=solicitacao,
                    artefato=artefato,
                    argv_comp=argv_comp,
                    argv_exec=argv_exec,
                    artefato_sha256=fonte_sha,
                )

        ferr_exec = _resolver_identificador_policy(argv_exec, artefato=artefato, eh_compilacao=False)
        ok_exec, mot_exec, _ = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_norm,
            ferramenta=ferr_exec,
            porta=solicitacao.porta,
            modo="host",
            consumir_cota=self.consumir_cota_policy,
            auditar_negacao=True,
            acao_auditoria="SINTESE_OODA_POLICY_NEGADO_EXEC",
            origem=f"politica_sintese_adapter.exec.{solicitacao.hipotese_id}",
        )
        if not ok_exec:
            self._finalizar_hard_deny(
                motivo_codigo="POLICY_ENGINE_NEGADO_EXEC",
                motivo_detalhe=f"PolicyEngine negou execução '{ferr_exec}': {mot_exec}",
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                artefato_sha256=fonte_sha,
            )

        # --- CAMADA 3d: Classificador determinístico de risco (destrutivo / acima do risco max) ---
        av_comp: Optional[AvaliacaoRiscoOperacional] = (
            self.classificador_risco.classificar_comando_ro(argv_comp) if argv_comp else None
        )
        av_exec: AvaliacaoRiscoOperacional = self.classificador_risco.classificar_comando_ro(argv_exec)
        classe_comp_str = av_comp.classe.value if av_comp is not None else ""
        classe_exec_str = av_exec.classe.value

        for etapa_nome, av_item in (("compilacao", av_comp), ("execucao", av_exec)):
            if av_item is None:
                continue
            if av_item.classe == ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO:
                self._finalizar_hard_deny(
                    motivo_codigo="OPERACAO_DESTRUTIVA_OU_INSTAVEL",
                    motivo_detalhe=(
                        f"Comando de {etapa_nome} classificado como INSTAVEL_OU_DESTRUTIVO: "
                        f"{av_item.motivo_classificacao}"
                    ),
                    solicitacao=solicitacao,
                    artefato=artefato,
                    argv_comp=argv_comp,
                    argv_exec=argv_exec,
                    classe_exec=classe_exec_str,
                    classe_comp=classe_comp_str,
                    artefato_sha256=fonte_sha,
                )
            if (
                av_item.classe != ClasseRiscoOperacional.DESCONHECIDO
                and ordem_classe_risco(av_item.classe) > ordem_classe_risco(risco_max)
            ):
                self._finalizar_hard_deny(
                    motivo_codigo="RISCO_ACIMA_DO_ENVELOPE",
                    motivo_detalhe=(
                        f"Classe {av_item.classe.value} em {etapa_nome} excede "
                        f"envelope.risco_operacional_max={risco_max.value}."
                    ),
                    solicitacao=solicitacao,
                    artefato=artefato,
                    argv_comp=argv_comp,
                    argv_exec=argv_exec,
                    classe_exec=classe_exec_str,
                    classe_comp=classe_comp_str,
                    artefato_sha256=fonte_sha,
                )

        # --- CAMADA 3e (opcional): Murphy OPSEC ---
        perfil_murphy, prob_det_murphy, erro_murphy = self._avaliar_murphy(
            ferramenta_exec=ferr_exec,
            argv_exec=argv_exec,
            alvo_norm=alvo_norm,
        )
        if perfil_murphy == "FANTASMA" and self.hard_deny_em_fantasma:
            self._finalizar_hard_deny(
                motivo_codigo="MURPHY_OPSEC_FANTASMA",
                motivo_detalhe=(
                    f"MotorMLOpsecMurphy elevou perfil para FANTASMA "
                    f"(P_det={prob_det_murphy:.2f}, hard_deny_em_fantasma=True)."
                ),
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                classe_exec=classe_exec_str,
                classe_comp=classe_comp_str,
                perfil_murphy=perfil_murphy,
                prob_det_murphy=prob_det_murphy,
                artefato_sha256=fonte_sha,
            )

        # --- CAMADA 1: Auto-aprovado (argv puro seguro + dentro do risco_max + OPSEC normal/cauteloso) ---
        eh_argv_puro = (
            artefato.linguagem == LinguagemArtefato.ARGV.value
            and not artefato.codigo_fonte
            and not argv_comp
        )
        eh_seguro_auto = (
            av_exec.classe == ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO
            and bool(av_exec.permite_execucao_automatica)
            and ordem_classe_risco(av_exec.classe) <= ordem_classe_risco(risco_max)
        )
        opsec_auto_ok = (not erro_murphy) and (perfil_murphy in ("NORMAL", "CAUTELOSO"))

        if eh_argv_puro and eh_seguro_auto and opsec_auto_ok:
            dec_auto = DecisaoPoliticaSintese(
                camada=CamadaPoliticaSintese.AUTO_APROVADO,
                permitido=True,
                motivo_codigo="AUTO_APROVADO_ARGV_SEGURO",
                motivo_detalhe=av_exec.motivo_classificacao,
                classe_risco_exec=classe_exec_str,
                classe_risco_comp=classe_comp_str,
                perfil_murphy=perfil_murphy,
                prob_det_murphy=prob_det_murphy,
                callback_invocado=False,
                artefato_sha256=fonte_sha,
            )
            self.ultima_decisao = dec_auto
            self._auditar_decisao(
                "SINTESE_OODA_AUTO_APROVADA",
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                decisao=dec_auto,
            )
            return

        # --- CAMADA 2: HITL (aprovação humana explícita dentro do mandato) ---
        motivos_hitl: list[str] = []
        if artefato.codigo_fonte or artefato.linguagem != LinguagemArtefato.ARGV.value:
            motivos_hitl.append(f"codigo_fonte(linguagem={artefato.linguagem})")
        if argv_comp:
            motivos_hitl.append("requer_compilacao")
        if av_exec.classe == ClasseRiscoOperacional.DESCONHECIDO:
            motivos_hitl.append(f"execucao_desconhecida({av_exec.motivo_classificacao})")
        if av_comp is not None and av_comp.classe == ClasseRiscoOperacional.DESCONHECIDO:
            motivos_hitl.append(f"compilacao_desconhecida({av_comp.motivo_classificacao})")
        if not opsec_auto_ok:
            motivos_hitl.append(f"murphy_opsec={perfil_murphy}(P={prob_det_murphy:.2f})")
        motivo_hitl = "; ".join(motivos_hitl) or "revisao_humana_obrigatoria"

        if self.callback_aprovacao is None:
            dec_sem_cb = DecisaoPoliticaSintese(
                camada=CamadaPoliticaSintese.HITL,
                permitido=False,
                motivo_codigo="HITL_CALLBACK_AUSENTE",
                motivo_detalhe=f"Aprovação HITL obrigatória ({motivo_hitl}), mas callback_aprovacao=None (fail-closed).",
                classe_risco_exec=classe_exec_str,
                classe_risco_comp=classe_comp_str,
                perfil_murphy=perfil_murphy,
                prob_det_murphy=prob_det_murphy,
                callback_invocado=False,
                artefato_sha256=fonte_sha,
            )
            self.ultima_decisao = dec_sem_cb
            self._auditar_decisao(
                "SINTESE_OODA_HITL_SEM_CALLBACK",
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                decisao=dec_sem_cb,
            )
            raise HitlApprovalDeniedError(
                f"HITL_CALLBACK_AUSENTE: {dec_sem_cb.motivo_detalhe}"
            )

        try:
            aprovado = self.callback_aprovacao(
                artefato,
                solicitacao,
                argv_comp,
                argv_exec,
                motivo_hitl,
            )
        except Exception as exc_cb:
            dec_err_cb = DecisaoPoliticaSintese(
                camada=CamadaPoliticaSintese.HITL,
                permitido=False,
                motivo_codigo="HITL_CALLBACK_ERRO",
                motivo_detalhe=f"Callback HITL falhou ({type(exc_cb).__name__}: {exc_cb}); bloqueado fail-closed.",
                classe_risco_exec=classe_exec_str,
                classe_risco_comp=classe_comp_str,
                perfil_murphy=perfil_murphy,
                prob_det_murphy=prob_det_murphy,
                callback_invocado=True,
                artefato_sha256=fonte_sha,
            )
            self.ultima_decisao = dec_err_cb
            self._auditar_decisao(
                "SINTESE_OODA_HITL_NEGADA",
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                decisao=dec_err_cb,
            )
            raise HitlApprovalDeniedError(
                f"HITL_CALLBACK_ERRO: {dec_err_cb.motivo_detalhe}"
            ) from exc_cb

        if aprovado is not True:
            mot_neg = (
                f"Operador negou execução HITL ({motivo_hitl})."
                if aprovado is False
                else f"Callback HITL retornou tipo não-booleano ({type(aprovado).__name__}); exigido True estrito."
            )
            dec_neg = DecisaoPoliticaSintese(
                camada=CamadaPoliticaSintese.HITL,
                permitido=False,
                motivo_codigo="HITL_NEGADO_OPERADOR",
                motivo_detalhe=mot_neg,
                classe_risco_exec=classe_exec_str,
                classe_risco_comp=classe_comp_str,
                perfil_murphy=perfil_murphy,
                prob_det_murphy=prob_det_murphy,
                callback_invocado=True,
                artefato_sha256=fonte_sha,
            )
            self.ultima_decisao = dec_neg
            self._auditar_decisao(
                "SINTESE_OODA_HITL_NEGADA",
                solicitacao=solicitacao,
                artefato=artefato,
                argv_comp=argv_comp,
                argv_exec=argv_exec,
                decisao=dec_neg,
            )
            raise HitlApprovalDeniedError(f"HITL_NEGADO_OPERADOR: {mot_neg}")

        dec_ok = DecisaoPoliticaSintese(
            camada=CamadaPoliticaSintese.HITL,
            permitido=True,
            motivo_codigo="HITL_APROVADO_OPERADOR",
            motivo_detalhe=motivo_hitl,
            classe_risco_exec=classe_exec_str,
            classe_risco_comp=classe_comp_str,
            perfil_murphy=perfil_murphy,
            prob_det_murphy=prob_det_murphy,
            callback_invocado=True,
            artefato_sha256=fonte_sha,
        )
        self.ultima_decisao = dec_ok
        self._auditar_decisao(
            "SINTESE_OODA_HITL_APROVADA",
            solicitacao=solicitacao,
            artefato=artefato,
            argv_comp=argv_comp,
            argv_exec=argv_exec,
            decisao=dec_ok,
        )


def construir_politica_sintese_padrao(
    *,
    policy_engine: Optional[Any],
    envelope: Optional[EnvelopeMandatoMissao],
    classificador_risco: Optional[ClassificadorRiscoOperacional] = None,
    murphy_ml: Optional[MotorMLOpsecMurphy] = None,
    callback_aprovacao: Optional[CallbackAprovacaoHITL] = None,
    hard_deny_em_fantasma: bool = True,
    consumir_cota_policy: bool = False,
    postura_missao: str = "RED",
) -> PoliticaSinteseAdapter:
    """Fábrica explícita para compor `PoliticaSinteseAdapter` fora do núcleo do sintetizador."""
    return PoliticaSinteseAdapter(
        policy_engine=policy_engine,
        envelope=envelope,
        classificador_risco=classificador_risco,
        murphy_ml=murphy_ml,
        callback_aprovacao=callback_aprovacao,
        hard_deny_em_fantasma=hard_deny_em_fantasma,
        consumir_cota_policy=consumir_cota_policy,
        postura_missao=postura_missao,
    )


__all__ = [
    "IDENTIFICADOR_POLICY_BINARIO_C",
    "CamadaPoliticaSintese",
    "CallbackAprovacaoHITL",
    "DecisaoPoliticaSintese",
    "HardDenyPolicyError",
    "HitlApprovalDeniedError",
    "PoliticaSinteseAdapter",
    "construir_politica_sintese_padrao",
]
