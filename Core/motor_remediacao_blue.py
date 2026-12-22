"""
========================================================================================
HIVEMIND — MOTOR BLUE TEAM EM CICLO FECHADO (FASE 2 — ETAPA 4)
Arquivo: Core/motor_remediacao_blue.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Orquestra remediações declarativas Blue Team em 6 fases determinísticas (Regra 5 —
Dados-Como-Código em `Core/remediacoes_blue/*.json`, zero lógica específica de alvo):

  1. Classificação Determinística de Risco (`ClassificadorRiscoOperacional`) + Portão
     `EnvelopeMandatoMissao` (SHA-256) + `PolicyEngine` (`avaliar_remediacao_blue_fail_closed`);
  2. Pré-Verificação Read-Only Independente via `HostProbeRunner` (one-shot) confirmando
     `VULNERAVEL` (ou encerramento idempotente `JA_REMEDIADO` com 0 mutações);
  3. Snapshot Pré-Patch no Cofre Isolado `0o600` (`CofreArtefatosMissao`, SHA-256 íntegro);
  4. Patch Cirúrgico Atômico via `SessionTransport` + Validação Sintática Obrigatória;
  5. Rollback Automático Garantido a partir do Snapshot `0o600` verificado por SHA-256 em
     caso de falha de patch, erro de sintaxe ou `REMEDIACAO_INCOMPLETA` (Opção A padrão);
  6. Re-Verificação Independente via sonda original (`HostProbeRunner` one-shot RO) provando
     `VULNERAVEL -> REMEDIADO` (`SHA-256`), com consolidação ExpeL + Portão Voyager em
     `hivemind_cortex.db` (zero conteúdo bruto do host nos bancos SQLite).

Conformidade:
- 100% Python stdlib, zero mocks, zero `NotImplementedError`, zero `except: pass`.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import logging
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.classificador_risco_operacional import (
        AvaliacaoRiscoOperacional,
        ClasseRiscoOperacional,
        ClassificadorRiscoOperacional,
    )
    from Core.cofre_artefatos import CofreArtefatosMissao, RegistroArtefatoCofre
    from Core.deadline_context import DeadlineContext
    from Core.memoria_coletiva import MemoriaColetiva
    from Core.motor_host_declarativo import (
        DIRETORIO_SONDAS_HOST_PADRAO,
        HostProbeRunner,
        carregar_catalogo_sondas_host,
    )
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
    from Core.planejador_estrategia_missao import EnvelopeMandatoMissao
    from Core.policy_engine import PolicyEngine, avaliar_remediacao_blue_fail_closed
    from Core.session_transport import SessionTransport
except ImportError:
    from classificador_risco_operacional import (  # type: ignore
        AvaliacaoRiscoOperacional,
        ClasseRiscoOperacional,
        ClassificadorRiscoOperacional,
    )
    from cofre_artefatos import CofreArtefatosMissao, RegistroArtefatoCofre  # type: ignore
    from deadline_context import DeadlineContext  # type: ignore
    from memoria_coletiva import MemoriaColetiva  # type: ignore
    from motor_host_declarativo import (  # type: ignore
        DIRETORIO_SONDAS_HOST_PADRAO,
        HostProbeRunner,
        carregar_catalogo_sondas_host,
    )
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore
    from planejador_estrategia_missao import EnvelopeMandatoMissao  # type: ignore
    from policy_engine import PolicyEngine, avaliar_remediacao_blue_fail_closed  # type: ignore
    from session_transport import SessionTransport  # type: ignore

logger = logging.getLogger("Hivemind.MotorRemediacaoBlue")

DIRETORIO_RECEITAS_BLUE_PADRAO: Path = Path(__file__).resolve().parent / "remediacoes_blue"


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass(frozen=True)
class ReceitaRemediacaoBlue:
    """Especificação declarativa carregada de `Core/remediacoes_blue/*.json`."""

    receita_id: str
    versao: str
    descricao: str
    tipo_operacao: str  # PERMISSAO | CONTEUDO_PATCH
    estrategia_patch: str  # chmod_restritivo | comentar_padroes_inseguros | substituir_diretiva
    categorias_achado_compativeis: Tuple[str, ...]
    modo_destino_padrao: str = ""
    modos_permitidos: Tuple[str, ...] = ()
    padroes_comentar_padrao: Tuple[str, ...] = ()
    prefixo_comentario: str = "# [HIVEMIND-BLUE-HARDENED] "
    substituicoes_padrao: Tuple[Dict[str, str], ...] = ()
    validador_sintaxe_argv_padrao: Tuple[str, ...] = ()
    sonda_verificacao_padrao: str = ""
    requer_snapshot: bool = True
    ativa: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "receita_id": self.receita_id,
            "versao": self.versao,
            "descricao": self.descricao,
            "tipo_operacao": self.tipo_operacao,
            "estrategia_patch": self.estrategia_patch,
            "categorias_achado_compativeis": list(self.categorias_achado_compativeis),
            "modo_destino_padrao": self.modo_destino_padrao,
            "modos_permitidos": list(self.modos_permitidos),
            "validador_sintaxe_argv_padrao": list(self.validador_sintaxe_argv_padrao),
            "sonda_verificacao_padrao": self.sonda_verificacao_padrao,
            "requer_snapshot": bool(self.requer_snapshot),
            "ativa": bool(self.ativa),
        }


def carregar_receitas_remediacao_blue(
    diretorio_receitas: Optional[Path] = None,
) -> Dict[str, ReceitaRemediacaoBlue]:
    """Carrega todas as receitas declarativas ativas em `Core/remediacoes_blue/*.json`."""
    dir_rec = Path(diretorio_receitas) if diretorio_receitas is not None else DIRETORIO_RECEITAS_BLUE_PADRAO
    if not dir_rec.is_dir():
        return {}
    catalogo: Dict[str, ReceitaRemediacaoBlue] = {}
    for arq in sorted(dir_rec.glob("*.json")):
        try:
            raw = json.loads(arq.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("[MOTOR-BLUE] Receita JSON inválida ignorada (%s): %s", arq.name, exc)
            continue
        if not isinstance(raw, Mapping) or not bool(raw.get("ativa", True)):
            continue
        rid = str(raw.get("receita_id") or "").strip()
        tipo = str(raw.get("tipo_operacao") or "").strip().upper()
        est = str(raw.get("estrategia_patch") or "").strip()
        if not rid or tipo not in ("PERMISSAO", "CONTEUDO_PATCH") or not est:
            continue
        subs_raw = raw.get("substituicoes_padrao") or ()
        subs_tuple = tuple(
            {
                "chave": str(s.get("chave") or "").strip(),
                "valor_inseguro": str(s.get("valor_inseguro") or "").strip(),
                "valor_seguro": str(s.get("valor_seguro") or "").strip(),
            }
            for s in subs_raw
            if isinstance(s, Mapping) and str(s.get("chave") or "").strip()
        )
        catalogo[rid] = ReceitaRemediacaoBlue(
            receita_id=rid,
            versao=str(raw.get("versao") or "1.0"),
            descricao=str(raw.get("descricao") or ""),
            tipo_operacao=tipo,
            estrategia_patch=est,
            categorias_achado_compativeis=tuple(
                str(c).strip().upper() for c in (raw.get("categorias_achado_compativeis") or ()) if str(c).strip()
            ),
            modo_destino_padrao=str(raw.get("modo_destino_padrao") or "").strip(),
            modos_permitidos=tuple(str(m).strip() for m in (raw.get("modos_permitidos") or ()) if str(m).strip()),
            padroes_comentar_padrao=tuple(
                str(p) for p in (raw.get("padroes_comentar_padrao") or ()) if str(p).strip()
            ),
            prefixo_comentario=str(raw.get("prefixo_comentario") or "# [HIVEMIND-BLUE-HARDENED] "),
            substituicoes_padrao=subs_tuple,
            validador_sintaxe_argv_padrao=tuple(
                str(t).strip() for t in (raw.get("validador_sintaxe_argv_padrao") or ()) if str(t).strip()
            ),
            sonda_verificacao_padrao=str(raw.get("sonda_verificacao_padrao") or "").strip(),
            requer_snapshot=bool(raw.get("requer_snapshot", True)),
            ativa=bool(raw.get("ativa", True)),
        )
    return catalogo


@dataclass(frozen=True)
class SolicitacaoRemediacaoBlue:
    """Contrato estruturado de entrada para o ciclo fechado Blue Team (sem shell livre)."""

    missao_id: str
    alvo_recurso: str
    porta: Optional[int]
    receita_id: str
    caminho_alvo: str
    envelope_mandato: EnvelopeMandatoMissao
    parametros_patch: Dict[str, Any] = field(default_factory=dict)
    sonda_verificacao_spec: Optional[Any] = None
    sonda_verificacao_id: str = ""
    evidencia_antes_sha256: str = ""
    rollback_se_incompleta: bool = True
    ssh_config: Optional[Any] = None


@dataclass(frozen=True)
class ProvaRemediacaoVerificada:
    """Prova criptográfica SHA-256 da transição `VULNERAVEL -> REMEDIADO`."""

    missao_id: str
    receita_id: str
    caminho_alvo: str
    transicao: str
    sha256_antes: str
    sha256_depois: str
    modo_antes: str
    modo_depois: str
    evidencia_antes_sha256: str
    prova_remediacao_sha256: str
    snapshot_artefato_id: str
    evidencia_pos_artefato_id: str
    verificado_em: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "missao_id": self.missao_id,
            "receita_id": self.receita_id,
            "caminho_alvo": self.caminho_alvo,
            "transicao": self.transicao,
            "sha256_antes": self.sha256_antes,
            "sha256_depois": self.sha256_depois,
            "modo_antes": self.modo_antes,
            "modo_depois": self.modo_depois,
            "evidencia_antes_sha256": self.evidencia_antes_sha256,
            "prova_remediacao_sha256": self.prova_remediacao_sha256,
            "snapshot_artefato_id": self.snapshot_artefato_id,
            "evidencia_pos_artefato_id": self.evidencia_pos_artefato_id,
            "verificado_em": self.verificado_em,
        }


@dataclass(frozen=True)
class ResultadoRemediacaoBlue:
    """Resultado auditável (100% OPSEC-redigido, sem conteúdo bruto do host)."""

    sucesso: bool
    status: str
    missao_id: str
    receita_id: str
    caminho_alvo: str
    transicao: str
    mutacao_aplicada: bool
    rollback_executado: bool
    rollback_verificado_sha256: bool
    classe_risco: str
    avaliacao_risco: Dict[str, Any]
    snapshot_artefato_id: str = ""
    rollback_artefato_id: str = ""
    sha256_antes: str = ""
    sha256_depois: str = ""
    evidencia_antes_sha256: str = ""
    prova_remediacao: Optional[ProvaRemediacaoVerificada] = None
    skill_voyager_promovida: bool = False
    episodio_expel_id: Optional[str] = None
    motivo: str = ""
    duracao_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sucesso": bool(self.sucesso),
            "status": self.status,
            "missao_id": self.missao_id,
            "receita_id": self.receita_id,
            "caminho_alvo": self.caminho_alvo,
            "transicao": self.transicao,
            "mutacao_aplicada": bool(self.mutacao_aplicada),
            "rollback_executado": bool(self.rollback_executado),
            "rollback_verificado_sha256": bool(self.rollback_verificado_sha256),
            "classe_risco": self.classe_risco,
            "avaliacao_risco": dict(self.avaliacao_risco),
            "snapshot_artefato_id": self.snapshot_artefato_id,
            "rollback_artefato_id": self.rollback_artefato_id,
            "sha256_antes": self.sha256_antes,
            "sha256_depois": self.sha256_depois,
            "evidencia_antes_sha256": self.evidencia_antes_sha256,
            "prova_remediacao": self.prova_remediacao.to_dict() if self.prova_remediacao is not None else None,
            "skill_voyager_promovida": bool(self.skill_voyager_promovida),
            "episodio_expel_id": self.episodio_expel_id,
            "motivo": OPSEC_REDACTOR_CANONICO.redigir_texto(self.motivo)[:400],
            "duracao_ms": round(float(self.duracao_ms), 2),
        }


def aplicar_patch_conteudo_deterministico(
    original_bytes: bytes,
    *,
    estrategia_patch: str,
    receita: ReceitaRemediacaoBlue,
    parametros_patch: Mapping[str, Any],
) -> Tuple[bytes, int]:
    """
    Calcula o novo conteúdo do arquivo em Python puro a partir do snapshot original.
    Suporta `comentar_padroes_inseguros` e `substituir_diretiva` de forma determinística.
    """
    texto_orig = original_bytes.decode("utf-8")
    tem_newline_final = texto_orig.endswith("\n")
    linhas = texto_orig.splitlines()
    alteracoes = 0

    if estrategia_patch == "comentar_padroes_inseguros":
        padroes_raw = parametros_patch.get("padroes_comentar")
        padroes = (
            [str(p) for p in padroes_raw if str(p).strip()]
            if isinstance(padroes_raw, (list, tuple)) and padroes_raw
            else list(receita.padroes_comentar_padrao)
        )
        pref = str(parametros_patch.get("prefixo_comentario") or receita.prefixo_comentario)
        novas: List[str] = []
        for ln in linhas:
            stripped = ln.lstrip()
            if stripped and not stripped.startswith("#") and any(pat in ln for pat in padroes):
                novas.append(f"{pref}{ln}")
                alteracoes += 1
            else:
                novas.append(ln)
        novo_txt = "\n".join(novas) + ("\n" if tem_newline_final else "")
        return novo_txt.encode("utf-8"), alteracoes

    if estrategia_patch == "substituir_diretiva":
        subs_raw = parametros_patch.get("substituicoes")
        if isinstance(subs_raw, (list, tuple)) and subs_raw:
            subs = [
                {
                    "chave": str(s.get("chave") or "").strip(),
                    "valor_inseguro": str(s.get("valor_inseguro") or "").strip(),
                    "valor_seguro": str(s.get("valor_seguro") or "").strip(),
                }
                for s in subs_raw
                if isinstance(s, Mapping) and str(s.get("chave") or "").strip()
            ]
        elif parametros_patch.get("chave") and parametros_patch.get("valor_seguro") is not None:
            subs = [
                {
                    "chave": str(parametros_patch.get("chave") or "").strip(),
                    "valor_inseguro": str(parametros_patch.get("valor_inseguro") or "").strip(),
                    "valor_seguro": str(parametros_patch.get("valor_seguro") or "").strip(),
                }
            ]
        else:
            subs = list(receita.substituicoes_padrao)

        novas_s: List[str] = []
        for ln in linhas:
            stripped = ln.strip()
            ln_out = ln
            if stripped and not stripped.startswith("#"):
                for sub in subs:
                    ch = sub["chave"]
                    v_ins = sub["valor_inseguro"]
                    v_seg = sub["valor_seguro"]
                    if not ch:
                        continue
                    pat_eq = re.compile(
                        rf"^(\s*{re.escape(ch)})(\s*=\s*|\s+)({re.escape(v_ins) if v_ins else r'[^\s#]+'})(\s*(?:#.*)?)$",
                        re.IGNORECASE,
                    )
                    m = pat_eq.match(ln_out)
                    if m is not None:
                        ln_out = f"{m.group(1)}{m.group(2)}{v_seg}{m.group(4)}"
                        alteracoes += 1
                        break
            novas_s.append(ln_out)
        novo_txt = "\n".join(novas_s) + ("\n" if tem_newline_final else "")
        return novo_txt.encode("utf-8"), alteracoes

    raise ValueError(f"estrategia_patch não suportada: {estrategia_patch!r}.")


class MotorRemediacaoBlue:
    """
    Motor Blue Team determinístico em ciclo fechado:
    Governança -> Pré-Verificação RO -> Snapshot 0o600 -> Patch + Sintaxe -> Rollback ->
    Re-Verificação Independente (`VULNERAVEL -> REMEDIADO`) -> Consolidação ExpeL/Voyager.
    """

    def __init__(
        self,
        *,
        policy_engine: Optional[PolicyEngine],
        classificador_risco: Optional[ClassificadorRiscoOperacional] = None,
        diretorio_receitas: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
    ) -> None:
        self.policy_engine = policy_engine
        self.classificador_risco = classificador_risco or ClassificadorRiscoOperacional()
        self.diretorio_receitas = (
            Path(diretorio_receitas) if diretorio_receitas is not None else DIRETORIO_RECEITAS_BLUE_PADRAO
        )
        self.diretorio_sondas_host = (
            Path(diretorio_sondas_host) if diretorio_sondas_host is not None else DIRETORIO_SONDAS_HOST_PADRAO
        )

    def _resolver_sonda_verificacao(
        self,
        solicitacao: SolicitacaoRemediacaoBlue,
        receita: ReceitaRemediacaoBlue,
    ) -> Optional[Any]:
        if solicitacao.sonda_verificacao_spec is not None:
            return solicitacao.sonda_verificacao_spec
        sid = str(solicitacao.sonda_verificacao_id or receita.sonda_verificacao_padrao or "").strip()
        if not sid:
            return None
        sondas, _ = carregar_catalogo_sondas_host(self.diretorio_sondas_host)
        for sp in sondas:
            if sp.id == sid:
                return sp
        return None

    @staticmethod
    def _resolver_validador_argv(
        receita: ReceitaRemediacaoBlue,
        parametros_patch: Mapping[str, Any],
        caminho_alvo: str,
    ) -> Tuple[str, ...]:
        raw_val = parametros_patch.get("validador_sintaxe_argv")
        itens = (
            [str(x) for x in raw_val if str(x).strip()]
            if isinstance(raw_val, (list, tuple))
            else list(receita.validador_sintaxe_argv_padrao)
        )
        return tuple(tok.replace("{caminho_alvo}", caminho_alvo) for tok in itens)

    @staticmethod
    def _registrar_consolidacao_cortex(
        memoria_coletiva: Optional[MemoriaColetiva],
        *,
        solicitacao: SolicitacaoRemediacaoBlue,
        receita: ReceitaRemediacaoBlue,
        sucesso: bool,
        status: str,
        motivo: str,
        prova: Optional[ProvaRemediacaoVerificada],
    ) -> Tuple[Optional[str], bool]:
        if memoria_coletiva is None:
            return None, False
        ep_id: Optional[str] = None
        skill_promovida = False
        try:
            cmd_red = f"remediacao_blue:{receita.receita_id}:{solicitacao.caminho_alvo}"
            resumo_red = OPSEC_REDACTOR_CANONICO.redigir_texto(f"status={status} | {motivo}")[:280]
            ep_obj, _ = memoria_coletiva.registrar_episodio(
                origem_tipo="blue_remediation",
                origem_ref=f"missao:{solicitacao.missao_id}:{receita.receita_id}:{status.lower()}",
                classe_alvo="blue_remediation",
                contexto_situacao=(
                    f"Postura BLUE em {solicitacao.alvo_recurso}:{solicitacao.porta or 'local'} "
                    f"alvo={solicitacao.caminho_alvo}"
                ),
                insight_contrastivo=(
                    f"Receita {receita.receita_id} confirmou transicao VULNERAVEL->REMEDIADO "
                    f"por re-verificacao independente (prova={prova.prova_remediacao_sha256[:16]})."
                    if sucesso and prova is not None
                    else f"Receita {receita.receita_id} encerrada em {status}; rollback preservou integridade SHA-256."
                ),
                acao_sucesso=cmd_red if sucesso else "",
                acao_falha="" if sucesso else f"{cmd_red} ({status})",
                evidencias=(
                    (f"prova_sha256={prova.prova_remediacao_sha256}", resumo_red)
                    if prova is not None
                    else (resumo_red,)
                ),
                ferramentas=("remediacao_blue", "host_declarativo"),
                teve_sucesso=sucesso,
                importancia=0.82 if sucesso else 0.72,
            )
            ep_id = str(ep_obj.episodio_id)
        except Exception as exc_ep:
            logger.warning("[MOTOR-BLUE] Falha ao registrar episódio ExpeL no córtex: %s", exc_ep)

        if sucesso and prova is not None:
            try:
                memoria_coletiva.registrar_skill_voyager(
                    nome=f"blue_{receita.receita_id}",
                    dominio="blue_remediation",
                    descricao=f"Remediação Blue Team verificada ({receita.receita_id}): {receita.descricao[:160]}",
                    criterio_verificacao="Re-verificação independente HostProbeRunner retornou SEM_ACHADO (VULNERAVEL -> REMEDIADO).",
                    ferramentas=("remediacao_blue", "host_declarativo"),
                    passos=(
                        {
                            "fase": "snapshot_0o600",
                            "receita_id": receita.receita_id,
                            "tipo_operacao": receita.tipo_operacao,
                        },
                        {
                            "fase": "re_verificacao_independente",
                            "transicao": prova.transicao,
                            "prova_sha256": prova.prova_remediacao_sha256,
                        },
                    ),
                    evidencia_verificacao_sha256=prova.prova_remediacao_sha256,
                    verificada_em_campo=True,
                    usos=1,
                    sucessos=1,
                )
                skill_promovida = True
            except Exception as exc_sk:
                logger.warning("[MOTOR-BLUE] Falha ao promover skill Blue no Portão Voyager: %s", exc_sk)

        return ep_id, skill_promovida

    @staticmethod
    def _executar_rollback_verificado(
        *,
        sessao: SessionTransport,
        cofre: CofreArtefatosMissao,
        snap_reg: RegistroArtefatoCofre,
        tipo_operacao: str,
        deadline: Optional[DeadlineContext],
    ) -> Tuple[bool, str, str]:
        """Restaura arquivo + modo octal a partir do snapshot `0o600` verificado por SHA-256."""
        try:
            bytes_orig, reg_verif = cofre.recuperar_bytes_verificados(snap_reg.artefato_id)
        except Exception as exc_rec:
            return False, "", f"Falha na verificação SHA-256 do snapshot ao restaurar: {exc_rec}"

        if tipo_operacao == "PERMISSAO":
            res_rb = sessao.executar(
                ["chmod", reg_verif.modo_octal, "--", reg_verif.caminho_alvo],
                deadline=deadline,
            )
        else:
            res_rb = sessao.escrever_arquivo_atomico(
                reg_verif.caminho_alvo,
                bytes_orig,
                modo_octal=reg_verif.modo_octal or None,
                deadline=deadline,
            )
        if not res_rb.sucesso:
            return False, "", f"Falha ao aplicar rollback no host: {res_rb.erro or res_rb.stdout_redigido}"

        try:
            bytes_pos, stat_pos = sessao.ler_arquivo_bytes(reg_verif.caminho_alvo, deadline=deadline)
        except Exception as exc_v:
            return False, "", f"Falha ao verificar arquivo após rollback: {exc_v}"

        sha_pos = hashlib.sha256(bytes_pos).hexdigest()
        modo_pos = str(stat_pos.get("modo_octal") or "")
        modo_ok = (not reg_verif.modo_octal) or (modo_pos == reg_verif.modo_octal)
        if sha_pos != reg_verif.sha256 or not modo_ok:
            return (
                False,
                "",
                f"Rollback divergente: sha_pos={sha_pos[:12]} vs orig={reg_verif.sha256[:12]}, "
                f"modo_pos={modo_pos} vs orig={reg_verif.modo_octal}",
            )

        rb_reg = cofre.registrar_bytes(
            "ROLLBACK_CONFIRMACAO",
            reg_verif.caminho_alvo,
            bytes_pos,
            modo_octal=modo_pos,
            owner_group=str(stat_pos.get("owner_group") or ""),
            uid_execucao=stat_pos.get("uid_execucao"),
            metadados={
                "snapshot_origem_id": reg_verif.artefato_id,
                "sha256_restaurado": sha_pos,
                "modo_restaurado": modo_pos,
                "integridade_verificada": True,
            },
        )
        return True, rb_reg.artefato_id, "Rollback verificado byte-a-byte (SHA-256 e modo octal restaurados)."

    def executar_remediacao(
        self,
        solicitacao: SolicitacaoRemediacaoBlue,
        *,
        sessao: SessionTransport,
        cofre: CofreArtefatosMissao,
        host_probe_runner: HostProbeRunner,
        memoria_coletiva: Optional[MemoriaColetiva] = None,
        deadline: Optional[DeadlineContext] = None,
    ) -> ResultadoRemediacaoBlue:
        """Executa o ciclo fechado completo de 6 fases da remediação Blue Team."""
        t0 = time.monotonic()
        receitas = carregar_receitas_remediacao_blue(self.diretorio_receitas)
        receita = receitas.get(str(solicitacao.receita_id or "").strip())
        if receita is None:
            av_desc = AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.DESCONHECIDO,
                categoria_operacao="NAO_CLASSIFICADO",
                reversivel_por_snapshot=False,
                validador_sintaxe_argv=(),
                impacto_operacional="Receita declarativa não encontrada no catálogo.",
                motivo_classificacao=f"receita_id '{solicitacao.receita_id}' desconhecida (fail-closed).",
                permite_execucao_automatica=False,
            )
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="BLOQUEADO_GOVERNANCA",
                missao_id=solicitacao.missao_id,
                receita_id=solicitacao.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="BLOQUEADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=av_desc.classe.value,
                avaliacao_risco=av_desc.to_dict(),
                motivo=av_desc.motivo_classificacao,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        params = dict(solicitacao.parametros_patch or {})
        modo_dest = str(params.get("modo_destino") or receita.modo_destino_padrao or "").strip() or None
        cat_achado = str(
            params.get("categoria_achado")
            or (receita.categorias_achado_compativeis[0] if receita.categorias_achado_compativeis else "")
        ).strip()
        validador_argv = self._resolver_validador_argv(receita, params, solicitacao.caminho_alvo)

        # FASE 1: Classificação Determinística de Risco + Envelope (SHA-256) + PolicyEngine fail-closed
        avaliacao = self.classificador_risco.classificar_operacao_remediacao(
            tipo_operacao=receita.tipo_operacao,
            caminho_alvo=solicitacao.caminho_alvo,
            modo_destino=modo_dest,
            validador_sintaxe_argv=validador_argv,
            categoria_achado=cat_achado,
            parametros=params,
        )
        ok_gov, mot_gov, _ = avaliar_remediacao_blue_fail_closed(
            self.policy_engine,
            alvo_recurso=solicitacao.alvo_recurso,
            porta=solicitacao.porta,
            receita_id=receita.receita_id,
            avaliacao_risco=avaliacao,
            envelope_mandato=solicitacao.envelope_mandato,
            consumir_cota=True,
            origem=f"MotorRemediacaoBlue:{solicitacao.missao_id}:{receita.receita_id}",
        )
        if not ok_gov:
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="BLOQUEADO_GOVERNANCA",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="BLOQUEADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                motivo=f"Bloqueado na governança determinística: {mot_gov}",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        # FASE 2: Pré-Verificação Independente (Read-Only One-Shot via HostProbeRunner)
        sonda_spec = self._resolver_sonda_verificacao(solicitacao, receita)
        if sonda_spec is None:
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="ERRO_VERIFICACAO",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="ABORTADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                motivo="Sonda declarativa de verificação ausente (fail-closed: sem verificação independente, 0 mutações).",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        res_pre = host_probe_runner.executar_sonda(
            sonda_spec,
            alvo_recurso=solicitacao.alvo_recurso,
            porta=solicitacao.porta,
            ssh_config=solicitacao.ssh_config,
            consumir_cota=False,
        )
        if res_pre.status == "BLOQUEADA_POLITICA":
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="BLOQUEADO_GOVERNANCA",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="BLOQUEADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                motivo=f"Pré-verificação bloqueada pelo PolicyEngine: {res_pre.motivo_politica}",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        if not res_pre.executada:
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="ERRO_VERIFICACAO",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="ABORTADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                motivo=f"Falha na pré-verificação independente ({res_pre.status}): {res_pre.detalhe}",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        if not res_pre.confirmada:
            return ResultadoRemediacaoBlue(
                sucesso=True,
                status="JA_REMEDIADO",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="LIMPO -> LIMPO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                motivo="Pré-verificação independente retornou SEM_ACHADO; nenhuma mutação necessária.",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        ev_antes_sha = (
            str(res_pre.prova.sha256_evidencia)
            if res_pre.prova is not None
            else str(solicitacao.evidencia_antes_sha256 or "")
        )

        # FASE 3: Snapshot Pré-Patch no Cofre 0o600 (obrigatório antes de qualquer mutação!)
        try:
            bytes_orig, stat_orig = sessao.ler_arquivo_bytes(solicitacao.caminho_alvo, deadline=deadline)
            snap_reg = cofre.registrar_bytes(
                "SNAPSHOT_PRE_PATCH",
                solicitacao.caminho_alvo,
                bytes_orig,
                modo_octal=str(stat_orig.get("modo_octal") or ""),
                owner_group=str(stat_orig.get("owner_group") or ""),
                uid_execucao=stat_orig.get("uid_execucao"),
                metadados={
                    "receita_id": receita.receita_id,
                    "evidencia_antes_sha256": ev_antes_sha,
                    "classe_risco": avaliacao.classe.value,
                },
            )
        except Exception as exc_snap:
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="ERRO_SNAPSHOT",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="ABORTADO",
                mutacao_aplicada=False,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                evidencia_antes_sha256=ev_antes_sha,
                motivo=f"Falha ao capturar snapshot pré-patch 0o600 (0 mutações aplicadas): {exc_snap}",
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        # FASE 4: Aplicação Cirúrgica Atômica + Validação Sintática
        mutacao_tentada = False
        if receita.tipo_operacao == "PERMISSAO":
            assert modo_dest is not None
            mutacao_tentada = True
            res_patch = sessao.executar(["chmod", modo_dest, "--", solicitacao.caminho_alvo], deadline=deadline)
        else:
            try:
                novos_bytes, _ = aplicar_patch_conteudo_deterministico(
                    bytes_orig,
                    estrategia_patch=receita.estrategia_patch,
                    receita=receita,
                    parametros_patch=params,
                )
            except Exception as exc_calc:
                return ResultadoRemediacaoBlue(
                    sucesso=False,
                    status="ERRO_SNAPSHOT",
                    missao_id=solicitacao.missao_id,
                    receita_id=receita.receita_id,
                    caminho_alvo=solicitacao.caminho_alvo,
                    transicao="ABORTADO",
                    mutacao_aplicada=False,
                    rollback_executado=False,
                    rollback_verificado_sha256=False,
                    classe_risco=avaliacao.classe.value,
                    avaliacao_risco=avaliacao.to_dict(),
                    snapshot_artefato_id=snap_reg.artefato_id,
                    sha256_antes=snap_reg.sha256,
                    evidencia_antes_sha256=ev_antes_sha,
                    motivo=f"Falha ao calcular patch determinístico (0 mutações): {exc_calc}",
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            modo_final = str(params.get("modo_destino") or snap_reg.modo_octal or "").strip() or None
            mutacao_tentada = True
            res_patch = sessao.escrever_arquivo_atomico(
                solicitacao.caminho_alvo,
                novos_bytes,
                modo_octal=modo_final,
                deadline=deadline,
            )

        if not res_patch.sucesso:
            ok_rb, rb_id, mot_rb = self._executar_rollback_verificado(
                sessao=sessao,
                cofre=cofre,
                snap_reg=snap_reg,
                tipo_operacao=receita.tipo_operacao,
                deadline=deadline,
            )
            st_fail = "ROLLBACK_ERRO_PATCH" if ok_rb else "ERRO_ROLLBACK"
            mot_fail = f"Patch falhou (rc={res_patch.returncode}): {res_patch.erro or res_patch.stdout_redigido} | {mot_rb}"
            ep_id, _ = self._registrar_consolidacao_cortex(
                memoria_coletiva,
                solicitacao=solicitacao,
                receita=receita,
                sucesso=False,
                status=st_fail,
                motivo=mot_fail,
                prova=None,
            )
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status=st_fail,
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="VULNERAVEL -> ROLLBACK" if ok_rb else "VULNERAVEL -> ERRO_ROLLBACK",
                mutacao_aplicada=mutacao_tentada,
                rollback_executado=True,
                rollback_verificado_sha256=ok_rb,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                snapshot_artefato_id=snap_reg.artefato_id,
                rollback_artefato_id=rb_id,
                sha256_antes=snap_reg.sha256,
                evidencia_antes_sha256=ev_antes_sha,
                episodio_expel_id=ep_id,
                motivo=mot_fail,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        # Validação Sintática pós-patch (se configurada pela receita ou classificador de risco)
        if avaliacao.validador_sintaxe_argv:
            res_val = sessao.executar(avaliacao.validador_sintaxe_argv, deadline=deadline)
            if not res_val.sucesso:
                ok_rb, rb_id, mot_rb = self._executar_rollback_verificado(
                    sessao=sessao,
                    cofre=cofre,
                    snap_reg=snap_reg,
                    tipo_operacao=receita.tipo_operacao,
                    deadline=deadline,
                )
                st_fail = "ROLLBACK_ERRO_SINTAXE" if ok_rb else "ERRO_ROLLBACK"
                mot_fail = (
                    f"Validação sintática falhou ({' '.join(avaliacao.validador_sintaxe_argv)}, "
                    f"rc={res_val.returncode}): {res_val.stdout_redigido[:160]} | {mot_rb}"
                )
                ep_id, _ = self._registrar_consolidacao_cortex(
                    memoria_coletiva,
                    solicitacao=solicitacao,
                    receita=receita,
                    sucesso=False,
                    status=st_fail,
                    motivo=mot_fail,
                    prova=None,
                )
                return ResultadoRemediacaoBlue(
                    sucesso=False,
                    status=st_fail,
                    missao_id=solicitacao.missao_id,
                    receita_id=receita.receita_id,
                    caminho_alvo=solicitacao.caminho_alvo,
                    transicao="VULNERAVEL -> ROLLBACK" if ok_rb else "VULNERAVEL -> ERRO_ROLLBACK",
                    mutacao_aplicada=mutacao_tentada,
                    rollback_executado=True,
                    rollback_verificado_sha256=ok_rb,
                    classe_risco=avaliacao.classe.value,
                    avaliacao_risco=avaliacao.to_dict(),
                    snapshot_artefato_id=snap_reg.artefato_id,
                    rollback_artefato_id=rb_id,
                    sha256_antes=snap_reg.sha256,
                    evidencia_antes_sha256=ev_antes_sha,
                    episodio_expel_id=ep_id,
                    motivo=mot_fail,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

        # FASE 6: Re-Verificação Independente via HostProbeRunner (one-shot read-only)
        res_pos = host_probe_runner.executar_sonda(
            sonda_spec,
            alvo_recurso=solicitacao.alvo_recurso,
            porta=solicitacao.porta,
            ssh_config=solicitacao.ssh_config,
            consumir_cota=False,
        )
        if not res_pos.executada or res_pos.confirmada:
            mot_inc = (
                f"Re-verificação independente ainda detectou achado VULNERAVEL (status={res_pos.status})."
                if res_pos.confirmada
                else f"Re-verificação independente não pôde concluir (status={res_pos.status}): {res_pos.detalhe}"
            )
            if solicitacao.rollback_se_incompleta:
                ok_rb, rb_id, mot_rb = self._executar_rollback_verificado(
                    sessao=sessao,
                    cofre=cofre,
                    snap_reg=snap_reg,
                    tipo_operacao=receita.tipo_operacao,
                    deadline=deadline,
                )
                st_fail = "ROLLBACK_REMEDIACAO_INCOMPLETA" if ok_rb else "ERRO_ROLLBACK"
                mot_tot = f"{mot_inc} | {mot_rb}"
                ep_id, _ = self._registrar_consolidacao_cortex(
                    memoria_coletiva,
                    solicitacao=solicitacao,
                    receita=receita,
                    sucesso=False,
                    status=st_fail,
                    motivo=mot_tot,
                    prova=None,
                )
                return ResultadoRemediacaoBlue(
                    sucesso=False,
                    status=st_fail,
                    missao_id=solicitacao.missao_id,
                    receita_id=receita.receita_id,
                    caminho_alvo=solicitacao.caminho_alvo,
                    transicao="VULNERAVEL -> ROLLBACK" if ok_rb else "VULNERAVEL -> ERRO_ROLLBACK",
                    mutacao_aplicada=mutacao_tentada,
                    rollback_executado=True,
                    rollback_verificado_sha256=ok_rb,
                    classe_risco=avaliacao.classe.value,
                    avaliacao_risco=avaliacao.to_dict(),
                    snapshot_artefato_id=snap_reg.artefato_id,
                    rollback_artefato_id=rb_id,
                    sha256_antes=snap_reg.sha256,
                    evidencia_antes_sha256=ev_antes_sha,
                    episodio_expel_id=ep_id,
                    motivo=mot_tot,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            ep_id, _ = self._registrar_consolidacao_cortex(
                memoria_coletiva,
                solicitacao=solicitacao,
                receita=receita,
                sucesso=False,
                status="REMEDIACAO_INCOMPLETA",
                motivo=mot_inc,
                prova=None,
            )
            return ResultadoRemediacaoBlue(
                sucesso=False,
                status="REMEDIACAO_INCOMPLETA",
                missao_id=solicitacao.missao_id,
                receita_id=receita.receita_id,
                caminho_alvo=solicitacao.caminho_alvo,
                transicao="VULNERAVEL -> VULNERAVEL",
                mutacao_aplicada=mutacao_tentada,
                rollback_executado=False,
                rollback_verificado_sha256=False,
                classe_risco=avaliacao.classe.value,
                avaliacao_risco=avaliacao.to_dict(),
                snapshot_artefato_id=snap_reg.artefato_id,
                sha256_antes=snap_reg.sha256,
                evidencia_antes_sha256=ev_antes_sha,
                episodio_expel_id=ep_id,
                motivo=mot_inc,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        # Re-verificação retornou SEM_ACHADO -> captura evidência pós-patch no cofre 0o600 e emite prova SHA-256!
        bytes_depois, stat_depois = sessao.ler_arquivo_bytes(solicitacao.caminho_alvo, deadline=deadline)
        sha_depois = hashlib.sha256(bytes_depois).hexdigest()
        modo_depois = str(stat_depois.get("modo_octal") or "")
        ev_pos_reg = cofre.registrar_bytes(
            "EVIDENCIA_POS_PATCH",
            solicitacao.caminho_alvo,
            bytes_depois,
            modo_octal=modo_depois,
            owner_group=str(stat_depois.get("owner_group") or ""),
            uid_execucao=stat_depois.get("uid_execucao"),
            metadados={
                "receita_id": receita.receita_id,
                "snapshot_antes_id": snap_reg.artefato_id,
                "sha256_antes": snap_reg.sha256,
                "sha256_depois": sha_depois,
                "modo_antes": snap_reg.modo_octal,
                "modo_depois": modo_depois,
                "transicao": "VULNERAVEL -> REMEDIADO",
            },
        )
        payload_prova = json.dumps(
            {
                "missao_id": solicitacao.missao_id,
                "receita_id": receita.receita_id,
                "caminho_alvo": solicitacao.caminho_alvo,
                "sha256_antes": snap_reg.sha256,
                "sha256_depois": sha_depois,
                "modo_antes": snap_reg.modo_octal,
                "modo_depois": modo_depois,
                "evidencia_antes_sha256": ev_antes_sha,
                "transicao": "VULNERAVEL->REMEDIADO",
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        prova_sha = hashlib.sha256(payload_prova.encode("utf-8")).hexdigest()
        prova = ProvaRemediacaoVerificada(
            missao_id=solicitacao.missao_id,
            receita_id=receita.receita_id,
            caminho_alvo=solicitacao.caminho_alvo,
            transicao="VULNERAVEL -> REMEDIADO",
            sha256_antes=snap_reg.sha256,
            sha256_depois=sha_depois,
            modo_antes=snap_reg.modo_octal,
            modo_depois=modo_depois,
            evidencia_antes_sha256=ev_antes_sha,
            prova_remediacao_sha256=prova_sha,
            snapshot_artefato_id=snap_reg.artefato_id,
            evidencia_pos_artefato_id=ev_pos_reg.artefato_id,
            verificado_em=_agora_iso(),
        )
        mot_ok = (
            f"Remediação confirmada por re-verificação independente ({receita.receita_id}): "
            f"VULNERAVEL -> REMEDIADO (prova={prova_sha[:16]}...)."
        )
        ep_id, skill_prom = self._registrar_consolidacao_cortex(
            memoria_coletiva,
            solicitacao=solicitacao,
            receita=receita,
            sucesso=True,
            status="REMEDIADO",
            motivo=mot_ok,
            prova=prova,
        )
        return ResultadoRemediacaoBlue(
            sucesso=True,
            status="REMEDIADO",
            missao_id=solicitacao.missao_id,
            receita_id=receita.receita_id,
            caminho_alvo=solicitacao.caminho_alvo,
            transicao="VULNERAVEL -> REMEDIADO",
            mutacao_aplicada=True,
            rollback_executado=False,
            rollback_verificado_sha256=False,
            classe_risco=avaliacao.classe.value,
            avaliacao_risco=avaliacao.to_dict(),
            snapshot_artefato_id=snap_reg.artefato_id,
            sha256_antes=snap_reg.sha256,
            sha256_depois=sha_depois,
            evidencia_antes_sha256=ev_antes_sha,
            prova_remediacao=prova,
            skill_voyager_promovida=skill_prom,
            episodio_expel_id=ep_id,
            motivo=mot_ok,
            duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


__all__ = [
    "DIRETORIO_RECEITAS_BLUE_PADRAO",
    "MotorRemediacaoBlue",
    "ProvaRemediacaoVerificada",
    "ReceitaRemediacaoBlue",
    "ResultadoRemediacaoBlue",
    "SolicitacaoRemediacaoBlue",
    "aplicar_patch_conteudo_deterministico",
    "carregar_receitas_remediacao_blue",
]
