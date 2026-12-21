"""
Coordenador da Tríade ML (Yuki ML + Nythral ML -> MotherMind LLM).

Orquestra o ciclo fechado em < 1 ms na CPU:
1. Constrói `EstadoSituacionalAlvo` (14 features) e `ContextoFerramentaML` (10 features)
   a partir da telemetria real da sessão/alvo;
2. Consulta Yuki ML (Top-3 táticas Red Team + lista a evitar) e Nythral ML (melhor receita
   de flags + timeout por ferramenta recomendada);
3. Formata `[BRIEFING_TRIADE_ML]` ultracompacto (~55–85 tokens) para a MotherMind;
4. Após cada execução real (CLI, onda de Spores ou coleta SSH), dispara aprendizado
   simultâneo em Yuki ML (descoberta tática) e Nythral ML (eficiência/yield da ferramenta),
   auditando tudo no `LoggerOperacionalSessao`.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from urllib.parse import urlsplit

try:
    from Core.ml_blindagem import avaliar_admissao_experiencia
    from Core.ml_murphy_opsec import (
        ContextoOpsecMurphy,
        DecisaoOpsecMurphy,
        MotorMLOpsecMurphy,
        construir_contexto_opsec,
    )
    from Core.ml_nythral_ferramentas import (
        ContextoFerramentaML,
        MotorMLFerramentasNythral,
        RecomendacaoFerramentaNythral,
    )
    from Core.ml_yuki_taticas import (
        EstadoSituacionalAlvo,
        MotorMLTaticasYuki,
        RecomendacaoTaticaYuki,
    )
except ImportError:
    from ml_blindagem import avaliar_admissao_experiencia  # type: ignore
    from ml_murphy_opsec import (  # type: ignore
        ContextoOpsecMurphy,
        DecisaoOpsecMurphy,
        MotorMLOpsecMurphy,
        construir_contexto_opsec,
    )
    from ml_nythral_ferramentas import (  # type: ignore
        ContextoFerramentaML,
        MotorMLFerramentasNythral,
        RecomendacaoFerramentaNythral,
    )
    from ml_yuki_taticas import (  # type: ignore
        EstadoSituacionalAlvo,
        MotorMLTaticasYuki,
        RecomendacaoTaticaYuki,
    )

logger = logging.getLogger("Hivemind.CoordenadorTriadeML")


def _extrair_host_canonico_ml(alvo: str) -> str:
    """Extrai o host/IP canônico (ou CIDR) evitando passar URLs completas ao briefing ML."""
    s = str(alvo or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlsplit(s)
        if parsed.hostname:
            return parsed.hostname
        s = s.split("://", 1)[1]
    if "@" in s and "/" not in s:
        s = s.rsplit("@", 1)[1].strip()
    if "/" in s:
        base, resto = s.split("/", 1)
        if resto.isdigit() and 0 <= int(resto) <= 128:
            return s
        s = base
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")].strip()
    if s.count(":") == 1 and s.split(":", 1)[1].isdigit():
        return s.split(":", 1)[0].strip()
    return s.strip()


def _eh_local_ou_privado(alvo: str) -> Tuple[bool, bool]:
    """
    Retorna `(eh_host_local_coleta, eh_rede_privada_ou_lab)`.
    Alinhado 100% com `AnalisadorServidor._eh_alvo_local`: apenas `local`, `localhost`,
    `127.0.0.1` e `::1` permitem coleta interna local sem `--ssh`. IPs de laboratório
    isolado (`127.0.0.10..13`) retornam `(False, True)`.
    """
    s = _extrair_host_canonico_ml(alvo).lower()
    if not s or s in ("local", "localhost", "127.0.0.1", "::1"):
        return True, False
    try:
        ip = ipaddress.ip_address(s.split("/", 1)[0])
        if ip.is_loopback:
            return False, True
        return False, bool(ip.is_private)
    except ValueError:
        return False, s.endswith((".local", ".lan", ".internal", ".lab"))


def _eh_loopback_estrito(alvo: str) -> bool:
    """Retorna True somente para endereços loopback IPv4/IPv6 válidos (usado em opt-in de lab)."""
    s = _extrair_host_canonico_ml(alvo).lower()
    if not s or s in ("local", "localhost"):
        return True
    try:
        return bool(ipaddress.ip_address(s.split("/", 1)[0]).is_loopback)
    except ValueError:
        return False


class CoordenadorTriadeML:
    """Ponte operacional entre Yuki ML, Nythral ML, Murphy ML e o planejador LLM da MotherMind."""

    def __init__(
        self,
        mother: Any = None,
        *,
        yuki_ml: Optional[MotorMLTaticasYuki] = None,
        nythral_ml: Optional[MotorMLFerramentasNythral] = None,
        murphy_ml: Optional[MotorMLOpsecMurphy] = None,
        terminal_harness: Optional[Any] = None,
    ) -> None:
        self.mother = mother
        self._yuki_ml_direto = yuki_ml
        self._nythral_ml_direto = nythral_ml
        self._murphy_ml_direto = murphy_ml
        self._terminal_harness_direto = terminal_harness
        self._ultimo_alvo_briefing: str = ""
        self._ultimo_estado_briefing: Optional[EstadoSituacionalAlvo] = None

    def _obter_yuki_ml(self) -> Optional[MotorMLTaticasYuki]:
        if isinstance(self._yuki_ml_direto, MotorMLTaticasYuki):
            return self._yuki_ml_direto
        direto = getattr(self.mother, "ml_yuki", None)
        if isinstance(direto, MotorMLTaticasYuki):
            return direto
        yuki = getattr(self.mother, "yuki", None)
        motor = getattr(yuki, "ml_taticas", None) if yuki is not None else None
        return motor if isinstance(motor, MotorMLTaticasYuki) else None

    def _obter_nythral_ml(self) -> Optional[MotorMLFerramentasNythral]:
        if isinstance(self._nythral_ml_direto, MotorMLFerramentasNythral):
            return self._nythral_ml_direto
        direto = getattr(self.mother, "ml_nythral", None)
        if isinstance(direto, MotorMLFerramentasNythral):
            return direto
        nyth = getattr(self.mother, "nythral", None)
        motor = getattr(nyth, "ml_ferramentas", None) if nyth is not None else None
        return motor if isinstance(motor, MotorMLFerramentasNythral) else None

    def _obter_murphy_ml(self) -> Optional[MotorMLOpsecMurphy]:
        if isinstance(self._murphy_ml_direto, MotorMLOpsecMurphy):
            return self._murphy_ml_direto
        direto = getattr(self.mother, "ml_murphy", None)
        if isinstance(direto, MotorMLOpsecMurphy):
            return direto
        murphy = getattr(self.mother, "murphy", None)
        if isinstance(murphy, MotorMLOpsecMurphy):
            return murphy
        motor = getattr(murphy, "ml_opsec", None) if murphy is not None else None
        return motor if isinstance(motor, MotorMLOpsecMurphy) else None

    def construir_estado_e_contexto(
        self,
        alvo_missao: str = "",
        mapa_endpoints_ext: Optional[Mapping[Tuple[str, int], Any]] = None,
        resumo_firewall_ext: Optional[Mapping[str, Any]] = None,
        postura_interna: Optional[Any] = None,
        ssh_disponivel: bool = False,
        postura_missao: str = "RED",
        paranoia_atual: float = 0.0,
        tatica_anterior: str = "",
        taticas_executadas: Sequence[str] = (),
        rate_limit_policy: int = 0,
        timeout_max_policy: float = 0.0,
        acesso_interno_opt_in: bool = False,
        porta_alvo_explicita: Optional[int] = None,
    ) -> Tuple[EstadoSituacionalAlvo, ContextoFerramentaML]:
        alvo_s = _extrair_host_canonico_ml(alvo_missao)
        eh_local, eh_priv = _eh_local_ou_privado(alvo_s)
        porta_exp = (
            int(porta_alvo_explicita)
            if (porta_alvo_explicita is not None and 1 <= int(porta_alvo_explicita) <= 65535)
            else None
        )
        # Em modo aplicação isolada (`host:porta` sem SSH/opt-in), NÃO tratar o hospedeiro como LOCAL_OS
        modo_app_isolada = bool(porta_exp is not None and not ssh_disponivel and not acesso_interno_opt_in)
        eh_local_eff = False if modo_app_isolada else bool(eh_local or (acesso_interno_opt_in and _eh_loopback_estrito(alvo_s)))
        eps = list((mapa_endpoints_ext or {}).values())
        n_open = 0
        n_filt_exp = 0
        tem_http = False
        tem_https = False
        tem_ssh = False
        tem_altos = False
        waf_sinal = 0.0
        porta_http_sel: Optional[int] = None
        esquema_http_sel = "http"
        portas_http_cands: List[Tuple[int, str, bool]] = []
        portas_abertas_lista: List[int] = []
        portas_pendentes_enum: List[int] = []
        rotas_web_mapeadas_total = 0
        _portas_http_conhecidas = (
            80, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 15656, 18085, 25656
        )
        _portas_https_conhecidas = (443, 8443, 8444, 9443)

        for ep in eps:
            est = str(getattr(ep, "estado_porta", "open") or "open").lower()
            porta = int(getattr(ep, "porta", 0) or 0)
            srv = str(getattr(ep, "servico", "") or "").lower()
            versao_ep = str(getattr(ep, "versao", "") or "").strip()
            banner_ep = str(getattr(ep, "banner", "") or "").strip()
            rotas_ep = tuple(getattr(ep, "rotas_web_descobertas", ()) or ())
            sw = getattr(ep, "superficie_web_resumo", None)
            rotas_sw = 0
            if isinstance(sw, Mapping):
                rotas_sw += len(sw.get("rotas_descobertas") or ())
                rotas_sw += len(sw.get("endpoints_api_ou_docs") or ())
                fp_sw = sw.get("fluxo_profundo")
                if isinstance(fp_sw, Mapping):
                    rotas_sw += len(fp_sw.get("endpoints_js") or ())
                    rotas_sw += len(fp_sw.get("rotas_spa") or ())
            rotas_web_mapeadas_total += len(rotas_ep) + rotas_sw
            if est == "filtered":
                n_filt_exp += 1
            else:
                n_open += 1
                if 1 <= porta <= 65535 and porta not in portas_abertas_lista:
                    portas_abertas_lista.append(porta)
                if (not versao_ep and not banner_ep) and 1 <= porta <= 65535 and porta not in portas_pendentes_enum:
                    portas_pendentes_enum.append(porta)
            ja_audit_web = bool((versao_ep or banner_ep) and (rotas_ep or rotas_sw > 0))
            if (
                porta in _portas_http_conhecidas
                or ("http" in srv and "https" not in srv)
                or ("http/" in banner_ep.lower())
            ):
                tem_http = True
                if est != "filtered" and 1 <= porta <= 65535:
                    portas_http_cands.append((porta, "http", ja_audit_web))
            if porta in _portas_https_conhecidas or "https" in srv or "ssl" in srv or "tls" in srv:
                tem_https = True
                if est != "filtered" and 1 <= porta <= 65535:
                    portas_http_cands.append((porta, "https", ja_audit_web))
            if porta == 22 or "ssh" in srv:
                tem_ssh = True
            if porta > 1024:
                tem_altos = True
            if isinstance(sw, Mapping) and (sw.get("waf_detectado") or int(sw.get("http_403_count", 0) or 0) >= 3):
                waf_sinal = 1.0

        # Semente de contexto quando alvo explicita `host:porta` (ex.: 127.0.0.1:3000)
        if porta_exp is not None:
            if porta_exp not in portas_abertas_lista and not eps:
                portas_pendentes_enum.append(porta_exp)
            if porta_exp > 1024:
                tem_altos = True
            if porta_exp in _portas_https_conhecidas:
                tem_https = True
                if not any(c[0] == porta_exp for c in portas_http_cands):
                    portas_http_cands.insert(0, (porta_exp, "https", False))
            elif porta_exp in _portas_http_conhecidas:
                tem_http = True
                if not any(c[0] == porta_exp for c in portas_http_cands):
                    portas_http_cands.insert(0, (porta_exp, "http", False))

        # Rotação multi-porta: prioriza porta HTTP/HTTPS ainda sem banner+rotas auditados (ex.: 8000 -> 15656)
        tem_web_pendente = False
        if portas_http_cands:
            nao_audit = [c for c in portas_http_cands if not c[2]]
            tem_web_pendente = bool(nao_audit)
            escolhida = nao_audit[0] if nao_audit else portas_http_cands[0]
            porta_http_sel = escolhida[0]
            esquema_http_sel = escolhida[1]

        fw_info = resumo_firewall_ext or {}
        n_filt_ocultas = int(fw_info.get("filtered_ocultas", 0) or 0)
        fw_det = bool(fw_info.get("firewall_detectado", False)) or n_filt_exp > 0 or n_filt_ocultas > 0
        portas_filt_norm = min(1.0, (n_filt_exp * 0.4) + (n_filt_ocultas / 1000.0)) if fw_det else 0.0

        eh_root = False
        try:
            if hasattr(os, "geteuid"):
                eh_root = (os.geteuid() == 0)
        except OSError:
            eh_root = False

        harness = self._terminal_harness_direto or getattr(self.mother, "terminal_harness", None)
        wl_path = ""
        tem_wl = False
        if harness is not None and hasattr(harness, "localizar_wordlist_web"):
            try:
                p_wl = harness.localizar_wordlist_web()
                if p_wl is not None and Path(p_wl).is_file():
                    wl_path = str(p_wl)
                    tem_wl = True
            except (OSError, RuntimeError, ValueError) as exc:
                logger.debug("[TRIADE-ML] Localização de wordlist ignorada: %s", exc)

        postura_red_v = 1.0 if str(postura_missao or "RED").strip().upper() != "BLUE" else -1.0
        fase_ext_feita = 1.0 if (eps or fw_det) else 0.0
        fase_int_feita = (
            1.0
            if (postura_interna is not None and getattr(postura_interna, "status_coleta", "") in ("OK", "PARCIAL"))
            else 0.0
        )

        estado = EstadoSituacionalAlvo(
            tem_ip_alvo=1.0 if (alvo_s and alvo_s != "local") else 0.0,
            alvo_local=1.0 if eh_local_eff else 0.0,
            portas_abertas_norm=min(1.0, n_open / 10.0),
            portas_filtered_norm=portas_filt_norm,
            tem_http=1.0 if tem_http else 0.0,
            tem_https=1.0 if tem_https else 0.0,
            tem_ssh=1.0 if tem_ssh else 0.0,
            tem_cred_ssh=1.0 if ssh_disponivel else 0.0,
            tem_servicos_altos=1.0 if tem_altos else 0.0,
            waf_ou_403=waf_sinal,
            paranoia_campo=max(0.0, min(1.0, float(paranoia_atual))),
            postura_red=postura_red_v,
            fase_ext_feita=fase_ext_feita,
            fase_int_feita=fase_int_feita,
            tem_wordlist=tem_wl,
            tatica_anterior=str(tatica_anterior or ""),
            taticas_ja_executadas=tuple(str(t) for t in taticas_executadas),
            tem_web_nao_auditada=tem_web_pendente,
            tem_porta_sem_banner=bool(portas_pendentes_enum),
            tem_superficie_web_mapeada=bool(rotas_web_mapeadas_total > 0),
            escopo_porta_isolada=bool(porta_exp is not None),
        )
        ctx = ContextoFerramentaML(
            alvo_local=1.0 if eh_local_eff else 0.0,
            alvo_remoto_priv=1.0 if eh_priv else 0.0,
            rtt_alto=0.0,
            fw_filtrado=1.0 if fw_det else 0.0,
            tem_http=1.0 if (tem_http or tem_https) else 0.0,
            tem_ssh=1.0 if (tem_ssh or ssh_disponivel) else 0.0,
            eh_root=1.0 if eh_root else 0.0,
            paranoia=max(0.0, min(1.0, float(paranoia_atual))),
            postura_red=1.0 if postura_red_v > 0.0 else 0.0,
            tem_wordlist=tem_wl,
            caminho_wordlist=wl_path,
            rate_limit_policy=int(rate_limit_policy or 0),
            timeout_max_policy=float(timeout_max_policy or 0.0),
            portas_conhecidas=n_open + n_filt_exp,
            porta_http_alvo=porta_http_sel,
            esquema_http_alvo=esquema_http_sel,
            acesso_interno_disponivel=bool(eh_local_eff or ssh_disponivel),
            portas_abertas_alvo=tuple(sorted(portas_abertas_lista)),
            portas_pendentes_enum=tuple(sorted(portas_pendentes_enum)),
        )
        return estado, ctx

    def gerar_briefing_compacto(
        self,
        estado: EstadoSituacionalAlvo,
        ctx: ContextoFerramentaML,
        alvo_missao: str = "",
        top_k: int = 3,
    ) -> Tuple[str, Dict[str, Any]]:
        """Gera bloco `[BRIEFING_TRIADE_ML]` compacto (~55–85 tokens) + payload estruturado."""
        alvo_canon = _extrair_host_canonico_ml(alvo_missao)
        yuki_ml = self._obter_yuki_ml()
        nyth_ml = self._obter_nythral_ml()
        if yuki_ml is None and nyth_ml is None:
            return "", {}

        recs_yuki: List[RecomendacaoTaticaYuki] = []
        evitar: List[str] = []
        if yuki_ml is not None:
            recs_yuki, evitar = yuki_ml.recomendar_taticas(estado, top_k=top_k)

        ferramentas_alvo: List[str] = []
        ferramenta_para_tatica: Dict[str, str] = {}
        for ry in recs_yuki:
            for f_nm in ry.ferramentas_preferidas:
                if f_nm not in ferramentas_alvo:
                    ferramentas_alvo.append(f_nm)
                    ferramenta_para_tatica[f_nm] = ry.tatica_id
        if not ferramentas_alvo:
            ferramentas_alvo = ["nmap", "curl"]

        recs_nyth: List[RecomendacaoFerramentaNythral] = []
        descartadas_por_ferr: Dict[str, List[Dict[str, Any]]] = {}
        descartadas_flat: List[Dict[str, Any]] = []
        if nyth_ml is not None:
            for f_nm in ferramentas_alvo[:3]:
                if hasattr(nyth_ml, "avaliar_candidatas_receita"):
                    rn, desc_f = nyth_ml.avaliar_candidatas_receita(
                        f_nm,
                        ctx,
                        alvo=alvo_canon,
                        tatica_alvo=ferramenta_para_tatica.get(f_nm, ""),
                    )
                else:
                    rn = nyth_ml.recomendar_receita(
                        f_nm,
                        ctx,
                        alvo=alvo_canon,
                        tatica_alvo=ferramenta_para_tatica.get(f_nm, ""),
                    )
                    desc_f = []
                if rn is not None:
                    recs_nyth.append(rn)
                if desc_f:
                    descartadas_por_ferr[f_nm] = list(desc_f)
                    descartadas_flat.extend(desc_f)

        self._ultimo_alvo_briefing = alvo_canon
        self._ultimo_estado_briefing = estado

        yuki_partes = [
            f"{r.tatica_id}({r.mitre_id},p={r.probabilidade:.2f}->{r.ferramentas_preferidas[0]})"
            for r in recs_yuki
        ]
        nyth_partes = [
            f"{r.ferramenta}:args={json.dumps(list(r.args_resolvidos), ensure_ascii=False, separators=(',', ':'))}(t={int(r.timeout_sugerido_s)}s,ok={r.taxa_sucesso:.2f})"
            for r in recs_nyth
        ]
        evitar_txt = f" evitar=[{','.join(evitar[:3])}]" if evitar else ""
        pend_p = getattr(ctx, "portas_pendentes_enum", ()) or ()
        pend_txt = f" pendentes_banner={list(pend_p[:6])}" if pend_p else ""
        briefing_str = (
            f"[BRIEFING_TRIADE_ML] yuki=[{'; '.join(yuki_partes)}]{evitar_txt}{pend_txt} | "
            f"nythral=[{'; '.join(nyth_partes)}]"
        )
        payload = {
            "yuki": [
                {
                    "tatica_id": r.tatica_id,
                    "mitre_id": r.mitre_id,
                    "prob": r.probabilidade,
                    "peso_mlp": r.peso_mlp_aplicado,
                    "ferramentas": list(r.ferramentas_preferidas),
                }
                for r in recs_yuki
            ],
            "evitar": evitar[:4],
            "nythral": [
                {
                    "ferramenta": r.ferramenta,
                    "receita_id": r.receita_id,
                    "args": list(r.args_resolvidos),
                    "timeout_s": r.timeout_sugerido_s,
                    "score_ucb": r.score_ucb,
                    "taxa_sucesso": r.taxa_sucesso,
                    "penalidade_flags": r.penalidade_flags,
                    "descartadas": list(descartadas_por_ferr.get(r.ferramenta, ())),
                }
                for r in recs_nyth
            ],
            "nythral_descartadas": descartadas_flat[:16],
        }
        return briefing_str, payload

    def registrar_snapshot_triade_passo(
        self,
        logger_operacional: Optional[Any],
        passo_idx: int,
        briefing_payload: Optional[Mapping[str, Any]],
        *,
        dec_murphy: Optional[Any] = None,
    ) -> None:
        """Persiste no JSONL da sessão o snapshot resumido da Tríade ML (Yuki/Nythral/Murphy) no passo."""
        if logger_operacional is None or not hasattr(logger_operacional, "registrar_briefing_ml"):
            return
        pl = dict(briefing_payload or {})
        mp_info: Dict[str, Any] = {}
        murphy_ml = self._obter_murphy_ml()
        if murphy_ml is not None:
            try:
                alvo_ref = self._ultimo_alvo_briefing or "local"
                est_ref = self._ultimo_estado_briefing
                est_m = murphy_ml._obter_estado_sessao_alvo(alvo_ref)
                perfil_m = murphy_ml.obter_perfil_atual_alvo(alvo_ref)
                perfil_niv = {"NORMAL": 0, "CAUTELOSO": 1, "FURTIVO": 2, "FANTASMA": 3}.get(perfil_m, 0)
                ny_l = pl.get("nythral") if isinstance(pl.get("nythral"), list) else []
                yk_l = pl.get("yuki") if isinstance(pl.get("yuki"), list) else []
                ferr_ref = str(ny_l[0].get("ferramenta") or "nmap") if (ny_l and isinstance(ny_l[0], Mapping)) else "nmap"
                args_ref = tuple(ny_l[0].get("args") or ()) if (ny_l and isinstance(ny_l[0], Mapping)) else ()
                tatica_ref = str(yk_l[0].get("tatica_id") or "") if (yk_l and isinstance(yk_l[0], Mapping)) else ""
                ctx_m = construir_contexto_opsec(
                    ferramenta=ferr_ref,
                    args=args_ref,
                    alvo=alvo_ref,
                    tatica_id=tatica_ref,
                    tem_tls_ou_web=bool(est_ref is not None and (est_ref.tem_http >= 0.5 or est_ref.tem_https >= 0.5)),
                    waf_observado=bool(est_m.get("waf_detectado", False) or (est_ref is not None and est_ref.waf_ou_403 >= 0.5)),
                    rate_429_observado=int(est_m.get("sinais_429", 0) or 0),
                    paranoia_campo=max(float(est_ref.paranoia_campo) if est_ref is not None else 0.0, float(est_m.get("paranoia_max", 0.0) or 0.0)),
                    postura_missao="RED" if (est_ref is None or est_ref.postura_red >= 0.0) else "BLUE",
                    perfil_atual_nivel=perfil_niv,
                )
                prob_det, _, _, _, _ = murphy_ml.prever_risco_deteccao(ctx_m)
                mp_info = {
                    "perfil_opsec": perfil_m,
                    "prob_deteccao": round(float(prob_det), 4),
                    "modo_ml": murphy_ml.modo_ml_atual(),
                    "ferramenta_ref": ferr_ref,
                }
            except (ValueError, RuntimeError, AttributeError) as exc_ms:
                logger.debug("[TRIADE-ML] Snapshot Murphy ignorado no logger de passo: %s", exc_ms)
        if dec_murphy is not None:
            prob_dec = getattr(
                dec_murphy,
                "prob_deteccao_prevista",
                getattr(dec_murphy, "prob_deteccao", mp_info.get("prob_deteccao", 0.0)),
            )
            mp_info["perfil_opsec"] = str(getattr(dec_murphy, "perfil_opsec", mp_info.get("perfil_opsec", "NORMAL")))
            mp_info["prob_deteccao"] = round(float(prob_dec or 0.0), 4)
            mp_info["modificado"] = bool(getattr(dec_murphy, "modificado", False))
        logger_operacional.registrar_briefing_ml(
            pl.get("yuki", []),
            pl.get("nythral", []),
            passo=int(passo_idx),
            murphy=mp_info or None,
            nythral_descartadas=pl.get("nythral_descartadas", []),
            evitar=pl.get("evitar", []),
        )

    def sugerir_timeout_nythral(
        self,
        ferramenta: str,
        ctx: ContextoFerramentaML,
        alvo_missao: str = "",
    ) -> Optional[float]:
        nyth_ml = self._obter_nythral_ml()
        if nyth_ml is None:
            return None
        rec = nyth_ml.recomendar_receita(ferramenta, ctx, alvo=alvo_missao)
        return float(rec.timeout_sugerido_s) if rec is not None else None

    @staticmethod
    def inferir_tatica_de_ferramenta(
        ferramenta: str,
        args: Sequence[str] = (),
        postura_missao: str = "RED",
        fase_missao: str = "GERAL",
    ) -> str:
        nome = Path(str(ferramenta or "")).stem.lower()
        args_s = [str(a).strip() for a in args if str(a).strip()]
        if str(postura_missao or "RED").strip().upper() == "BLUE" and nome == "defensor_blue":
            return "auditoria_defensiva_blue"
        if nome == "conector_interno" or fase_missao == "FASE_INTERNA":
            return "coleta_interna_ssh_postura"
        if nome == "nmap":
            if "-sn" in args_s:
                return "descoberta_rede_cidr"
            if any(a in ("-p-", "-p1-65535", "-p0-65535") for a in args_s) or (
                "-p" in args_s and any(a in ("-", "1-65535", "0-65535") for a in args_s)
            ):
                return "recon_portas_ocultas_full"
            if any(a in ("-sV", "-sC", "-A") for a in args_s):
                return "enumeracao_servicos_versao"
            return "recon_portas_inicial"
        if nome == "validador_ofensivo":
            return "validacao_ofensiva_controlada"
        if nome in ("curl", "web_sonda"):
            return "mapeamento_web_wahh2e"
        if nome in ("ffuf", "gobuster"):
            return "fuzzing_web_wordlist"
        if nome in ("openssl", "tls_sonda"):
            return "auditoria_tls_certificado"
        if nome == "ip":
            return "descoberta_rede_cidr"
        if nome in ("ncat", "nc", "tcp_sonda", "probe"):
            return "inspecao_protocolos_brutos"
        return "recon_portas_inicial"

    def registrar_feedback_execucao(
        self,
        estado: EstadoSituacionalAlvo,
        ctx: ContextoFerramentaML,
        ferramenta: str,
        args_usados: Sequence[str],
        rc: Optional[int],
        causa: str,
        duracao_ms: float,
        novas_portas_open: int = 0,
        novas_portas_filtered: int = 0,
        novos_banners_ou_rotas: int = 0,
        novos_sockets_internos: int = 0,
        tatica_id: Optional[str] = None,
        tatica_anterior: str = "",
        timeout_s: float = 30.0,
        bloqueio_prereq: bool = False,
        logger_operacional: Optional[Any] = None,
        erro_infra_texto: str = "",
        flags_culpadas: Sequence[str] = (),
        opsec_cadencia_reduzida: bool = False,
        provas_validacao_verificadas: int = 0,
        armadilha_acionada: bool = False,
        esquemas_invalidos: int = 0,
        provas_declarativas_verificadas: int = 0,
        provas_sintetizadas_ineditas: int = 0,
        hipotese_exploratoria_valida: bool = False,
        http_erro_404: bool = False,
    ) -> Dict[str, Any]:
        """Alimenta simultaneamente Yuki ML e Nythral ML após cada execução real (com Admission Gate)."""
        t_id = tatica_id or self.inferir_tatica_de_ferramenta(
            ferramenta, args_usados, postura_missao="RED" if estado.postura_red > 0 else "BLUE"
        )
        acesso_int_disp = bool(
            getattr(ctx, "acesso_interno_disponivel", False)
            or estado.alvo_local >= 0.5
            or estado.tem_cred_ssh >= 0.5
        )
        admissao = avaliar_admissao_experiencia(
            ferramenta=ferramenta,
            args_usados=args_usados,
            rc=rc,
            causa=causa,
            bloqueio_prereq=bloqueio_prereq,
            erro_infra_texto=erro_infra_texto,
            acesso_interno_disponivel=acesso_int_disp,
        )
        sid_op = str(getattr(logger_operacional, "session_id", "") or "").strip() if logger_operacional is not None else ""
        if not admissao.admitido:
            detalhes_q = {
                "ferramenta": ferramenta,
                "tatica_id": t_id,
                "quarentenado": True,
                "categoria_quarentena": admissao.categoria,
                "motivo_quarentena": admissao.motivo,
                **({"session_id": sid_op} if sid_op else {}),
            }
            if logger_operacional is not None and hasattr(logger_operacional, "registrar_veto_ou_erro"):
                logger_operacional.registrar_veto_ou_erro(
                    tipo_veto="QUARENTENA_ML",
                    origem=f"triade_ml:{ferramenta}",
                    motivo=admissao.motivo,
                    contexto={
                        "categoria": admissao.categoria,
                        "causa": causa,
                        "rc": rc,
                        **({"session_id": sid_op} if sid_op else {}),
                    },
                )
            return {
                "tatica_id": t_id,
                "r_yuki": None,
                "r_nythral": None,
                "yuki": {"atualizado": False, "quarentenado": True},
                "nythral": {"atualizado": False, "quarentenado": True},
                "quarentenado": True,
                "admissao": admissao.to_dict(),
                "detalhes": detalhes_q,
            }

        eh_validacao_vazia = bool(
            (t_id == "validacao_ofensiva_controlada" or Path(str(ferramenta or "")).stem.lower() == "validador_ofensivo")
            and int(provas_validacao_verificadas) <= 0
        )
        eh_http_404_sem_prova = bool(http_erro_404 and int(provas_validacao_verificadas) <= 0)
        if eh_validacao_vazia or eh_http_404_sem_prova:
            novas_portas_open = 0
            novas_portas_filtered = 0
            novos_banners_ou_rotas = 0
            evidencias_tot = 0
        else:
            evidencias_tot = (
                max(0, int(novas_portas_open))
                + max(0, int(novas_portas_filtered))
                + max(0, int(novos_banners_ou_rotas))
                + max(0, int(novos_sockets_internos))
                + max(0, int(provas_validacao_verificadas)) * 2
            )
        sucesso_exec = (str(causa or "").upper() == "SUCESSO") and (rc is None or int(rc) == 0)

        ferr_stem_low = Path(str(ferramenta or "")).stem.lower()
        eh_nmap_repetido_sem_ganho = bool(
            ferr_stem_low == "nmap"
            and evidencias_tot == 0
            and any(
                t_prev in ("recon_portas_inicial", "recon_portas_ocultas_full", "enumeracao_servicos_versao")
                for t_prev in estado.taticas_ja_executadas
            )
        )
        eh_redundante = bool(
            (t_id in estado.taticas_ja_executadas and evidencias_tot == 0)
            or eh_nmap_repetido_sem_ganho
        )

        res_nyth: Dict[str, Any] = {}
        r_nyth: Optional[float] = None
        nyth_ml = self._obter_nythral_ml()
        if nyth_ml is not None:
            res_nyth = nyth_ml.registrar_execucao_real(
                ferramenta=ferramenta,
                args_usados=args_usados,
                ctx=ctx,
                rc=rc,
                causa=causa,
                duracao_ms=duracao_ms,
                evidencias_novas=evidencias_tot,
                timeout_s=timeout_s,
                redundante=eh_redundante,
                flags_culpadas=flags_culpadas,
                opsec_cadencia_reduzida=opsec_cadencia_reduzida,
                validacao_sem_provas=eh_validacao_vazia,
                esquemas_invalidos=esquemas_invalidos,
                provas_declarativas_verificadas=provas_declarativas_verificadas,
                provas_sintetizadas_ineditas=provas_sintetizadas_ineditas,
                hipotese_exploratoria_valida=hipotese_exploratoria_valida,
                http_erro_404=eh_http_404_sem_prova,
            )
            r_nyth = float(res_nyth.get("recompensa", 0.0))

        res_yuki: Dict[str, Any] = {}
        r_yuki: Optional[float] = None
        yuki_ml = self._obter_yuki_ml()
        if yuki_ml is not None:
            r_yuki = yuki_ml.calcular_recompensa_tatica(
                novas_portas_open=novas_portas_open,
                novas_portas_filtered=novas_portas_filtered,
                novos_banners_ou_rotas=novos_banners_ou_rotas,
                novos_sockets_internos=novos_sockets_internos,
                sucesso_execucao=sucesso_exec,
                redundante=eh_redundante,
                bloqueio_waf_ou_prereq=bloqueio_prereq,
                provas_validacao_verificadas=provas_validacao_verificadas,
                armadilha_acionada=armadilha_acionada,
                tatica_id=t_id,
                esquemas_invalidos=esquemas_invalidos,
                provas_ineditas_declarativas=provas_declarativas_verificadas,
                provas_sintetizadas_ineditas=provas_sintetizadas_ineditas,
                hipotese_exploratoria_valida=hipotese_exploratoria_valida,
                http_erro_404=eh_http_404_sem_prova,
            )
            res_yuki = yuki_ml.registrar_episodio(
                estado=estado,
                tatica_id=t_id,
                recompensa=r_yuki,
                tatica_anterior=tatica_anterior or estado.tatica_anterior or "INICIO",
            )

        detalhes = {
            "ferramenta": ferramenta,
            "tatica_id": t_id,
            "evidencias_novas": evidencias_tot,
            "receita_nythral": res_nyth.get("receita_id", ""),
            "receita_promovida": bool(res_nyth.get("promovida", False)),
            "receitas_arquivadas": list(res_nyth.get("arquivadas", ())),
            "episodios_yuki": res_yuki.get("episodios_reais", 0),
            "peso_mlp_yuki": res_yuki.get("peso_mlp", 0.0),
            **({"session_id": sid_op} if sid_op else {}),
        }
        if logger_operacional is not None and hasattr(logger_operacional, "registrar_aprendizado_ml"):
            logger_operacional.registrar_aprendizado_ml(r_yuki, r_nyth, detalhes)

        return {
            "tatica_id": t_id,
            "r_yuki": r_yuki,
            "r_nythral": r_nyth,
            "yuki": res_yuki,
            "nythral": res_nyth,
            "detalhes": detalhes,
        }

    def modular_opsec_pre_execucao(
        self,
        *,
        ferramenta: str,
        args: Sequence[str],
        alvo: str,
        postura_missao: str = "RED",
        paranoia_atual: float = 0.0,
        tem_tls_ou_web: bool = False,
        waf_observado: bool = False,
        rate_429_observado: int = 0,
        rate_limit_policy: int = 0,
        flags_permitidas: Optional[Sequence[str]] = None,
        tatica_id: Optional[str] = None,
        logger_operacional: Optional[Any] = None,
    ) -> Optional[DecisaoOpsecMurphy]:
        """
        Modulação silenciosa pré-execução pela Murphy ML (< 1 ms, zero tokens extras no LLM).
        Retorna `DecisaoOpsecMurphy` com flags moduladas, jitter e timeout proporcional.
        """
        murphy_ml = self._obter_murphy_ml()
        if murphy_ml is None:
            return None
        t_id = tatica_id or self.inferir_tatica_de_ferramenta(
            ferramenta, args, postura_missao=postura_missao
        )
        est_alvo = murphy_ml._obter_estado_sessao_alvo(alvo)
        perfil_ant_nome = murphy_ml.obter_perfil_atual_alvo(alvo)
        perfil_nivel = {"NORMAL": 0, "CAUTELOSO": 1, "FURTIVO": 2, "FANTASMA": 3}.get(perfil_ant_nome, 0)
        ctx_opsec = construir_contexto_opsec(
            ferramenta=ferramenta,
            args=args,
            alvo=alvo,
            tatica_id=t_id,
            tem_tls_ou_web=tem_tls_ou_web,
            waf_observado=bool(waf_observado or est_alvo.get("waf_detectado", False)),
            rate_429_observado=max(int(rate_429_observado or 0), int(est_alvo.get("sinais_429", 0) or 0)),
            paranoia_campo=max(float(paranoia_atual or 0.0), float(est_alvo.get("paranoia_max", 0.0) or 0.0)),
            postura_missao=postura_missao,
            perfil_atual_nivel=perfil_nivel,
        )
        dec = murphy_ml.modular_comando_pre_execucao(
            ferramenta=ferramenta,
            args=args,
            alvo=alvo,
            ctx_opsec=ctx_opsec,
            rate_limit_policy=rate_limit_policy,
            flags_permitidas=flags_permitidas,
        )
        if (
            logger_operacional is not None
            and hasattr(logger_operacional, "registrar_evento_opsec_murphy")
            and (dec.modificado or dec.perfil_opsec != "NORMAL" or dec.delay_web_s > 0.0)
        ):
            logger_operacional.registrar_evento_opsec_murphy(
                tipo_evento="modulacao_pre_execucao",
                alvo=alvo,
                ferramenta=ferramenta,
                detalhes=dec.to_dict(),
            )
        return dec

    def registrar_feedback_opsec(
        self,
        *,
        ferramenta: str,
        args_usados: Sequence[str],
        alvo: str,
        postura_missao: str = "RED",
        paranoia_atual: float = 0.0,
        perfil_opsec: str = "NORMAL",
        http_429: int = 0,
        http_403: int = 0,
        waf_detectado: bool = False,
        rajadas: int = 0,
        portas_filtered: int = 0,
        ssh_rejeitado: bool = False,
        timeouts: int = 0,
        armadilha_detectada: bool = False,
        tem_tls_ou_web: bool = False,
        tatica_id: Optional[str] = None,
        logger_operacional: Optional[Any] = None,
        waf_previo_override: Optional[bool] = None,
        rate_429_previo_override: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Alimenta silenciosamente a Murphy ML após execução real em campo.

        ADR-027 (correção causal): o vetor de entrada `ctx_opsec` usa estritamente o estado
        pré-execução do alvo (antes de acumular os sinais do passo atual), reservando os
        sinais pós-execução (`http_429`, `waf_detectado`, `rajadas`, `http_403`) exclusivamente
        para o rótulo real `y_det` da observação.
        """
        murphy_ml = self._obter_murphy_ml()
        if murphy_ml is None:
            return {"atualizado": False}
        t_id = tatica_id or self.inferir_tatica_de_ferramenta(
            ferramenta, args_usados, postura_missao=postura_missao
        )
        perfil_nivel = {"NORMAL": 0, "CAUTELOSO": 1, "FURTIVO": 2, "FANTASMA": 3}.get(
            str(perfil_opsec or "NORMAL").upper(), 0
        )
        est_prev = dict(murphy_ml._obter_estado_sessao_alvo(alvo))
        waf_prev = (
            bool(waf_previo_override)
            if waf_previo_override is not None
            else bool(est_prev.get("waf_detectado", False))
        )
        rate_429_prev = (
            max(0, int(rate_429_previo_override))
            if rate_429_previo_override is not None
            else int(est_prev.get("sinais_429", 0) or 0)
        )
        ctx_opsec: ContextoOpsecMurphy = construir_contexto_opsec(
            ferramenta=ferramenta,
            args=args_usados,
            alvo=alvo,
            tatica_id=t_id,
            tem_tls_ou_web=tem_tls_ou_web,
            waf_observado=waf_prev,
            rate_429_observado=rate_429_prev,
            paranoia_campo=float(paranoia_atual or 0.0),
            postura_missao=postura_missao,
            perfil_atual_nivel=perfil_nivel,
        )
        sid_op = str(getattr(logger_operacional, "session_id", "") or "").strip() if logger_operacional is not None else ""
        res = murphy_ml.registrar_observacao_campo(
            ctx_opsec=ctx_opsec,
            alvo=alvo,
            perfil_opsec=perfil_opsec,
            http_429=http_429,
            http_403=http_403,
            waf_detectado=waf_detectado,
            rajadas=rajadas,
            portas_filtered=portas_filtered,
            ssh_rejeitado=ssh_rejeitado,
            timeouts=timeouts,
            armadilha_detectada=armadilha_detectada,
            paranoia_campo=paranoia_atual,
            session_id=sid_op,
        )
        if (
            logger_operacional is not None
            and hasattr(logger_operacional, "registrar_evento_opsec_murphy")
            and bool(res.get("teve_sinal"))
        ):
            logger_operacional.registrar_evento_opsec_murphy(
                tipo_evento="feedback_campo",
                alvo=alvo,
                ferramenta=ferramenta,
                detalhes=res,
            )
        return res
