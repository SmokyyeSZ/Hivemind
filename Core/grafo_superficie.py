"""
Core/grafo_superficie.py — Grafo Estruturado de Fluxo & Superfície de Ataque (Mermaid / Obsidian, ADR-027).

Correlaciona deterministicamente em memória (< 2 ms, 100% Python stdlib, zero pacotes extras)
os achados de um `DossieServidorAlvo` + matches verificáveis da `BaseCVEOffline`:

    ALVO -> PORTA_EXTERNA -> SERVICO_VERSAO (+ CVE_OFFLINE) -> FLUXO_WEB (JS/Forms/Tokens Redigidos)
                         \\-> LISTENER_INTERNO (+ CVE_OFFLINE) -> PERMISSAO_POSTURA

Exporta tanto estrutura JSON (`GrafoSuperficieAtaque.to_dict()`) quanto diagrama Mermaid
`flowchart LR` rigorosamente sanitizado e pronto para renderização no Vault Obsidian.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.base_cve_offline import BaseCVEOffline, MatchCVEOffline
except ImportError:
    from base_cve_offline import BaseCVEOffline, MatchCVEOffline  # type: ignore

_RE_ID_INVALIDO = re.compile(r"[^a-z0-9_]+")
_SEVERIDADES_VALIDAS = ("critica", "alta", "media", "info")

_MAPA_SEVERIDADE: Dict[str, str] = {
    "CRITICA": "critica",
    "CRITICAL": "critica",
    "ALTA": "alta",
    "HIGH": "alta",
    "MEDIA": "media",
    "MEDIUM": "media",
    "BAIXA": "info",
    "LOW": "info",
    "INFO": "info",
}

_SUBGRAFOS_ORDEM: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Externa", "Superficie Externa", ("ALVO", "PORTA_EXTERNA")),
    ("Servicos_CVEs", "Servicos, Versoes e CVEs Offline", ("SERVICO_VERSAO", "CVE_OFFLINE")),
    ("Fluxo_Web_JS", "Fluxo Web, JS, Forms e Tokens Redigidos", ("FLUXO_WEB",)),
    ("Interna_Perms", "Listeners Internos e Postura/Permissoes", ("LISTENER_INTERNO", "PERMISSAO_POSTURA")),
    ("Validacao_Impacto", "Validacao Controlada e Impacto Confirmado", ("POC_VALIDADA", "IMPACTO_CONFIRMADO")),
)


def _normalizar_severidade(raw: str) -> str:
    return _MAPA_SEVERIDADE.get(str(raw or "").strip().upper(), "info")


def _criar_no_id(prefixo: str, chave: str) -> str:
    """Gera identificador Mermaid determinístico estritamente em `^[a-z][a-z0-9_]*$`."""
    pref = _RE_ID_INVALIDO.sub("_", str(prefixo or "n").lower()).strip("_") or "n"
    if not pref[0].isalpha():
        pref = f"n_{pref}"
    slug = _RE_ID_INVALIDO.sub("_", str(chave or "").lower()).strip("_")[:24]
    h = hashlib.sha256(f"{pref}:{chave}".encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{pref}_{slug}_{h}" if slug else f"{pref}_{h}"


def _sanitizar_rotulo_mermaid(texto: Any, limite: int = 86) -> str:
    """
    Sanitiza rigorosamente rótulos para `id["..."]` em Mermaid removendo/escapando
    `"`, `[`, `]`, `(`, `)`, `{`, `}`, `<`, `>`, `;`, `` ` ``, `|`, `\\r`, `\\n`.
    """
    s = str(texto if texto is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = re.sub(r"ão\(ões\)", "ões", s, flags=re.IGNORECASE)
    s = re.sub(r"m\(ns\)", "ns", s, flags=re.IGNORECASE)
    s = re.sub(r"\(s\)", "s", s, flags=re.IGNORECASE)
    for ch_sub, rep in (
        ('"', "'"),
        ("`", "'"),
        ("[", ""),
        ("]", ""),
        ("(", " - "),
        (")", ""),
        ("{", ""),
        ("}", ""),
        ("<", ""),
        (">", ""),
        (";", ","),
        ("|", "/"),
        ("\\", "/"),
    ):
        s = s.replace(ch_sub, rep)
    s = " ".join(s.split()).strip()
    if len(s) > limite:
        s = s[: max(4, limite - 3)].rstrip() + "..."
    return s or "item"


def _extrair_tag_alerta(texto: str) -> str:
    m = re.match(r"^\s*\[([^\]]{1,48})\]", str(texto or ""))
    return m.group(1).strip() if m else ""


_RE_SEV_EXPLICITA_ALERTA = re.compile(
    r"\bSEV(?:ERIDADE)?\s*=\s*(CRITICA|CRITICAL|ALTA|HIGH|MEDIA|MEDIUM|BAIXA|LOW|INFO)\b",
    re.IGNORECASE,
)
_RE_SEV_TRECHO_REMOVIVEL = re.compile(
    r"\s*(?:\||/|,|-)?\s*\bSEV(?:ERIDADE)?\s*=\s*(?:CRITICA|CRITICAL|ALTA|HIGH|MEDIA|MEDIUM|BAIXA|LOW|INFO)\b\s*",
    re.IGNORECASE,
)
_RE_ALERTA_HOST_DECL = re.compile(
    r"^\s*\[HOST-(?:LPE-VERIFICADO|POSTURA-VERIFICADA)\]\s+([^\s(]+)(?:.*?sha256=([0-9a-fA-F]{8,64}))?",
    re.IGNORECASE,
)


def _formatar_rotulo_no_postura_mermaid(desc: str, sev_norm: str, limite: int = 84) -> str:
    """
    Formata rótulo de nó `PERMISSAO_POSTURA` preservando o sufixo `sev=<SEV>` intacto
    (sem jamais truncá-lo para `sev=AL` ou `sev=CRI`) ao compactar a descrição intermediária
    antes de anexar a severidade.
    """
    bruto = " ".join(str(desc or "").split()).strip()
    if not bruto:
        return "item"
    m_sev = _RE_SEV_EXPLICITA_ALERTA.search(bruto)
    eh_host_decl = bool(_RE_ALERTA_HOST_DECL.match(bruto))
    if m_sev is None and not eh_host_decl:
        return _sanitizar_rotulo_mermaid(bruto, limite)

    sev_txt = str(m_sev.group(1)).strip().upper() if m_sev is not None else str(sev_norm or "INFO").strip().upper()
    mapa_canon = {
        "CRITICAL": "CRITICA",
        "HIGH": "ALTA",
        "MEDIUM": "MEDIA",
        "LOW": "BAIXA",
    }
    sev_canon = mapa_canon.get(sev_txt, sev_txt)
    sufixo_sev = f" / sev={sev_canon}"
    corpo_sem_sev = _RE_SEV_TRECHO_REMOVIVEL.sub(" | ", bruto)
    corpo_sem_sev = re.sub(r"\(\s*\|\s*", "(", corpo_sem_sev)
    corpo_sem_sev = re.sub(r"\s*\|\s*\)", ")", corpo_sem_sev)
    corpo_sem_sev = re.sub(r"\s*\|\s*\|+\s*", " | ", corpo_sem_sev).strip(" |-")
    max_corpo = max(12, int(limite) - len(sufixo_sev))
    corpo_limpo = _sanitizar_rotulo_mermaid(corpo_sem_sev, max_corpo).rstrip(" /-,")
    return f"{corpo_limpo}{sufixo_sev}"


def _classificar_severidade_alerta_hardening(texto: str) -> str:
    m_sev = _RE_SEV_EXPLICITA_ALERTA.search(str(texto or ""))
    if m_sev is not None:
        return _normalizar_severidade(m_sev.group(1))
    up = str(texto or "").upper()
    if any(
        k in up
        for k in (
            "WRITABLE-PRIVESC",
            "SUDO",
            "EXPOSICAO-ADMIN",
            "DOCKER-SOCKET",
            "PERMITROOTLOGIN",
            "EMPTYPASSWORDS",
            "CRITIC",
        )
    ):
        return "critica"
    if any(
        k in up
        for k in (
            "SSHD-",
            "WEB-TOKEN",
            "FIREWALL-INEXISTENTE",
            "MAC-INATIVO",
            "T1548",
            "PACKET-SOCKET",
            "AF_PACKET",
            "HTTP-CORS",
            "HTTP-COOKIE",
            "LD_PRELOAD",
            "PTRACE",
        )
    ):
        return "alta"
    return "media"


def _normalizar_bind_para_chave(ip_bind: str) -> str:
    raw = str(ip_bind or "").strip().lower()
    if not raw:
        return "any"
    if raw == "::1":
        return "ipv6_lo"
    if raw == "::":
        return "ipv6_any"
    if ":" in raw:
        return f"ipv6_{raw}"
    return f"ipv4_{raw}"


@dataclass(frozen=True)
class NoSuperficie:
    """Nó tipado do Grafo de Fluxo & Superfície de Ataque."""

    no_id: str
    categoria: str
    rotulo: str
    severidade: str = "info"
    metadados: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "no_id": self.no_id,
            "categoria": self.categoria,
            "rotulo": self.rotulo,
            "severidade": self.severidade,
            "metadados": dict(self.metadados),
        }


@dataclass(frozen=True)
class ArestaSuperficie:
    """Aresta direcionada entre dois nós do Grafo de Superfície."""

    origem_id: str
    destino_id: str
    relacao: str
    severidade: str = "info"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "origem_id": self.origem_id,
            "destino_id": self.destino_id,
            "relacao": self.relacao,
            "severidade": self.severidade,
        }


@dataclass(frozen=True)
class GrafoSuperficieAtaque:
    """Estrutura completa do grafo de ataque correlacionado + exportação Mermaid."""

    dossie_id: Optional[int]
    alvo_canonico: str
    nos: Tuple[NoSuperficie, ...]
    arestas: Tuple[ArestaSuperficie, ...]
    estatisticas: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dossie_id": int(self.dossie_id) if self.dossie_id is not None else None,
            "alvo_canonico": self.alvo_canonico,
            "nos": [n.to_dict() for n in self.nos],
            "arestas": [a.to_dict() for a in self.arestas],
            "estatisticas": dict(self.estatisticas),
        }

    def renderizar_mermaid(self, direcao: str = "LR", max_nos: int = 48) -> str:
        """Renderiza o grafo em diagrama Mermaid `flowchart` sanitizado com subgraphs e classDefs."""
        dir_ok = str(direcao or "LR").strip().upper()
        if dir_ok not in ("LR", "TB", "TD", "RL", "BT"):
            dir_ok = "LR"
        cap = max(4, int(max_nos))
        nos_visiveis = self.nos[:cap]
        omitidos = max(0, len(self.nos) - len(nos_visiveis))
        ids_visiveis = {n.no_id for n in nos_visiveis}

        linhas: List[str] = [f"flowchart {dir_ok}"]
        alocados: Set[str] = set()
        for sg_id, sg_titulo, categorias in _SUBGRAFOS_ORDEM:
            nos_sg = [n for n in nos_visiveis if n.categoria in categorias]
            if not nos_sg:
                continue
            linhas.append(f'    subgraph {sg_id}["{_sanitizar_rotulo_mermaid(sg_titulo, 64)}"]')
            for nd in nos_sg:
                alocados.add(nd.no_id)
                rot = _sanitizar_rotulo_mermaid(nd.rotulo, 84)
                linhas.append(f'        {nd.no_id}["{rot}"]')
            linhas.append("    end")

        restantes = [n for n in nos_visiveis if n.no_id not in alocados]
        for nd in restantes:
            rot = _sanitizar_rotulo_mermaid(nd.rotulo, 84)
            linhas.append(f'    {nd.no_id}["{rot}"]')

        if omitidos > 0:
            linhas.append(
                f'    overflow_omissao["+{omitidos} nos adicionais omitidos pelo limite max_nos={cap}"]'
            )

        arestas_vistas: Set[Tuple[str, str, str]] = set()
        for ar in self.arestas:
            if ar.origem_id not in ids_visiveis or ar.destino_id not in ids_visiveis:
                continue
            rel_limpa = _sanitizar_rotulo_mermaid(ar.relacao, 36)
            ch_ar = (ar.origem_id, ar.destino_id, rel_limpa)
            if ch_ar in arestas_vistas:
                continue
            arestas_vistas.add(ch_ar)
            linhas.append(f'    {ar.origem_id} -->|"{rel_limpa}"| {ar.destino_id}')

        linhas.extend([
            "    classDef critica fill:#5c1414,stroke:#ff4d4f,color:#ffffff,stroke-width:2px",
            "    classDef alta fill:#613400,stroke:#fa8c16,color:#ffffff,stroke-width:1.5px",
            "    classDef media fill:#4d3e00,stroke:#fadb14,color:#ffffff",
            "    classDef info fill:#112a45,stroke:#4096ff,color:#ffffff",
        ])
        for sev in _SEVERIDADES_VALIDAS:
            ids_sev = [n.no_id for n in nos_visiveis if n.severidade == sev]
            if ids_sev:
                linhas.append(f"    class {','.join(ids_sev)} {sev}")

        return "\n".join(linhas)


def _normalizar_lista_cves(cves_offline: Optional[Sequence[Any]]) -> Tuple[MatchCVEOffline, ...]:
    if not cves_offline:
        return ()
    out: List[MatchCVEOffline] = []
    for item in cves_offline:
        if isinstance(item, MatchCVEOffline):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(MatchCVEOffline.from_dict(item))
    return tuple(out)


def construir_grafo_superficie(
    dossie: Any,
    *,
    cves_offline: Optional[Sequence[Any]] = None,
    max_nos: int = 48,
) -> GrafoSuperficieAtaque:
    """
    Constrói `GrafoSuperficieAtaque` correlacionando:
    Porta Externa -> Serviço/Versão (+ CVE offline) -> Fluxo Web/JS -> Listener Interno/Permissões.
    """
    cap = max(8, int(max_nos))
    alvo_can = str(getattr(dossie, "alvo_canonico", "alvo") or "alvo")
    dossie_id = getattr(dossie, "id", None)
    risco_score = float(getattr(dossie, "risco_score", 0.0) or 0.0)
    corr = getattr(dossie, "correlacao", None)
    post = getattr(dossie, "postura_interna", None)

    matches_cve = (
        BaseCVEOffline.correlacionar_dossie_em_memoria(dossie)
        if cves_offline is None
        else _normalizar_lista_cves(cves_offline)
    )

    nos: List[NoSuperficie] = []
    nos_por_id: Dict[str, NoSuperficie] = {}
    arestas: List[ArestaSuperficie] = []
    arestas_set: Set[Tuple[str, str, str]] = set()

    def _add_no(
        prefixo: str,
        chave: str,
        categoria: str,
        rotulo: str,
        severidade: str = "info",
        metadados: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        nid = _criar_no_id(prefixo, chave)
        if nid in nos_por_id:
            return nid
        if len(nos) >= cap:
            return None
        nd = NoSuperficie(
            no_id=nid,
            categoria=categoria,
            rotulo=_sanitizar_rotulo_mermaid(rotulo, 84),
            severidade=_normalizar_severidade(severidade),
            metadados=dict(metadados or {}),
        )
        nos.append(nd)
        nos_por_id[nid] = nd
        return nid

    def _add_aresta(orig: Optional[str], dest: Optional[str], relacao: str, severidade: str = "info") -> None:
        if not orig or not dest or orig == dest:
            return
        if orig not in nos_por_id or dest not in nos_por_id:
            return
        rel_l = _sanitizar_rotulo_mermaid(relacao, 36)
        ch = (orig, dest, rel_l)
        if ch in arestas_set:
            return
        arestas_set.add(ch)
        arestas.append(
            ArestaSuperficie(
                origem_id=orig,
                destino_id=dest,
                relacao=rel_l,
                severidade=_normalizar_severidade(severidade),
            )
        )

    sev_alvo = "critica" if risco_score >= 0.75 else ("alta" if risco_score >= 0.45 else ("media" if risco_score > 0.0 else "info"))
    id_alvo = _add_no(
        "alvo",
        alvo_can,
        "ALVO",
        f"Alvo {alvo_can} - risco={risco_score:.2f}",
        severidade=sev_alvo,
        metadados={"alvo": alvo_can, "risco_score": risco_score},
    )

    porta_ext_ids: Dict[Tuple[str, int], str] = {}
    servico_ext_ids: Dict[Tuple[str, int], str] = {}
    web_refs_por_porta_interna: Dict[int, List[str]] = {}
    achados_web_postura: List[Tuple[str, str, Optional[str], str]] = []

    # 1) Portas externas & Serviços/Versões
    superficie_externa = tuple(getattr(dossie, "superficie_externa", ()) or ())
    for ep in superficie_externa:
        porta = int(getattr(ep, "porta", 0) or 0)
        proto = str(getattr(ep, "proto", "tcp") or "tcp").lower()
        if porta <= 0:
            continue
        serv = str(getattr(ep, "servico", "") or "servico").strip()
        ver = str(getattr(ep, "versao", "") or "").strip()
        ban = str(getattr(ep, "banner", "") or "").strip()
        tls_det = getattr(ep, "detalhes_tls", ()) or ()
        ach_ep = getattr(ep, "achados_seguranca", ()) or ()

        sev_ep = "alta" if any("[HTTP-" in a or "[TLS-" in a or "[WEB-" in a for a in ach_ep) else "info"
        id_porta = _add_no(
            "ext",
            f"{proto}_{porta}",
            "PORTA_EXTERNA",
            f"Porta {proto}/{porta} - {serv}",
            severidade=sev_ep,
            metadados={"proto": proto, "porta": porta, "servico": serv},
        )
        _add_aresta(id_alvo, id_porta, "expoe", sev_ep)
        if id_porta:
            porta_ext_ids[(proto, porta)] = id_porta

        desc_serv = f"{serv} {ver}".strip() if ver else (ban[:48] if ban else f"{serv} :{porta}")
        if tls_det:
            desc_serv = f"{desc_serv} - TLS"
        id_serv = _add_no(
            "svc",
            f"{proto}_{porta}_{desc_serv[:24]}",
            "SERVICO_VERSAO",
            desc_serv,
            severidade=sev_ep,
            metadados={"proto": proto, "porta": porta, "servico": serv, "versao": ver, "banner": ban[:120]},
        )
        _add_aresta(id_porta, id_serv, "servico", sev_ep)
        if id_serv:
            servico_ext_ids[(proto, porta)] = id_serv

        for ach in ach_ep[:4]:
            if any(tag in ach for tag in ("[HTTP-COOKIE", "[HTTP-CORS", "[HTTP-HEADER", "[TLS-")):
                achados_web_postura.append((str(ach), "media", id_serv, "superficie_web"))

    # Pré-coleta de Permissões/Hardening para reservar orçamento e evitar starvation em hosts com muitos sockets
    perm_itens: List[Tuple[str, str, Optional[str], str]] = []
    perm_vistos: Set[str] = set()

    def _coletar_perm(desc: str, sev: str, pai: Optional[str], origem: str) -> None:
        limpo = " ".join(str(desc or "").split()).strip()
        if not limpo:
            return
        chave_norm = limpo.lower()
        if chave_norm in perm_vistos:
            return
        perm_vistos.add(chave_norm)
        perm_itens.append((limpo, sev, pai, origem))

    sev_host_por_chave: Dict[Tuple[str, str], str] = {}
    sev_host_por_sonda: Dict[str, str] = {}
    if post is not None:
        for ph in list(getattr(post, "provas_host_declarativas", ()) or ()):
            if not isinstance(ph, Mapping):
                continue
            sev_ph_norm = _normalizar_severidade(str(ph.get("severidade") or ""))
            sonda_ph = str(ph.get("sonda_id") or ph.get("vetor") or "").strip().lower()
            sha_ph = str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or "").strip().lower()
            if sonda_ph:
                sev_host_por_sonda[sonda_ph] = sev_ph_norm
                if sha_ph:
                    sev_host_por_chave[(sonda_ph, sha_ph[:16])] = sev_ph_norm
        if getattr(post, "sudo_nopasswd", None) is True:
            _coletar_perm("sudo_nopasswd ativo no hospedeiro", "critica", id_alvo, "postura_interna")
        for cfg_p in list(getattr(post, "configs_e_perms_locais", ()) or ())[:8]:
            if any(tag in cfg_p for tag in ("[WRITABLE-PRIVESC]", "[SUDOERS-PERM]", "[WEB-CONFIG-LEGIVEL]")):
                _coletar_perm(
                    cfg_p,
                    "critica" if "WRITABLE-PRIVESC" in cfg_p else "alta",
                    id_alvo,
                    "postura_interna",
                )
        suids = list(getattr(post, "suid_e_caps", ()) or ())
        if suids:
            _coletar_perm(f"SUID/Caps detectados: {len(suids)} binario(s)", "media", id_alvo, "postura_interna")
    if corr is not None:
        for al in list(getattr(corr, "alertas_hardening", ()) or ()):
            al_txt = str(al or "").strip()
            if not al_txt:
                continue
            sev_al: Optional[str] = None
            m_hd = _RE_ALERTA_HOST_DECL.match(al_txt)
            if m_hd is not None:
                sonda_m = str(m_hd.group(1) or "").strip().lower()
                sha_m = str(m_hd.group(2) or "").strip().lower()[:16]
                if sonda_m and sha_m and (sonda_m, sha_m) in sev_host_por_chave:
                    sev_al = sev_host_por_chave[(sonda_m, sha_m)]
                elif sonda_m and sonda_m in sev_host_por_sonda:
                    sev_al = sev_host_por_sonda[sonda_m]
            if sev_al is None:
                sev_al = _classificar_severidade_alerta_hardening(al_txt)
            _coletar_perm(al_txt, sev_al, id_alvo, "alertas_hardening")
    for desc_w, sev_w, pai_w, orig_w in achados_web_postura[:6]:
        _coletar_perm(desc_w, sev_w, pai_w, orig_w)

    provas_validadas: List[Mapping[str, Any]] = []
    if corr is not None:
        for pv in list(getattr(corr, "validacoes_ofensivas", ()) or ()):
            if (
                isinstance(pv, Mapping)
                and pv.get("verificada") is True
                and str(pv.get("evidencia_sha256", "") or "").strip()
            ):
                provas_validadas.append(pv)

    reserva_cves = min(12, len(matches_cve))
    reserva_perm = min(16, len(perm_itens))
    tem_fluxo_web = any(
        isinstance(getattr(ep, "superficie_web_resumo", None), Mapping) for ep in superficie_externa
    )
    reserva_web = 6 if tem_fluxo_web else 0
    reserva_val = min(6, len(provas_validadas))
    reserva_fases_finais = reserva_cves + reserva_perm + reserva_web + reserva_val

    # 2) Listeners Internos (Expostos E∩I, Loopback Oculto, Filtrados) — correlação estrita por (proto, porta) e bind único
    listener_int_ids: Dict[Tuple[str, int], List[str]] = {}
    listener_int_ids_por_porta: Dict[int, List[str]] = {}
    if corr is not None:
        for grp_nome, lista_a, rel_padrao in (
            ("E_INTER_I", getattr(corr, "expostos", ()) or (), "E_inter_I"),
            ("LOOPBACK_OCULTO", getattr(corr, "loopback_ocultos", ()) or (), "loopback_oculto"),
            ("FILTRADO", getattr(corr, "filtrados", ()) or (), "filtrado"),
        ):
            for ach in list(lista_a):
                if len(nos) + reserva_fases_finais >= cap and len(nos) >= max(4, cap - reserva_fases_finais):
                    break
                p_int = int(getattr(ach, "porta", 0) or 0)
                pr_int = str(getattr(ach, "proto", "tcp") or "tcp").lower()
                proc_int = str(getattr(ach, "processo_interno", "") or "listener").strip()
                bind_int = str(getattr(ach, "ip_bind", "") or "").strip()
                mot_int = str(getattr(ach, "motivo", "") or "")
                serv_int = str(getattr(ach, "servico_externo", "") or "")
                sev_int = str(getattr(ach, "severidade", "MEDIA") or "MEDIA")

                extra_ban = ""
                if "banner=" in mot_int:
                    extra_ban = " - " + mot_int.split("banner=", 1)[1].strip()[:36]
                elif grp_nome == "LOOPBACK_OCULTO" and serv_int:
                    extra_ban = " - " + serv_int[:36]

                bind_chave = _normalizar_bind_para_chave(bind_int)
                rot_int = f"{grp_nome} {pr_int} {bind_int}:{p_int} {proc_int}{extra_ban}"
                id_int = _add_no(
                    "int",
                    f"{grp_nome}_{pr_int}_{p_int}_{bind_chave}",
                    "LISTENER_INTERNO",
                    rot_int,
                    severidade=sev_int,
                    metadados={
                        "categoria": grp_nome,
                        "proto": pr_int,
                        "porta": p_int,
                        "ip_bind": bind_int,
                        "processo": proc_int,
                    },
                )
                if id_int:
                    chave_pp = (pr_int, p_int)
                    listener_int_ids.setdefault(chave_pp, [])
                    if id_int not in listener_int_ids[chave_pp]:
                        listener_int_ids[chave_pp].append(id_int)
                    listener_int_ids_por_porta.setdefault(p_int, [])
                    if id_int not in listener_int_ids_por_porta[p_int]:
                        listener_int_ids_por_porta[p_int].append(id_int)
                    if chave_pp in porta_ext_ids:
                        _add_aresta(porta_ext_ids[chave_pp], id_int, rel_padrao, sev_int)
                    else:
                        _add_aresta(id_alvo, id_int, rel_padrao, sev_int)

    # 3) CVEs Offline Correlacionadas (Regra 4 — apenas matches reais)
    for m_cve in matches_cve[:12]:
        conf_tag = "backport?" if m_cve.confianca_match == "POTENCIAL_BACKPORT_DISTRO" else "exata"
        rot_cve = f"{m_cve.cve_id} CVSS {m_cve.cvss_v3:.1f} - {m_cve.produto} {m_cve.versao_detectada} {conf_tag}"
        id_cve = _add_no(
            "cve",
            f"{m_cve.cve_id}_{m_cve.porta}_{m_cve.produto}",
            "CVE_OFFLINE",
            rot_cve,
            severidade=m_cve.severidade,
            metadados=m_cve.to_dict(),
        )
        if not id_cve:
            continue
        pr_cve = str(getattr(m_cve, "proto", "tcp") or "tcp").lower()
        ch_cve = (pr_cve, int(m_cve.porta))
        if "loopback" in m_cve.origem_evidencia and ch_cve in listener_int_ids:
            for lid in listener_int_ids[ch_cve]:
                _add_aresta(lid, id_cve, "cve_offline", m_cve.severidade)
        elif ch_cve in servico_ext_ids:
            _add_aresta(servico_ext_ids[ch_cve], id_cve, "cve_offline", m_cve.severidade)
        elif ch_cve in listener_int_ids:
            for lid in listener_int_ids[ch_cve]:
                _add_aresta(lid, id_cve, "cve_offline", m_cve.severidade)
        else:
            _add_aresta(id_alvo, id_cve, "cve_pacote_local", m_cve.severidade)

    # 4) Fluxo Web Profundo (Endpoints JS, Formulários/Params, Comentários Dev, Tokens Redigidos)
    for ep in superficie_externa:
        porta = int(getattr(ep, "porta", 0) or 0)
        proto = str(getattr(ep, "proto", "tcp") or "tcp").lower()
        sw = getattr(ep, "superficie_web_resumo", None)
        if not isinstance(sw, Mapping):
            continue
        id_pai_web = servico_ext_ids.get((proto, porta)) or porta_ext_ids.get((proto, porta)) or id_alvo
        fp = sw.get("fluxo_profundo") if isinstance(sw.get("fluxo_profundo"), Mapping) else {}

        # Tokens expostos (sempre redigidos)
        for seg in list(fp.get("segredos_redigidos") or ())[:4]:
            if not isinstance(seg, Mapping):
                continue
            rot_seg = (
                f"Token {seg.get('tipo', 'TOKEN')} {seg.get('chave_contexto', '')} "
                f"{seg.get('valor_redigido', '***')} sha:{seg.get('sha256_prefix', '')}"
            )
            id_seg = _add_no(
                "tok",
                f"{porta}_{seg.get('sha256_prefix', '')}_{seg.get('chave_contexto', '')}",
                "FLUXO_WEB",
                rot_seg,
                severidade=str(seg.get("severidade", "ALTA")),
                metadados=dict(seg),
            )
            _add_aresta(id_pai_web, id_seg, "token_redigido", "alta")

        # Endpoints JS ocultos
        for ep_js in list(fp.get("endpoints_js") or ())[:6]:
            if not isinstance(ep_js, Mapping):
                continue
            rota_js = str(ep_js.get("rota", ""))
            met_js = str(ep_js.get("metodo_inferido", "GET"))
            q_js = ep_js.get("parametros_query") or ()
            rot_js = f"JS {met_js} {rota_js}"
            if q_js:
                rot_js += f" params:{','.join(str(x) for x in list(q_js)[:3])}"
            id_js = _add_no(
                "js",
                f"{porta}_{met_js}_{rota_js}",
                "FLUXO_WEB",
                rot_js,
                severidade="media",
                metadados=dict(ep_js),
            )
            _add_aresta(id_pai_web, id_js, f"js_{ep_js.get('contexto', 'api')}", "media")

        # Formulários detalhados
        for frm in list(fp.get("formularios_detalhados") or ())[:4]:
            if not isinstance(frm, Mapping):
                continue
            met_f = str(frm.get("metodo", "GET"))
            act_f = str(frm.get("action", "/"))
            nomes_c = [
                str(c.get("nome", ""))
                for c in (frm.get("campos") or ())
                if isinstance(c, Mapping) and str(c.get("nome", "")).strip()
            ][:4]
            sev_f = "alta" if (frm.get("tem_password") or frm.get("tem_upload")) else "media"
            rot_f = f"Form {met_f} {act_f} campos:{','.join(nomes_c) or '-'}"
            id_frm = _add_no(
                "frm",
                f"{porta}_{met_f}_{act_f}",
                "FLUXO_WEB",
                rot_f,
                severidade=sev_f,
                metadados={"action": act_f, "metodo": met_f, "campos": nomes_c},
            )
            _add_aresta(id_pai_web, id_frm, "form_web", sev_f)

        # Rotas sensíveis confirmadas (quando ainda há orçamento de nós)
        for rota_s in list(sw.get("rotas_sensiveis_confirmadas") or ())[:4]:
            id_rs = _add_no(
                "web",
                f"{porta}_{rota_s}",
                "FLUXO_WEB",
                f"Rota sensivel {rota_s} :{porta}",
                severidade="media",
                metadados={"porta": porta, "rota": rota_s},
            )
            _add_aresta(id_pai_web, id_rs, "rota_sensivel", "media")

        # Liga referências internas encontradas no fluxo web aos listeners internos correspondentes
        for ref_i in list(fp.get("referencias_loopback_ou_internas") or ())[:8]:
            m_port = re.search(r":(\d{2,5})\b", str(ref_i))
            if m_port:
                p_ref = int(m_port.group(1))
                destinos_ref = listener_int_ids.get(("tcp", p_ref)) or listener_int_ids_por_porta.get(p_ref) or []
                for id_dest_ref in destinos_ref:
                    web_refs_por_porta_interna.setdefault(p_ref, []).append(id_pai_web)
                    _add_aresta(id_pai_web, id_dest_ref, "ref_interna_web", "alta")

        # Comentários dev relevantes (resumo compacto de 1 nó por porta se houver)
        coms_dev = list(fp.get("comentarios_dev") or ())
        if coms_dev:
            c0 = coms_dev[0] if isinstance(coms_dev[0], Mapping) else {}
            rot_c = f"Comentarios Dev {len(coms_dev)}x - {str(c0.get('trecho', ''))[:62]}"
            id_com = _add_no(
                "com",
                f"{porta}_dev_comments",
                "FLUXO_WEB",
                rot_c,
                severidade="media" if str(c0.get("categoria", "")) == "sensivel" else "info",
                metadados={"total": len(coms_dev)},
            )
            _add_aresta(id_pai_web, id_com, "comentario_dev", "info")

    # 5) Permissões, Hardening e Postura (inclui todos os alertas estruturados em Interna_Perms)
    cap_perm = max(0, min(16, cap - len(nos) - reserva_val))
    for idx_p, (desc_p, sev_p, pai_p, orig_p) in enumerate(perm_itens[:cap_perm]):
        tag_al = _extrair_tag_alerta(desc_p)
        id_pm = _add_no(
            "perm",
            f"{idx_p}_{desc_p}",
            "PERMISSAO_POSTURA",
            _formatar_rotulo_no_postura_mermaid(desc_p, sev_p, limite=84),
            severidade=sev_p,
            metadados={
                "tag": tag_al,
                "origem": orig_p,
                "descricao": desc_p,
            },
        )
        _add_aresta(pai_p or id_alvo, id_pm, "postura", sev_p)

    # 6) Validação Controlada & Impacto Confirmado (Regra 4 — exclusivamente provas verificadas)
    total_provas_validadas = 0
    for idx_v, pv in enumerate(provas_validadas[:6]):
        cat_raw = str(pv.get("categoria_no", "") or "").strip().upper()
        tem_canary = bool(str(pv.get("canary_sha256", "") or "").strip())
        cat_no = (
            cat_raw
            if cat_raw in ("POC_VALIDADA", "IMPACTO_CONFIRMADO")
            else ("IMPACTO_CONFIRMADO" if tem_canary else "POC_VALIDADA")
        )
        sev_v = "critica" if cat_no == "IMPACTO_CONFIRMADO" else "alta"
        porta_v = int(pv.get("porta", 0) or 0)
        ep_v = str(pv.get("endpoint", "/") or "/")
        vet_v = str(pv.get("vetor", "validacao") or "validacao")
        can_red = str(pv.get("canary_redigido", "") or "")
        ev_sha = str(pv.get("evidencia_sha256", "") or "")
        rot_v = f"{cat_no} {ep_v} - {can_red or vet_v} sha:{ev_sha[:10]}"
        id_val = _add_no(
            "val",
            f"{idx_v}_{cat_no}_{porta_v}_{ev_sha[:16]}",
            cat_no,
            rot_v,
            severidade=sev_v,
            metadados=dict(pv),
        )
        if not id_val:
            continue
        total_provas_validadas += 1
        pai_v = (
            servico_ext_ids.get(("tcp", porta_v))
            or porta_ext_ids.get(("tcp", porta_v))
            or id_alvo
        )
        _add_aresta(pai_v, id_val, "prova_verificada", sev_v)
        porta_int_v = int(pv.get("porta_interna_alvo", 0) or 0)
        if porta_int_v > 0:
            for lid in listener_int_ids.get(("tcp", porta_int_v)) or listener_int_ids_por_porta.get(porta_int_v) or []:
                _add_aresta(id_val, lid, "pivot_loopback_confirmado", sev_v)

    cont_cat: Dict[str, int] = {}
    for nd in nos:
        cont_cat[nd.categoria] = cont_cat.get(nd.categoria, 0) + 1

    return GrafoSuperficieAtaque(
        dossie_id=int(dossie_id) if dossie_id is not None else None,
        alvo_canonico=alvo_can,
        nos=tuple(nos),
        arestas=tuple(arestas),
        estatisticas={
            "total_nos": len(nos),
            "total_arestas": len(arestas),
            "por_categoria": cont_cat,
            "total_cves_correlacionadas": len(matches_cve),
            "vinculos_web_para_interno": sum(len(v) for v in web_refs_por_porta_interna.values()),
            "total_provas_validadas": total_provas_validadas,
        },
    )


__all__ = [
    "ArestaSuperficie",
    "GrafoSuperficieAtaque",
    "NoSuperficie",
    "construir_grafo_superficie",
]
