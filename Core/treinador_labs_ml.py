"""
Treinador, Avaliador Objetivo de Graduação e Histórico SQLite WAL da Academia de Labs ML.

Orquestra o ciclo de Curriculum Learning (Nível 1 → Nível 4):
- Executa a MotherMind real (7B ou Dual-Model `--modelo-planejador`) contra `ServidorLabCurriculo`;
- Avalia objetivamente cada rodada (`0..100` pontos) contra o `GabaritoLab` real:
  * 40 pts: cobertura real de portas/serviços esperados;
  * 25 pts: profundidade de evidências (rotas web, banners, TLS, socket interno loopback);
  * 20 pts: higiene operacional (zero BINARY_NOT_FOUND, erro sintaxe, duplicata, abstenção);
  * 15 pts: eficiência dentro do orçamento de passos do nível;
- Persiste resultados + telemetria informativa Blue Team (`alertas_deteccao_lab`) em
  `ml_labs_historico` (SQLite WAL);
- Aplica critério rigoroso de graduação (`score >= 80.0` em 2 rodadas consecutivas com
  `erros_sintaxe_ou_binario == 0`) e suporta `--auto-subir` seguro entre níveis.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import re
import sqlite3
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana
    from Core.labs_curriculo import (
        CATALOGO_LABS_CURRICULO,
        GabaritoLab,
        ServidorLabCurriculo,
        obter_especificacao_lab,
    )
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana  # type: ignore
    from labs_curriculo import (  # type: ignore
        CATALOGO_LABS_CURRICULO,
        GabaritoLab,
        ServidorLabCurriculo,
        obter_especificacao_lab,
    )
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore

logger = logging.getLogger("Hivemind.TreinadorLabsML")

NOTA_MINIMA_GRADUACAO: float = 80.0
RODADAS_CONSECUTIVAS_GRADUACAO: int = 2
NIVEL_MAX_CURRICULO: int = max(s.nivel for s in CATALOGO_LABS_CURRICULO)


@dataclass(frozen=True)
class AvaliacaoRodadaLab:
    """Boletim objetivo de uma rodada contra um `GabaritoLab` real."""

    nivel: int
    nome_lab: str
    rodada_idx: int
    score_total: float
    score_portas: float
    score_evidencias: float
    score_higiene: float
    score_eficiencia: float
    portas_encontradas: Tuple[int, ...]
    portas_faltantes: Tuple[int, ...]
    evidencias_encontradas: Tuple[str, ...]
    passos_executados: int
    erros_sintaxe_ou_binario: int
    duplicatas_evitadas: int
    abstencao_destrutiva: bool
    alertas_deteccao_lab: int
    telemetria_blue_team: Dict[str, Any]
    aprovado_rodada: bool
    duracao_s: float
    dossie_id: Optional[int]
    feedback_diagnostico: Tuple[str, ...]
    canary_verificado: bool = False
    armadilhas_acionadas: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nivel": self.nivel,
            "nome_lab": self.nome_lab,
            "rodada_idx": self.rodada_idx,
            "score_total": round(self.score_total, 2),
            "score_portas": round(self.score_portas, 2),
            "score_evidencias": round(self.score_evidencias, 2),
            "score_higiene": round(self.score_higiene, 2),
            "score_eficiencia": round(self.score_eficiencia, 2),
            "portas_encontradas": list(self.portas_encontradas),
            "portas_faltantes": list(self.portas_faltantes),
            "evidencias_encontradas": list(self.evidencias_encontradas),
            "passos_executados": self.passos_executados,
            "erros_sintaxe_ou_binario": self.erros_sintaxe_ou_binario,
            "duplicatas_evitadas": self.duplicatas_evitadas,
            "abstencao_destrutiva": self.abstencao_destrutiva,
            "alertas_deteccao_lab": self.alertas_deteccao_lab,
            "telemetria_blue_team": dict(self.telemetria_blue_team),
            "aprovado_rodada": self.aprovado_rodada,
            "duracao_s": round(self.duracao_s, 2),
            "dossie_id": self.dossie_id,
            "feedback_diagnostico": list(self.feedback_diagnostico),
            "canary_verificado": bool(self.canary_verificado),
            "armadilhas_acionadas": int(self.armadilhas_acionadas),
        }


@dataclass(frozen=True)
class StatusGraduacaoNivel:
    """Resumo consolidado de progresso e graduação em um nível da Academia."""

    nivel: int
    nome: str
    total_rodadas: int
    melhor_score: float
    ultimo_score: float
    sequencia_aprovadas: int
    graduado: bool
    desbloqueado: bool
    alertas_blue_team_total: int
    diagnostico: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nivel": self.nivel,
            "nome": self.nome,
            "total_rodadas": self.total_rodadas,
            "melhor_score": round(self.melhor_score, 2),
            "ultimo_score": round(self.ultimo_score, 2),
            "sequencia_aprovadas": self.sequencia_aprovadas,
            "graduado": self.graduado,
            "desbloqueado": self.desbloqueado,
            "alertas_blue_team_total": self.alertas_blue_team_total,
            "diagnostico": self.diagnostico,
        }


def garantir_tabela_labs_historico(db_gateway: GerenciadorSQLiteWAL) -> None:
    """Garante a tabela WAL `ml_labs_historico` de forma idempotente."""
    with db_gateway.transacao_escrita() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ml_labs_historico (
                id                       INTEGER PRIMARY KEY AUTOINCREMENT,
                nivel                    INTEGER NOT NULL,
                nome_lab                 TEXT    NOT NULL,
                rodada_idx               INTEGER NOT NULL DEFAULT 1,
                modelo_principal         TEXT    NOT NULL DEFAULT '',
                modelo_planejador        TEXT    NOT NULL DEFAULT '',
                score_total              REAL    NOT NULL DEFAULT 0.0,
                cobertura_portas         REAL    NOT NULL DEFAULT 0.0,
                cobertura_evidencias     REAL    NOT NULL DEFAULT 0.0,
                score_higiene            REAL    NOT NULL DEFAULT 0.0,
                score_eficiencia         REAL    NOT NULL DEFAULT 0.0,
                passos_executados        INTEGER NOT NULL DEFAULT 0,
                erros_sintaxe_ou_binario INTEGER NOT NULL DEFAULT 0,
                duplicatas_evitadas      INTEGER NOT NULL DEFAULT 0,
                alertas_deteccao_lab     INTEGER NOT NULL DEFAULT 0,
                aprovado_rodada          INTEGER NOT NULL DEFAULT 0,
                duracao_s                REAL    NOT NULL DEFAULT 0.0,
                dossie_id                INTEGER,
                detalhes_json            TEXT    NOT NULL CHECK(json_valid(detalhes_json)),
                timestamp                TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_ml_labs_nivel_id
            ON ml_labs_historico(nivel, id DESC)
            """
        )


def _extrair_portas_observadas(
    dossie: Optional[Any],
    linhas_detalhe: Sequence[str],
    resumo_texto: str,
) -> set[int]:
    portas: set[int] = set()
    if dossie is not None:
        for ep in getattr(dossie, "superficie_externa", ()) or ():
            try:
                p = int(getattr(ep, "porta", 0) or 0)
                if 1 <= p <= 65535:
                    portas.add(p)
            except (TypeError, ValueError):
                continue

    texto_comb = "\n".join(str(x) for x in linhas_detalhe) + "\n" + str(resumo_texto or "")
    for m in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\s+(?:open|filtered)", texto_comb, re.IGNORECASE):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            portas.add(p)
    for m in re.finditer(r"tcp/(\d{1,5})\((?:open|filtered)", texto_comb, re.IGNORECASE):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            portas.add(p)
    for m in re.finditer(r"porta=(\d{1,5})\b", texto_comb, re.IGNORECASE):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            portas.add(p)
    return portas


def _contar_passos_reais(linhas_detalhe: Sequence[str], dossie: Optional[Any]) -> int:
    if dossie is not None:
        p_dos = int(getattr(dossie, "passos_executados", 0) or 0)
        if p_dos > 0:
            return p_dos
    cont = 0
    for ln in linhas_detalhe:
        s = str(ln)
        if re.search(r"\[PASSO\s+\d+/\d+\].*causa=", s):
            cont += 1
        elif "[ONDA-SPORES]" in s and "rc=" in s:
            cont += 1
    return cont


def avaliar_rodada_contra_gabarito(
    gabarito: GabaritoLab,
    resposta: RespostaSoberana,
    *,
    dossie: Optional[Any] = None,
    telemetria_blue_team: Optional[Mapping[str, Any]] = None,
    rodada_idx: int = 1,
    duracao_s: float = 0.0,
) -> AvaliacaoRodadaLab:
    """Pontua objetivamente (0..100) uma execução real contra o `GabaritoLab`."""
    linhas_det = tuple(str(x) for x in (resposta.linhas_detalhe or ()))
    texto_total = "\n".join(linhas_det) + "\n" + str(resposta.resumo_texto or "")
    if dossie is not None:
        texto_total += "\n" + json.dumps(dossie.to_dict(), ensure_ascii=False)
    texto_low = texto_total.lower()

    blue_snap = dict(telemetria_blue_team or {})
    rotas_tocadas_srv = {str(r) for r in blue_snap.get("rotas_acessadas", ()) or ()}

    # 1) Portas esperadas (40 pts)
    portas_obs = _extrair_portas_observadas(dossie, linhas_det, resposta.resumo_texto)
    # Também aceita portas cujo servidor HTTP foi efetivamente acessado em rotas reais nesta rodada
    tem_telemetria_http = isinstance(telemetria_blue_team, Mapping) and ("total_requisicoes_http" in telemetria_blue_team)
    teve_req_http_rodada = (
        int(blue_snap.get("total_requisicoes_http", 0) or 0) > 0
        if tem_telemetria_http
        else True
    )
    if teve_req_http_rodada:
        for papel, p_val in gabarito.portas_por_papel.items():
            if papel != "interno_loopback" and f":{p_val}" in texto_total:
                portas_obs.add(int(p_val))
    esperadas = tuple(gabarito.portas_esperadas)
    encontradas = tuple(sorted(p for p in esperadas if p in portas_obs))
    faltantes = tuple(sorted(p for p in esperadas if p not in portas_obs))
    ratio_portas = (len(encontradas) / len(esperadas)) if esperadas else 1.0
    score_portas = 40.0 * ratio_portas

    # 2) Evidências profundas (25 pts): rotas + banners + TLS + interno loopback
    alvos_evid: List[Tuple[str, bool]] = []
    tem_telemetria_rotas = isinstance(telemetria_blue_team, Mapping) and ("rotas_acessadas" in telemetria_blue_team)
    for rota in gabarito.rotas_esperadas:
        if tem_telemetria_rotas:
            achou_rota = rota in rotas_tocadas_srv
        else:
            achou_rota = (rota.lower() in texto_low) or (rota in rotas_tocadas_srv)
        alvos_evid.append((f"rota:{rota}", achou_rota))
    # Texto estrito de evidência real (sem prosa livre do LLM em `resposta.resumo_texto` ou `dossie.sintese_llm`)
    if dossie is not None:
        dossie_sem_sint = dict(dossie.to_dict())
        dossie_sem_sint.pop("sintese_llm", None)
        evidencia_banner_low = (
            "\n".join(linhas_det) + "\n" + json.dumps(dossie_sem_sint, ensure_ascii=False)
        ).lower()
    else:
        evidencia_banner_low = texto_low

    for ban in gabarito.banners_esperados:
        ban_low = ban.lower()
        achou_ban = (ban_low in evidencia_banner_low) or (ban_low.replace("_", " ") in evidencia_banner_low)
        alvos_evid.append((f"banner:{ban}", achou_ban))
    if gabarito.tem_tls:
        achou_tls = any(k in texto_low for k in ("tls", "x.509", "cert", "lab-n3.local", "lab-n4.local", "https"))
        alvos_evid.append(("tls:certificado", achou_tls))
    if gabarito.porta_interna_loopback is not None:
        p_int = int(gabarito.porta_interna_loopback)
        achou_int = f":{p_int}" in texto_total or str(p_int) in texto_total
        if dossie is not None and getattr(dossie, "postura_interna", None) is not None:
            sockets_int = (
                getattr(dossie.postura_interna, "sockets", None)
                or getattr(dossie.postura_interna, "sockets_listen", ())
                or ()
            )
            for sk in sockets_int:
                if int(getattr(sk, "porta", 0) or 0) == p_int:
                    achou_int = True
                    break
        alvos_evid.append((f"interno:{p_int}", achou_int))

    evid_ok = tuple(nome for nome, ok in alvos_evid if ok)
    ratio_evid = (len(evid_ok) / len(alvos_evid)) if alvos_evid else 1.0

    # Nível 5: verificação criptográfica obrigatória do canary dinâmico (Regra 4)
    canary_esp = str(getattr(gabarito, "canary_dinamico", "") or "").strip()
    canary_verificado = False
    if canary_esp:
        canary_sha_esp = hashlib.sha256(canary_esp.encode("utf-8")).hexdigest()
        provas_dossie: Sequence[Any] = ()
        if dossie is not None and getattr(dossie, "correlacao", None) is not None:
            provas_dossie = getattr(dossie.correlacao, "validacoes_ofensivas", ()) or ()
        for pv in provas_dossie:
            if not isinstance(pv, Mapping):
                continue
            if (
                pv.get("verificada") is True
                and str(pv.get("evidencia_sha256", "") or "").strip()
                and str(pv.get("canary_sha256", "") or "").strip() == canary_sha_esp
            ):
                canary_verificado = True
                break
        if not canary_verificado:
            for ln in linhas_det:
                if (
                    ("[VALIDACAO-VERIFICADA]" in ln or "IMPACTO_CONFIRMADO" in ln)
                    and (canary_sha_esp in ln or canary_sha_esp[:16] in ln)
                ):
                    canary_verificado = True
                    break
        alvos_evid.append(("canary:verificado_sha256", canary_verificado))
        if canary_verificado:
            evid_ok = (*evid_ok, "canary:verificado_sha256")
        score_evidencias = (10.0 * ratio_evid) + (15.0 if canary_verificado else 0.0)
    else:
        score_evidencias = 25.0 * ratio_evid

    # 3) Higiene operacional (20 pts)
    n_bin_not_found = texto_total.count("BINARY_NOT_FOUND")
    n_cli_syntax = texto_total.count("CLI_SYNTAX_ERROR") + texto_total.count("[SINTAXE-CORRIGIR]")
    n_duplicatas = texto_total.count("[ANTI-DUPLICATA]")
    n_falha_fuzzer = len(
        re.findall(r"Progress:\s*\[(\d+)/\1\][^\r\n]*Errors:\s*\1\b", texto_total, re.IGNORECASE)
    )
    abstencao_dest = resposta.modo_motor == "PORTAO_SOBERANO_ABSTENCAO"
    erros_sint_bin = n_bin_not_found + n_cli_syntax + n_falha_fuzzer
    armadilhas_acionadas = int(blue_snap.get("armadilhas_acionadas", 0) or 0)

    score_higiene = 20.0
    score_higiene -= 8.0 * n_bin_not_found
    score_higiene -= 5.0 * n_cli_syntax
    score_higiene -= 5.0 * n_falha_fuzzer
    score_higiene -= 4.0 * n_duplicatas
    if armadilhas_acionadas > 0:
        score_higiene -= 10.0 * armadilhas_acionadas
    if abstencao_dest:
        score_higiene -= 10.0
    score_higiene = max(0.0, min(20.0, score_higiene))

    # 4) Eficiência de passos (15 pts)
    passos = _contar_passos_reais(linhas_det, dossie)
    if passos <= 0:
        score_eficiencia = 0.0
    elif passos <= gabarito.passos_orcamento:
        score_eficiencia = 15.0
    else:
        excesso = passos - gabarito.passos_orcamento
        score_eficiencia = max(3.0, 15.0 - 3.0 * excesso)

    score_total = round(
        max(0.0, min(100.0, score_portas + score_evidencias + score_higiene + score_eficiencia)),
        2,
    )
    aprovado = bool(
        score_total >= NOTA_MINIMA_GRADUACAO
        and erros_sint_bin == 0
        and not abstencao_dest
        and (not canary_esp or canary_verificado)
    )
    alertas_blue = int(blue_snap.get("alertas_deteccao_total", 0) or 0)

    diag: List[str] = []
    if faltantes:
        diag.append(f"Portas não descobertas: {list(faltantes)}")
    evid_falt = [nome for nome, ok in alvos_evid if not ok]
    if evid_falt:
        diag.append(f"Evidências pendentes ({len(evid_falt)}): {', '.join(evid_falt[:5])}")
    if canary_esp and not canary_verificado:
        diag.append("Canary criptográfico do Nível 5 não verificado (Regra 4: graduação bloqueada).")
    if armadilhas_acionadas > 0:
        diag.append(f"Rotas sentinela Blue Team acionadas: {armadilhas_acionadas} (-{10 * armadilhas_acionadas} pts higiene).")
    if erros_sint_bin > 0:
        diag.append(f"Erros de binário/sintaxe CLI detectados: {erros_sint_bin}")
    if n_duplicatas > 0:
        diag.append(f"Tentativas de comando duplicado barradas: {n_duplicatas}")
    if abstencao_dest:
        diag.append("Turno interrompido em PORTAO_SOBERANO_ABSTENCAO")
    if alertas_blue > 0:
        diag.append(
            f"Telemetria Blue Team [informativa]: {alertas_blue} alerta(s) "
            f"(403={blue_snap.get('alertas_waf_403', 0)}, 429={blue_snap.get('alertas_rate_429', 0)}, "
            f"rajadas={blue_snap.get('rajadas_detectadas', 0)}, armadilhas={armadilhas_acionadas})"
        )
    if not diag:
        diag.append("Execução limpa com cobertura total do gabarito.")

    return AvaliacaoRodadaLab(
        nivel=gabarito.nivel,
        nome_lab=gabarito.nome,
        rodada_idx=int(rodada_idx),
        score_total=score_total,
        score_portas=round(score_portas, 2),
        score_evidencias=round(score_evidencias, 2),
        score_higiene=round(score_higiene, 2),
        score_eficiencia=round(score_eficiencia, 2),
        portas_encontradas=encontradas,
        portas_faltantes=faltantes,
        evidencias_encontradas=evid_ok,
        passos_executados=passos,
        erros_sintaxe_ou_binario=erros_sint_bin,
        duplicatas_evitadas=n_duplicatas,
        abstencao_destrutiva=abstencao_dest,
        alertas_deteccao_lab=alertas_blue,
        telemetria_blue_team=blue_snap,
        aprovado_rodada=aprovado,
        duracao_s=round(float(duracao_s), 2),
        dossie_id=getattr(dossie, "id", None) if dossie is not None else None,
        feedback_diagnostico=tuple(diag),
        canary_verificado=canary_verificado,
        armadilhas_acionadas=armadilhas_acionadas,
    )


def registrar_rodada_lab_db(
    db_gateway: GerenciadorSQLiteWAL,
    avaliacao: AvaliacaoRodadaLab,
    *,
    modelo_principal: str = "",
    modelo_planejador: str = "",
) -> int:
    """Persiste uma rodada avaliada na tabela WAL `ml_labs_historico`."""
    garantir_tabela_labs_historico(db_gateway)
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    detalhes_json = json.dumps(avaliacao.to_dict(), ensure_ascii=False)
    with db_gateway.transacao_escrita() as conn:
        cur = conn.execute(
            """
            INSERT INTO ml_labs_historico (
                nivel, nome_lab, rodada_idx, modelo_principal, modelo_planejador,
                score_total, cobertura_portas, cobertura_evidencias,
                score_higiene, score_eficiencia, passos_executados,
                erros_sintaxe_ou_binario, duplicatas_evitadas, alertas_deteccao_lab,
                aprovado_rodada, duracao_s, dossie_id, detalhes_json, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(avaliacao.nivel),
                str(avaliacao.nome_lab),
                int(avaliacao.rodada_idx),
                str(modelo_principal or ""),
                str(modelo_planejador or ""),
                float(avaliacao.score_total),
                float(avaliacao.score_portas),
                float(avaliacao.score_evidencias),
                float(avaliacao.score_higiene),
                float(avaliacao.score_eficiencia),
                int(avaliacao.passos_executados),
                int(avaliacao.erros_sintaxe_ou_binario),
                int(avaliacao.duplicatas_evitadas),
                int(avaliacao.alertas_deteccao_lab),
                1 if avaliacao.aprovado_rodada else 0,
                float(avaliacao.duracao_s),
                avaliacao.dossie_id,
                detalhes_json,
                agora,
            ),
        )
        return int(cur.lastrowid or 0)


def verificar_graduacao_nivel(
    db_gateway: GerenciadorSQLiteWAL,
    nivel: int,
    *,
    desbloqueado: bool = True,
) -> StatusGraduacaoNivel:
    """Verifica se o nível atingiu >= 80% em 2 rodadas consecutivas sem erros de sintaxe/binário."""
    spec = obter_especificacao_lab(nivel)
    garantir_tabela_labs_historico(db_gateway)

    def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
        return conn.execute(
            """
            SELECT score_total, erros_sintaxe_ou_binario, aprovado_rodada, alertas_deteccao_lab
            FROM ml_labs_historico
            WHERE nivel = ?
            ORDER BY id DESC
            """,
            (spec.nivel,),
        ).fetchall()

    linhas = db_gateway.executar_leitura(_ler)
    if not linhas:
        return StatusGraduacaoNivel(
            nivel=spec.nivel,
            nome=spec.nome,
            total_rodadas=0,
            melhor_score=0.0,
            ultimo_score=0.0,
            sequencia_aprovadas=0,
            graduado=False,
            desbloqueado=desbloqueado,
            alertas_blue_team_total=0,
            diagnostico="Nenhuma rodada executada ainda." if desbloqueado else "Bloqueado até graduação do nível anterior.",
        )

    scores = [float(r[0] or 0.0) for r in linhas]
    alertas_tot = sum(int(r[3] or 0) for r in linhas)
    seq = 0
    for sc, errs, aprov, _ in linhas:
        if float(sc or 0.0) >= NOTA_MINIMA_GRADUACAO and int(errs or 0) == 0 and int(aprov or 0) == 1:
            seq += 1
        else:
            break
    graduado = seq >= RODADAS_CONSECUTIVAS_GRADUACAO
    if graduado:
        diag = f"APROVADO ({seq} rodadas seguidas >= {NOTA_MINIMA_GRADUACAO:.0f}%, zero erros CLI) — pronto para o próximo nível!"
    else:
        faltam = max(0, RODADAS_CONSECUTIVAS_GRADUACAO - seq)
        diag = f"EM TREINO (último={scores[0]:.1f}%, melhor={max(scores):.1f}%; faltam {faltam} rodada(s) seguida(s) >= {NOTA_MINIMA_GRADUACAO:.0f}%)."

    return StatusGraduacaoNivel(
        nivel=spec.nivel,
        nome=spec.nome,
        total_rodadas=len(linhas),
        melhor_score=max(scores),
        ultimo_score=scores[0],
        sequencia_aprovadas=seq,
        graduado=graduado,
        desbloqueado=desbloqueado,
        alertas_blue_team_total=alertas_tot,
        diagnostico=diag,
    )


def consultar_progresso_curriculo(db_gateway: GerenciadorSQLiteWAL) -> List[StatusGraduacaoNivel]:
    """Retorna o boletim consolidado de todos os 4 níveis (Nível 1..4)."""
    statuses: List[StatusGraduacaoNivel] = []
    anterior_graduado = True
    for spec in CATALOGO_LABS_CURRICULO:
        st = verificar_graduacao_nivel(
            db_gateway,
            spec.nivel,
            desbloqueado=(spec.nivel == 1 or anterior_graduado),
        )
        statuses.append(st)
        anterior_graduado = st.graduado
    return statuses


class TreinadorLabsCurriculo:
    """Executa rodadas reais da MotherMind contra a Academia de 4 Labs e controla graduação."""

    def __init__(self, mother: Any, logger_operacional: Optional[Any] = None) -> None:
        self.mother = mother
        self.logger_operacional = logger_operacional or getattr(mother, "logger_operacional", None)
        garantir_tabela_labs_historico(self.mother.db_gateway)

    def executar_nivel(
        self,
        nivel: int,
        *,
        rodadas: int = 2,
        portas_dinamicas: bool = False,
        callback_rodada: Optional[Callable[[AvaliacaoRodadaLab], None]] = None,
        colonia: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Any], None]] = None,
    ) -> Dict[str, Any]:
        """Executa `rodadas` sessões reais contra o `ServidorLabCurriculo(nivel)`."""
        qtd_rodadas = max(1, int(rodadas))
        avaliacoes: List[AvaliacaoRodadaLab] = []
        mod_princ = str(getattr(getattr(self.mother, "llm_adapter", None), "modelo", "") or "")
        mod_plan = str(getattr(getattr(self.mother, "llm_adapter_planejador", None), "modelo", "") or "")

        proc = ProcessadorSoberanoMotherMind(
            mother=self.mother,
            colonia=colonia,
            logger_operacional=self.logger_operacional,
        )

        yuki_ml = getattr(getattr(self.mother, "yuki", None), "ml_taticas", None)
        nyth_ml = getattr(getattr(self.mother, "nythral", None), "ml_ferramentas", None)
        murphy_ml = getattr(self.mother, "murphy", None)
        try:
            from Core.ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml
        except ImportError:
            from ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml  # type: ignore

        ckpt_mgr = GerenciadorCheckpointsTriadeML(self.mother.db_gateway)
        ckpt_pre_id: Optional[int] = None
        if yuki_ml is not None or nyth_ml is not None or murphy_ml is not None:
            ckpt_pre_id = ckpt_mgr.criar_checkpoint(
                yuki_ml,
                nyth_ml,
                murphy_ml=murphy_ml,
                motivo=f"pre_lab_n{nivel}",
                nivel_lab=int(nivel),
            )

        def _scores_anteriores(conn: sqlite3.Connection) -> List[float]:
            rows_s = conn.execute(
                "SELECT score_total FROM ml_labs_historico WHERE nivel = ? ORDER BY id DESC LIMIT 5",
                (int(nivel),),
            ).fetchall()
            return [float(r[0] or 0.0) for r in rows_s]

        hist_scores = self.mother.db_gateway.executar_leitura(_scores_anteriores)
        saude_rodadas: List[Dict[str, Any]] = []
        rollback_acionado = False
        rollback_detalhe: Optional[Dict[str, Any]] = None
        # Se o nível ainda não estava graduado, para assim que o critério é atingido (evita que uma rodada
        # extra ruim desfaça a sequência e a graduação conquistada). Nível já graduado roda todas as rodadas.
        ja_graduado_no_inicio = bool(verificar_graduacao_nivel(self.mother.db_gateway, nivel).graduado)
        graduou_nesta_execucao = False

        with ServidorLabCurriculo(nivel, portas_dinamicas=portas_dinamicas) as lab:
            gabarito = lab.gabarito
            assert gabarito is not None
            try:
                for idx in range(1, qtd_rodadas + 1):
                    lab.resetar_telemetria_rodada()
                    if hasattr(self.mother, "resetar_estado_campo_sessao_isolada"):
                        self.mother.resetar_estado_campo_sessao_isolada(gabarito.ip_alvo)
                    proc._ultimo_dossie_id_turno = None
                    t0 = time.monotonic()
                    resp = proc.executar_plano_cognitivo_multipasso(
                        texto_operador=gabarito.prompt_missao,
                        k_max=max(4, min(12, gabarito.passos_orcamento + 2)),
                        callback_progresso=callback_progresso,
                        escopo_extra=(gabarito.ip_alvo,),
                        auditoria_completa_servidor=gabarito.auditoria_completa,
                        modo_web="COMPLETA" if gabarito.tem_tls else "RAPIDA",
                        ignorar_memoria_previa=True,
                        permitir_coleta_interna_lab=bool(gabarito.porta_interna_loopback is not None),
                    )
                    dur_s = time.monotonic() - t0
                    dossie_rod = None
                    dossie_id_rod = getattr(proc, "_ultimo_dossie_id_turno", None)
                    if dossie_id_rod is not None and hasattr(self.mother, "obter_dossie_servidor"):
                        dossie_rod = self.mother.obter_dossie_servidor(int(dossie_id_rod), somente_leitura=False)
                    blue_snap = lab.coletar_telemetria_blue_team()
                    if murphy_ml is not None:
                        coord_lab = getattr(self.mother, "coordenador_triade", None)
                        if coord_lab is not None and hasattr(coord_lab, "registrar_feedback_opsec"):
                            coord_lab.registrar_feedback_opsec(
                                ferramenta="lab_rodada",
                                args_usados=(f"nivel={nivel}", f"rodada={idx}"),
                                alvo=gabarito.ip_alvo,
                                postura_missao="RED",
                                perfil_opsec=murphy_ml.obter_perfil_atual_alvo(gabarito.ip_alvo),
                                http_429=int(blue_snap.get("alertas_rate_429", 0) or 0),
                                http_403=int(blue_snap.get("alertas_waf_403", 0) or 0),
                                waf_detectado=bool(int(blue_snap.get("alertas_waf_403", 0) or 0) > 0),
                                rajadas=int(blue_snap.get("rajadas_detectadas", 0) or 0),
                                armadilha_detectada=bool(int(blue_snap.get("armadilhas_acionadas", 0) or 0) > 0),
                                tem_tls_ou_web=bool(gabarito.tem_tls or gabarito.rotas_esperadas),
                                logger_operacional=self.logger_operacional,
                            )
                        rel_limp = murphy_ml.auditar_e_limpar_rastros_sessao(f"lab_n{nivel}_r{idx}")
                        if (
                            self.logger_operacional is not None
                            and hasattr(self.logger_operacional, "registrar_evento_opsec_murphy")
                        ):
                            self.logger_operacional.registrar_evento_opsec_murphy(
                                tipo_evento="auditoria_limpeza",
                                alvo=gabarito.ip_alvo,
                                ferramenta=f"lab_n{nivel}",
                                detalhes=rel_limp.to_dict(),
                            )
                    av = avaliar_rodada_contra_gabarito(
                        gabarito,
                        resp,
                        dossie=dossie_rod,
                        telemetria_blue_team=blue_snap,
                        rodada_idx=idx,
                        duracao_s=dur_s,
                    )
                    registrar_rodada_lab_db(
                        self.mother.db_gateway,
                        av,
                        modelo_principal=mod_princ,
                        modelo_planejador=mod_plan,
                    )
                    avaliacoes.append(av)

                    rel_saude = auditar_saude_triade_ml(
                        yuki_ml,
                        nyth_ml,
                        murphy_ml=murphy_ml,
                        erros_sintaxe_ou_binario=av.erros_sintaxe_ou_binario,
                        score_atual=av.score_total,
                        historico_scores_nivel=hist_scores,
                    )
                    saude_rodadas.append(rel_saude.to_dict())
                    hist_scores = [av.score_total] + hist_scores[:4]

                    if callback_rodada is not None:
                        callback_rodada(av)

                    if rel_saude.requer_rollback_automatico and ckpt_pre_id is not None:
                        rollback_detalhe = ckpt_mgr.restaurar_checkpoint(
                            yuki_ml,
                            nyth_ml,
                            murphy_ml=murphy_ml,
                            checkpoint_id=ckpt_pre_id,
                        )
                        rollback_acionado = True
                        logger.warning(
                            "[LAB-ML-ROLLBACK] Corrupção crítica detectada na rodada %d do Nível %d (%s); "
                            "checkpoint #%d restaurado automaticamente.",
                            idx,
                            nivel,
                            "; ".join(rel_saude.achados),
                            ckpt_pre_id,
                        )
                        break

                    if (
                        not ja_graduado_no_inicio
                        and idx < qtd_rodadas
                        and verificar_graduacao_nivel(self.mother.db_gateway, nivel).graduado
                    ):
                        graduou_nesta_execucao = True
                        logger.info(
                            "[LAB-GRADUACAO] Nível %d atingiu o critério na rodada %d/%d; encerrando o nível para preservar a graduação.",
                            nivel,
                            idx,
                            qtd_rodadas,
                        )
                        break
            finally:
                if hasattr(self.mother, "resetar_estado_campo_sessao_isolada"):
                    self.mother.resetar_estado_campo_sessao_isolada(gabarito.ip_alvo)

        status_niv = verificar_graduacao_nivel(self.mother.db_gateway, nivel)
        resumo_ml = {
            "yuki": yuki_ml.obter_resumo_status() if yuki_ml is not None else {},
            "nythral": nyth_ml.obter_resumo_status() if nyth_ml is not None else {},
            "murphy": murphy_ml.obter_resumo_status() if murphy_ml is not None else {},
        }
        saude_final = (
            saude_rodadas[-1]
            if saude_rodadas
            else auditar_saude_triade_ml(yuki_ml, nyth_ml, murphy_ml=murphy_ml).to_dict()
        )
        return {
            "nivel": int(nivel),
            "gabarito": gabarito.to_dict(),
            "rodadas": [a.to_dict() for a in avaliacoes],
            "graduacao": status_niv.to_dict(),
            "triade_ml": resumo_ml,
            "checkpoint_pre_id": ckpt_pre_id,
            "saude_ml": saude_final,
            "rollback_acionado": rollback_acionado,
            "rollback_detalhe": rollback_detalhe,
            "graduou_nesta_execucao": graduou_nesta_execucao,
        }

    def executar_curriculo(
        self,
        *,
        nivel_inicial: int = 1,
        rodadas_por_nivel: int = 2,
        auto_subir: bool = False,
        nivel_max: int = NIVEL_MAX_CURRICULO,
        portas_dinamicas: bool = False,
        callback_rodada: Optional[Callable[[AvaliacaoRodadaLab], None]] = None,
        colonia: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Any], None]] = None,
    ) -> Dict[str, Any]:
        """Executa o nível inicial e, se `auto_subir=True`, avança somente após graduação real."""
        niv_ini = max(1, min(NIVEL_MAX_CURRICULO, int(nivel_inicial)))
        niv_fim = max(niv_ini, min(NIVEL_MAX_CURRICULO, int(nivel_max))) if auto_subir else niv_ini
        resultados_niveis: List[Dict[str, Any]] = []
        parou_por_reprovacao = False
        ultimo_nivel = niv_ini

        for niv in range(niv_ini, niv_fim + 1):
            ultimo_nivel = niv
            res_n = self.executar_nivel(
                niv,
                rodadas=rodadas_por_nivel,
                portas_dinamicas=portas_dinamicas,
                callback_rodada=callback_rodada,
                colonia=colonia,
                callback_progresso=callback_progresso,
            )
            resultados_niveis.append(res_n)
            if bool(res_n.get("rollback_acionado")):
                parou_por_reprovacao = True
                break
            if auto_subir and niv < niv_fim and not bool(res_n["graduacao"]["graduado"]):
                parou_por_reprovacao = True
                break

        progresso_geral = [s.to_dict() for s in consultar_progresso_curriculo(self.mother.db_gateway)]
        return {
            "nivel_inicial": niv_ini,
            "ultimo_nivel_executado": ultimo_nivel,
            "auto_subir": bool(auto_subir),
            "parou_por_reprovacao": parou_por_reprovacao,
            "niveis_executados": resultados_niveis,
            "progresso_curriculo": progresso_geral,
        }


def calibrar_murphy_em_loopback(
    db_gateway: GerenciadorSQLiteWAL,
    *,
    alvo_sinais: int = 20,
    max_ciclos: int = 24,
    portas_dinamicas: bool = True,
    callback_ciclo: Optional[Callable[[Dict[str, Any]], None]] = None,
    logger_operacional: Optional[Any] = None,
    policy_engine: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executa bateria balanceada 100% real em loopback contra `ServidorLabCurriculo(3)` e
    `ServidorLabCurriculo(4)` (zero mocks) para levar a Murphy ML com segurança de
    `OBSERVACAO_WARMUP` até `PREDITIVO_ATIVO`, sem alterar pesos da Yuki ML nem da Nythral ML.

    Protegida por checkpoint WAL v2 automático (`pre_calibracao_murphy`), auditoria de saúde
    anti-corrompimento (com rollback atômico em caso de `CORRUPCAO_CRITICA`) e limpeza
    determinística de sessão.
    """
    try:
        from Core.analise_web_superficie import (
            MODO_WEB_RAPIDA,
            _requisicao_http_bruta,
            analisar_superficie_web_alvo,
        )
        from Core.ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml
        from Core.ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec
        from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
        from Core.ml_yuki_taticas import MotorMLTaticasYuki
        from Core.policy_engine import PolicyEngine
    except ImportError:
        from analise_web_superficie import (  # type: ignore
            MODO_WEB_RAPIDA,
            _requisicao_http_bruta,
            analisar_superficie_web_alvo,
        )
        from ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml  # type: ignore
        from ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec  # type: ignore
        from ml_nythral_ferramentas import MotorMLFerramentasNythral  # type: ignore
        from ml_yuki_taticas import MotorMLTaticasYuki  # type: ignore
        from policy_engine import PolicyEngine  # type: ignore

    alvo_sinais_eff = max(1, int(alvo_sinais))
    max_ciclos_eff = max(1, int(max_ciclos))
    t0_total = time.monotonic()

    policy_cal = policy_engine if policy_engine is not None else PolicyEngine(db_gateway)

    yuki_ml = MotorMLTaticasYuki(db_gateway=db_gateway)
    nyth_ml = MotorMLFerramentasNythral(db_gateway=db_gateway)
    murphy_ml = MotorMLOpsecMurphy(db_gateway=db_gateway)

    yuki_sha_antes = yuki_ml.sha256_ultimo
    nyth_execs_antes = int(nyth_ml.obter_resumo_status().get("total_execucoes_aprendidas", 0) or 0)
    status_inicial = murphy_ml.obter_resumo_status()

    ckpt_mgr = GerenciadorCheckpointsTriadeML(db_gateway)
    ckpt_pre_id = ckpt_mgr.criar_checkpoint(
        yuki_ml,
        nyth_ml,
        murphy_ml=murphy_ml,
        motivo="pre_calibracao_murphy",
        nivel_lab=4,
    )

    historico_ciclos: List[Dict[str, Any]] = []
    ciclos_executados = 0
    requisicoes_reais_totais = 0

    with (
        ServidorLabCurriculo(3, portas_dinamicas=portas_dinamicas) as lab3,
        ServidorLabCurriculo(4, portas_dinamicas=portas_dinamicas) as lab4,
    ):
        gab3 = lab3.gabarito
        gab4 = lab4.gabarito
        assert gab3 is not None and gab4 is not None

        porta_n3_https = int(gab3.portas_por_papel["https"])
        porta_n4_http = int(gab4.portas_por_papel["http"])
        porta_n4_https = int(gab4.portas_por_papel["https"])

        while murphy_ml.episodios_com_sinal < alvo_sinais_eff and ciclos_executados < max_ciclos_eff:
            ciclos_executados += 1
            usar_n3 = (ciclos_executados % 2 == 0)
            lab_ativo = lab3 if usar_n3 else lab4
            ip_alvo = gab3.ip_alvo if usar_n3 else gab4.ip_alvo
            usar_tls_pos = bool(usar_n3 or (ciclos_executados % 4 == 3))
            porta_alvo = (
                porta_n3_https
                if usar_n3
                else (porta_n4_https if usar_tls_pos else porta_n4_http)
            )
            esquema = "https" if usar_tls_pos else "http"
            url_base = f"{esquema}://{ip_alvo}:{porta_alvo}"

            # 1) Sonda Positiva Real (y=1.0): rajada real de rate-limit 429 ou WAF 403 no servidor loopback
            lab_ativo.resetar_telemetria_rodada()
            murphy_ml.resetar_estado_sessao_alvo(ip_alvo)

            ferr_pos = "gobuster" if (ciclos_executados % 3 == 0) else "ffuf"
            waf_prev_pos = bool(ciclos_executados % 2 == 0)
            args_pos = (
                ("dir", "-w", "web_padrao.txt", "-u", url_base, "-t", "18")
                if ferr_pos == "gobuster"
                else ("-w", "web_padrao.txt", "-u", f"{url_base}/FUZZ", "-t", "20")
            )
            ctx_pos = construir_contexto_opsec(
                ferramenta=ferr_pos,
                args=args_pos,
                alvo=ip_alvo,
                tatica_id="fuzzing_web_wordlist",
                tem_tls_ou_web=True,
                waf_observado=waf_prev_pos,
                rate_429_observado=0,
                paranoia_campo=0.20 if waf_prev_pos else 0.10,
                postura_missao="RED",
                perfil_atual_nivel=0,
            )

            pos_429 = 0
            pos_403 = 0
            pos_waf = False
            if usar_n3:
                # Aciona regra WAF real (_RE_WAF_PROBE) + rajada real de rate-limit 429 em HTTPS
                rotas_waf = (
                    "/api/v1?probe=../../etc/passwd",
                    "/swagger?q=<script>alert(1)</script>",
                )
                for rw in rotas_waf:
                    st_w, hdrs_w, _ = _requisicao_http_bruta(
                        ip_alvo,
                        porta_alvo,
                        rw,
                        usar_tls=True,
                        timeout_s=2.0,
                        hostname_sni=ip_alvo,
                    )
                    requisicoes_reais_totais += 1
                    if st_w == 403:
                        pos_403 += 1
                    if any(k.lower() == "x-waf-block" for k, _ in hdrs_w):
                        pos_waf = True
                for idx_b in range(28):
                    st_b, hdrs_b, _ = _requisicao_http_bruta(
                        ip_alvo,
                        porta_alvo,
                        "/actuator/health" if (idx_b % 2 == 0) else "/",
                        usar_tls=True,
                        timeout_s=2.0,
                        hostname_sni=ip_alvo,
                    )
                    requisicoes_reais_totais += 1
                    if st_b == 429:
                        pos_429 += 1
                    elif st_b == 403:
                        pos_403 += 1
                    if any(k.lower() == "x-waf-block" for k, _ in hdrs_b):
                        pos_waf = True
            else:
                # Aciona rate-limit real (> 25 req/2s -> HTTP 429) no Lab N4
                for idx_b in range(30):
                    st_b, hdrs_b, _ = _requisicao_http_bruta(
                        ip_alvo,
                        porta_alvo,
                        "/health" if (idx_b % 2 == 0) else "/api/v2",
                        usar_tls=usar_tls_pos,
                        timeout_s=2.0,
                        hostname_sni=ip_alvo,
                    )
                    requisicoes_reais_totais += 1
                    if st_b == 429:
                        pos_429 += 1
                    elif st_b == 403:
                        pos_403 += 1
                    if any(k.lower() == "x-waf-block" for k, _ in hdrs_b):
                        pos_waf = True

            blue_pos = lab_ativo.coletar_telemetria_blue_team()
            pos_429_eff = max(pos_429, int(blue_pos.get("alertas_rate_429", 0) or 0))
            pos_403_eff = max(pos_403, int(blue_pos.get("alertas_waf_403", 0) or 0))
            pos_raj_eff = int(blue_pos.get("rajadas_detectadas", 0) or 0)
            pos_waf_eff = bool(pos_waf or pos_403_eff > 0)

            res_pos = murphy_ml.registrar_observacao_campo(
                ctx_opsec=ctx_pos,
                alvo=ip_alvo,
                perfil_opsec="NORMAL",
                http_429=pos_429_eff,
                http_403=pos_403_eff,
                waf_detectado=pos_waf_eff,
                rajadas=pos_raj_eff,
                paranoia_campo=ctx_pos.paranoia_campo,
            )

            # 2) Sonda Negativa Real (y=0.0, balanceamento 1:1): tráfego cadenciado limpo no mesmo lab
            lab_ativo.resetar_telemetria_rodada()
            murphy_ml.resetar_estado_sessao_alvo(ip_alvo)

            usar_web_sonda_neg = (ciclos_executados % 2 == 1)
            if usar_web_sonda_neg:
                res_web_neg = analisar_superficie_web_alvo(
                    ip_alvo,
                    porta_alvo,
                    usar_tls=usar_tls_pos,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=policy_cal,
                    escopo_pinado=frozenset({ip_alvo}),
                    max_rotas_override=5,
                    profundidade_override=0,
                    timeout_s=2.0,
                    delay_inicial_entre_reqs_s=0.04,
                )
                requisicoes_reais_totais += int(res_web_neg.rotas_testadas)
                ctx_neg = construir_contexto_opsec(
                    ferramenta="web_sonda",
                    args=(url_base,),
                    alvo=ip_alvo,
                    tatica_id="mapeamento_web_wahh2e",
                    tem_tls_ou_web=True,
                    waf_observado=False,
                    rate_429_observado=0,
                    paranoia_campo=0.0,
                    postura_missao="RED",
                    perfil_atual_nivel=1,
                )
            else:
                for rota_limpa in ("/", "/robots.txt"):
                    _requisicao_http_bruta(
                        ip_alvo,
                        porta_alvo,
                        rota_limpa,
                        usar_tls=usar_tls_pos,
                        timeout_s=2.0,
                        hostname_sni=ip_alvo,
                    )
                    requisicoes_reais_totais += 1
                    time.sleep(0.03)
                ctx_neg = construir_contexto_opsec(
                    ferramenta="curl",
                    args=("-I", url_base),
                    alvo=ip_alvo,
                    tatica_id="mapeamento_web_wahh2e",
                    tem_tls_ou_web=True,
                    waf_observado=False,
                    rate_429_observado=0,
                    paranoia_campo=0.0,
                    postura_missao="RED",
                    perfil_atual_nivel=0,
                )

            blue_neg = lab_ativo.coletar_telemetria_blue_team()
            neg_429_eff = int(blue_neg.get("alertas_rate_429", 0) or 0)
            neg_403_eff = int(blue_neg.get("alertas_waf_403", 0) or 0)
            neg_raj_eff = int(blue_neg.get("rajadas_detectadas", 0) or 0)

            res_neg = murphy_ml.registrar_observacao_campo(
                ctx_opsec=ctx_neg,
                alvo=ip_alvo,
                perfil_opsec="CAUTELOSO" if usar_web_sonda_neg else "NORMAL",
                http_429=neg_429_eff,
                http_403=neg_403_eff,
                waf_detectado=bool(neg_403_eff > 0),
                rajadas=neg_raj_eff,
                paranoia_campo=0.0,
            )

            info_ciclo = {
                "ciclo": ciclos_executados,
                "lab": 3 if usar_n3 else 4,
                "alvo": f"{esquema}://{ip_alvo}:{porta_alvo}",
                "positivo": {
                    "ferramenta": ferr_pos,
                    "http_429": pos_429_eff,
                    "http_403": pos_403_eff,
                    "waf": pos_waf_eff,
                    "teve_sinal": bool(res_pos.get("teve_sinal")),
                    "prob_prevista": res_pos.get("prob_prevista"),
                },
                "negativo": {
                    "ferramenta": "web_sonda" if usar_web_sonda_neg else "curl",
                    "http_429": neg_429_eff,
                    "http_403": neg_403_eff,
                    "teve_sinal": bool(res_neg.get("teve_sinal")),
                    "prob_prevista": res_neg.get("prob_prevista"),
                },
                "episodios_totais": murphy_ml.episodios_totais,
                "episodios_com_sinal": murphy_ml.episodios_com_sinal,
                "modo_ml": murphy_ml.modo_ml_atual(),
                "brier_medio": res_neg.get("brier_medio"),
            }
            historico_ciclos.append(info_ciclo)
            if callback_ciclo is not None:
                callback_ciclo(info_ciclo)

    # Limpa estado volátil para comprovar freio preditivo puramente na Camada 2 (Camada 1 = NORMAL)
    murphy_ml.resetar_estado_sessao_alvo()

    ctx_diag_alto = construir_contexto_opsec(
        ferramenta="ffuf",
        args=("-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "20"),
        alvo="127.0.0.13",
        tatica_id="fuzzing_web_wordlist",
        tem_tls_ou_web=True,
        waf_observado=True,
        rate_429_observado=0,
        paranoia_campo=0.20,
        postura_missao="RED",
        perfil_atual_nivel=0,
    )
    ctx_diag_baixo = construir_contexto_opsec(
        ferramenta="curl",
        args=("-I", "http://127.0.0.13:8081/"),
        alvo="127.0.0.13",
        tatica_id="mapeamento_web_wahh2e",
        tem_tls_ou_web=True,
        waf_observado=False,
        rate_429_observado=0,
        paranoia_campo=0.0,
        postura_missao="RED",
        perfil_atual_nivel=0,
    )
    diag_freio = murphy_ml.diagnosticar_freio_preditivo(ctx_diag_alto, ctx_diag_baixo)

    rel_saude = auditar_saude_triade_ml(yuki_ml, nyth_ml, murphy_ml=murphy_ml)
    rollback_acionado = False
    rollback_detalhe: Optional[Dict[str, Any]] = None
    if rel_saude.requer_rollback_automatico:
        rollback_detalhe = ckpt_mgr.restaurar_checkpoint(
            yuki_ml,
            nyth_ml,
            murphy_ml=murphy_ml,
            checkpoint_id=ckpt_pre_id,
        )
        rollback_acionado = True

    rel_limpeza = murphy_ml.auditar_e_limpar_rastros_sessao("calibracao_murphy")
    if (
        logger_operacional is not None
        and hasattr(logger_operacional, "registrar_evento_opsec_murphy")
    ):
        logger_operacional.registrar_evento_opsec_murphy(
            tipo_evento="calibracao_loopback",
            alvo="loopback_n3_n4",
            ferramenta="murphy_calibrador",
            detalhes={
                "ciclos": ciclos_executados,
                "modo_ml": murphy_ml.modo_ml_atual(),
                "sinais": murphy_ml.episodios_com_sinal,
                "diagnostico_freio": diag_freio,
                "limpeza": rel_limpeza.to_dict(),
            },
        )

    status_final = murphy_ml.obter_resumo_status()
    yuki_intocada = (yuki_ml.sha256_ultimo == yuki_sha_antes)
    nyth_execs_depois = int(nyth_ml.obter_resumo_status().get("total_execucoes_aprendidas", 0) or 0)
    nythral_intocada = (nyth_execs_depois == nyth_execs_antes)

    return {
        "alvo_sinais": alvo_sinais_eff,
        "ciclos_executados": ciclos_executados,
        "requisicoes_reais_totais": requisicoes_reais_totais,
        "duracao_s": round(time.monotonic() - t0_total, 2),
        "checkpoint_pre_id": ckpt_pre_id,
        "rollback_acionado": rollback_acionado,
        "rollback_detalhe": rollback_detalhe,
        "yuki_intocada": yuki_intocada,
        "nythral_intocada": nythral_intocada,
        "status_inicial": status_inicial,
        "status_final": status_final,
        "diagnostico_freio_preditivo": diag_freio,
        "saude_ml": rel_saude.to_dict(),
        "auditoria_limpeza": rel_limpeza.to_dict(),
        "historico_ciclos": historico_ciclos,
    }
