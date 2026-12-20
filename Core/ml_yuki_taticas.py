"""
Yuki ML — Motor Online Especialista em Táticas Red Team & Seleção Situacional.

Implementa política neural contextual online (MLP 14 -> 16 tanh -> K softmax)
combinada com Matriz de Transição Tática Bayesiana + Priors Situacionais de Red Team
e Experience Replay (janela dos últimos 500 episódios reais).

Garantias matemáticas de estabilidade em cold-start (Ajuste Arquitetural Obrigatório):
- Taxa de aprendizado conservadora (`lr <= 0.01`, padrão `0.008`);
- Gradient clipping global por norma L2 (`max_norm = 1.0`);
- Regularização de entropia explícita (`beta_entropia * grad H(pi)`) prevenindo colapso
  em uma única tática;
- Warm-up progressivo (`~25` episódios reais): nos primeiros ~25 episódios a Matriz de
  Transição Bayesiana + priors situacionais dominam a decisão enquanto o peso do MLP
  sobe gradualmente (`w_mlp = min(0.70, 0.70 * episodios_reais / 25)`);
- Assinatura criptográfica SHA-256 de integridade dos pesos em `ml_yuki_politica`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import math
import random
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.YukiML")

DIM_ESTADO_YUKI: int = 14
DIM_OCULTA_YUKI: int = 16
TAXA_APRENDIZADO_PADRAO: float = 0.008
TAXA_APRENDIZADO_TETO: float = 0.01
CLIP_GRADIENTE_NORMA: float = 1.0
COEF_ENTROPIA_PADRAO: float = 0.06
COEF_ENTROPIA_MIN: float = 0.015
COEF_ENTROPIA_MAX: float = 0.18
ENTROPIA_ALVO_MIN_FRAC: float = 0.45
ENTROPIA_ALVO_MAX_FRAC: float = 0.85
WEIGHT_DECAY_L2: float = 1e-4
ADAM_BETA1: float = 0.9
ADAM_BETA2: float = 0.999
ADAM_EPS: float = 1e-8
EPISODIOS_WARMUP_PADRAO: int = 25
PESO_MAX_MLP: float = 0.70
JANELA_REPLAY_MAX: int = 500


@dataclass(frozen=True)
class TaticaRedTeam:
    """Definição canônica de uma ação tática mapeada a MITRE ATT&CK e ao currículo técnico."""

    tatica_id: str
    mitre_id: str
    ferramentas_preferidas: Tuple[str, ...]
    referencia_livro: str
    descricao: str
    requer_wordlist: bool = False
    requer_acesso_interno: bool = False
    postura_alvo: str = "RED"
    fase: str = "RECON"


CATALOGO_TATICAS_REDTEAM: Tuple[TaticaRedTeam, ...] = (
    TaticaRedTeam(
        tatica_id="recon_portas_inicial",
        mitre_id="T1046",
        ferramentas_preferidas=("nmap", "tcp_sonda"),
        referencia_livro="LIVRO-07/LIVRO-08",
        descricao="Varredura inicial de portas comuns TCP e fingerprint rápido",
    ),
    TaticaRedTeam(
        tatica_id="recon_portas_ocultas_full",
        mitre_id="T1046",
        ferramentas_preferidas=("nmap",),
        referencia_livro="LIVRO-07/LIVRO-08",
        descricao="Varredura completa 1-65535 sob firewall drop para revelar portas fora do top-1000",
    ),
    TaticaRedTeam(
        tatica_id="enumeracao_servicos_versao",
        mitre_id="T1046",
        ferramentas_preferidas=("nmap",),
        referencia_livro="LIVRO-08",
        descricao="Detecção de banners e versões exatas (-sV) nos serviços expostos",
    ),
    TaticaRedTeam(
        tatica_id="mapeamento_web_wahh2e",
        mitre_id="T1190",
        ferramentas_preferidas=("curl", "web_sonda"),
        referencia_livro="LIVRO-01",
        descricao="Mapeamento HTTP/cabeçalhos/robots/stack web segundo WAHH 2e",
    ),
    TaticaRedTeam(
        tatica_id="fuzzing_web_wordlist",
        mitre_id="T1083",
        ferramentas_preferidas=("ffuf", "gobuster"),
        referencia_livro="LIVRO-01",
        descricao="Descoberta de rotas/arquivos web com wordlist validada",
        requer_wordlist=True,
    ),
    TaticaRedTeam(
        tatica_id="auditoria_tls_certificado",
        mitre_id="T1590",
        ferramentas_preferidas=("openssl", "curl"),
        referencia_livro="LIVRO-01/LIVRO-05",
        descricao="Inspeção de cadeia TLS, SANs, versões e cifras",
    ),
    TaticaRedTeam(
        tatica_id="coleta_interna_ssh_postura",
        mitre_id="T1082",
        ferramentas_preferidas=("conector_interno",),
        referencia_livro="LIVRO-03/LIVRO-07",
        descricao="Coleta interna controlada (sockets ss, sudo, sysctl, serviços, SUID)",
        requer_acesso_interno=True,
    ),
    TaticaRedTeam(
        tatica_id="correlacao_externo_interno",
        mitre_id="T1049",
        ferramentas_preferidas=("conector_interno", "nmap"),
        referencia_livro="LIVRO-05/LIVRO-07",
        descricao="Cruzamento entre portas externas open/filtered e listeners internos",
    ),
    TaticaRedTeam(
        tatica_id="descoberta_rede_cidr",
        mitre_id="T1018",
        ferramentas_preferidas=("ip", "nmap"),
        referencia_livro="LIVRO-07",
        descricao="Identificação de interfaces locais e descoberta de hosts na sub-rede CIDR",
    ),
    TaticaRedTeam(
        tatica_id="inspecao_protocolos_brutos",
        mitre_id="T1046",
        ferramentas_preferidas=("ncat", "tcp_sonda"),
        referencia_livro="LIVRO-05",
        descricao="Sondagem bruta de protocolos TCP/banners fora de HTTP (Attacking Network Protocols)",
    ),
    TaticaRedTeam(
        tatica_id="auditoria_defensiva_blue",
        mitre_id="D3FEND",
        ferramentas_preferidas=("conector_interno", "nmap"),
        referencia_livro="LIVRO-06",
        descricao="Auditoria defensiva BLUE de exposição, firewall, MAC e hardening",
        postura_alvo="BLUE",
    ),
    TaticaRedTeam(
        tatica_id="validacao_ofensiva_controlada",
        mitre_id="T1190",
        ferramentas_preferidas=("validador_ofensivo", "curl"),
        referencia_livro="LIVRO-01/LIVRO-05",
        descricao="Verificação controlada de achados com canary criptográfico sob PolicyEngine",
        fase="VALIDACAO",
    ),
)

MAPA_TATICAS_YUKI: Dict[str, TaticaRedTeam] = {t.tatica_id: t for t in CATALOGO_TATICAS_REDTEAM}
INDICE_TATICAS_YUKI: Dict[str, int] = {t.tatica_id: idx for idx, t in enumerate(CATALOGO_TATICAS_REDTEAM)}


@dataclass(frozen=True)
class EstadoSituacionalAlvo:
    """Vetor de estado situacional de 14 features normalizadas em [-1, 1] para a Yuki ML."""

    tem_ip_alvo: float = 0.0
    alvo_local: float = 0.0
    portas_abertas_norm: float = 0.0
    portas_filtered_norm: float = 0.0
    tem_http: float = 0.0
    tem_https: float = 0.0
    tem_ssh: float = 0.0
    tem_cred_ssh: float = 0.0
    tem_servicos_altos: float = 0.0
    waf_ou_403: float = 0.0
    paranoia_campo: float = 0.0
    postura_red: float = 1.0
    fase_ext_feita: float = 0.0
    fase_int_feita: float = 0.0
    tem_wordlist: bool = True
    tatica_anterior: str = ""
    taticas_ja_executadas: Tuple[str, ...] = ()
    tem_web_nao_auditada: bool = False
    tem_porta_sem_banner: bool = True
    tem_superficie_web_mapeada: Optional[bool] = None
    escopo_porta_isolada: bool = False

    def como_vetor(self) -> List[float]:
        def _c(v: float) -> float:
            return max(-1.0, min(1.0, float(v)))

        return [
            _c(self.tem_ip_alvo),
            _c(self.alvo_local),
            _c(self.portas_abertas_norm),
            _c(self.portas_filtered_norm),
            _c(self.tem_http),
            _c(self.tem_https),
            _c(self.tem_ssh),
            _c(self.tem_cred_ssh),
            _c(self.tem_servicos_altos),
            _c(self.waf_ou_403),
            _c(self.paranoia_campo),
            _c(self.postura_red),
            _c(self.fase_ext_feita),
            _c(self.fase_int_feita),
        ]


@dataclass(frozen=True)
class RecomendacaoTaticaYuki:
    """Tática Red Team ranqueada pela Yuki ML com decomposição auditável de scores."""

    tatica_id: str
    mitre_id: str
    ferramentas_preferidas: Tuple[str, ...]
    probabilidade: float
    prob_mlp: float
    prob_prior_bayes: float
    peso_mlp_aplicado: float
    referencia_livro: str
    motivo: str


def _softmax(logits: Sequence[float]) -> List[float]:
    if not logits:
        return []
    m = max(logits)
    exps = [math.exp(max(-40.0, min(40.0, v - m))) for v in logits]
    s = sum(exps) or 1.0
    return [e / s for e in exps]


def expandir_camada_saida_compat(
    w2: Sequence[Sequence[float]],
    b2: Sequence[float],
    num_acoes_alvo: int,
    semente: int = 42,
) -> Tuple[List[List[float]], List[float], bool]:
    """
    Expande aditivamente a camada de saída `(W2, b2)` quando o catálogo ganha novas
    táticas (ex.: 11 -> 12 na ADR-030), preservando integralmente as linhas existentes
    (`0..k_ant-1`) e inicializando as linhas novas com escala Xavier suave e bias `0.0`.
    """
    k_atual = len(w2)
    if k_atual != len(b2):
        raise ValueError(f"Dimensões divergentes entre W2 ({k_atual}) e b2 ({len(b2)}).")
    if k_atual == num_acoes_alvo:
        return [[float(v) for v in ln] for ln in w2], [float(v) for v in b2], False
    if k_atual < 1 or k_atual > num_acoes_alvo:
        raise ValueError(
            f"Número de ações incompatível para expansão aditiva: {k_atual} -> {num_acoes_alvo}."
        )
    w2_nova = [[float(v) for v in ln] for ln in w2]
    b2_nova = [float(v) for v in b2]
    rng = random.Random(int(semente) + 1009 * num_acoes_alvo)
    esc2 = math.sqrt(2.0 / (DIM_OCULTA_YUKI + num_acoes_alvo)) * 0.25
    for _ in range(num_acoes_alvo - k_atual):
        w2_nova.append([rng.uniform(-esc2, esc2) for _ in range(DIM_OCULTA_YUKI)])
        b2_nova.append(0.0)
    return w2_nova, b2_nova, True


def _transicoes_prior_curriculo() -> Tuple[Tuple[str, str, float, float], ...]:
    """Priors Bayesianos Beta(alpha, beta) derivados do currículo de Red Team (17 livros)."""
    return (
        ("INICIO", "recon_portas_inicial", 3.5, 1.0),
        ("INICIO", "descoberta_rede_cidr", 2.0, 1.5),
        ("INICIO", "coleta_interna_ssh_postura", 2.2, 1.5),
        ("recon_portas_inicial", "recon_portas_ocultas_full", 3.4, 1.2),
        ("recon_portas_inicial", "enumeracao_servicos_versao", 3.2, 1.2),
        ("recon_portas_inicial", "mapeamento_web_wahh2e", 3.6, 1.1),
        ("recon_portas_inicial", "coleta_interna_ssh_postura", 3.0, 1.3),
        ("recon_portas_ocultas_full", "enumeracao_servicos_versao", 3.2, 1.2),
        ("recon_portas_ocultas_full", "inspecao_protocolos_brutos", 3.0, 1.3),
        ("recon_portas_ocultas_full", "correlacao_externo_interno", 3.5, 1.1),
        ("mapeamento_web_wahh2e", "validacao_ofensiva_controlada", 3.4, 1.2),
        ("mapeamento_web_wahh2e", "fuzzing_web_wordlist", 3.2, 1.4),
        ("mapeamento_web_wahh2e", "auditoria_tls_certificado", 2.6, 1.4),
        ("coleta_interna_ssh_postura", "correlacao_externo_interno", 4.0, 1.0),
        ("descoberta_rede_cidr", "recon_portas_inicial", 3.8, 1.0),
    )


class MotorMLTaticasYuki:
    """
    Motor Online de Seleção Tática Red Team do Hemisfério Yuki:
    - MLP Policy Gradient (14 -> 16 tanh -> K softmax) com lr <= 0.01, gradient clipping e
      regularização de entropia;
    - Matriz de Transição Tática Bayesiana + Priors Situacionais dominantes durante o
      warm-up dos primeiros ~25 episódios reais;
    - Experience Replay (últimos 500 episódios) e assinatura SHA-256 em SQLite WAL;
    - Camada tática aberta (`recomendar_espaco_aberto`) integrada à `MemoriaColetiva`
      para explorar protocolos inéditos (OOD) e skills Voyager fora das 12 táticas base.
    """

    def __init__(
        self,
        db_gateway: Optional[Any] = None,
        taxa_aprendizado: float = TAXA_APRENDIZADO_PADRAO,
        coef_entropia: float = COEF_ENTROPIA_PADRAO,
        clip_norma: float = CLIP_GRADIENTE_NORMA,
        episodios_warmup: int = EPISODIOS_WARMUP_PADRAO,
        semente: int = 42,
    ) -> None:
        self.db_gateway = db_gateway
        self.taxa_aprendizado = max(1e-4, min(TAXA_APRENDIZADO_TETO, float(taxa_aprendizado)))
        self.coef_entropia = max(0.0, float(coef_entropia))
        self._coef_entropia_efetivo_ultimo: float = self.coef_entropia
        self.clip_norma = max(0.1, float(clip_norma))
        self.episodios_warmup = max(1, int(episodios_warmup))
        self._lock = threading.RLock()
        self._semente = int(semente)
        self._rng = random.Random(int(semente))

        self.num_acoes = len(CATALOGO_TATICAS_REDTEAM)
        self.W1: List[List[float]] = []
        self.b1: List[float] = []
        self.W2: List[List[float]] = []
        self.b2: List[float] = []
        self.baseline_recompensa: float = 0.0
        self.episodios_reais: int = 0
        self.sha256_ultimo: str = ""
        self._transicoes: Dict[Tuple[str, str], Dict[str, float]] = {}
        self._replay_buffer: List[Tuple[List[float], int, float, str]] = []

        self._inicializar_pesos(semente=semente)
        self._inicializar_transicoes_prior()

        if self.db_gateway is not None:
            self._garantir_tabelas()
            self._carregar_do_banco()

    def _resetar_momentos_adam(self) -> None:
        self._adam_t: int = 0
        self._mW1: List[List[float]] = [[0.0] * DIM_ESTADO_YUKI for _ in range(DIM_OCULTA_YUKI)]
        self._vW1: List[List[float]] = [[0.0] * DIM_ESTADO_YUKI for _ in range(DIM_OCULTA_YUKI)]
        self._mb1: List[float] = [0.0] * DIM_OCULTA_YUKI
        self._vb1: List[float] = [0.0] * DIM_OCULTA_YUKI
        self._mW2: List[List[float]] = [[0.0] * DIM_OCULTA_YUKI for _ in range(self.num_acoes)]
        self._vW2: List[List[float]] = [[0.0] * DIM_OCULTA_YUKI for _ in range(self.num_acoes)]
        self._mb2: List[float] = [0.0] * self.num_acoes
        self._vb2: List[float] = [0.0] * self.num_acoes

    def _inicializar_pesos(self, semente: int = 42) -> None:
        rng = random.Random(int(semente))
        # Xavier/Glorot em W1 evita vanishing activations em tanh; W2 suave inicia política próxima da uniforme
        esc1 = math.sqrt(2.0 / (DIM_ESTADO_YUKI + DIM_OCULTA_YUKI))
        esc2 = math.sqrt(2.0 / (DIM_OCULTA_YUKI + self.num_acoes)) * 0.5
        self.W1 = [[rng.uniform(-esc1, esc1) for _ in range(DIM_ESTADO_YUKI)] for _ in range(DIM_OCULTA_YUKI)]
        self.b1 = [0.0 for _ in range(DIM_OCULTA_YUKI)]
        self.W2 = [[rng.uniform(-esc2, esc2) for _ in range(DIM_OCULTA_YUKI)] for _ in range(self.num_acoes)]
        self.b2 = [0.0 for _ in range(self.num_acoes)]
        self.baseline_recompensa = 0.0
        self.episodios_reais = 0
        self._resetar_momentos_adam()
        self.sha256_ultimo = self._calcular_sha256_pesos()

    def _inicializar_transicoes_prior(self) -> None:
        self._transicoes = {}
        for ant, prox, alpha_p, beta_p in _transicoes_prior_curriculo():
            self._transicoes[(ant, prox)] = {
                "usos": 0.0,
                "alpha": float(alpha_p),
                "beta": float(beta_p),
                "soma_recompensa": 0.0,
            }

    def _garantir_tabelas(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_yuki_politica (
                    id                  INTEGER PRIMARY KEY CHECK (id = 1),
                    versao              INTEGER NOT NULL DEFAULT 1,
                    pesos_json          TEXT NOT NULL,
                    baseline_recompensa REAL NOT NULL DEFAULT 0.0,
                    episodios_reais     INTEGER NOT NULL DEFAULT 0,
                    sha256_integridade  TEXT NOT NULL,
                    atualizado_em       TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_yuki_transicoes (
                    tatica_anterior TEXT NOT NULL,
                    tatica_proxima  TEXT NOT NULL,
                    usos            REAL NOT NULL DEFAULT 0.0,
                    alpha           REAL NOT NULL DEFAULT 1.5,
                    beta            REAL NOT NULL DEFAULT 1.5,
                    soma_recompensa REAL NOT NULL DEFAULT 0.0,
                    atualizado_em   TEXT NOT NULL,
                    PRIMARY KEY (tatica_anterior, tatica_proxima)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_yuki_experiencias (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    estado_json     TEXT NOT NULL,
                    tatica_id       TEXT NOT NULL,
                    tatica_anterior TEXT NOT NULL,
                    recompensa      REAL NOT NULL,
                    criado_em       TEXT NOT NULL
                )
                """
            )

    def _serializar_pesos_canonico(self) -> str:
        payload = {
            "W1": [[round(v, 7) for v in linha] for linha in self.W1],
            "b1": [round(v, 7) for v in self.b1],
            "W2": [[round(v, 7) for v in linha] for linha in self.W2],
            "b2": [round(v, 7) for v in self.b2],
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True)

    def _calcular_sha256_pesos(self) -> str:
        pesos_str = self._serializar_pesos_canonico()
        bloco = f"{pesos_str}|{self.baseline_recompensa:.6f}|{int(self.episodios_reais)}".encode("utf-8")
        return hashlib.sha256(bloco).hexdigest()

    def _persistir_politica(self) -> str:
        pesos_json = self._serializar_pesos_canonico()
        bloco = f"{pesos_json}|{self.baseline_recompensa:.6f}|{int(self.episodios_reais)}".encode("utf-8")
        digest = hashlib.sha256(bloco).hexdigest()
        self.sha256_ultimo = digest
        if self.db_gateway is None:
            return digest
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ml_yuki_politica (
                    id, versao, pesos_json, baseline_recompensa, episodios_reais,
                    sha256_integridade, atualizado_em
                ) VALUES (1, 1, ?, ?, ?, ?, ?)
                """,
                (
                    pesos_json,
                    float(self.baseline_recompensa),
                    int(self.episodios_reais),
                    digest,
                    agora,
                ),
            )
        return digest

    def _persistir_transicao(self, ant: str, prox: str, st: Mapping[str, float]) -> None:
        if self.db_gateway is None:
            return
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ml_yuki_transicoes (
                    tatica_anterior, tatica_proxima, usos, alpha, beta, soma_recompensa, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ant,
                    prox,
                    float(st["usos"]),
                    float(st["alpha"]),
                    float(st["beta"]),
                    float(st["soma_recompensa"]),
                    agora,
                ),
            )

    def _carregar_do_banco(self) -> None:
        if self.db_gateway is None:
            return

        def _ler(conn: sqlite3.Connection) -> Tuple[Optional[Tuple[Any, ...]], List[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
            pol = conn.execute(
                """
                SELECT pesos_json, baseline_recompensa, episodios_reais, sha256_integridade
                FROM ml_yuki_politica WHERE id = 1
                """
            ).fetchone()
            trans = conn.execute(
                """
                SELECT tatica_anterior, tatica_proxima, usos, alpha, beta, soma_recompensa
                FROM ml_yuki_transicoes
                """
            ).fetchall()
            exps = conn.execute(
                """
                SELECT estado_json, tatica_id, recompensa, tatica_anterior
                FROM ml_yuki_experiencias
                ORDER BY id DESC LIMIT ?
                """,
                (JANELA_REPLAY_MAX,),
            ).fetchall()
            return pol, trans, exps

        pol_row, trans_rows, exp_rows = self.db_gateway.executar_leitura(_ler)
        with self._lock:
            if pol_row is not None:
                pesos_json = str(pol_row[0] or "")
                baseline = float(pol_row[1] or 0.0)
                epis = int(pol_row[2] or 0)
                sha_salvo = str(pol_row[3] or "")
                bloco = f"{pesos_json}|{baseline:.6f}|{epis}".encode("utf-8")
                sha_calc = hashlib.sha256(bloco).hexdigest()
                if sha_calc == sha_salvo:
                    try:
                        dados = json.loads(pesos_json)
                        w1 = dados["W1"]
                        b1 = dados["b1"]
                        w2 = dados["W2"]
                        b2 = dados["b2"]
                        if (
                            len(w1) == DIM_OCULTA_YUKI
                            and len(b1) == DIM_OCULTA_YUKI
                            and 1 <= len(w2) <= self.num_acoes
                            and len(b2) == len(w2)
                        ):
                            w2_exp, b2_exp, expandiu = expandir_camada_saida_compat(
                                w2, b2, self.num_acoes, semente=self._semente
                            )
                            self.W1 = [[float(v) for v in ln] for ln in w1]
                            self.b1 = [float(v) for v in b1]
                            self.W2 = w2_exp
                            self.b2 = b2_exp
                            self.baseline_recompensa = baseline
                            self.episodios_reais = epis
                            self._resetar_momentos_adam()
                            if expandiu:
                                self._persistir_politica()
                                logger.info(
                                    "[YUKI-ML] Migração retrocompatível da camada de saída (%d -> %d táticas; %d episódios preservados).",
                                    len(w2),
                                    self.num_acoes,
                                    epis,
                                )
                            else:
                                self.sha256_ultimo = sha_salvo
                    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                        logger.warning("[YUKI-ML] Falha ao decodificar ml_yuki_politica: %s", exc)
                else:
                    logger.warning(
                        "[YUKI-ML] Integridade SHA-256 inválida em ml_yuki_politica (esperado=%s, obtido=%s); mantendo inicialização limpa.",
                        sha_salvo[:12],
                        sha_calc[:12],
                    )

            for tr in trans_rows:
                self._transicoes[(str(tr[0]), str(tr[1]))] = {
                    "usos": float(tr[2] or 0.0),
                    "alpha": float(tr[3] or 1.5),
                    "beta": float(tr[4] or 1.5),
                    "soma_recompensa": float(tr[5] or 0.0),
                }

            self._replay_buffer = []
            for er in reversed(exp_rows):
                try:
                    vec = [float(v) for v in json.loads(str(er[0]))]
                    idx_a = INDICE_TATICAS_YUKI.get(str(er[1]))
                    if idx_a is not None and len(vec) == DIM_ESTADO_YUKI:
                        self._replay_buffer.append((vec, idx_a, float(er[2]), str(er[3] or "INICIO")))
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    logger.debug("[YUKI-ML] Experiência replay ignorada: %s", exc)

    def verificar_integridade_persistida(self) -> bool:
        """Verifica SHA-256 de `ml_yuki_politica` diretamente no SQLite WAL."""
        if self.db_gateway is None:
            return self.sha256_ultimo == self._calcular_sha256_pesos()

        def _ler(conn: sqlite3.Connection) -> Optional[Tuple[Any, ...]]:
            return conn.execute(
                "SELECT pesos_json, baseline_recompensa, episodios_reais, sha256_integridade "
                "FROM ml_yuki_politica WHERE id = 1"
            ).fetchone()

        row = self.db_gateway.executar_leitura(_ler)
        if row is None:
            return True
        bloco = f"{row[0]}|{float(row[1]):.6f}|{int(row[2])}".encode("utf-8")
        return hashlib.sha256(bloco).hexdigest() == str(row[3] or "")

    def obter_peso_mlp(self) -> float:
        """Warm-up progressivo: priors/Bayes dominam nos primeiros ~25 episódios reais."""
        progresso = min(1.0, max(0.0, float(self.episodios_reais) / float(self.episodios_warmup)))
        return round(PESO_MAX_MLP * progresso, 4)

    def _forward_mlp(self, x: Sequence[float]) -> Tuple[List[float], List[float], List[float]]:
        h: List[float] = []
        for i in range(DIM_OCULTA_YUKI):
            z1 = self.b1[i] + sum(self.W1[i][j] * x[j] for j in range(DIM_ESTADO_YUKI))
            h.append(math.tanh(max(-20.0, min(20.0, z1))))
        logits: List[float] = []
        for k in range(self.num_acoes):
            z2 = self.b2[k] + sum(self.W2[k][i] * h[i] for i in range(DIM_OCULTA_YUKI))
            logits.append(z2)
        probs = _softmax(logits)
        return probs, h, logits

    @staticmethod
    def calcular_entropia_politica(probs: Sequence[float]) -> float:
        """Entropia de Shannon H(pi) em nats (>= 0)."""
        return round(-sum(p * math.log(max(1e-12, p)) for p in probs if p > 0.0), 6)

    @staticmethod
    def calcular_p_bayes_transicao(
        tatica_anterior: str,
        tatica_proxima: str,
        st: Mapping[str, float],
    ) -> float:
        """
        Calcula P(Bayes) da transição com amortecimento progressivo para auto-loops
        repetidos (`A -> A`) cuja recompensa média histórica seja negativa.
        """
        alpha = float(st.get("alpha", 1.5) or 1.5)
        beta = float(st.get("beta", 1.5) or 1.5)
        p_base = alpha / max(1e-6, alpha + beta)
        ant = str(tatica_anterior or "").strip()
        prox = str(tatica_proxima or "").strip()
        usos = float(st.get("usos", 0.0) or 0.0)
        if ant and ant == prox and usos >= 2.0:
            r_med = float(st.get("soma_recompensa", 0.0) or 0.0) / max(1.0, usos)
            if r_med < 0.0:
                fator_loop = math.exp(-min(4.0, (abs(r_med) * 4.5) + 0.08 * usos))
                return max(0.005, min(1.0, p_base * fator_loop))
        return max(0.0, min(1.0, p_base))

    def _calcular_priors_e_transicoes(self, estado: EstadoSituacionalAlvo) -> Tuple[List[float], List[str]]:
        """Combina priors situacionais de Red Team com a Matriz de Transição Bayesiana."""
        t_ant = str(estado.tatica_anterior or "INICIO").strip() or "INICIO"
        ja_exec = set(estado.taticas_ja_executadas)
        web_sem_superficie = bool(
            (estado.tem_http > 0.0 or estado.tem_https > 0.0)
            and (
                estado.tem_superficie_web_mapeada is False
                or (
                    estado.tem_superficie_web_mapeada is None
                    and estado.tem_web_nao_auditada
                    and "mapeamento_web_wahh2e" not in ja_exec
                    and "fuzzing_web_wordlist" not in ja_exec
                )
            )
        )
        scores_raw: List[float] = []
        motivos: List[str] = []

        for tat in CATALOGO_TATICAS_REDTEAM:
            tid = tat.tatica_id
            sc = 0.0
            m_tags: List[str] = []

            if estado.postura_red < 0.0:
                if tid == "auditoria_defensiva_blue":
                    sc += 2.2
                    m_tags.append("postura=BLUE")
                elif tid in ("coleta_interna_ssh_postura", "correlacao_externo_interno"):
                    sc += 0.9
            else:
                if tid == "auditoria_defensiva_blue":
                    sc -= 2.0

            if tid == "recon_portas_inicial":
                if estado.tem_ip_alvo > 0.0 and estado.fase_ext_feita <= 0.0:
                    sc += 2.0
                    m_tags.append("ext_pendente")
                elif estado.fase_ext_feita > 0.0:
                    sc -= 0.8
            elif tid == "recon_portas_ocultas_full":
                if estado.escopo_porta_isolada:
                    sc -= 4.0
                    m_tags.append("porta_isolada")
                elif estado.portas_filtered_norm > 0.1:
                    sc += 2.1 * estado.portas_filtered_norm + (0.6 if estado.fase_ext_feita > 0.0 else 0.0)
                    m_tags.append("fw_filtered")
                elif estado.fase_ext_feita > 0.0 and estado.portas_abertas_norm < 0.25:
                    sc += 1.4
                    m_tags.append("poucas_open")
            elif tid == "enumeracao_servicos_versao":
                if estado.portas_abertas_norm > 0.0:
                    sc += 1.5
                    m_tags.append("portas_open")
            elif tid == "mapeamento_web_wahh2e":
                if estado.tem_http > 0.0 or estado.tem_https > 0.0:
                    sc += 2.65 if web_sem_superficie else 2.0
                    m_tags.append("mapear_superficie_web" if web_sem_superficie else "http_ativo")
                else:
                    sc -= 1.5
            elif tid == "fuzzing_web_wordlist":
                if (estado.tem_http > 0.0 or estado.tem_https > 0.0) and estado.tem_wordlist and estado.waf_ou_403 < 0.7:
                    sc += 1.65 if web_sem_superficie else 1.35
                    m_tags.append("web+wl")
                else:
                    sc -= 2.5
            elif tid == "auditoria_tls_certificado":
                if estado.tem_https > 0.0:
                    sc += 1.8
                    m_tags.append("https_ativo")
                else:
                    sc -= 1.6
            elif tid == "coleta_interna_ssh_postura":
                if (estado.tem_cred_ssh > 0.0 or estado.alvo_local > 0.0) and estado.fase_int_feita <= 0.0:
                    sc += 2.2
                    m_tags.append("acesso_interno_viavel")
                elif estado.fase_int_feita > 0.0:
                    sc -= 3.5
                    m_tags.append("fase_int_ja_feita")
                elif estado.tem_cred_ssh <= 0.0 and estado.alvo_local <= 0.0:
                    sc -= 2.5
            elif tid == "correlacao_externo_interno":
                if estado.fase_int_feita > 0.0 and estado.fase_ext_feita <= 0.0:
                    sc += 1.6
                    m_tags.append("falta_fase_ext")
                elif estado.fase_int_feita > 0.0 and (estado.tem_web_nao_auditada or estado.tem_porta_sem_banner):
                    sc -= 2.0
                    m_tags.append("aprofundar_ext_antes_fechar")
                elif estado.fase_int_feita <= 0.0:
                    sc -= 1.0
            elif tid == "descoberta_rede_cidr":
                if estado.tem_ip_alvo <= 0.0 and estado.alvo_local <= 0.0:
                    sc += 2.3
                    m_tags.append("sem_ip_descoberta_lan")
                else:
                    sc -= 1.4
            elif tid == "inspecao_protocolos_brutos":
                if estado.tem_servicos_altos > 0.0 or estado.portas_filtered_norm > 0.2:
                    sc += 1.3
                    m_tags.append("servicos_altos_ou_filt")
            elif tid == "validacao_ofensiva_controlada":
                if web_sem_superficie:
                    sc -= 2.8
                    m_tags.append("sem_rotas_web_mapeadas")
                elif (
                    estado.postura_red > 0.0
                    and (estado.tem_http > 0.0 or estado.tem_https > 0.0)
                    and estado.fase_ext_feita > 0.0
                ):
                    sc += 2.35 if "mapeamento_web_wahh2e" in ja_exec else 1.25
                    m_tags.append("web_pronto_validacao")
                else:
                    sc -= 2.4

            # Transição Bayesiana P(ganho | t_ant -> tid) com penalização de auto-loop negativo
            tr = self._transicoes.get((t_ant, tid))
            if tr is not None:
                p_bayes = self.calcular_p_bayes_transicao(t_ant, tid, tr)
                sc += (p_bayes - 0.5) * 1.8
                if p_bayes >= 0.65:
                    m_tags.append(f"trans={p_bayes:.2f}")
                usos_tr = float(tr.get("usos", 0.0) or 0.0)
                if t_ant == tid and usos_tr >= 2.0:
                    r_med_tr = float(tr.get("soma_recompensa", 0.0) or 0.0) / max(1.0, usos_tr)
                    if r_med_tr < 0.0:
                        sc -= min(2.5, 1.0 + abs(r_med_tr) * 3.0 + 0.08 * usos_tr)
                        m_tags.append("auto_loop_neg")

            if tid in ja_exec:
                sc -= 1.15
                m_tags.append("ja_exec")
            if tat.requer_wordlist and not estado.tem_wordlist:
                sc -= 4.0
                m_tags.append("sem_wl")
            if tat.requer_acesso_interno and estado.tem_cred_ssh <= 0.0 and estado.alvo_local <= 0.0:
                sc -= 4.0
                m_tags.append("sem_ssh")

            scores_raw.append(sc)
            motivos.append(",".join(m_tags) or "prior")

        return _softmax(scores_raw), motivos

    def recomendar_taticas(
        self,
        estado: EstadoSituacionalAlvo,
        top_k: int = 3,
    ) -> Tuple[List[RecomendacaoTaticaYuki], List[str]]:
        """
        Retorna `(top_taticas, taticas_evitar)` fundindo Matriz Bayesiana + priors com MLP
        usando o fator de warm-up progressivo (`~25` episódios reais).
        """
        x = estado.como_vetor()
        with self._lock:
            probs_mlp, _, _ = self._forward_mlp(x)
            probs_bayes, motivos_b = self._calcular_priors_e_transicoes(estado)
            w_mlp = self.obter_peso_mlp()

        evitar: List[str] = []
        combinadas: List[float] = []
        ja_exec_set = set(estado.taticas_ja_executadas)
        web_sem_superficie = bool(
            (estado.tem_http > 0.0 or estado.tem_https > 0.0)
            and (
                estado.tem_superficie_web_mapeada is False
                or (
                    estado.tem_superficie_web_mapeada is None
                    and estado.tem_web_nao_auditada
                    and "mapeamento_web_wahh2e" not in ja_exec_set
                    and "fuzzing_web_wordlist" not in ja_exec_set
                )
            )
        )
        for idx, tat in enumerate(CATALOGO_TATICAS_REDTEAM):
            tid = tat.tatica_id
            bloqueada = False
            if tat.requer_wordlist and not estado.tem_wordlist:
                evitar.append(f"{tid}:sem_wordlist")
                bloqueada = True
            elif tat.requer_acesso_interno and estado.tem_cred_ssh <= 0.0 and estado.alvo_local <= 0.0:
                evitar.append(f"{tid}:sem_cred_ssh")
                bloqueada = True
            elif tid == "coleta_interna_ssh_postura" and estado.fase_int_feita >= 0.5:
                evitar.append(f"{tid}:ja_coletada")
                bloqueada = True
            elif tid == "correlacao_externo_interno" and estado.fase_int_feita >= 0.5 and estado.fase_ext_feita >= 0.5:
                evitar.append(f"{tid}:correlacao_automatica_pronta")
                bloqueada = True
            elif tid == "recon_portas_ocultas_full" and estado.escopo_porta_isolada:
                evitar.append(f"{tid}:porta_isolada")
                bloqueada = True
            elif tid in ("mapeamento_web_wahh2e", "fuzzing_web_wordlist") and estado.tem_http <= 0.0 and estado.tem_https <= 0.0:
                bloqueada = True
            elif tid == "auditoria_tls_certificado" and estado.tem_https <= 0.0:
                bloqueada = True
            elif tid == "enumeracao_servicos_versao" and estado.portas_abertas_norm <= 0.0:
                bloqueada = True
            elif tid == "descoberta_rede_cidr" and estado.tem_ip_alvo > 0.0:
                bloqueada = True
            elif tid == "auditoria_defensiva_blue" and estado.postura_red > 0.0:
                bloqueada = True
            elif tid == "validacao_ofensiva_controlada" and web_sem_superficie:
                evitar.append(f"{tid}:sem_superficie_web_mapeada")
                bloqueada = True
            elif tid == "validacao_ofensiva_controlada" and (
                estado.postura_red <= 0.0
                or (estado.tem_http <= 0.0 and estado.tem_https <= 0.0)
                or estado.fase_ext_feita <= 0.0
            ):
                bloqueada = True

            if bloqueada:
                p_comb = 0.0
            else:
                p_comb = (1.0 - w_mlp) * probs_bayes[idx] + w_mlp * probs_mlp[idx]
                t_ant_est = str(estado.tatica_anterior or "INICIO").strip() or "INICIO"
                tr_self = self._transicoes.get((t_ant_est, tid)) if t_ant_est == tid else None
                eh_auto_loop_neg = False
                if tr_self is not None:
                    usos_s = float(tr_self.get("usos", 0.0) or 0.0)
                    if usos_s >= 2.0 and (float(tr_self.get("soma_recompensa", 0.0) or 0.0) / max(1.0, usos_s)) < 0.0:
                        eh_auto_loop_neg = True
                # Amortecimento pós-fusão para auto-loops improdutivos e táticas já executadas
                if eh_auto_loop_neg:
                    p_comb *= 0.15
                elif tid == "mapeamento_web_wahh2e" and web_sem_superficie:
                    p_comb *= 1.65
                elif tid in ("mapeamento_web_wahh2e", "fuzzing_web_wordlist") and estado.tem_web_nao_auditada:
                    p_comb *= 1.15
                elif tid == "enumeracao_servicos_versao" and (not estado.tem_porta_sem_banner) and estado.portas_abertas_norm > 0.0:
                    p_comb *= 0.25
                elif tid in ja_exec_set:
                    p_comb *= 0.30
                elif tid == "recon_portas_inicial" and "recon_portas_ocultas_full" in ja_exec_set:
                    p_comb *= 0.25
            combinadas.append(p_comb)

        soma_c = sum(combinadas) or 1.0
        probs_finais = [p / soma_c for p in combinadas]

        ranking = sorted(range(self.num_acoes), key=lambda i: probs_finais[i], reverse=True)
        saida: List[RecomendacaoTaticaYuki] = []
        for idx in ranking[: max(1, int(top_k))]:
            if probs_finais[idx] <= 0.0:
                continue
            tat = CATALOGO_TATICAS_REDTEAM[idx]
            saida.append(
                RecomendacaoTaticaYuki(
                    tatica_id=tat.tatica_id,
                    mitre_id=tat.mitre_id,
                    ferramentas_preferidas=tat.ferramentas_preferidas,
                    probabilidade=round(probs_finais[idx], 4),
                    prob_mlp=round(probs_mlp[idx], 4),
                    prob_prior_bayes=round(probs_bayes[idx], 4),
                    peso_mlp_aplicado=w_mlp,
                    referencia_livro=tat.referencia_livro,
                    motivo=motivos_b[idx],
                )
            )
        return saida, evitar

    def recomendar_espaco_aberto(
        self,
        estado: EstadoSituacionalAlvo,
        *,
        contexto_consulta: str = "",
        servicos_observados: Sequence[str] = (),
        memoria_coletiva: Optional[Any] = None,
        top_k: int = 5,
    ) -> Dict[str, Any]:
        """
        Expande a decisão tática além do catálogo fechado de 12 táticas (Onda 2):
          1. Obtém prior rápido das 12 táticas canônicas (`recomendar_taticas`);
          2. Detecta serviços/protocolos fora das 14 features clássicas (`servicos_ood`);
          3. Recupera skills Voyager verificadas, episódios ExpeL e cards semânticos na
             `MemoriaColetiva` via RRF + Wilson Score + portão CRAG;
          4. Sinaliza explicitamente `lacuna_epistemica=True` quando o domínio/serviço
             observado é desconhecido ou CRAG != CORRECT, acionando estudo sob demanda.
        """
        taticas_nucleo, evitar = self.recomendar_taticas(estado, top_k=max(1, int(top_k)))
        servicos_classicos = frozenset({"http", "https", "ssh", "tcp", "tls", "ssl", "web"})
        servicos_norm: List[str] = []
        servicos_ood: List[str] = []
        for s in servicos_observados:
            s_limpo = str(s or "").strip().lower()
            if not s_limpo:
                continue
            if s_limpo not in servicos_norm:
                servicos_norm.append(s_limpo)
            if not any(tok in s_limpo for tok in servicos_classicos):
                if s_limpo not in servicos_ood:
                    servicos_ood.append(s_limpo)

        candidatas_abertas: List[Dict[str, Any]] = []
        avaliacao_crag: Optional[Dict[str, Any]] = None
        lacuna_epistemica = bool(servicos_ood)

        consulta_partes: List[str] = []
        if str(contexto_consulta or "").strip():
            consulta_partes.append(str(contexto_consulta).strip())
        if servicos_norm:
            consulta_partes.append(" ".join(servicos_norm))
        consulta_eff = " ".join(consulta_partes).strip()

        if memoria_coletiva is not None and consulta_eff and callable(getattr(memoria_coletiva, "buscar_hibrido", None)):
            res_mem = memoria_coletiva.buscar_hibrido(
                consulta_eff,
                camadas=("skills", "episodica", "semantica", "biblioteca"),
                limite=max(4, int(top_k) * 2),
            )
            crag_obj = res_mem.avaliacao_crag
            avaliacao_crag = crag_obj.to_dict()
            estado_crag_val = str(crag_obj.estado.value if hasattr(crag_obj.estado, "value") else crag_obj.estado)
            if estado_crag_val != "CORRECT":
                lacuna_epistemica = True
            elif not servicos_ood:
                lacuna_epistemica = False

            for hit in res_mem.resultados[: max(1, int(top_k))]:
                eh_verif = bool(
                    hit.camada == "skills"
                    and isinstance(hit.metadados, Mapping)
                    and hit.metadados.get("verificada_em_campo")
                )
                candidatas_abertas.append(
                    {
                        "origem": f"memoria:{hit.camada}",
                        "item_id": hit.item_id,
                        "titulo": hit.titulo,
                        "dominio": hit.dominio,
                        "score_rrf": round(float(hit.score_rrf), 6),
                        "wilson_lower_bound": round(float(hit.wilson_lower_bound), 4),
                        "cobertura_lexical": round(float(hit.cobertura_lexical), 4),
                        "verificacao_status": "SKILL_VERIFICADA" if eh_verif else "HIPOTESE_NAO_VERIFICADA",
                        "ferramentas": list((hit.metadados or {}).get("ferramentas") or ()),
                    }
                )
        elif not taticas_nucleo:
            lacuna_epistemica = True

        return {
            "taticas_nucleo": [
                {
                    "tatica_id": t.tatica_id,
                    "mitre_id": t.mitre_id,
                    "probabilidade": t.probabilidade,
                    "ferramentas_preferidas": list(t.ferramentas_preferidas),
                    "motivo": t.motivo,
                }
                for t in taticas_nucleo
            ],
            "candidatas_abertas": candidatas_abertas,
            "servicos_observados": servicos_norm,
            "servicos_ood": servicos_ood,
            "lacuna_epistemica": lacuna_epistemica,
            "avaliacao_crag": avaliacao_crag,
            "taticas_evitar": evitar,
        }

    def calcular_coef_entropia_efetivo(
        self,
        entropia_atual: Optional[float] = None,
    ) -> float:
        """
        Calcula o coeficiente efetivo de regularização de entropia `beta_H` adaptativo (ADR-040),
        estritamente finito e limitado a `[COEF_ENTROPIA_MIN, COEF_ENTROPIA_MAX]`:
        - Se `self.coef_entropia <= 0.0`, preserva explicitamente `0.0`;
        - Em risco de colapso (`H / ln(K) < ENTROPIA_ALVO_MIN_FRAC`), reforça exploração até `COEF_ENTROPIA_MAX`;
        - Em estagnação uniforme (`H / ln(K) > ENTROPIA_ALVO_MAX_FRAC`), suaviza até `COEF_ENTROPIA_MIN`;
        - Na faixa saudável intermediária, preserva o coeficiente base clamped.
        """
        base_raw = float(self.coef_entropia)
        if (not math.isfinite(base_raw)) or base_raw <= 0.0:
            return 0.0
        base = max(COEF_ENTROPIA_MIN, min(COEF_ENTROPIA_MAX, base_raw))
        h_max = math.log(max(2, int(self.num_acoes)))
        if entropia_atual is None:
            ent_obs, _ = self._calcular_entropia_contextual()
        else:
            ent_obs = float(entropia_atual)
        if not math.isfinite(ent_obs):
            h_norm = 0.0
        else:
            h_norm = max(0.0, min(1.0, ent_obs / h_max))

        if h_norm < ENTROPIA_ALVO_MIN_FRAC:
            deficit = (ENTROPIA_ALVO_MIN_FRAC - h_norm) / ENTROPIA_ALVO_MIN_FRAC
            coef_eff = base + deficit * (COEF_ENTROPIA_MAX - base)
        elif h_norm > ENTROPIA_ALVO_MAX_FRAC:
            excesso = (h_norm - ENTROPIA_ALVO_MAX_FRAC) / (1.0 - ENTROPIA_ALVO_MAX_FRAC)
            coef_eff = base - excesso * (base - COEF_ENTROPIA_MIN)
        else:
            coef_eff = base
        return round(max(COEF_ENTROPIA_MIN, min(COEF_ENTROPIA_MAX, coef_eff)), 6)

    def _aplicar_passo_policy_gradient(
        self,
        x: Sequence[float],
        idx_acao: int,
        recompensa: float,
        lr_efetivo: float,
    ) -> float:
        """
        REINFORCE com baseline móvel + regularização de entropia adaptativa H(pi) + L2 + gradient clipping.
        Retorna entropia pós-passo H(pi).
        """
        probs, h, _ = self._forward_mlp(x)
        vantagem = max(-2.0, min(2.0, float(recompensa) - self.baseline_recompensa))
        entropia = -sum(p * math.log(max(1e-12, p)) for p in probs if p > 0.0)
        coef_ent_eff = self.calcular_coef_entropia_efetivo(entropia)
        self._coef_entropia_efetivo_ultimo = coef_ent_eff

        # d(J_total)/d(z_k) = A * (I[k=a] - pi_k) + beta_H(H) * pi_k * (-log(pi_k) - H(pi))
        dz2: List[float] = []
        for k in range(self.num_acoes):
            pk = max(1e-12, probs[k])
            ind = 1.0 if k == idx_acao else 0.0
            grad_pg = vantagem * (ind - pk)
            grad_ent = coef_ent_eff * pk * (-math.log(pk) - entropia)
            dz2.append(grad_pg + grad_ent)

        # Gradientes W2, b2 e retropropagação para h -> z1 -> W1, b1
        gW2 = [[dz2[k] * h[i] - WEIGHT_DECAY_L2 * self.W2[k][i] for i in range(DIM_OCULTA_YUKI)] for k in range(self.num_acoes)]
        gb2 = list(dz2)

        dz1: List[float] = []
        for i in range(DIM_OCULTA_YUKI):
            dh = sum(dz2[k] * self.W2[k][i] for k in range(self.num_acoes))
            dz1.append(dh * (1.0 - h[i] * h[i]))

        gW1 = [[dz1[i] * x[j] - WEIGHT_DECAY_L2 * self.W1[i][j] for j in range(DIM_ESTADO_YUKI)] for i in range(DIM_OCULTA_YUKI)]
        gb1 = list(dz1)

        # Gradient clipping global por norma L2 + otimizador AdamW (estável com lr <= 0.01)
        norma_sq = (
            sum(v * v for ln in gW2 for v in ln)
            + sum(v * v for v in gb2)
            + sum(v * v for ln in gW1 for v in ln)
            + sum(v * v for v in gb1)
        )
        norma = math.sqrt(norma_sq)
        escala = (self.clip_norma / norma) if norma > self.clip_norma else 1.0
        lr_seguro = min(TAXA_APRENDIZADO_TETO, max(1e-5, float(lr_efetivo)))

        self._adam_t += 1
        corr_b1 = 1.0 - (ADAM_BETA1 ** self._adam_t)
        corr_b2 = 1.0 - (ADAM_BETA2 ** self._adam_t)
        one_m_b1 = 1.0 - ADAM_BETA1
        one_m_b2 = 1.0 - ADAM_BETA2

        for k in range(self.num_acoes):
            g_b2 = gb2[k] * escala
            m_b2 = ADAM_BETA1 * self._mb2[k] + one_m_b1 * g_b2
            v_b2 = ADAM_BETA2 * self._vb2[k] + one_m_b2 * (g_b2 * g_b2)
            self._mb2[k] = m_b2
            self._vb2[k] = v_b2
            self.b2[k] += lr_seguro * (m_b2 / corr_b1) / (math.sqrt(v_b2 / corr_b2) + ADAM_EPS)
            for i in range(DIM_OCULTA_YUKI):
                g_w2 = gW2[k][i] * escala
                m_w2 = ADAM_BETA1 * self._mW2[k][i] + one_m_b1 * g_w2
                v_w2 = ADAM_BETA2 * self._vW2[k][i] + one_m_b2 * (g_w2 * g_w2)
                self._mW2[k][i] = m_w2
                self._vW2[k][i] = v_w2
                self.W2[k][i] += lr_seguro * (m_w2 / corr_b1) / (math.sqrt(v_w2 / corr_b2) + ADAM_EPS)

        for i in range(DIM_OCULTA_YUKI):
            g_b1 = gb1[i] * escala
            m_b1 = ADAM_BETA1 * self._mb1[i] + one_m_b1 * g_b1
            v_b1 = ADAM_BETA2 * self._vb1[i] + one_m_b2 * (g_b1 * g_b1)
            self._mb1[i] = m_b1
            self._vb1[i] = v_b1
            self.b1[i] += lr_seguro * (m_b1 / corr_b1) / (math.sqrt(v_b1 / corr_b2) + ADAM_EPS)
            for j in range(DIM_ESTADO_YUKI):
                g_w1 = gW1[i][j] * escala
                m_w1 = ADAM_BETA1 * self._mW1[i][j] + one_m_b1 * g_w1
                v_w1 = ADAM_BETA2 * self._vW1[i][j] + one_m_b2 * (g_w1 * g_w1)
                self._mW1[i][j] = m_w1
                self._vW1[i][j] = v_w1
                self.W1[i][j] += lr_seguro * (m_w1 / corr_b1) / (math.sqrt(v_w1 / corr_b2) + ADAM_EPS)

        probs_pos, _, _ = self._forward_mlp(x)
        return self.calcular_entropia_politica(probs_pos)

    @staticmethod
    def calcular_recompensa_tatica(
        novas_portas_open: int = 0,
        novas_portas_filtered: int = 0,
        novos_banners_ou_rotas: int = 0,
        novos_sockets_internos: int = 0,
        sucesso_execucao: bool = True,
        redundante: bool = False,
        bloqueio_waf_ou_prereq: bool = False,
        provas_validacao_verificadas: int = 0,
        armadilha_acionada: bool = False,
        tatica_id: str = "",
        esquemas_invalidos: int = 0,
        provas_ineditas_declarativas: int = 0,
        provas_sintetizadas_ineditas: int = 0,
        hipotese_exploratoria_valida: bool = False,
        http_erro_404: bool = False,
    ) -> float:
        """Calcula recompensa tática R_yuki in [-1.0, +1.0] premiando informação nova e provas verificadas."""
        if armadilha_acionada:
            return -0.85
        if bloqueio_waf_ou_prereq:
            return -0.75
        if not sucesso_execucao:
            return -0.55
        n_esq_inv = max(0, int(esquemas_invalidos))
        n_provas = max(0, int(provas_validacao_verificadas))
        if str(tatica_id or "").strip() == "validacao_ofensiva_controlada" and n_provas <= 0:
            if redundante:
                return -0.35
            if n_esq_inv > 0:
                return -0.22
            return 0.0 if hipotese_exploratoria_valida else -0.15
        ganho = (
            0.35 * min(1.0, max(0, int(novas_portas_open)) / 2.0)
            + 0.30 * min(1.0, max(0, int(novas_portas_filtered)) / 2.0)
            + 0.25 * min(1.0, max(0, int(novos_banners_ou_rotas)) / 3.0)
            + 0.45 * min(1.0, max(0, int(novos_sockets_internos)) / 5.0)
            + 0.65 * min(1.0, n_provas)
            + (0.12 if int(provas_ineditas_declarativas) > 0 else 0.0)
            + (0.15 if int(provas_sintetizadas_ineditas) > 0 else 0.0)
        )
        pen_esq = 0.05 * min(2, n_esq_inv)
        if http_erro_404 and ganho <= 0.0:
            return round(max(-1.0, min(0.0, (-0.35 if redundante else -0.12) - pen_esq)), 4)
        if ganho > 0.0:
            r = 0.20 + ganho - pen_esq
        elif redundante:
            r = -0.35
        else:
            r = 0.05 - pen_esq
        return round(max(-1.0, min(1.0, r)), 4)

    def registrar_episodio(
        self,
        estado: EstadoSituacionalAlvo,
        tatica_id: str,
        recompensa: float,
        tatica_anterior: Optional[str] = None,
        persistir: bool = True,
        contar_como_episodio_real: bool = True,
    ) -> Dict[str, Any]:
        """Registra episódio, atualiza Transições Bayesianas, MLP e Experience Replay."""
        idx_a = INDICE_TATICAS_YUKI.get(str(tatica_id or "").strip())
        if idx_a is None:
            return {"atualizado": False, "motivo": f"Tática desconhecida: {tatica_id}"}

        x = estado.como_vetor()
        r_clamped = max(-1.0, min(1.0, float(recompensa)))
        t_ant = str(tatica_anterior or estado.tatica_anterior or "INICIO").strip() or "INICIO"

        with self._lock:
            lr_passo = self.taxa_aprendizado if contar_como_episodio_real else (self.taxa_aprendizado * 0.35)
            entropia_pos = self._aplicar_passo_policy_gradient(
                x, idx_a, r_clamped, lr_efetivo=lr_passo
            )
            self.baseline_recompensa = 0.90 * self.baseline_recompensa + 0.10 * r_clamped
            if contar_como_episodio_real:
                self.episodios_reais += 1

            # Atualiza Matriz de Transição Bayesiana (com penalização reforçada em auto-loop negativo)
            st_tr = self._transicoes.setdefault(
                (t_ant, tatica_id),
                {"usos": 0.0, "alpha": 1.5, "beta": 1.5, "soma_recompensa": 0.0},
            )
            st_tr["usos"] += 1.0
            st_tr["soma_recompensa"] += r_clamped
            if r_clamped > 0.1:
                st_tr["alpha"] += min(1.0, r_clamped)
            elif t_ant == tatica_id:
                st_tr["beta"] += min(1.8, (abs(r_clamped) + 0.25) * 1.75)
                if st_tr["usos"] >= 2.0 and (st_tr["soma_recompensa"] / max(1.0, st_tr["usos"])) < 0.0:
                    st_tr["alpha"] = max(0.5, st_tr["alpha"] * 0.88)
            else:
                st_tr["beta"] += min(1.0, abs(r_clamped) + 0.2)

            self._replay_buffer.append((list(x), idx_a, r_clamped, t_ant))
            if len(self._replay_buffer) > JANELA_REPLAY_MAX:
                self._replay_buffer = self._replay_buffer[-JANELA_REPLAY_MAX:]

            # Experience Replay suave a cada 5 episódios reais
            if self.episodios_reais % 5 == 0 and len(self._replay_buffer) >= 4:
                amostra = self._rng.sample(self._replay_buffer, min(8, len(self._replay_buffer)))
                for x_r, a_r, rew_r, _ in amostra:
                    entropia_pos = self._aplicar_passo_policy_gradient(
                        x_r, a_r, rew_r, lr_efetivo=self.taxa_aprendizado * 0.5
                    )

            if persistir and self.db_gateway is not None:
                agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        """
                        INSERT INTO ml_yuki_experiencias (estado_json, tatica_id, tatica_anterior, recompensa, criado_em)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (json.dumps(x, separators=(",", ":")), tatica_id, t_ant, r_clamped, agora),
                    )
                    conn.execute(
                        """
                        DELETE FROM ml_yuki_experiencias
                        WHERE id NOT IN (
                            SELECT id FROM ml_yuki_experiencias ORDER BY id DESC LIMIT ?
                        )
                        """,
                        (JANELA_REPLAY_MAX,),
                    )
                self._persistir_transicao(t_ant, tatica_id, st_tr)
                self._persistir_politica()
            else:
                self.sha256_ultimo = self._calcular_sha256_pesos()

            peso_mlp = self.obter_peso_mlp()

        return {
            "atualizado": True,
            "tatica_id": tatica_id,
            "recompensa": r_clamped,
            "episodios_reais": self.episodios_reais,
            "peso_mlp": peso_mlp,
            "entropia_mlp": entropia_pos,
            "coef_entropia_efetivo": round(float(self._coef_entropia_efetivo_ultimo), 6),
            "sha256": self.sha256_ultimo[:16],
        }

    def treinar_replay_lote(self, epocas: int = 2) -> Dict[str, Any]:
        """Executa passos conservadores de Experience Replay sobre o buffer persistido."""
        with self._lock:
            if not self._replay_buffer:
                return {"epocas": 0, "amostras": 0, "entropia_final": 0.0}
            ent_final = 0.0
            n_passes = 0
            for _ in range(max(1, int(epocas))):
                itens = list(self._replay_buffer)
                self._rng.shuffle(itens)
                for x_r, a_r, rew_r, _ in itens:
                    ent_final = self._aplicar_passo_policy_gradient(
                        x_r, a_r, rew_r, lr_efetivo=self.taxa_aprendizado * 0.5
                    )
                    n_passes += 1
            self._persistir_politica()
            return {
                "epocas": int(epocas),
                "amostras": n_passes,
                "entropia_final": ent_final,
                "sha256": self.sha256_ultimo[:16],
            }

    def calcular_norma_l2_pesos(self) -> Tuple[float, bool]:
        """Retorna `(norma_l2, todos_finitos)` sobre W1, b1, W2 e b2."""
        soma_q = 0.0
        for linha in self.W1:
            for v in linha:
                if not math.isfinite(v):
                    return float("inf"), False
                soma_q += v * v
        for v in self.b1:
            if not math.isfinite(v):
                return float("inf"), False
            soma_q += v * v
        for linha in self.W2:
            for v in linha:
                if not math.isfinite(v):
                    return float("inf"), False
                soma_q += v * v
        for v in self.b2:
            if not math.isfinite(v):
                return float("inf"), False
            soma_q += v * v
        return round(math.sqrt(soma_q), 6), True

    def exportar_estado_snapshot(self) -> Dict[str, Any]:
        """Exporta snapshot completo e determinístico da política + transições para checkpoint WAL."""
        with self._lock:
            return {
                "W1": [[round(float(v), 7) for v in linha] for linha in self.W1],
                "b1": [round(float(v), 7) for v in self.b1],
                "W2": [[round(float(v), 7) for v in linha] for linha in self.W2],
                "b2": [round(float(v), 7) for v in self.b2],
                "baseline_recompensa": float(self.baseline_recompensa),
                "episodios_reais": int(self.episodios_reais),
                "sha256": self._calcular_sha256_pesos(),
                "transicoes": [
                    {
                        "ant": ant,
                        "prox": prox,
                        "usos": float(st["usos"]),
                        "alpha": float(st["alpha"]),
                        "beta": float(st["beta"]),
                        "soma_recompensa": float(st["soma_recompensa"]),
                    }
                    for (ant, prox), st in sorted(self._transicoes.items())
                ],
            }

    def restaurar_estado_snapshot(self, snap: Mapping[str, Any]) -> None:
        """Restaura política MLP e matriz Bayesiana de um snapshot validado (memória + WAL)."""
        w1 = snap["W1"]
        b1 = snap["b1"]
        w2 = snap["W2"]
        b2 = snap["b2"]
        if (
            len(w1) != DIM_OCULTA_YUKI
            or len(b1) != DIM_OCULTA_YUKI
            or not (1 <= len(w2) <= self.num_acoes)
            or len(b2) != len(w2)
        ):
            raise ValueError("Dimensões incompatíveis no snapshot da Yuki ML.")
        w2_exp, b2_exp, _ = expandir_camada_saida_compat(
            w2, b2, self.num_acoes, semente=self._semente
        )
        with self._lock:
            self.W1 = [[float(v) for v in linha] for linha in w1]
            self.b1 = [float(v) for v in b1]
            self.W2 = w2_exp
            self.b2 = b2_exp
            self.baseline_recompensa = float(snap.get("baseline_recompensa", 0.0))
            self.episodios_reais = int(snap.get("episodios_reais", 0))
            self._resetar_momentos_adam()
            self._transicoes.clear()
            for item in snap.get("transicoes") or ():
                self._transicoes[(str(item["ant"]), str(item["prox"]))] = {
                    "usos": float(item.get("usos", 0.0)),
                    "alpha": float(item.get("alpha", 1.5)),
                    "beta": float(item.get("beta", 1.5)),
                    "soma_recompensa": float(item.get("soma_recompensa", 0.0)),
                }
            if not self._transicoes:
                self._inicializar_transicoes_prior()
            if self.db_gateway is not None:
                agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute("DELETE FROM ml_yuki_transicoes")
                    conn.executemany(
                        """
                        INSERT INTO ml_yuki_transicoes (
                            tatica_anterior, tatica_proxima, usos, alpha, beta, soma_recompensa, atualizado_em
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                ant,
                                prox,
                                float(st["usos"]),
                                float(st["alpha"]),
                                float(st["beta"]),
                                float(st["soma_recompensa"]),
                                agora,
                            )
                            for (ant, prox), st in self._transicoes.items()
                        ],
                    )
                self._persistir_politica()
            else:
                self.sha256_ultimo = self._calcular_sha256_pesos()

    def _calcular_entropia_contextual(self) -> Tuple[float, float]:
        """
        Calcula `(entropia_media_contextual, prob_max_media_contextual)` sobre estados reais do
        buffer de replay (ou sondas situacionais canônicas em cold-start), evitando o viés do
        vetor neutro `x=[0]*14` que anula integralmente a contribuição de `W1`.
        """
        vetores: List[List[float]] = []
        if self._replay_buffer:
            for x_r, _, _, _ in self._replay_buffer[-32:]:
                if len(x_r) == DIM_ESTADO_YUKI:
                    vetores.append(x_r)
        if not vetores:
            sondas = (
                EstadoSituacionalAlvo(tem_ip_alvo=1.0, postura_red=1.0, fase_ext_feita=0.0),
                EstadoSituacionalAlvo(tem_ip_alvo=1.0, portas_abertas_norm=0.2, tem_http=1.0, postura_red=1.0, fase_ext_feita=1.0),
                EstadoSituacionalAlvo(tem_ip_alvo=1.0, portas_filtered_norm=0.8, postura_red=1.0, fase_ext_feita=1.0),
                EstadoSituacionalAlvo(tem_ip_alvo=1.0, alvo_local=1.0, postura_red=1.0, fase_ext_feita=1.0),
            )
            vetores = [s.como_vetor() for s in sondas]

        soma_ent = 0.0
        soma_pmax = 0.0
        for vec in vetores:
            pr, _, _ = self._forward_mlp(vec)
            soma_ent += self.calcular_entropia_politica(pr)
            soma_pmax += max(pr) if pr else 0.0
        n_v = float(len(vetores) or 1)
        return round(soma_ent / n_v, 6), round(soma_pmax / n_v, 4)

    def obter_resumo_status(self) -> Dict[str, Any]:
        with self._lock:
            probs_neutro, _, _ = self._forward_mlp([0.0] * DIM_ESTADO_YUKI)
            ent_neutro = self.calcular_entropia_politica(probs_neutro)
            ent_ctx, pmax_ctx = self._calcular_entropia_contextual()
            norma_l2, pesos_finitos = self.calcular_norma_l2_pesos()
            top_trans = sorted(
                (
                    {
                        "de": ant,
                        "para": prox,
                        "usos": int(st["usos"]),
                        "p_bayes": round(self.calcular_p_bayes_transicao(ant, prox, st), 4),
                        "recompensa_media": (
                            round(float(st["soma_recompensa"]) / max(1.0, float(st["usos"])), 4)
                            if float(st["usos"]) > 0.0
                            else 0.0
                        ),
                    }
                    for (ant, prox), st in self._transicoes.items()
                ),
                key=lambda item: (item["usos"], item["p_bayes"]),
                reverse=True,
            )[:6]
            coef_ent_efetivo = self.calcular_coef_entropia_efetivo(ent_ctx)
            return {
                "taxa_aprendizado": self.taxa_aprendizado,
                "coef_entropia": self.coef_entropia,
                "coef_entropia_base": self.coef_entropia,
                "coef_entropia_efetivo": coef_ent_efetivo,
                "coef_entropia_ultimo_passo": round(float(self._coef_entropia_efetivo_ultimo), 6),
                "coef_entropia_limites": [COEF_ENTROPIA_MIN, COEF_ENTROPIA_MAX],
                "clip_norma": self.clip_norma,
                "episodios_warmup": self.episodios_warmup,
                "episodios_reais": self.episodios_reais,
                "peso_mlp_atual": self.obter_peso_mlp(),
                "peso_prior_bayes_atual": round(1.0 - self.obter_peso_mlp(), 4),
                "baseline_recompensa": round(self.baseline_recompensa, 4),
                "entropia_mlp_neutra": ent_neutro,
                "entropia_mlp_contextual": ent_ctx,
                "prob_max_media_contextual": pmax_ctx,
                "norma_l2_pesos": norma_l2,
                "pesos_finitos": pesos_finitos,
                "buffer_replay": len(self._replay_buffer),
                "integridade_sha256_ok": self.verificar_integridade_persistida(),
                "sha256_prefix": self.sha256_ultimo[:16],
                "top_transicoes": top_trans,
                "total_taticas": self.num_acoes,
            }

    def resetar(self) -> None:
        with self._lock:
            self._inicializar_pesos(semente=42)
            self._inicializar_transicoes_prior()
            self._replay_buffer.clear()
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute("DELETE FROM ml_yuki_politica")
                    conn.execute("DELETE FROM ml_yuki_transicoes")
                    conn.execute("DELETE FROM ml_yuki_experiencias")
                self._persistir_politica()
