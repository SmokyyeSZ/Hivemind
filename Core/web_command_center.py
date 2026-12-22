"""
Core/web_command_center.py — Servidor Local Air-Gapped Hardened do HIVEMIND Command Center (ADR-028).

Arquitetura 100% Python stdlib (`ThreadingHTTPServer` + SSE em `127.0.0.1`):
- Bind estrito IPv4 loopback (`127.0.0.1`, rejeita `0.0.0.0` / externos / IPv6);
- Autenticação por boot token efêmero de 256 bits (`/?token=...`) trocado via 303 por
  cookie `hm_session` (`HttpOnly; SameSite=Strict; Path=/`);
- Proteção CSRF obrigatória (`X-Hivemind-CSRF` via `hmac.compare_digest`) + validação estrita
  de `Origin` em `POST`/`PUT`/`DELETE`;
- Anti-DNS-rebinding via allowlist estrita de header `Host` (`127.0.0.1:<port>` e `localhost:<port>`);
- CSP estrita (`default-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`;
- Allowlist explícita de assets estáticos em `Core/web_assets/` (impossível path traversal);
- Conexões SQLite `?mode=ro` nas leituras e WAL serializado nas mutações (0 ResourceWarning).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import queue
import secrets
import socket
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple
import urllib.parse

try:
    from Core.web_api_dados import (
        atualizar_config_colonia_policy,
        buscar_cves_ro,
        calcular_diff_dossies_ro,
        criar_regra_policy,
        editar_regra_policy,
        executar_calibracao_murphy_loopback,
        exportar_dossie_para_obsidian_ro,
        importar_cves_payload,
        ler_sessao_jsonl_ro,
        limpar_regras_policy,
        listar_dossies_ro,
        listar_sessoes_logs_ro,
        obter_arsenal_ro,
        obter_cve_status_ro,
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
        obter_politicas_ro,
        obter_status_hmas_ro,
        obter_status_labs_ro,
        obter_status_ml_detalhado_ro,
        remover_regra_policy,
        resolver_caminho_db_padrao,
        restaurar_checkpoint_triade,
        testar_banner_ro,
    )
    from Core.motor_missao_fsm import (
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
    )
    from Core.planejador_estrategia_missao import (
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
    )
    from Core.servicos_missao import (
        GerenciadorMissoesWeb,
        aprovar_missao,
        construir_ssh_configs_de_payload,
        editar_missao,
        fornecer_enunciado_missao,
        iniciar_missao,
        listar_missoes_ro,
        obter_artefatos_missao_ro,
        obter_missao_ro,
        obter_relatorio_missao_ro,
        replanejar_missao,
    )
    from Core.web_ops_bridge import ErroConflitoOperacionalWeb
except ImportError:
    from motor_missao_fsm import (  # type: ignore
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
    )
    from planejador_estrategia_missao import (  # type: ignore
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
    )
    from servicos_missao import (  # type: ignore
        GerenciadorMissoesWeb,
        aprovar_missao,
        construir_ssh_configs_de_payload,
        editar_missao,
        fornecer_enunciado_missao,
        iniciar_missao,
        listar_missoes_ro,
        obter_artefatos_missao_ro,
        obter_missao_ro,
        obter_relatorio_missao_ro,
        replanejar_missao,
    )
    from web_api_dados import (  # type: ignore
        atualizar_config_colonia_policy,
        buscar_cves_ro,
        calcular_diff_dossies_ro,
        criar_regra_policy,
        editar_regra_policy,
        executar_calibracao_murphy_loopback,
        exportar_dossie_para_obsidian_ro,
        importar_cves_payload,
        ler_sessao_jsonl_ro,
        limpar_regras_policy,
        listar_dossies_ro,
        listar_sessoes_logs_ro,
        obter_arsenal_ro,
        obter_cve_status_ro,
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
        obter_politicas_ro,
        obter_status_hmas_ro,
        obter_status_labs_ro,
        obter_status_ml_detalhado_ro,
        remover_regra_policy,
        resolver_caminho_db_padrao,
        restaurar_checkpoint_triade,
        testar_banner_ro,
    )
    from web_ops_bridge import ErroConflitoOperacionalWeb  # type: ignore

logger = logging.getLogger("Hivemind.WebCommandCenter")

PORTA_PADRAO_WEB: int = 18787
MAX_BYTES_JSON_PADRAO: int = 256 * 1024
MAX_BYTES_IMPORT_CVE: int = 20 * 1024 * 1024
MAX_SESSOES_SIMULTANEAS: int = 32
MAX_ASSINANTES_SSE: int = 16

_CSP_ESTRITA: str = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

_ASSETS_PERMITIDOS: Dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "api.js": "application/javascript; charset=utf-8",
    "graph.js": "application/javascript; charset=utf-8",
    "charts.js": "application/javascript; charset=utf-8",
    "tab_ops.js": "application/javascript; charset=utf-8",
    "tab_dossiers.js": "application/javascript; charset=utf-8",
    "tab_ml_cve_gov.js": "application/javascript; charset=utf-8",
    "tab_missoes.js": "application/javascript; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}


def validar_host_loopback_estrito(host: str) -> str:
    """Aceita exclusivamente endereço IPv4 loopback (padrão `127.0.0.1`), bloqueando `0.0.0.0`/externos/IPv6."""
    bruto = str(host or "127.0.0.1").strip()
    try:
        ip = ipaddress.ip_address(bruto)
    except ValueError as exc:
        raise ValueError(
            f"Host '{bruto}' rejeitado pela política de hardening: utilize IPv4 loopback explícito (ex.: 127.0.0.1)."
        ) from exc
    if not isinstance(ip, ipaddress.IPv4Address) or not ip.is_loopback:
        raise ValueError(
            f"Host '{bruto}' rejeitado pela política de hardening: bind restrito a IPv4 loopback (127.0.0.1)."
        )
    return str(ip)


class GerenciadorSSE:
    """Barramento leve de eventos Server-Sent Events (SSE) com filas limitadas e teardown limpo."""

    def __init__(self, max_assinantes: int = MAX_ASSINANTES_SSE) -> None:
        self._max_assinantes = max(1, int(max_assinantes))
        self._lock = threading.Lock()
        self._assinantes: Set[queue.Queue[Optional[Tuple[str, Dict[str, Any]]]]] = set()
        self._encerrado = threading.Event()

    def inscrever(self) -> queue.Queue[Optional[Tuple[str, Dict[str, Any]]]]:
        fila: queue.Queue[Optional[Tuple[str, Dict[str, Any]]]] = queue.Queue(maxsize=64)
        with self._lock:
            if len(self._assinantes) >= self._max_assinantes:
                raise RuntimeError("Limite de conexões SSE simultâneas atingido.")
            self._assinantes.add(fila)
        return fila

    def cancelar(self, fila: queue.Queue[Optional[Tuple[str, Dict[str, Any]]]]) -> None:
        with self._lock:
            self._assinantes.discard(fila)

    def publicar(self, evento: str, payload: Mapping[str, Any]) -> None:
        item = (str(evento), dict(payload))
        with self._lock:
            destinos = list(self._assinantes)
        for fila in destinos:
            try:
                fila.put_nowait(item)
            except queue.Full:
                try:
                    _ = fila.get_nowait()
                    fila.put_nowait(item)
                except (queue.Empty, queue.Full):
                    logger.debug("[WEB-SSE] Evento descartado por cliente lento.")

    def encerrar(self) -> None:
        self._encerrado.set()
        with self._lock:
            destinos = list(self._assinantes)
            self._assinantes.clear()
        for fila in destinos:
            try:
                fila.put_nowait(None)
            except queue.Full:
                try:
                    _ = fila.get_nowait()
                    fila.put_nowait(None)
                except (queue.Empty, queue.Full):
                    logger.debug("[WEB-SSE] Fila saturada durante encerramento.")

    @property
    def encerrado(self) -> bool:
        return self._encerrado.is_set()


@dataclass
class EstadoCalibracaoMurphy:
    em_andamento: bool = False
    iniciado_em: str = ""
    concluido_em: str = ""
    ultimo_ciclo: Optional[Dict[str, Any]] = None
    ultimo_resultado: Optional[Dict[str, Any]] = None
    ultimo_erro: str = ""


class HivemindCommandCenterServer(ThreadingHTTPServer):
    """Servidor HTTP/1.1 multi-thread hardened em `127.0.0.1` para o HIVEMIND Command Center."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        *,
        db_path: str,
        modo_somente_leitura: bool = False,
        logs_dir: Optional[Path | str] = None,
        vault_dir: Optional[str] = None,
        assets_dir: Optional[Path | str] = None,
        boot_token: Optional[str] = None,
        bridge_ops: Optional[Any] = None,
    ) -> None:
        self.host_bind = validar_host_loopback_estrito(server_address[0])
        self.db_path = resolver_caminho_db_padrao(db_path)
        self.modo_somente_leitura = bool(modo_somente_leitura)
        self.logs_dir = Path(logs_dir).resolve() if logs_dir is not None else None
        self.vault_dir = vault_dir
        self.assets_dir = (
            Path(assets_dir).resolve()
            if assets_dir is not None
            else (Path(__file__).resolve().parent / "web_assets").resolve()
        )
        self.boot_token = str(boot_token or secrets.token_urlsafe(32))
        self.bridge_ops: Optional[Any] = bridge_ops
        self._sessoes_lock = threading.Lock()
        self._sessoes: Dict[str, str] = {}
        self.sse = GerenciadorSSE()
        self.gerenciador_missoes = GerenciadorMissoesWeb(db_path=self.db_path, sse=self.sse)
        self._calibracao_lock = threading.Lock()
        self._estado_calibracao = EstadoCalibracaoMurphy()
        self._thread_calibracao: Optional[threading.Thread] = None
        self._parar_evento = threading.Event()
        super().__init__((self.host_bind, int(server_address[1])), _CommandCenterRequestHandler)
        self.porta_ativa = int(self.server_address[1])

    @property
    def url_base(self) -> str:
        return f"http://{self.host_bind}:{self.porta_ativa}"

    @property
    def url_autenticada(self) -> str:
        return f"{self.url_base}/?token={self.boot_token}"

    def hosts_permitidos(self) -> Set[str]:
        p = self.porta_ativa
        permitidos = {f"{self.host_bind}:{p}", f"localhost:{p}"}
        if p == 80:
            permitidos.update({self.host_bind, "localhost"})
        return permitidos

    def origens_permitidas(self) -> Set[str]:
        p = self.porta_ativa
        origens = {f"http://{self.host_bind}:{p}", f"http://localhost:{p}"}
        if p == 80:
            origens.update({f"http://{self.host_bind}", "http://localhost"})
        return origens

    def criar_sessao_autenticada(self) -> Tuple[str, str]:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self._sessoes_lock:
            if len(self._sessoes) >= MAX_SESSOES_SIMULTANEAS:
                chave_antiga = next(iter(self._sessoes))
                self._sessoes.pop(chave_antiga, None)
            self._sessoes[sid] = csrf
        return sid, csrf

    def obter_csrf_sessao(self, sid: str) -> Optional[str]:
        if not sid:
            return None
        with self._sessoes_lock:
            for k, v in self._sessoes.items():
                if hmac.compare_digest(k, sid):
                    return v
        return None

    def iniciar_calibracao_murphy_async(self, *, alvo_sinais: int = 20, max_ciclos: int = 25) -> Dict[str, Any]:
        with self._calibracao_lock:
            if self._estado_calibracao.em_andamento:
                raise RuntimeError("Calibração da Murphy ML já está em andamento.")
            self._estado_calibracao = EstadoCalibracaoMurphy(
                em_andamento=True,
                iniciado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )

        def _cb_ciclo(info: Dict[str, Any]) -> None:
            with self._calibracao_lock:
                self._estado_calibracao.ultimo_ciclo = dict(info)
            self.sse.publicar("murphy_calibracao", {"fase": "ciclo", **info})

        def _worker() -> None:
            try:
                res = executar_calibracao_murphy_loopback(
                    self.db_path,
                    alvo_sinais=alvo_sinais,
                    max_ciclos=max_ciclos,
                    callback_ciclo=_cb_ciclo,
                )
                with self._calibracao_lock:
                    self._estado_calibracao.em_andamento = False
                    self._estado_calibracao.concluido_em = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    self._estado_calibracao.ultimo_resultado = res
                    self._estado_calibracao.ultimo_erro = ""
                self.sse.publicar(
                    "murphy_calibracao",
                    {
                        "fase": "concluido",
                        "modo_ml": res["status_final"]["modo_ml"],
                        "episodios_com_sinal": res["status_final"]["episodios_com_sinal"],
                        "brier_medio": res["status_final"]["brier_medio"],
                        "ciclos_executados": res["ciclos_executados"],
                        "duracao_s": res["duracao_s"],
                    },
                )
                if self.bridge_ops is not None and hasattr(self.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.bridge_ops.sincronizar_pos_mutacao_db("murphy")
            except Exception as exc:
                logger.error("[WEB-MURPHY] Falha na calibração loopback: %s", exc)
                with self._calibracao_lock:
                    self._estado_calibracao.em_andamento = False
                    self._estado_calibracao.concluido_em = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    self._estado_calibracao.ultimo_erro = f"{type(exc).__name__}: {exc}"
                self.sse.publicar(
                    "murphy_calibracao",
                    {"fase": "erro", "erro": f"{type(exc).__name__}: {exc}"},
                )

        t = threading.Thread(target=_worker, name="HivemindWebMurphyCalib", daemon=True)
        self._thread_calibracao = t
        t.start()
        return self.obter_estado_calibracao_murphy()

    def obter_estado_calibracao_murphy(self) -> Dict[str, Any]:
        with self._calibracao_lock:
            st = self._estado_calibracao
            return {
                "em_andamento": st.em_andamento,
                "iniciado_em": st.iniciado_em,
                "concluido_em": st.concluido_em,
                "ultimo_ciclo": st.ultimo_ciclo,
                "ultimo_resultado": st.ultimo_resultado,
                "ultimo_erro": st.ultimo_erro,
            }

    def obter_contexto_missoes(self) -> Dict[str, Any]:
        if self.bridge_ops is not None and hasattr(self.bridge_ops, "obter_contexto_missoes"):
            try:
                ctx = self.bridge_ops.obter_contexto_missoes()
                if isinstance(ctx, Mapping):
                    return dict(ctx)
            except Exception as exc_cm:
                logger.debug("[WEB-SERVER] Contexto de missões do bridge ignorado: %s", exc_cm)
        return {"ollama_endpoint": None, "modelo_sessao_ativo": "", "coordenador_ml": None}

    def encerrar(self) -> None:
        self._parar_evento.set()
        try:
            self.gerenciador_missoes.encerrar(aguardar_s=5.0)
        except Exception as exc_gm:
            logger.debug("[WEB-SERVER] Aviso durante gerenciador_missoes.encerrar: %s", exc_gm)
        self.sse.encerrar()
        try:
            self.shutdown()
        except Exception as exc:
            logger.debug("[WEB-SERVER] Aviso durante shutdown: %s", exc)
        try:
            self.server_close()
        except Exception as exc:
            logger.debug("[WEB-SERVER] Aviso durante server_close: %s", exc)
        bridge = self.bridge_ops
        self.bridge_ops = None
        if bridge is not None and hasattr(bridge, "encerrar"):
            try:
                bridge.encerrar()
            except Exception as exc_b:
                logger.debug("[WEB-SERVER] Aviso durante bridge_ops.encerrar: %s", exc_b)


class _CommandCenterRequestHandler(BaseHTTPRequestHandler):
    """Handler HTTP/1.1 seguro do HIVEMIND Command Center."""

    protocol_version = "HTTP/1.1"
    server: HivemindCommandCenterServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("[WEB-HTTP] %s - %s", self.address_string(), format % args)

    def _aplicar_headers_seguranca(self, *, no_store: bool = True) -> None:
        self.send_header("Content-Security-Policy", _CSP_ESTRITA)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "no-cache")

    def _enviar_bytes(
        self,
        status: int,
        corpo: bytes,
        content_type: str,
        *,
        headers_extras: Optional[List[Tuple[str, str]]] = None,
        no_store: bool = True,
    ) -> None:
        if int(status) >= 400:
            self.close_connection = True
        self.send_response(int(status))
        self._aplicar_headers_seguranca(no_store=no_store)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(corpo)))
        if int(status) >= 400:
            self.send_header("Connection", "close")
        if headers_extras:
            for k, v in headers_extras:
                self.send_header(k, v)
        self.end_headers()
        if corpo:
            self.wfile.write(corpo)

    def _enviar_json(
        self,
        status: int,
        payload: Any,
        *,
        headers_extras: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        bruto = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self._enviar_bytes(
            status,
            bruto,
            "application/json; charset=utf-8",
            headers_extras=headers_extras,
            no_store=True,
        )

    def _enviar_erro_json(self, status: int, mensagem: str, *, codigo: str = "") -> None:
        corpo: Dict[str, Any] = {"ok": False, "erro": str(mensagem)}
        if codigo:
            corpo["codigo"] = codigo
        self._enviar_json(status, corpo)

    def _validar_host_anti_dns_rebinding(self) -> bool:
        host_hdr = str(self.headers.get("Host") or "").strip().lower()
        if host_hdr not in self.server.hosts_permitidos():
            self._enviar_erro_json(
                HTTPStatus.FORBIDDEN,
                f"Header Host rejeitado (anti-DNS-rebinding): {host_hdr!r}",
                codigo="HOST_REJECTED",
            )
            return False
        return True

    def _extrair_cookie_sessao(self) -> str:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception as exc:
            logger.debug("[WEB-AUTH] Cookie malformado ignorado: %s", exc)
            return ""
        morsel = jar.get("hm_session")
        return str(morsel.value) if morsel is not None else ""

    def _exigir_sessao_e_csrf(self, *, exigir_csrf: bool = False, exigir_escrita: bool = False) -> Optional[str]:
        sid = self._extrair_cookie_sessao()
        csrf_esperado = self.server.obter_csrf_sessao(sid)
        if not csrf_esperado:
            self._enviar_erro_json(
                HTTPStatus.UNAUTHORIZED,
                "Sessão não autenticada. Abra o Command Center pela URL autenticada exibida no terminal.",
                codigo="AUTH_REQUIRED",
            )
            return None
        if exigir_csrf:
            origin = str(self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in self.server.origens_permitidas():
                self._enviar_erro_json(
                    HTTPStatus.FORBIDDEN,
                    f"Header Origin rejeitado: {origin!r}",
                    codigo="ORIGIN_REJECTED",
                )
                return None
            csrf_recebido = str(self.headers.get("X-Hivemind-CSRF") or "").strip()
            if not csrf_recebido or not hmac.compare_digest(csrf_recebido, csrf_esperado):
                self._enviar_erro_json(
                    HTTPStatus.FORBIDDEN,
                    "Token CSRF (X-Hivemind-CSRF) ausente ou inválido.",
                    codigo="CSRF_INVALID",
                )
                return None
        if exigir_escrita and self.server.modo_somente_leitura:
            self._enviar_erro_json(
                HTTPStatus.FORBIDDEN,
                "Servidor em modo --somente-leitura: operações de escrita estão bloqueadas.",
                codigo="READ_ONLY_MODE",
            )
            return None
        return csrf_esperado

    def _ler_json_body(self, max_bytes: int = MAX_BYTES_JSON_PADRAO) -> Tuple[Optional[Any], bool]:
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return {}, True
        try:
            tamanho = int(cl_raw)
        except ValueError:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, "Content-Length inválido.")
            return None, False
        if tamanho < 0:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, "Content-Length negativo.")
            return None, False
        if tamanho > max_bytes:
            self._enviar_erro_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Payload excede o limite de {max_bytes} bytes.",
                codigo="PAYLOAD_TOO_LARGE",
            )
            return None, False
        if tamanho == 0:
            return {}, True
        bruto = self.rfile.read(tamanho)
        try:
            return json.loads(bruto.decode("utf-8")), True
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, f"JSON inválido: {exc}")
            return None, False

    def _servir_asset(self, nome_asset: str, *, no_store: bool = False) -> None:
        if nome_asset not in _ASSETS_PERMITIDOS:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, "Recurso estático não encontrado.")
            return
        caminho = (self.server.assets_dir / nome_asset).resolve()
        if caminho.parent != self.server.assets_dir or not caminho.is_file():
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, "Arquivo estático ausente no disco.")
            return
        dados = caminho.read_bytes()
        self._enviar_bytes(
            HTTPStatus.OK,
            dados,
            _ASSETS_PERMITIDOS[nome_asset],
            no_store=no_store,
        )

    def _servir_sse(self) -> None:
        if self._exigir_sessao_e_csrf(exigir_csrf=False) is None:
            return
        try:
            fila = self.server.sse.inscrever()
        except RuntimeError as exc:
            self._enviar_erro_json(HTTPStatus.TOO_MANY_REQUESTS, str(exc))
            return

        self.send_response(HTTPStatus.OK)
        self._aplicar_headers_seguranca(no_store=True)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def _escrever_evento(nome: str, dados: Mapping[str, Any]) -> None:
            bloco = (
                f"event: {nome}\n"
                f"data: {json.dumps(dados, ensure_ascii=False, separators=(',', ':'), default=str)}\n\n"
            ).encode("utf-8")
            self.wfile.write(bloco)
            self.wfile.flush()

        try:
            ops_ativo_sse = bool(self.server.bridge_ops is not None and not self.server.modo_somente_leitura)
            _escrever_evento(
                "hello",
                {
                    "status": "conectado",
                    "modo_somente_leitura": self.server.modo_somente_leitura,
                    "ops_ativo": ops_ativo_sse,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                },
            )
            if ops_ativo_sse and hasattr(self.server.bridge_ops, "obter_tick_inicial_sse"):
                try:
                    tick_ini = self.server.bridge_ops.obter_tick_inicial_sse()
                    _escrever_evento("telemetry_tick", tick_ini)
                except Exception as exc_ti:
                    logger.debug("[WEB-SSE] Tick inicial indisponível: %s", exc_ti)
            ultimo_hb = time.monotonic()
            while not self.server.sse.encerrado:
                try:
                    item = fila.get(timeout=0.5)
                except queue.Empty:
                    if (time.monotonic() - ultimo_hb) >= 10.0:
                        _escrever_evento(
                            "heartbeat",
                            {
                                "ts": datetime.now().strftime("%H:%M:%S"),
                                "calibracao_em_andamento": self.server.obter_estado_calibracao_murphy()["em_andamento"],
                            },
                        )
                        ultimo_hb = time.monotonic()
                    continue
                if item is None:
                    break
                ev_nome, ev_payload = item
                _escrever_evento(ev_nome, ev_payload)
        except (BrokenPipeError, ConnectionResetError, OSError):
            logger.debug("[WEB-SSE] Cliente SSE desconectado.")
        finally:
            self.server.sse.cancelar(fila)

    def do_GET(self) -> None:  # noqa: N802
        if not self._validar_host_anti_dns_rebinding():
            return
        parsed = urllib.parse.urlsplit(self.path)
        rota = parsed.path or "/"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        # 1) Troca segura de boot token -> Cookie HttpOnly; SameSite=Strict + 303 para /
        if rota == "/":
            tokens_qs = qs.get("token")
            if tokens_qs:
                cand = str(tokens_qs[0] or "").strip()
                if hmac.compare_digest(cand, self.server.boot_token):
                    sid, _ = self.server.criar_sessao_autenticada()
                    cookie_hdr = f"hm_session={sid}; HttpOnly; SameSite=Strict; Path=/"
                    self._enviar_bytes(
                        HTTPStatus.SEE_OTHER,
                        b"",
                        "text/plain; charset=utf-8",
                        headers_extras=[("Set-Cookie", cookie_hdr), ("Location", "/")],
                        no_store=True,
                    )
                    return
                self._enviar_bytes(
                    HTTPStatus.UNAUTHORIZED,
                    b"Token de boot invalido. Abra a URL autenticada impressa por 'python3 main.py web'.",
                    "text/plain; charset=utf-8",
                    no_store=True,
                )
                return

            sid = self._extrair_cookie_sessao()
            if not self.server.obter_csrf_sessao(sid):
                self._enviar_bytes(
                    HTTPStatus.UNAUTHORIZED,
                    (
                        "HIVEMIND Command Center — Acesso restrito a sessao local autenticada.\n"
                        "Abra a URL com token efemero exibida no terminal por 'python3 main.py web'.\n"
                    ).encode("utf-8"),
                    "text/plain; charset=utf-8",
                    no_store=True,
                )
                return
            self._servir_asset("index.html", no_store=True)
            return

        # 2) Assets estáticos sob allowlist estrita + sessão autenticada
        if rota.startswith("/assets/"):
            if self._exigir_sessao_e_csrf(exigir_csrf=False) is None:
                return
            nome_asset = rota[len("/assets/") :]
            if "/" in nome_asset or "\\" in nome_asset or ".." in nome_asset:
                self._enviar_erro_json(HTTPStatus.NOT_FOUND, "Asset inválido.")
                return
            self._servir_asset(nome_asset, no_store=False)
            return

        # 3) Stream SSE
        if rota == "/api/stream":
            self._servir_sse()
            return

        # 4) APIs REST GET (todas autenticadas por cookie e ?mode=ro)
        csrf_tok = self._exigir_sessao_e_csrf(exigir_csrf=False)
        if csrf_tok is None:
            return

        try:
            ops_ativo = bool(self.server.bridge_ops is not None and not self.server.modo_somente_leitura)
            if rota == "/api/session":
                warmup_info = (
                    self.server.bridge_ops.obter_warmup_estado()
                    if ops_ativo and hasattr(self.server.bridge_ops, "obter_warmup_estado")
                    else {
                        "status": "desativado_ro",
                        "fase": "somente_leitura",
                        "mensagem": (
                            "Modo --somente-leitura: motor LLM não instanciado."
                            if self.server.modo_somente_leitura
                            else "Bridge operacional não acoplado nesta instância."
                        ),
                        "duracao_ms": 0,
                        "modelo": "",
                        "modelo_planejador": "",
                    }
                )
                modelos_llm = (
                    self.server.bridge_ops.obter_modelos_llm()
                    if ops_ativo and hasattr(self.server.bridge_ops, "obter_modelos_llm")
                    else {"principal": "", "planejador": ""}
                )
                self._enviar_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "csrf_token": csrf_tok,
                        "modo_somente_leitura": self.server.modo_somente_leitura,
                        "ops_ativo": ops_ativo,
                        "escopo_adr": "ADR-029 (Command Center Completo · Abas 1-6)",
                        "db_path": self.server.db_path,
                        "url_base": self.server.url_base,
                        "warmup": warmup_info,
                        "modelos_llm": modelos_llm,
                        "calibracao_murphy": self.server.obter_estado_calibracao_murphy(),
                    },
                )
                return

            if rota == "/api/overview":
                dados = obter_overview_ro(
                    self.server.db_path,
                    modo_somente_leitura=self.server.modo_somente_leitura,
                    logs_dir=self.server.logs_dir,
                )
                dados["escopo_adr"] = "HMAS Command Center (MotherMind Nível 0 · Conselho · Missões · Dossiês · Governança)"
                dados["ops_ativo"] = ops_ativo
                dados["calibracao_murphy"] = self.server.obter_estado_calibracao_murphy()
                if ops_ativo and hasattr(self.server.bridge_ops, "obter_resumo_overview"):
                    dados["ops_resumo"] = self.server.bridge_ops.obter_resumo_overview()
                self._enviar_json(HTTPStatus.OK, dados)
                return

            if rota == "/api/hmas/status":
                self._enviar_json(
                    HTTPStatus.OK,
                    obter_status_hmas_ro(self.server.db_path),
                )
                return

            if rota == "/api/ops/state":
                if ops_ativo and hasattr(self.server.bridge_ops, "obter_estado_completo"):
                    self._enviar_json(HTTPStatus.OK, self.server.bridge_ops.obter_estado_completo())
                    return
                ov_ro = obter_overview_ro(
                    self.server.db_path,
                    modo_somente_leitura=self.server.modo_somente_leitura,
                    logs_dir=self.server.logs_dir,
                )
                ult_d = ov_ro.get("ultimo_dossie") or {}
                sup_passiva: Dict[str, Any] = {
                    "alvo": str(ult_d.get("alvo") or ""),
                    "dossie_id": ult_d.get("id"),
                    "portas_open": 0,
                    "portas_filtered": 0,
                    "banners": 0,
                    "rotas_web": 0,
                    "cves": 0,
                    "alertas_429": 0,
                    "alertas_403": 0,
                    "grafo": None,
                }
                if ult_d.get("id") is not None:
                    try:
                        resp_dos_ro = obter_dossie_completo_ro(self.server.db_path, str(ult_d["id"]))
                        dos_ro = (
                            resp_dos_ro.get("dossie")
                            if isinstance(resp_dos_ro.get("dossie"), dict)
                            else resp_dos_ro
                        )
                        grafo_ro = obter_grafo_dossie_ro(
                            self.server.db_path, str(ult_d["id"]), max_nos=48
                        )
                        sup_ext = dos_ro.get("superficie_externa") or []
                        sup_passiva["alvo"] = str(
                            dos_ro.get("alvo_canonico") or grafo_ro.get("alvo_canonico") or ult_d.get("alvo") or ""
                        )
                        sup_passiva["portas_open"] = sum(
                            1 for ep in sup_ext if str(ep.get("estado_porta") or "open").lower() != "filtered"
                        )
                        sup_passiva["portas_filtered"] = sum(
                            1 for ep in sup_ext if str(ep.get("estado_porta") or "open").lower() == "filtered"
                        )
                        sup_passiva["banners"] = sum(1 for ep in sup_ext if ep.get("versao") or ep.get("banner"))
                        sup_passiva["rotas_web"] = sum(
                            len(ep.get("rotas_web_descobertas") or []) for ep in sup_ext
                        )
                        cves_ro = resp_dos_ro.get("cves_offline")
                        if cves_ro is None:
                            cves_ro = grafo_ro.get("cves_offline") or []
                        sup_passiva["cves"] = len(cves_ro)
                        for ep in sup_ext:
                            sw = ep.get("superficie_web_resumo")
                            if isinstance(sw, dict):
                                sup_passiva["alertas_429"] += int(sw.get("http_429_count") or 0)
                                sup_passiva["alertas_403"] += int(sw.get("http_403_count") or 0)
                        sup_passiva["grafo"] = grafo_ro
                    except Exception as exc_sp:
                        logger.debug("[WEB-OPS-STATE] Hidratação passiva RO ignorada: %s", exc_sp)
                self._enviar_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "ops_ativo": False,
                        "modo_somente_leitura": self.server.modo_somente_leitura,
                        "motivo": (
                            "Motor LLM não instanciado em --somente-leitura. Inicie sem --somente-leitura "
                            "com Ollama ativo em 127.0.0.1:11434 para operações ReAct ao vivo."
                        ),
                        "telemetria": None,
                        "cards_react": {"thought": None, "action": None, "observation": None},
                        "turnos": [],
                        "superficie_viva": sup_passiva,
                        "llm_metricas_recentes": ov_ro.get("llm_metricas_recentes", []),
                    },
                )
                return

            if rota == "/api/dossies":
                alvo = str((qs.get("alvo") or [""])[0])
                modo = str((qs.get("modo") or [""])[0])
                lim = int((qs.get("limit") or ["100"])[0])
                self._enviar_json(
                    HTTPStatus.OK,
                    listar_dossies_ro(self.server.db_path, alvo=alvo, modo=modo, limit=lim),
                )
                return

            if rota == "/api/dossies/diff":
                id_a = str((qs.get("a") or [""])[0]).strip()
                id_b = str((qs.get("b") or [""])[0]).strip()
                if not id_a or not id_b:
                    self._enviar_erro_json(HTTPStatus.BAD_REQUEST, "Informe os parâmetros ?a=<id1>&b=<id2>.")
                    return
                self._enviar_json(
                    HTTPStatus.OK,
                    calcular_diff_dossies_ro(self.server.db_path, id_a, id_b),
                )
                return

            if rota.startswith("/api/dossies/"):
                resto = rota[len("/api/dossies/") :].strip("/")
                partes = resto.split("/")
                ident = urllib.parse.unquote(partes[0])
                if len(partes) == 1:
                    self._enviar_json(HTTPStatus.OK, obter_dossie_completo_ro(self.server.db_path, ident))
                    return
                if len(partes) == 2 and partes[1] == "grafo":
                    max_nos = int((qs.get("max_nos") or ["64"])[0])
                    self._enviar_json(
                        HTTPStatus.OK,
                        obter_grafo_dossie_ro(self.server.db_path, ident, max_nos=max_nos),
                    )
                    return

            if rota == "/api/ml/status":
                dados_ml = obter_status_ml_detalhado_ro(self.server.db_path)
                dados_ml["calibracao_murphy"] = self.server.obter_estado_calibracao_murphy()
                self._enviar_json(HTTPStatus.OK, dados_ml)
                return

            if rota == "/api/ml/checkpoints":
                dados_ml = obter_status_ml_detalhado_ro(self.server.db_path)
                self._enviar_json(HTTPStatus.OK, {"checkpoints": dados_ml["checkpoints"]})
                return

            if rota == "/api/labs/status":
                self._enviar_json(HTTPStatus.OK, obter_status_labs_ro(self.server.db_path))
                return

            if rota == "/api/cve/status":
                self._enviar_json(HTTPStatus.OK, obter_cve_status_ro(self.server.db_path))
                return

            if rota == "/api/cve/search":
                q = str((qs.get("q") or [""])[0])
                versao = str((qs.get("versao") or [""])[0])
                self._enviar_json(
                    HTTPStatus.OK,
                    buscar_cves_ro(self.server.db_path, termo=q, versao=versao),
                )
                return

            if rota == "/api/tools":
                self._enviar_json(HTTPStatus.OK, obter_arsenal_ro(self.server.db_path))
                return

            if rota == "/api/policies":
                self._enviar_json(HTTPStatus.OK, obter_politicas_ro(self.server.db_path))
                return

            if rota == "/api/policies/config":
                self._enviar_json(
                    HTTPStatus.OK,
                    {"config_colonia": obter_politicas_ro(self.server.db_path)["config_colonia"]},
                )
                return

            if rota == "/api/missions":
                estado_f = str((qs.get("estado") or [""])[0]).strip() or None
                lim = int((qs.get("limit") or ["50"])[0])
                dados_m = listar_missoes_ro(
                    self.server.db_path,
                    estado_fsm=estado_f,
                    limite=lim,
                )
                dados_m["ativas"] = self.server.gerenciador_missoes.listar_ativas()
                self._enviar_json(HTTPStatus.OK, dados_m)
                return

            if rota == "/api/missions/jobs":
                lim_j = int((qs.get("limit") or ["32"])[0])
                self._enviar_json(
                    HTTPStatus.OK,
                    {"ok": True, "jobs": self.server.gerenciador_missoes.listar_jobs(limite=lim_j)},
                )
                return

            if rota.startswith("/api/missions/jobs/"):
                jid = urllib.parse.unquote(rota[len("/api/missions/jobs/") :].strip("/"))
                if jid and "/" not in jid:
                    self._enviar_json(
                        HTTPStatus.OK,
                        {"ok": True, "job": self.server.gerenciador_missoes.obter_job(jid)},
                    )
                    return

            if rota.startswith("/api/missions/"):
                resto_m = rota[len("/api/missions/") :].strip("/")
                partes_m = [p for p in resto_m.split("/") if p]
                if len(partes_m) == 1:
                    mid = urllib.parse.unquote(partes_m[0])
                    res_m = obter_missao_ro(self.server.db_path, mid)
                    res_m["em_execucao"] = self.server.gerenciador_missoes.esta_em_execucao(mid)
                    self._enviar_json(HTTPStatus.OK, res_m)
                    return
                if len(partes_m) == 2 and partes_m[1] == "report":
                    mid = urllib.parse.unquote(partes_m[0])
                    res_rep = obter_relatorio_missao_ro(self.server.db_path, mid)
                    res_rep["em_execucao"] = self.server.gerenciador_missoes.esta_em_execucao(mid)
                    self._enviar_json(HTTPStatus.OK, res_rep)
                    return
                if len(partes_m) == 2 and partes_m[1] == "artifacts":
                    mid = urllib.parse.unquote(partes_m[0])
                    res_art = obter_artefatos_missao_ro(self.server.db_path, mid)
                    self._enviar_json(HTTPStatus.OK, res_art)
                    return

            if rota == "/api/logs/sessions":
                self._enviar_json(
                    HTTPStatus.OK,
                    listar_sessoes_logs_ro(self.server.db_path, logs_dir=self.server.logs_dir),
                )
                return

            if rota.startswith("/api/logs/sessions/"):
                nome = urllib.parse.unquote(rota[len("/api/logs/sessions/") :])
                cat = str((qs.get("categoria") or [""])[0])
                busca = str((qs.get("q") or [""])[0])
                lim = int((qs.get("limit") or ["300"])[0])
                self._enviar_json(
                    HTTPStatus.OK,
                    ler_sessao_jsonl_ro(
                        nome,
                        logs_dir=self.server.logs_dir,
                        categoria=cat,
                        busca=busca,
                        limite=lim,
                    ),
                )
                return

            self._enviar_erro_json(HTTPStatus.NOT_FOUND, f"Endpoint GET desconhecido: {rota}")
        except FileNotFoundError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except LookupError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except ValueError as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            logger.error("[WEB-GET] Erro interno em %s: %s", rota, exc)
            self._enviar_erro_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}")

    def do_POST(self) -> None:  # noqa: N802
        if not self._validar_host_anti_dns_rebinding():
            return
        parsed = urllib.parse.urlsplit(self.path)
        rota = parsed.path or "/"

        # `/api/cve/test-banner` é somente leitura (não grava no DB), exige CSRF mas permite --somente-leitura.
        # Rotas `/api/ops/*` exigem sessão + CSRF + Origin e retornam 409 Conflict explícito em --somente-leitura.
        eh_ro_post = rota == "/api/cve/test-banner"
        eh_rota_ops = rota in (
            "/api/ops/prompt",
            "/api/ops/abort",
            "/api/ops/colony/pause",
            "/api/ops/colony/resume",
        )
        if (
            self._exigir_sessao_e_csrf(
                exigir_csrf=True,
                exigir_escrita=(not eh_ro_post and not eh_rota_ops),
            )
            is None
        ):
            return

        max_b = MAX_BYTES_IMPORT_CVE if rota == "/api/cve/import" else MAX_BYTES_JSON_PADRAO
        body, ok_body = self._ler_json_body(max_bytes=max_b)
        if not ok_body:
            return
        if not isinstance(body, Mapping) and rota != "/api/cve/import":
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, "Corpo JSON deve ser um objeto.")
            return

        try:
            if eh_rota_ops:
                assert isinstance(body, Mapping)
                if self.server.modo_somente_leitura or self.server.bridge_ops is None:
                    self._enviar_erro_json(
                        HTTPStatus.CONFLICT,
                        (
                            "Motor LLM desativado em --somente-leitura: operações ativas exigem "
                            "iniciar o Command Center sem --somente-leitura com Ollama ativo em 127.0.0.1:11434."
                        ),
                        codigo="READ_ONLY_LLM_DISABLED",
                    )
                    return

                if rota == "/api/ops/prompt":
                    texto_p = str(body.get("texto", ""))
                    postura_p = body.get("postura")
                    modo_web_p = body.get("modo_web")
                    res_p = self.server.bridge_ops.submeter_prompt(
                        texto_p,
                        postura=str(postura_p) if postura_p is not None else None,
                        modo_web=str(modo_web_p) if modo_web_p is not None else None,
                    )
                    self._enviar_json(HTTPStatus.ACCEPTED, res_p)
                    return

                if rota == "/api/ops/abort":
                    motivo_ab = str(body.get("motivo") or "COMMAND_CENTER_ABORT")
                    res_ab = self.server.bridge_ops.abortar_operacao(motivo=motivo_ab)
                    self._enviar_json(HTTPStatus.OK, res_ab)
                    return

                if rota == "/api/ops/colony/pause":
                    self._enviar_json(HTTPStatus.OK, self.server.bridge_ops.pausar_colonia())
                    return

                if rota == "/api/ops/colony/resume":
                    self._enviar_json(HTTPStatus.OK, self.server.bridge_ops.retomar_colonia())
                    return
            if rota == "/api/cve/test-banner":
                assert isinstance(body, Mapping)
                res = testar_banner_ro(
                    self.server.db_path,
                    str(body.get("texto", "")),
                    porta=int(body.get("porta", 0) or 0),
                    proto=str(body.get("proto", "tcp") or "tcp"),
                )
                self._enviar_json(HTTPStatus.OK, res)
                return

            if rota == "/api/cve/import":
                if isinstance(body, Mapping) and "payload" in body:
                    payload_cve = body["payload"]
                    nome_orig = str(body.get("arquivo") or "upload_local.json")
                else:
                    payload_cve = body
                    nome_orig = "upload_local.json"
                res_imp = importar_cves_payload(
                    self.server.db_path,
                    payload_cve,
                    nome_origem=nome_orig,
                )
                self.server.sse.publicar("cve_imported", res_imp)
                self._enviar_json(HTTPStatus.OK, {"ok": True, **res_imp})
                return

            if rota.startswith("/api/dossies/") and rota.endswith("/export-obsidian"):
                assert isinstance(body, Mapping)
                ident = urllib.parse.unquote(rota[len("/api/dossies/") : -len("/export-obsidian")].strip("/"))
                res_exp = exportar_dossie_para_obsidian_ro(
                    self.server.db_path,
                    ident,
                    pasta_vault=self.server.vault_dir,
                )
                self.server.sse.publicar("obsidian_exported", res_exp)
                self._enviar_json(HTTPStatus.OK, {"ok": True, **res_exp})
                return

            if rota == "/api/policies":
                assert isinstance(body, Mapping)
                regra = criar_regra_policy(self.server.db_path, body)
                self.server.sse.publicar("policy_updated", {"acao": "criar", "regra": regra})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("policy")
                self._enviar_json(HTTPStatus.CREATED, {"ok": True, "regra": regra})
                return

            if rota == "/api/policies/clear":
                assert isinstance(body, Mapping)
                if not bool(body.get("confirmar", False)):
                    self._enviar_erro_json(
                        HTTPStatus.BAD_REQUEST,
                        "Limpeza total exige {'confirmar': true} explícito.",
                    )
                    return
                res_clr = limpar_regras_policy(self.server.db_path)
                self.server.sse.publicar("policy_updated", {"acao": "limpar", **res_clr})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("policy")
                self._enviar_json(HTTPStatus.OK, {"ok": True, **res_clr})
                return

            if rota == "/api/ml/rollback":
                assert isinstance(body, Mapping)
                if not bool(body.get("confirmar", False)):
                    self._enviar_erro_json(
                        HTTPStatus.BAD_REQUEST,
                        "Rollback de checkpoint exige {'confirmar': true} explícito.",
                    )
                    return
                ckpt_raw = body.get("checkpoint_id")
                ckpt_id = int(ckpt_raw) if ckpt_raw is not None and str(ckpt_raw).strip() != "" else None
                res_rb = restaurar_checkpoint_triade(self.server.db_path, checkpoint_id=ckpt_id)
                self.server.sse.publicar("ml_updated", {"acao": "rollback", **res_rb})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("rollback")
                self._enviar_json(HTTPStatus.OK, {"ok": True, **res_rb})
                return

            if rota == "/api/missions":
                assert isinstance(body, Mapping)
                if "auto_aprovar" in body and body.get("auto_aprovar"):
                    self._enviar_erro_json(
                        HTTPStatus.BAD_REQUEST,
                        "Parâmetro 'auto_aprovar' é proibido pela governança da HIVEMIND (ADR-048/ADR-050). "
                        "Use revisão explícita por SHA-256 ou plano_arquivo + confirmar_hash.",
                        codigo="AUTO_APROVAR_PROIBIDO",
                    )
                    return
                ctx_m = self.server.obter_contexto_missoes()
                dossie_raw = body.get("dossie_id")
                if isinstance(dossie_raw, bool):
                    raise ValueError("dossie_id não pode ser booleano.")
                dossie_id_val = int(dossie_raw) if dossie_raw is not None and str(dossie_raw).strip() != "" else None
                timeout_raw = body.get("timeout_s")
                if isinstance(timeout_raw, bool):
                    raise ValueError("timeout_s não pode ser booleano.")
                timeout_val = float(timeout_raw) if timeout_raw is not None and str(timeout_raw).strip() != "" else None
                postura_body = str(body.get("postura") or "").strip()
                sincrono_ini = bool(body.get("sincrono", False))
                idemp_key = str(self.headers.get("Idempotency-Key") or body.get("idempotency_key") or "").strip() or None
                cortex_in = str(body.get("cortex_db_path") or "").strip() or None
                if not sincrono_ini:
                    res_job_ini = self.server.gerenciador_missoes.submeter_job_iniciar(
                        url=body.get("url"),
                        arquivo=body.get("arquivo"),
                        enunciado=body.get("enunciado"),
                        enunciado_arquivo=body.get("enunciado_arquivo"),
                        dossie_id=dossie_id_val,
                        plano_arquivo=body.get("plano_arquivo"),
                        confirmar_hash=body.get("confirmar_hash"),
                        postura=postura_body or "RED",
                        postura_forcada=bool(postura_body),
                        somente_ingestao=bool(body.get("somente_ingestao", False)),
                        ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                        modelo=str(body.get("modelo") or ""),
                        modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                        timeout_s=timeout_val,
                        cortex_db_path=cortex_in,
                        idempotency_key=idemp_key,
                    )
                    self._enviar_json(HTTPStatus.ACCEPTED, res_job_ini)
                    return
                res_ini = iniciar_missao(
                    self.server.db_path,
                    url=body.get("url"),
                    arquivo=body.get("arquivo"),
                    enunciado=body.get("enunciado"),
                    enunciado_arquivo=body.get("enunciado_arquivo"),
                    dossie_id=dossie_id_val,
                    plano_arquivo=body.get("plano_arquivo"),
                    confirmar_hash=body.get("confirmar_hash"),
                    postura=postura_body or "RED",
                    postura_forcada=bool(postura_body),
                    somente_ingestao=bool(body.get("somente_ingestao", False)),
                    ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                    modelo=str(body.get("modelo") or ""),
                    modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                    timeout_s=timeout_val,
                    cortex_db_path=cortex_in,
                    publicar_sse=self.server.gerenciador_missoes.publicar_sse,
                )
                if res_ini.get("ok"):
                    self._enviar_json(HTTPStatus.CREATED, res_ini)
                elif res_ini.get("bloqueado_politica_local"):
                    self._enviar_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            **res_ini,
                            "erro": "Leitura bloqueada pela política local do PolicyEngine.",
                            "codigo": "POLITICA_LOCAL_BLOQUEADA",
                        },
                    )
                else:
                    self._enviar_json(HTTPStatus.OK, res_ini)
                return

            if rota.startswith("/api/missions/"):
                assert isinstance(body, Mapping)
                resto_mp = rota[len("/api/missions/") :].strip("/")
                partes_mp = [p for p in resto_mp.split("/") if p]
                if len(partes_mp) == 2:
                    mid = urllib.parse.unquote(partes_mp[0])
                    acao_m = partes_mp[1]
                    ctx_m = self.server.obter_contexto_missoes()
                    idemp_key = str(self.headers.get("Idempotency-Key") or body.get("idempotency_key") or "").strip() or None

                    if acao_m == "manual":
                        timeout_raw = body.get("timeout_s")
                        if isinstance(timeout_raw, bool):
                            raise ValueError("timeout_s não pode ser booleano.")
                        timeout_val = float(timeout_raw) if timeout_raw is not None and str(timeout_raw).strip() != "" else None
                        sincrono_man = bool(body.get("sincrono", False))
                        if not sincrono_man:
                            res_job_man = self.server.gerenciador_missoes.submeter_job_manual(
                                mid,
                                str(body.get("enunciado") or ""),
                                somente_ingestao=bool(body.get("somente_ingestao", False)),
                                ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                                modelo=str(body.get("modelo") or ""),
                                modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                                timeout_s=timeout_val,
                                idempotency_key=idemp_key,
                            )
                            self._enviar_json(HTTPStatus.ACCEPTED, res_job_man)
                            return
                        res_man = fornecer_enunciado_missao(
                            self.server.db_path,
                            mid,
                            str(body.get("enunciado") or ""),
                            somente_ingestao=bool(body.get("somente_ingestao", False)),
                            ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                            modelo=str(body.get("modelo") or ""),
                            modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                            timeout_s=timeout_val,
                            publicar_sse=self.server.gerenciador_missoes.publicar_sse,
                        )
                        self._enviar_json(HTTPStatus.OK, res_man)
                        return

                    if acao_m == "edit":
                        desab = body.get("desabilitar_tarefas") or ()
                        hab = body.get("habilitar_tarefas") or ()
                        if isinstance(desab, str):
                            desab = [x.strip() for x in desab.split(",") if x.strip()]
                        if isinstance(hab, str):
                            hab = [x.strip() for x in hab.split(",") if x.strip()]
                        ms_raw = body.get("max_spores")
                        if isinstance(ms_raw, bool):
                            raise ValueError("max_spores não pode ser booleano.")
                        tt_raw = body.get("timeout_total_s")
                        if isinstance(tt_raw, bool):
                            raise ValueError("timeout_total_s não pode ser booleano.")
                        perm_blue_raw = body.get("permitir_remediacao_blue")
                        if perm_blue_raw is not None and not isinstance(perm_blue_raw, bool):
                            raise ValueError("permitir_remediacao_blue deve ser booleano.")
                        risco_max_raw = body.get("risco_operacional_max")
                        res_ed = editar_missao(
                            self.server.db_path,
                            mid,
                            desabilitar_tarefas=list(desab),
                            habilitar_tarefas=list(hab),
                            max_spores=int(ms_raw) if ms_raw is not None and str(ms_raw).strip() != "" else None,
                            timeout_total_s=float(tt_raw) if tt_raw is not None and str(tt_raw).strip() != "" else None,
                            postura=str(body.get("postura")).strip() if body.get("postura") else None,
                            risco_operacional_max=str(risco_max_raw).strip() if risco_max_raw else None,
                            permitir_remediacao_blue=perm_blue_raw,
                            reexecutar_preflight=bool(body.get("reexecutar_preflight", False)),
                            publicar_sse=self.server.gerenciador_missoes.publicar_sse,
                        )
                        self._enviar_json(HTTPStatus.OK, res_ed)
                        return

                    if acao_m == "replan":
                        timeout_raw = body.get("timeout_s")
                        if isinstance(timeout_raw, bool):
                            raise ValueError("timeout_s não pode ser booleano.")
                        timeout_val = float(timeout_raw) if timeout_raw is not None and str(timeout_raw).strip() != "" else None
                        cortex_rep = str(body.get("cortex_db_path") or "").strip() or None
                        sincrono_rep = bool(body.get("sincrono", False))
                        if not sincrono_rep:
                            res_job_rep = self.server.gerenciador_missoes.submeter_job_replan(
                                mid,
                                str(body.get("feedback") or ""),
                                ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                                modelo=str(body.get("modelo") or ""),
                                modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                                timeout_s=timeout_val,
                                cortex_db_path=cortex_rep,
                                idempotency_key=idemp_key,
                            )
                            self._enviar_json(HTTPStatus.ACCEPTED, res_job_rep)
                            return
                        res_rep = replanejar_missao(
                            self.server.db_path,
                            mid,
                            str(body.get("feedback") or ""),
                            ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                            modelo=str(body.get("modelo") or ""),
                            modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                            timeout_s=timeout_val,
                            cortex_db_path=cortex_rep,
                            publicar_sse=self.server.gerenciador_missoes.publicar_sse,
                        )
                        self._enviar_json(HTTPStatus.OK, res_rep)
                        return

                    if acao_m == "approve":
                        sha_in = str(body.get("sha256") or "").strip()
                        res_ap = aprovar_missao(
                            self.server.db_path,
                            mid,
                            sha_in,
                            publicar_sse=self.server.gerenciador_missoes.publicar_sse,
                        )
                        self._enviar_json(HTTPStatus.OK, res_ap)
                        return

                    if acao_m == "execute":
                        sincrono = bool(body.get("sincrono", False))
                        salvar_dos = bool(body.get("salvar_dossie", False))
                        dw_raw = body.get("sondas_web_dir")
                        dh_raw = body.get("sondas_host_dir")
                        dw = Path(str(dw_raw)).expanduser().resolve() if dw_raw else None
                        dh = Path(str(dh_raw)).expanduser().resolve() if dh_raw else None
                        to_llm_raw = body.get("timeout_llm_s")
                        if isinstance(to_llm_raw, bool):
                            raise ValueError("timeout_llm_s não pode ser booleano.")
                        to_llm_val = (
                            float(to_llm_raw)
                            if to_llm_raw is not None and str(to_llm_raw).strip() != ""
                            else None
                        )
                        cortex_ex = str(body.get("cortex_db_path") or "").strip() or None
                        motor_ooda_ex = str(body.get("motor_ooda") or "mothermind").strip().lower()
                        ssh_map_ex = construir_ssh_configs_de_payload(body)
                        hab_ooda_ex = bool(body.get("habilitar_ooda_llm", True))
                        hab_sint_ex = bool(body.get("habilitar_sintetizador", True))
                        res_ex = self.server.gerenciador_missoes.iniciar_execucao(
                            mid,
                            salvar_dossie=salvar_dos,
                            sincrono=sincrono,
                            diretorio_sondas_web=dw,
                            diretorio_sondas_host=dh,
                            coordenador_ml=ctx_m.get("coordenador_ml"),
                            ollama_endpoint=body.get("ollama_endpoint") or ctx_m.get("ollama_endpoint"),
                            modelo=str(body.get("modelo") or ""),
                            modelo_sessao_ativo=str(ctx_m.get("modelo_sessao_ativo") or ""),
                            timeout_llm_s=to_llm_val,
                            cortex_db_path=cortex_ex,
                            dual_model=bool(body.get("dual_model", False)),
                            motor_ooda=motor_ooda_ex,
                            ssh_configs_por_alvo=ssh_map_ex or None,
                            habilitar_ooda_llm=hab_ooda_ex,
                            habilitar_sintetizador=hab_sint_ex,
                            idempotency_key=idemp_key,
                        )
                        self._enviar_json(
                            HTTPStatus.OK if sincrono else HTTPStatus.ACCEPTED,
                            res_ex,
                        )
                        return

                    if acao_m == "remediate":
                        sincrono_rem = bool(body.get("sincrono", False))
                        porta_rem_raw = body.get("porta")
                        if isinstance(porta_rem_raw, bool):
                            raise ValueError("porta não pode ser booleana.")
                        porta_rem = (
                            int(porta_rem_raw)
                            if porta_rem_raw is not None and str(porta_rem_raw).strip() != ""
                            else None
                        )
                        to_rem_raw = body.get("timeout_s")
                        if isinstance(to_rem_raw, bool):
                            raise ValueError("timeout_s não pode ser booleano.")
                        to_rem = (
                            float(to_rem_raw)
                            if to_rem_raw is not None and str(to_rem_raw).strip() != ""
                            else None
                        )
                        ssh_map_rem = construir_ssh_configs_de_payload(body)
                        ssh_cfg_rem = next(iter(ssh_map_rem.values()), None) if ssh_map_rem else None
                        dh_rem_raw = body.get("sondas_host_dir")
                        dh_rem = Path(str(dh_rem_raw)).expanduser().resolve() if dh_rem_raw else None
                        dr_rem_raw = body.get("receitas_blue_dir")
                        dr_rem = Path(str(dr_rem_raw)).expanduser().resolve() if dr_rem_raw else None
                        cofre_rem_raw = body.get("cofre_dir")
                        res_rem = self.server.gerenciador_missoes.iniciar_remediacao(
                            mid,
                            receita_id=str(body.get("receita_id") or "").strip(),
                            caminho_alvo=str(body.get("caminho_alvo") or "").strip(),
                            alvo_recurso=str(body.get("alvo_recurso") or "").strip() or None,
                            porta=porta_rem,
                            parametros_patch=(
                                dict(body.get("parametros_patch"))
                                if isinstance(body.get("parametros_patch"), Mapping)
                                else None
                            ),
                            sonda_verificacao_spec=body.get("sonda_verificacao_spec"),
                            sonda_verificacao_id=str(body.get("sonda_verificacao_id") or "").strip(),
                            evidencia_antes_sha256=str(body.get("evidencia_antes_sha256") or "").strip(),
                            rollback_se_incompleta=bool(body.get("rollback_se_incompleta", True)),
                            ssh_config=ssh_cfg_rem,
                            sincrono=sincrono_rem,
                            timeout_s=to_rem,
                            cortex_db_path=str(body.get("cortex_db_path") or "").strip() or None,
                            diretorio_cofre=str(cofre_rem_raw).strip() if cofre_rem_raw else None,
                            diretorio_receitas=dr_rem,
                            diretorio_sondas_host=dh_rem,
                            idempotency_key=idemp_key,
                        )
                        self._enviar_json(
                            HTTPStatus.OK if sincrono_rem else HTTPStatus.ACCEPTED,
                            res_rem,
                        )
                        return

                    if acao_m == "abort":
                        motivo_ab = str(body.get("motivo") or "Cancelado pelo operador via Web")
                        res_ab = self.server.gerenciador_missoes.solicitar_aborto(mid, motivo=motivo_ab)
                        self._enviar_json(HTTPStatus.OK, res_ab)
                        return

            if rota == "/api/ml/calibrar-murphy":
                assert isinstance(body, Mapping)
                alvo_s = int(body.get("alvo_sinais", 20) or 20)
                max_c = int(body.get("max_ciclos", 25) or 25)
                estado = self.server.iniciar_calibracao_murphy_async(
                    alvo_sinais=alvo_s,
                    max_ciclos=max_c,
                )
                self._enviar_json(HTTPStatus.ACCEPTED, {"ok": True, "calibracao": estado})
                return

            self._enviar_erro_json(HTTPStatus.NOT_FOUND, f"Endpoint POST desconhecido: {rota}")
        except ErroAprovacaoEstrategia as exc:
            self._enviar_erro_json(HTTPStatus.FORBIDDEN, str(exc), codigo="APPROVAL_OR_POLICY_REJECTED")
        except ErroLLMPlanejadorIndisponivel as exc:
            self._enviar_erro_json(HTTPStatus.SERVICE_UNAVAILABLE, str(exc), codigo="LLM_UNAVAILABLE")
        except ErroTransicaoFSMInvalida as exc:
            self._enviar_erro_json(HTTPStatus.CONFLICT, str(exc), codigo="INVALID_FSM_TRANSITION")
        except ErroValidacaoEstrategia as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, str(exc), codigo="STRATEGY_VALIDATION_ERROR")
        except ErroConflitoOperacionalWeb as exc:
            self._enviar_erro_json(HTTPStatus.CONFLICT, str(exc), codigo=exc.codigo)
        except FileNotFoundError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except RuntimeError as exc:
            self._enviar_erro_json(HTTPStatus.CONFLICT, str(exc))
        except LookupError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except ValueError as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            logger.error("[WEB-POST] Erro interno em %s: %s", rota, exc)
            self._enviar_erro_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}")

    def do_PUT(self) -> None:  # noqa: N802
        if not self._validar_host_anti_dns_rebinding():
            return
        if self._exigir_sessao_e_csrf(exigir_csrf=True, exigir_escrita=True) is None:
            return
        parsed = urllib.parse.urlsplit(self.path)
        rota = parsed.path or "/"
        body, ok_body = self._ler_json_body(max_bytes=MAX_BYTES_JSON_PADRAO)
        if not ok_body:
            return
        if not isinstance(body, Mapping):
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, "Corpo JSON deve ser um objeto.")
            return

        try:
            if rota == "/api/policies/config":
                cfg = atualizar_config_colonia_policy(self.server.db_path, body)
                self.server.sse.publicar("policy_updated", {"acao": "config", "config_colonia": cfg})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("config")
                self._enviar_json(HTTPStatus.OK, {"ok": True, "config_colonia": cfg})
                return

            if rota.startswith("/api/policies/"):
                ident = urllib.parse.unquote(rota[len("/api/policies/") :].strip("/"))
                regra = editar_regra_policy(self.server.db_path, ident, body)
                self.server.sse.publicar("policy_updated", {"acao": "editar", "regra": regra})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("policy")
                self._enviar_json(HTTPStatus.OK, {"ok": True, "regra": regra})
                return

            self._enviar_erro_json(HTTPStatus.NOT_FOUND, f"Endpoint PUT desconhecido: {rota}")
        except LookupError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except ValueError as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            logger.error("[WEB-PUT] Erro interno em %s: %s", rota, exc)
            self._enviar_erro_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}")

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._validar_host_anti_dns_rebinding():
            return
        if self._exigir_sessao_e_csrf(exigir_csrf=True, exigir_escrita=True) is None:
            return
        parsed = urllib.parse.urlsplit(self.path)
        rota = parsed.path or "/"
        try:
            if rota.startswith("/api/policies/"):
                ident = urllib.parse.unquote(rota[len("/api/policies/") :].strip("/"))
                res = remover_regra_policy(self.server.db_path, ident)
                self.server.sse.publicar("policy_updated", {"acao": "remover", **res})
                if self.server.bridge_ops is not None and hasattr(self.server.bridge_ops, "sincronizar_pos_mutacao_db"):
                    self.server.bridge_ops.sincronizar_pos_mutacao_db("policy")
                self._enviar_json(HTTPStatus.OK, {"ok": True, **res})
                return
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, f"Endpoint DELETE desconhecido: {rota}")
        except LookupError as exc:
            self._enviar_erro_json(HTTPStatus.NOT_FOUND, str(exc))
        except ValueError as exc:
            self._enviar_erro_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            logger.error("[WEB-DELETE] Erro interno em %s: %s", rota, exc)
            self._enviar_erro_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}")


def criar_servidor_command_center(
    *,
    host: str = "127.0.0.1",
    port: int = PORTA_PADRAO_WEB,
    porta_explicita: bool = False,
    db_path: Optional[str] = None,
    modo_somente_leitura: bool = False,
    logs_dir: Optional[Path | str] = None,
    vault_dir: Optional[str] = None,
    assets_dir: Optional[Path | str] = None,
    boot_token: Optional[str] = None,
    bridge_ops: Optional[Any] = None,
) -> HivemindCommandCenterServer:
    """Instancia `HivemindCommandCenterServer` validando IPv4 loopback e porta disponível."""
    host_ok = validar_host_loopback_estrito(host)
    db_resolvido = resolver_caminho_db_padrao(db_path)
    porta_ini = int(port)
    if porta_ini < 0 or porta_ini > 65535:
        raise ValueError(f"Porta fora do intervalo permitido (0..65535): {porta_ini}")

    if porta_ini == 0 or porta_explicita:
        return HivemindCommandCenterServer(
            (host_ok, porta_ini),
            db_path=db_resolvido,
            modo_somente_leitura=modo_somente_leitura,
            logs_dir=logs_dir,
            vault_dir=vault_dir,
            assets_dir=assets_dir,
            boot_token=boot_token,
            bridge_ops=bridge_ops,
        )

    ultimo_erro: Optional[OSError] = None
    for cand_porta in range(porta_ini, min(65535, porta_ini + 21)):
        try:
            return HivemindCommandCenterServer(
                (host_ok, cand_porta),
                db_path=db_resolvido,
                modo_somente_leitura=modo_somente_leitura,
                logs_dir=logs_dir,
                vault_dir=vault_dir,
                assets_dir=assets_dir,
                boot_token=boot_token,
                bridge_ops=bridge_ops,
            )
        except OSError as exc:
            ultimo_erro = exc
            if exc.errno not in (98, 48, 10048) and not isinstance(exc, socket.error):
                raise
    raise OSError(
        f"Nenhuma porta livre entre {porta_ini} e {min(65535, porta_ini + 20)} em {host_ok}: {ultimo_erro}"
    )


__all__ = [
    "GerenciadorSSE",
    "HivemindCommandCenterServer",
    "PORTA_PADRAO_WEB",
    "criar_servidor_command_center",
    "validar_host_loopback_estrito",
]
