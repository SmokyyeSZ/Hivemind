"""
========================================================================================
HIVEMIND — SUBSISTEMA DE CHAT DESKTOP COM OLLAMA
Arquivo: Pet/chat_window.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Inferência Não Bloqueante: Executada em QThread dedicada com retorno via pyqtSignal.
2. Formatação HTML em QTextEdit: Usuário (#ffffff) e Pet (#ff6b6b).
3. Histórico Volátil: Mantido estritamente em RAM (list[dict]), zero persistência em disco.
4. Resiliência: Timeout ou ausência de Ollama exibe aviso técnico sem crash da UI.
========================================================================================
"""

from __future__ import annotations

import json
import logging
import socket
import time
from typing import Any, Dict, List, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

try:
    import requests
    TEM_REQUESTS = True
except ImportError:
    TEM_REQUESTS = False
    requests = None  # type: ignore

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QCloseEvent, QFont
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

logger = logging.getLogger("Hivemind.ChatWindow")


def _eh_url_loopback(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    return host in {"127.0.0.1", "localhost", "::1"}


# HIVEMIND-PET-FIX-BUG4: Worker robusto com tratamento exaustivo de exceções e timeouts
class OllamaThread(QThread):
    """Worker em segundo plano para inferência REST com o Ollama sem travar a interface Qt."""

    resposta_recebida = pyqtSignal(str)
    erro_ocorrido = pyqtSignal(str)

    def __init__(
        self,
        modelo: str,
        historico_mensagens: List[Dict[str, str]],
        endpoint_url: str = "http://127.0.0.1:11434",
        system_prompt: str = "",
        timeout_segundos: float = 60.0,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.endpoint_url = endpoint_url.rstrip("/")
        self.modelo = modelo
        self.historico = list(historico_mensagens)
        self.system_prompt = system_prompt
        self.timeout = timeout_segundos

    def run(self) -> None:
        mensagens = []
        if self.system_prompt:
            mensagens.append({"role": "system", "content": self.system_prompt})
        mensagens.extend(self.historico)

        payload = {
            "model": self.modelo,
            "messages": mensagens,
            "stream": False,
        }
        url = f"{self.endpoint_url}/api/chat"
        loopback = _eh_url_loopback(url)

        try:
            if TEM_REQUESTS and requests is not None:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    with sessao.post(url, json=payload, timeout=self.timeout) as resp:
                        resp.raise_for_status()
                        dados = resp.json()
                conteudo = dados["message"]["content"]
                self.resposta_recebida.emit(conteudo)
            else:
                corpo = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(
                    url,
                    data=corpo,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if loopback
                    else urllib.request.build_opener()
                )
                with opener.open(req, timeout=self.timeout) as resp:
                    dados = json.loads(resp.read().decode("utf-8"))
                    conteudo = dados["message"]["content"]
                    self.resposta_recebida.emit(conteudo)
        except (TimeoutError, socket.timeout) as exc:
            logger.debug("Timeout na inferência Ollama (%s): %s", url, exc)
            self.erro_ocorrido.emit(f"Timeout: Ollama não respondeu em {self.timeout:g}s.")
        except urllib.error.HTTPError as exc:
            self.erro_ocorrido.emit(f"Erro HTTP do Ollama ({exc.code}): {exc.reason}")
        except urllib.error.URLError as exc:
            if isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout)):
                self.erro_ocorrido.emit(f"Timeout: Ollama não respondeu em {self.timeout:g}s.")
            else:
                self.erro_ocorrido.emit("Ollama indisponível — verifique se 'ollama serve' está rodando.")
        except KeyError as e:
            self.erro_ocorrido.emit(f"Resposta inesperada do Ollama: campo ausente {e}")
        except Exception as e:
            if TEM_REQUESTS and requests is not None:
                if isinstance(e, requests.exceptions.Timeout):
                    self.erro_ocorrido.emit(f"Timeout: Ollama não respondeu em {self.timeout:g}s.")
                    return
                if isinstance(e, requests.exceptions.HTTPError):
                    status = getattr(getattr(e, "response", None), "status_code", "?")
                    self.erro_ocorrido.emit(f"Erro HTTP do Ollama ({status}): {e}")
                    return
                if isinstance(e, requests.exceptions.ConnectionError):
                    self.erro_ocorrido.emit("Ollama indisponível — verifique se 'ollama serve' está rodando.")
                    return
            self.erro_ocorrido.emit(f"Erro inesperado: {type(e).__name__}: {e}")


class ChatWindow(QWidget):
    """
    Janela desktop de chat dedicada com histórico estilizado e conexão local com Ollama.
    """

    SYSTEM_PROMPT_DESKTOP = (
        "Você é o Pet Sentinela Simbionte do HIVEMIND (UFU/FACOM), um fungo entomopatogênico senciente "
        "que habita o desktop do operador. Você é inteligente, protetor, ligeiramente enigmático e "
        "comenta com humor biológico e metáforas miceliais sobre as ações e o ambiente do computador. "
        "Responda sempre em português, de forma concisa (máximo 3 frases)."
    )

    def __init__(
        self,
        nome_pet: str = "Cordy",
        modelo: str = "mothermind",
        endpoint_url: str = "http://127.0.0.1:11434",
    ) -> None:
        super().__init__()
        self.nome_pet = nome_pet
        self.modelo = modelo
        self.endpoint_url = endpoint_url
        self.historico: List[Dict[str, str]] = []
        self._thread_inferencia: Optional[OllamaThread] = None

        self._configurar_interface()
        self._verificar_ollama_inicial()  # HIVEMIND-PET-FIX-BUG4: Verificação prévia de disponibilidade

    @staticmethod
    def _modelo_casado_tags(modelo_req: str, modelos_disponiveis: Sequence[str]) -> bool:
        req = str(modelo_req or "").strip().lower()
        if not req:
            return False
        req_base = req.split(":", 1)[0]
        if ":" in req:
            return any(
                (m_low if ":" in m_low else f"{m_low}:latest") == req
                for m_low in (str(x or "").strip().lower() for x in modelos_disponiveis)
                if m_low
            )
        return any(
            m_low == req
            or m_low == f"{req}:latest"
            or m_low.split(":", 1)[0] == req_base
            for m_low in (str(x or "").strip().lower() for x in modelos_disponiveis)
            if m_low
        )

    # HIVEMIND-PET-FIX-BUG4: Verificação de conectividade e modelo local no Ollama
    def _verificar_ollama_inicial(self) -> None:
        """Verifica se o daemon Ollama está respondendo e se o modelo configurado existe."""
        online = False
        url_base = self.endpoint_url.rstrip("/")
        loopback = _eh_url_loopback(url_base)
        try:
            if TEM_REQUESTS and requests is not None:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    with sessao.get(f"{url_base}/", timeout=3.0) as r:
                        online = (r.status_code == 200)
            else:
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if loopback
                    else urllib.request.build_opener()
                )
                with opener.open(f"{url_base}/", timeout=3.0) as r:
                    online = (getattr(r, "status", 200) == 200)
        except Exception as exc_probe:
            logger.debug("Probe inicial do Ollama falhou em %s: %s", url_base, exc_probe)
            online = False

        if not online:
            self._adicionar_mensagem_ui(
                "SISTEMA",
                f"Ollama não encontrado em {url_base}. Execute: ollama serve",
                cor="#ffaa00",
            )
            return

        # Verifica lista de modelos via /api/tags
        try:
            dados_tags: Dict[str, Any] = {}
            tags_http_ok = False
            status_tags: Optional[int] = None
            if TEM_REQUESTS and requests is not None:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    with sessao.get(f"{url_base}/api/tags", timeout=3.0) as r_tags:
                        status_tags = r_tags.status_code
                        if r_tags.status_code == 200:
                            dados_tags = r_tags.json()
                            tags_http_ok = True
            else:
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if loopback
                    else urllib.request.build_opener()
                )
                with opener.open(f"{url_base}/api/tags", timeout=3.0) as r_tags:
                    status_tags = getattr(r_tags, "status", 200)
                    if status_tags == 200:
                        dados_tags = json.loads(r_tags.read().decode("utf-8"))
                        tags_http_ok = True

            if not tags_http_ok:
                self._adicionar_mensagem_ui(
                    "SISTEMA",
                    f"Falha HTTP {status_tags} ao consultar /api/tags no Ollama.",
                    cor="#ffaa00",
                )
                return

            modelos_disponiveis = [
                str(m.get("name") or m.get("model") or "").strip()
                for m in dados_tags.get("models", [])
                if isinstance(m, dict)
            ]
            modelos_disponiveis = [m for m in modelos_disponiveis if m]
            modelo_encontrado = self._modelo_casado_tags(self.modelo, modelos_disponiveis)
            if not modelos_disponiveis:
                self._adicionar_mensagem_ui(
                    "SISTEMA",
                    f"Ollama em /api/tags sem modelos instalados (modelo '{self.modelo}' indisponível).",
                    cor="#ffaa00",
                )
            elif not modelo_encontrado:
                self._adicionar_mensagem_ui(
                    "SISTEMA",
                    f"Modelo '{self.modelo}' não encontrado. Modelos disponíveis: {', '.join(modelos_disponiveis)}",
                    cor="#ffaa00",
                )
        except Exception as exc:
            logger.warning(f"[OLLAMA-TAGS] Falha ao verificar tags: {exc}")

    def _configurar_interface(self) -> None:
        self.setWindowTitle(f"HIVEMIND — Canal de Comunicação com {self.nome_pet}")
        self.resize(600, 500)
        self.setStyleSheet("""
            QWidget {
                background-color: #12121a;
                color: #e0e0e0;
                font-family: 'Segoe UI', sans-serif;
            }
            QTextEdit {
                background-color: #1a1a24;
                border: 1px solid #2d2d3f;
                border-radius: 6px;
                padding: 10px;
                font-size: 13px;
            }
            QLineEdit {
                background-color: #1f1f2e;
                border: 1px solid #3d3d5c;
                border-radius: 4px;
                padding: 8px;
                color: #ffffff;
                font-size: 13px;
            }
            QPushButton {
                background-color: #4a1c6d;
                color: #ffffff;
                font-weight: bold;
                border: 1px solid #6b2d99;
                border-radius: 4px;
                padding: 8px 16px;
            }
            QPushButton:hover {
                background-color: #5c2387;
            }
            QPushButton:disabled {
                background-color: #2a2033;
                color: #777777;
            }
        """)

        layout_principal = QVBoxLayout(self)

        # 1. Área superior: Histórico (80%)
        self.txt_historico = QTextEdit(self)
        self.txt_historico.setReadOnly(True)
        layout_principal.addWidget(self.txt_historico, stretch=8)

        # 2. Área inferior: Input e Botão (20%)
        layout_input = QHBoxLayout()
        self.input_msg = QLineEdit(self)
        self.input_msg.setPlaceholderText(f"Converse com {self.nome_pet} sobre o sistema ou a colônia...")
        self.input_msg.returnPressed.connect(self._enviar_mensagem)

        self.btn_enviar = QPushButton("Enviar", self)
        self.btn_enviar.clicked.connect(self._enviar_mensagem)

        layout_input.addWidget(self.input_msg, stretch=5)
        layout_input.addWidget(self.btn_enviar, stretch=1)
        layout_principal.addLayout(layout_input, stretch=2)

        # Mensagem inicial do Pet
        self._adicionar_mensagem_ui(
            self.nome_pet,
            "Micélios conectados à memória RAM. Estou observando sua área de trabalho, operador.",
            cor="#ff6b6b",
        )

    def _adicionar_mensagem_ui(self, autor: str, texto: str, cor: str) -> None:
        safe_texto = texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>")
        html = f"<div style='margin-bottom: 8px;'><b style='color: {cor};'>[{autor}] &gt;</b> {safe_texto}</div>"
        self.txt_historico.append(html)
        # Rola para a base
        sb = self.txt_historico.verticalScrollBar()
        if sb:
            sb.setValue(sb.maximum())

    # HIVEMIND-PET-FIX-BUG4: Envio assíncrono com bloqueio de UI e tratamento de sinais
    def _enviar_mensagem(self) -> None:
        if self._thread_inferencia is not None and self._thread_inferencia.isRunning():
            return
        texto = self.input_msg.text().strip()
        if not texto:
            return

        self._adicionar_mensagem_ui("Você", texto, cor="#ffffff")
        self.historico.append({"role": "user", "content": texto})
        self.input_msg.clear()

        # Desabilita envio enquanto aguarda resposta
        self.btn_enviar.setEnabled(False)
        self.input_msg.setEnabled(False)

        # Dispara QThread
        self._thread_inferencia = OllamaThread(
            modelo=self.modelo,
            historico_mensagens=self.historico,
            endpoint_url=self.endpoint_url,
            system_prompt=self.SYSTEM_PROMPT_DESKTOP,
            parent=self,
        )
        self._thread_inferencia.resposta_recebida.connect(self._on_resposta_recebida)
        self._thread_inferencia.erro_ocorrido.connect(self._on_erro_inferencia)
        self._thread_inferencia.start()

    def _on_resposta_recebida(self, conteudo: str) -> None:
        self.historico.append({"role": "assistant", "content": conteudo})
        self._adicionar_mensagem_ui(self.nome_pet, conteudo, cor="#ff6b6b")
        self.btn_enviar.setEnabled(True)
        self.input_msg.setEnabled(True)
        self.input_msg.setFocus()

    def _on_erro_inferencia(self, mensagem_erro: str) -> None:
        if self.historico and self.historico[-1].get("role") == "user":
            self.historico.pop()
        self._adicionar_mensagem_ui("SISTEMA", mensagem_erro, cor="#ffaa00")
        self.btn_enviar.setEnabled(True)
        self.input_msg.setEnabled(True)
        self.input_msg.setFocus()

    def encerrar(self, timeout_ms: int = 3000) -> None:
        """Aguarda encerramento seguro da thread de inferência antes da destruição do widget."""
        thread = self._thread_inferencia
        if thread is not None and thread.isRunning():
            thread.requestInterruption()
            thread.quit()
            if not thread.wait(timeout_ms):
                logger.warning("Encerrando OllamaThread à força após timeout de %dms.", timeout_ms)
                thread.terminate()
                thread.wait(500)
        self._thread_inferencia = None

    def closeEvent(self, event: QCloseEvent) -> None:
        self.encerrar()
        super().closeEvent(event)
