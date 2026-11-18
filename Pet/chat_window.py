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
import time
from typing import Any, Dict, List, Optional

try:
    import requests
    TEM_REQUESTS = True
except ImportError:
    import urllib.request
    import urllib.error
    TEM_REQUESTS = False
    requests = None  # type: ignore

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

logger = logging.getLogger("Hivemind.ChatWindow")


# HIVEMIND-PET-FIX-BUG4: Worker robusto com tratamento exaustivo de exceções e timeouts
class OllamaThread(QThread):
    """Worker em segundo plano para inferência REST com o Ollama sem travar a interface Qt."""

    resposta_recebida = pyqtSignal(str)
    erro_ocorrido = pyqtSignal(str)

    def __init__(
        self,
        modelo: str,
        historico_mensagens: List[Dict[str, str]],
        endpoint_url: str = "http://localhost:11434",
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

        try:
            if TEM_REQUESTS and requests is not None:
                resp = requests.post(url, json=payload, timeout=self.timeout)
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
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    dados = json.loads(resp.read().decode("utf-8"))
                    conteudo = dados["message"]["content"]
                    self.resposta_recebida.emit(conteudo)
        except (requests.exceptions.ConnectionError if TEM_REQUESTS and requests is not None else urllib.error.URLError):
            self.erro_ocorrido.emit("Ollama indisponível — verifique se 'ollama serve' está rodando.")
        except (requests.exceptions.Timeout if TEM_REQUESTS and requests is not None else TimeoutError):
            self.erro_ocorrido.emit("Timeout: Ollama não respondeu em 60s.")
        except KeyError as e:
            self.erro_ocorrido.emit(f"Resposta inesperada do Ollama: campo ausente {e}")
        except Exception as e:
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
        modelo: str = "llama3",
        endpoint_url: str = "http://localhost:11434",
    ) -> None:
        super().__init__()
        self.nome_pet = nome_pet
        self.modelo = modelo
        self.endpoint_url = endpoint_url
        self.historico: List[Dict[str, str]] = []
        self._thread_inferencia: Optional[OllamaThread] = None

        self._configurar_interface()
        self._verificar_ollama_inicial()  # HIVEMIND-PET-FIX-BUG4: Verificação prévia de disponibilidade

    # HIVEMIND-PET-FIX-BUG4: Verificação de conectividade e modelo local no Ollama
    def _verificar_ollama_inicial(self) -> None:
        """Verifica se o daemon Ollama está respondendo e se o modelo configurado existe."""
        online = False
        url_base = self.endpoint_url.rstrip("/")
        try:
            if TEM_REQUESTS and requests is not None:
                r = requests.get(f"{url_base}/", timeout=3.0)
                online = (r.status_code == 200)
            else:
                with urllib.request.urlopen(f"{url_base}/", timeout=3.0) as r:
                    online = (getattr(r, "status", 200) == 200)
        except Exception:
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
            dados_tags = {}
            if TEM_REQUESTS and requests is not None:
                r_tags = requests.get(f"{url_base}/api/tags", timeout=3.0)
                if r_tags.status_code == 200:
                    dados_tags = r_tags.json()
            else:
                with urllib.request.urlopen(f"{url_base}/api/tags", timeout=3.0) as r_tags:
                    dados_tags = json.loads(r_tags.read().decode("utf-8"))

            modelos_disponiveis = [m.get("name", "") for m in dados_tags.get("models", [])]
            modelo_encontrado = any(
                self.modelo == m
                or m.startswith(f"{self.modelo}:")
                or m.split(":")[0] == self.modelo.split(":")[0]
                for m in modelos_disponiveis
            )
            if not modelo_encontrado and modelos_disponiveis:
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
        self._adicionar_mensagem_ui("SISTEMA", mensagem_erro, cor="#ffaa00")
        self.btn_enviar.setEnabled(True)
        self.input_msg.setEnabled(True)
        self.input_msg.setFocus()
