from __future__ import annotations

from typing import List, Optional
import urllib.parse

import requests

from .spore_base import SporeBase
from .spore_moldes import CategoriaIntel, NoVirtual, PacotesSpore


class OSINTSpore(SporeBase):
    """
    Casta Batedora (OSINT / Reconhecimento Passivo):
    Sonda sinais de superfície com baixo consumo metabólico, distinguindo
    servidores legítimos de Honeypots/Canaries antes da entrada de outras castas.
    """

    def agir(self, alvo: NoVirtual, silencioso: bool = False) -> List[PacotesSpore]:
        pacotes: List[PacotesSpore] = []
        if not self.vivo or not self.inspecionar_epigenetica(alvo, silencioso=silencioso):
            return pacotes

        self.estado.energia -= 0.15
        if not silencioso:
            print(f"  [OSINT] Spore {self.dna[:8]} (G{self.geracao}) sondando passivamente '{alvo.hostname}'...")

        if alvo.eh_honeypot or alvo.latencia_ms > 150:
            self.estado.paranoia += 0.75
            self.atualizar_crenca_bayesiana(
                prob_evidencia_se_seguro=0.10,
                prob_evidencia_se_armadilha=0.90,
            )
        else:
            self.estado.paranoia -= 0.04
            self.atualizar_crenca_bayesiana(
                prob_evidencia_se_seguro=0.88,
                prob_evidencia_se_armadilha=0.18,
            )

        self.estado.clamp()

        if self.estado.paranoia >= self.LIMIAR_PARANOIA_KILL:
            alerta = self.kill_switch(
                alvo,
                f"Latência artificial {alvo.latencia_ms}ms / Canary Trap",
                silencioso=silencioso,
            )
            if alerta:
                pacotes.append(alerta)
            return pacotes

        pkt = self.emitir_pacote(
            CategoriaIntel.RECON,
            alvo.hostname,
            f"Perfil_{alvo.tipo}",
            f"Protocolo nativo={alvo.protocolo_nativo} | EDR={alvo.sensibilidade_edr} | P(Seguro)={self.estado.confianca:.2%}",
        )
        if pkt:
            pacotes.append(pkt)
        return pacotes

    def fetch_headers(self, target_url: str, timeout: int = 5) -> Optional[PacotesSpore]:
        """Coleta passiva de cabeçalho HTTP empacotada no contrato seguro da colônia."""
        if not self.vivo:
            return None

        self.estado.energia -= 0.10
        host = (urllib.parse.urlparse(target_url).hostname or "").strip().lower()
        loopback = host in {"127.0.0.1", "localhost", "::1"}
        try:
            with requests.Session() as sessao:
                if loopback:
                    sessao.trust_env = False
                with sessao.get(target_url, timeout=timeout) as resp:
                    servidor = resp.headers.get("Server", "Oculto/Não informado")
                    status_code = resp.status_code
            self.atualizar_crenca_bayesiana(0.80, 0.25)
            return self.emitir_pacote(
                CategoriaIntel.RECON,
                target_url,
                "HTTP_Banner",
                f"Status={status_code} | Server={servidor}",
            )
        except requests.RequestException as exc:
            self.estado.paranoia += 0.25
            self.estado.clamp()
            return self.emitir_pacote(
                CategoriaIntel.CONHECIMENTO,
                target_url,
                "Falha_Sondagem_HTTP",
                f"Indisponível ou filtrado: {exc}",
            )
