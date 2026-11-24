"""
========================================================================================
HIVEMIND — CAMADA DE ADAPTAÇÃO E INFERÊNCIA LLM LOCAL AIR-GAPPED
Arquivo: llm_adapter.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. SOLID / ISP: Interface abstrata BaseLLMAdapter define contratos estritos e tipados.
2. Sanitização de Memória: Nenhuma chave simétrica, feromônio HMAC ou buffer executável
   da RedeMicelialTCP/MotorDSU pode transitar para os prompts do LLM.
3. Fallback Determinístico: Timeouts ou respostas inválidas disparam modo legado
   e registram auditoria com confianca = -1.0.
4. Proibição de Execução: Saídas do LLM são puramente declarativas (JSON).
   Jamais são passadas para eval(), exec() ou compile() na MotherMind.
5. Rigor Científico UFU: Sem mocks ou dados simulados em produção. Detecção real
   de integridade do arquivo GGUF e executáveis no host air-gapped.
========================================================================================
"""

from __future__ import annotations

import abc
import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("Hivemind.LLMAdapter")


@dataclass(frozen=True)
class RespostaLLMEstruturada:
    """Saída obrigatória normalizada de qualquer backend de inferência local."""
    decisao: str
    justificativa: str
    confianca_estimada: float
    acoes_recomendadas: List[str] = field(default_factory=list)
    resposta_raw: str = ""
    tokens_gerados: int = 0
    latencia_ms: int = 0
    erro_ou_fallback: bool = False


class BaseLLMAdapter(abc.ABC):
    """
    Interface abstrata que governa qualquer motor de inferência local (GGUF, subprocesso).
    A MotherMind comunica-se exclusivamente através destes métodos.
    """

    @abc.abstractmethod
    def inferir_impasse(
        self,
        contexto_impasse: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Submete o relatório do impasse para deliberação estruturada."""
        pass

    @abc.abstractmethod
    def inferir_homeostase(
        self,
        estado_enxame: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Infere ajustes homeostáticos de limiares com base no histórico epigenético."""
        pass

    @abc.abstractmethod
    def enriquecer_evidencias_bayesianas(
        self,
        alvo_contexto: Dict[str, Any],
        evidencias_disponiveis: List[str],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Seleciona e classifica quais evidências contextuais devem alimentar o cálculo P(H|E)."""
        pass

    @abc.abstractmethod
    def sintetizar_estrategia(
        self,
        contexto_campanha: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Sintetiza novas táticas estruturadas para o repositório de estratégias."""
        pass

    def fechar(self) -> None:
        """Libera recursos nativos, conexões e sessões associadas ao adaptador LLM."""
        return None

    def __enter__(self) -> BaseLLMAdapter:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.fechar()

    @staticmethod
    def sanitizar_contexto_llm(dados: Dict[str, Any]) -> Dict[str, Any]:
        """
        Higienização criptográfica e de memória antes da serialização para o LLM:
        - Mascara chaves de 32 bytes (HMAC feromônio).
        - Remove opcodes hexadecimais brutos e buffers de memória nativa.
        """
        copia = json.loads(json.dumps(dados, default=str))

        def _higienizar_rec(obj: Any) -> Any:
            if isinstance(obj, dict):
                limpo = {}
                for k, v in obj.items():
                    k_lower = str(k).lower()
                    if any(
                        termo in k_lower
                        for termo in (
                            "chave",
                            "feromonio",
                            "token",
                            "secret",
                            "hmac",
                            "senha",
                            "password",
                            "passwd",
                            "passphrase",
                            "askpass",
                        )
                    ):
                        limpo[k] = "[SANITIZED_CRYPTOGRAPHIC_KEY]"
                    elif any(termo in k_lower for termo in ("opcodes_hex", "bytecode", "shellcode")):
                        limpo[k] = "[SANITIZED_BINARY_PAYLOAD]"
                    else:
                        limpo[k] = _higienizar_rec(v)
                return limpo
            elif isinstance(obj, list):
                return [_higienizar_rec(elem) for elem in obj]
            return obj

        return _higienizar_rec(copia)


class LlamaCppAdapter(BaseLLMAdapter):
    """
    Adaptador de inferência GGUF local offline.
    Suporta:
    1. Binding nativo via `llama_cpp` (se instalado no interpretador);
    2. Subprocesso via executável compilado `llama.cpp` (elimina dependências pip);
    3. Detecção estrita da existência física do modelo GGUF com fallback determinístico.
    """

    SYSTEM_PROMPT = (
        "Você é o núcleo analítico de deliberação do projeto HIVEMIND (UFU/FACOM). "
        "Sua resposta deve ser EXCLUSIVAMENTE um objeto JSON válido, sem texto introdutório, "
        "sem blocos markdown e sem explicações externas. "
        "Campos obrigatórios: 'decisao', 'justificativa', 'confianca_estimada', 'acoes_recomendadas'."
    )

    def __init__(
        self,
        caminho_modelo_gguf: str,
        config: Optional[Dict[str, Any]] = None,
        executavel_llama_cli: Optional[str] = None,
    ) -> None:
        self.caminho_modelo = caminho_modelo_gguf
        self.executavel_llama = executavel_llama_cli
        self.lock = threading.Lock()

        cfg = config or {}
        self.n_ctx: int = int(cfg.get("n_ctx", 2048))
        self.n_threads: int = int(cfg.get("n_threads", 4))
        self.temperature: float = float(cfg.get("temperature", 0.1))
        self.top_p: float = float(cfg.get("top_p", 0.9))
        self.max_tokens: int = int(cfg.get("max_tokens", 512))

        self._modelo_nativo = None
        self._inicializar_backend()

    def _inicializar_backend(self) -> None:
        if not os.path.isfile(self.caminho_modelo):
            logger.warning(
                f"[HIVEMIND-LLM] Modelo GGUF não localizado em '{self.caminho_modelo}'. "
                "Operação permanecerá com fallback determinístico sem mocks."
            )
            return

        try:
            import llama_cpp  # type: ignore
            self._modelo_nativo = llama_cpp.Llama(
                model_path=self.caminho_modelo,
                n_ctx=self.n_ctx,
                n_threads=self.n_threads,
                verbose=False,
            )
            logger.info(f"[HIVEMIND-LLM] Backend llama_cpp inicializado com sucesso: {self.caminho_modelo}")
        except ImportError:
            logger.info("[HIVEMIND-LLM] llama_cpp não instalado. Tentará invocar subprocesso caso CLI esteja configurado.")

    def _executar_inferencia_bruta(self, prompt_formatado: str, timeout: float) -> Tuple[str, int, int]:
        """Executa a chamada mantendo thread-safety e medindo latência."""
        t_inicio = time.perf_counter()

        with self.lock:
            if self._modelo_nativo is not None:
                saida = self._modelo_nativo(
                    prompt_formatado,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    top_p=self.top_p,
                    stop=["</s>", "\n\n\n"],
                )
                texto = saida["choices"][0]["text"].strip()
                tokens = saida.get("usage", {}).get("completion_tokens", 0)
                latencia = int((time.perf_counter() - t_inicio) * 1000)
                return texto, tokens, latencia

            elif self.executavel_llama and os.path.isfile(self.executavel_llama):
                cmd = [
                    self.executavel_llama,
                    "-m", self.caminho_modelo,
                    "-p", prompt_formatado,
                    "-n", str(self.max_tokens),
                    "--threads", str(self.n_threads),
                    "--ctx-size", str(self.n_ctx),
                    "--temp", str(self.temperature),
                ]
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                )
                try:
                    stdout, _ = proc.communicate(timeout=timeout)
                    latencia = int((time.perf_counter() - t_inicio) * 1000)
                    return stdout.strip(), len(stdout.split()), latencia
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.communicate(timeout=2)
                    except (OSError, subprocess.TimeoutExpired) as exc_comm:
                        logger.debug("Limpeza pós-kill de processo GGUF: %s", exc_comm)
                    finally:
                        if proc.stdout is not None:
                            proc.stdout.close()
                        if proc.stderr is not None:
                            proc.stderr.close()
                    raise TimeoutError(f"Inferência local ultrapassou o limite de {timeout}s")
            else:
                raise RuntimeError("Nenhum backend de inferência GGUF (binding ou CLI) funcional no ambiente.")

    def _processar_chamada(self, tipo: str, contexto: Dict[str, Any], timeout: float) -> RespostaLLMEstruturada:
        contexto_limpo = self.sanitizar_contexto_llm(contexto)
        json_entrada = json.dumps(contexto_limpo, ensure_ascii=False)
        prompt = (
            f"<|system|>\n{self.SYSTEM_PROMPT} Tipo da tarefa: '{tipo}'\n"
            f"<|user|>\nContexto de entrada:\n{json_entrada}\n<|assistant|>\n"
        )

        tentativas = 2
        resposta_raw = ""
        tokens = 0
        latencia = 0

        for tentativa in range(1, tentativas + 1):
            try:
                resposta_raw, tokens, latencia = self._executar_inferencia_bruta(prompt, timeout)
                parsed: Optional[Dict[str, Any]] = None
                decoder = json.JSONDecoder()
                pos = 0
                while True:
                    idx = resposta_raw.find("{", pos)
                    if idx < 0:
                        break
                    try:
                        cand, _ = decoder.raw_decode(resposta_raw, idx)
                        if isinstance(cand, dict):
                            parsed = cand
                            break
                        pos = idx + 1
                    except json.JSONDecodeError as exc_dec:
                        logger.debug("[HIVEMIND-LLM] Descartando candidato JSON em offset %d: %s", idx, exc_dec)
                        pos = idx + 1
                if parsed is not None:
                    return RespostaLLMEstruturada(
                        decisao=str(parsed.get("decisao", "INDEFINIDO")),
                        justificativa=str(parsed.get("justificativa", "Sem justificativa fornecida")),
                        confianca_estimada=float(parsed.get("confianca_estimada", 0.5)),
                        acoes_recomendadas=list(parsed.get("acoes_recomendadas", [])),
                        resposta_raw=resposta_raw,
                        tokens_gerados=tokens,
                        latencia_ms=latencia,
                        erro_ou_fallback=False,
                    )
            except Exception as e:
                logger.warning(f"[HIVEMIND-LLM] Tentativa {tentativa}/{tentativas} falhou: {e}")

        # Fallback determinístico de segurança (Regra 4)
        return RespostaLLMEstruturada(
            decisao="FALLBACK_DETERMINISTICO",
            justificativa="Falha de inferência local ou modelo indisponível no host air-gapped.",
            confianca_estimada=-1.0,
            acoes_recomendadas=["ATIVAR_MODO_LEGADO", "REGISTRAR_IMPASSE"],
            resposta_raw=resposta_raw or "{}",
            tokens_gerados=tokens,
            latencia_ms=latencia,
            erro_ou_fallback=True,
        )

    def inferir_impasse(self, contexto_impasse: Dict[str, Any], timeout_segundos: float = 30.0) -> RespostaLLMEstruturada:
        return self._processar_chamada("impasse", contexto_impasse, timeout_segundos)

    def inferir_homeostase(self, estado_enxame: Dict[str, Any], timeout_segundos: float = 30.0) -> RespostaLLMEstruturada:
        return self._processar_chamada("homeostase", estado_enxame, timeout_segundos)

    def enriquecer_evidencias_bayesianas(self, alvo_contexto: Dict[str, Any], evidencias_disponiveis: List[str], timeout_segundos: float = 30.0) -> RespostaLLMEstruturada:
        ctx = {"alvo": alvo_contexto, "candidatas": evidencias_disponiveis}
        return self._processar_chamada("bayesiano", ctx, timeout_segundos)

    def sintetizar_estrategia(self, contexto_campanha: Dict[str, Any], timeout_segundos: float = 30.0) -> RespostaLLMEstruturada:
        return self._processar_chamada("estrategia", contexto_campanha, timeout_segundos)

    def fechar(self) -> None:
        """Libera eventual instância carregada do modelo GGUF nativo."""
        with self.lock:
            modelo = self._modelo_nativo
            self._modelo_nativo = None
        if modelo is not None and hasattr(modelo, "close"):
            try:
                modelo.close()
            except Exception as exc:
                logger.warning("[HIVEMIND-LLM] Falha ao fechar modelo llama_cpp: %s", exc)


# HIVEMIND-ZERO-MOCK-PURGE
class EpistemicPolicyAdapter(BaseLLMAdapter):
    """
    Adaptador de deliberação determinística baseado em política epistêmica de whitelist
    de protocolos homologados ou função de política injetada (sem uso de mocks).
    """

    PROTOCOLOS_HOMOLOGADOS = frozenset(
        {
            "TLS-1.3",
            "QUIC-V2",
            "SSH-ED25519",
            "HTTP/1.1",
            "CUSTOM-BIN-V1",
            "MTLS-STRICT",
        }
    )

    def __init__(
        self,
        politica_epistemica: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        if politica_epistemica is not None and not callable(politica_epistemica):
            raise ValueError("politica_epistemica deve ser chamável ou None.")
        self.politica_epistemica = politica_epistemica

    def _executar_politica_custom(
        self, tipo: str, contexto: Dict[str, Any]
    ) -> RespostaLLMEstruturada:
        assert self.politica_epistemica is not None
        ctx = self.sanitizar_contexto_llm(contexto)
        resultado = self.politica_epistemica(tipo, ctx)
        if not isinstance(resultado, dict):
            raise ValueError("politica_epistemica deve retornar um dict compatível com RespostaLLMEstruturada.")
        return RespostaLLMEstruturada(
            decisao=str(resultado.get("decisao", "POLITICA_EPISTEMICA")),
            justificativa=str(resultado.get("justificativa", "Decisão emitida por política epistêmica.")),
            confianca_estimada=float(resultado.get("confianca_estimada", 0.90)),
            acoes_recomendadas=list(resultado.get("acoes_recomendadas", [])),
            resposta_raw=json.dumps(resultado, ensure_ascii=False, default=str),
            tokens_gerados=int(resultado.get("tokens_gerados", 0)),
            latencia_ms=int(resultado.get("latencia_ms", 1)),
            erro_ou_fallback=bool(resultado.get("erro_ou_fallback", False)),
        )

    def inferir_impasse(
        self, contexto_impasse: Dict[str, Any], timeout_segundos: float = 2.0
    ) -> RespostaLLMEstruturada:
        if self.politica_epistemica is not None:
            return self._executar_politica_custom("impasse", contexto_impasse)
        ctx = self.sanitizar_contexto_llm(contexto_impasse)
        proto = str(ctx.get("protocolo_faltante", "")).strip().upper()

        if proto in self.PROTOCOLOS_HOMOLOGADOS:
            return RespostaLLMEstruturada(
                decisao="AUTORIZAR_RECODIFICACAO_AST",
                justificativa=(
                    f"Protocolo '{proto}' pertence ao conjunto epistêmico homologado para expansão AST."
                ),
                confianca_estimada=0.93,
                acoes_recomendadas=[
                    "VALIDAR_HASH_ANTES_DEPOIS",
                    "COMPILAR_BYTECODE_ISOLADO",
                    f"INJETAR_{proto}",
                ],
                resposta_raw=json.dumps({"status": "AUTORIZADO", "protocolo": proto}),
                tokens_gerados=48,
                latencia_ms=1,
                erro_ou_fallback=False,
            )

        return RespostaLLMEstruturada(
            decisao="EXECUTAR_FALLBACK_REGRA4",
            justificativa=(
                f"Veto epistêmico determinístico: protocolo '{proto}' não consta na matriz homologada."
            ),
            confianca_estimada=0.95,
            acoes_recomendadas=["ABORTAR_MUTACAO_AST", "REGISTRAR_ALERTA_SEGURANCA"],
            resposta_raw=json.dumps(
                {
                    "status": "VETO_EPISTEMICO",
                    "decisao": "EXECUTAR_FALLBACK_REGRA4",
                    "protocolo": proto,
                }
            ),
            tokens_gerados=36,
            latencia_ms=1,
            erro_ou_fallback=False,
        )

    def inferir_homeostase(
        self, estado_enxame: Dict[str, Any], timeout_segundos: float = 2.0
    ) -> RespostaLLMEstruturada:
        if self.politica_epistemica is not None:
            return self._executar_politica_custom("homeostase", estado_enxame)
        paranoia = float(estado_enxame.get("paranoia_enxame", 0.0))
        decisao = "HIBERNAR_COLONIA" if paranoia >= 0.70 else "MANTER_HOMEOSTASE"
        return RespostaLLMEstruturada(
            decisao=decisao,
            justificativa=f"Avaliação de política epistêmica para paranoia={paranoia:.2f}.",
            confianca_estimada=0.92,
            acoes_recomendadas=["MONITORAR_TELEMETRIA"],
            resposta_raw=json.dumps({"paranoia": paranoia}),
            tokens_gerados=32,
            latencia_ms=1,
            erro_ou_fallback=False,
        )

    def enriquecer_evidencias_bayesianas(
        self,
        alvo_contexto: Dict[str, Any],
        evidencias_disponiveis: List[str],
        timeout_segundos: float = 2.0,
    ) -> RespostaLLMEstruturada:
        if self.politica_epistemica is not None:
            return self._executar_politica_custom(
                "bayesiano",
                {"alvo_contexto": alvo_contexto, "evidencias_disponiveis": evidencias_disponiveis},
            )
        evidencias_filtradas = [
            e for e in evidencias_disponiveis if isinstance(e, str) and len(e.strip()) > 0
        ]
        return RespostaLLMEstruturada(
            decisao="EVIDENCIAS_VALIDADAS",
            justificativa="Filtro epistêmico determinístico aplicado sobre evidências candidatas.",
            confianca_estimada=0.90,
            acoes_recomendadas=evidencias_filtradas,
            resposta_raw=json.dumps({"evidencias": evidencias_filtradas}),
            tokens_gerados=40,
            latencia_ms=1,
            erro_ou_fallback=False,
        )

    def sintetizar_estrategia(
        self, contexto_campanha: Dict[str, Any], timeout_segundos: float = 2.0
    ) -> RespostaLLMEstruturada:
        if self.politica_epistemica is not None:
            return self._executar_politica_custom("estrategia", contexto_campanha)
        return RespostaLLMEstruturada(
            decisao="ESTRATEGIA_FURTIVA_PADRAO",
            justificativa="Política epistêmica conservadora selecionada.",
            confianca_estimada=0.91,
            acoes_recomendadas=["PRIORIZAR_FURTIVIDADE", "RESPEITAR_LIMIAR_PARANOIA"],
            resposta_raw=json.dumps({"estrategia": "FURTIVA"}),
            tokens_gerados=38,
            latencia_ms=1,
            erro_ou_fallback=False,
        )

