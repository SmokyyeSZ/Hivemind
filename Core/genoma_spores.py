"""
Gerenciador atômico de genomas de Spores em disco (Ciclo 009).

Persiste cada Spore sintetizado em `<repo>/Spores_Genoma/spore_<dna8>.json`
com escrita atômica no próprio diretório de destino (`NamedTemporaryFile` +
`flush` + `os.fsync` + `os.chmod(0o600)` + `os.replace`), respeito estrito a
`umask 0077` (`0o700`/`0o600`), rotação limitada de histórico e zero
literais de `/tmp`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from Spores.spore_moldes import resolver_peso_chassi

logger = logging.getLogger("Hivemind.GenomaSpores")

STATUS_CICLO_VALIDOS = frozenset(
    {"FORJANDO", "EM_CAMPO", "CONCLUIDO", "RECUO", "KILL_SWITCH"}
)
STATUS_CICLO_TERMINAIS = frozenset({"CONCLUIDO", "RECUO", "KILL_SWITCH"})
_MAX_MICRO_DECISOES = 250


def _agora_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sanitizar_dna(dna: str) -> str:
    limpo = "".join(ch for ch in str(dna or "").strip() if ch.isalnum() or ch in ("-", "_"))
    if not limpo:
        raise ValueError("DNA do Spore inválido ou vazio para persistência em disco.")
    return limpo


def _validar_float_finito(valor: Any, nome: str = "valor") -> float:
    num = float(valor)
    if not math.isfinite(num):
        raise ValueError(f"Valor numérico não finito para {nome}: {valor!r}")
    return num


def _serializar_estado_cognitivo(estado_cognitivo: Any) -> Dict[str, float]:
    if estado_cognitivo is None:
        return {
            "energia": 1.0,
            "paranoia": 0.10,
            "confianca": 0.50,
            "ruido": 0.0,
        }
    if hasattr(estado_cognitivo, "to_dict") and callable(estado_cognitivo.to_dict):
        bruto = dict(estado_cognitivo.to_dict())
        return {
            "energia": round(_validar_float_finito(bruto.get("energia", 1.0), "estado.energia"), 4),
            "paranoia": round(_validar_float_finito(bruto.get("paranoia", 0.10), "estado.paranoia"), 4),
            "confianca": round(_validar_float_finito(bruto.get("confianca", 0.50), "estado.confianca"), 4),
            "ruido": round(_validar_float_finito(bruto.get("ruido", 0.0), "estado.ruido"), 4),
        }
    if isinstance(estado_cognitivo, Mapping):
        return {
            "energia": round(_validar_float_finito(estado_cognitivo.get("energia", 1.0), "estado.energia"), 4),
            "paranoia": round(_validar_float_finito(estado_cognitivo.get("paranoia", 0.10), "estado.paranoia"), 4),
            "confianca": round(_validar_float_finito(estado_cognitivo.get("confianca", 0.50), "estado.confianca"), 4),
            "ruido": round(_validar_float_finito(estado_cognitivo.get("ruido", 0.0), "estado.ruido"), 4),
        }
    return {
        "energia": round(_validar_float_finito(getattr(estado_cognitivo, "energia", 1.0), "estado.energia"), 4),
        "paranoia": round(_validar_float_finito(getattr(estado_cognitivo, "paranoia", 0.10), "estado.paranoia"), 4),
        "confianca": round(_validar_float_finito(getattr(estado_cognitivo, "confianca", 0.50), "estado.confianca"), 4),
        "ruido": round(_validar_float_finito(getattr(estado_cognitivo, "ruido", 0.0), "estado.ruido"), 4),
    }


def _serializar_matriz_pesos(
    matriz: Optional[Sequence[Sequence[float]]],
) -> Optional[List[List[float]]]:
    if matriz is None:
        return None
    return [
        [round(_validar_float_finito(w, "pesos_neurais"), 6) for w in linha]
        for linha in matriz
    ]


class GerenciadorGenomaSpores:
    """Controla ciclo de vida e persistência atômica dos genomas em disco."""

    def __init__(
        self,
        diretorio_base: Optional[Union[str, Path]] = None,
        max_arquivos_historico: int = 200,
    ) -> None:
        if diretorio_base is None:
            raiz_repo = Path(__file__).resolve().parent.parent
            self.diretorio_base: Path = (raiz_repo / "Spores_Genoma").resolve()
        else:
            self.diretorio_base = Path(diretorio_base).resolve()

        self.max_arquivos_historico: int = max(1, int(max_arquivos_historico))
        self._lock = threading.RLock()
        self._garantir_diretorio_seguro(self.diretorio_base)

    @staticmethod
    def _garantir_diretorio_seguro(diretorio: Path) -> None:
        diretorio.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(diretorio, 0o700)

    def _garantir_dentro_base(self, caminho: Path) -> Path:
        base = self.diretorio_base.resolve()
        resolved = caminho.resolve()
        try:
            resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(
                f"Caminho de genoma fora do diretório base permitido ({base}): {caminho}"
            ) from exc
        if resolved == base:
            raise ValueError(
                f"Caminho de genoma inválido (aponta para o diretório base): {caminho}"
            )
        return resolved

    def _resolver_caminho(self, caminho_ou_dna: Union[str, Path]) -> Path:
        base = self.diretorio_base.resolve()
        if isinstance(caminho_ou_dna, Path):
            if not str(caminho_ou_dna).strip():
                raise ValueError("Caminho de genoma vazio.")
            cand = (
                caminho_ou_dna
                if caminho_ou_dna.is_absolute()
                else (base / caminho_ou_dna)
            )
            return self._garantir_dentro_base(cand)

        bruto = str(caminho_ou_dna or "").strip()
        if not bruto:
            raise ValueError("Identificador ou caminho de genoma vazio.")

        if "/" in bruto or "\\" in bruto:
            cand = Path(bruto.replace("\\", "/"))
            alvo = cand if cand.is_absolute() else (base / cand)
            return self._garantir_dentro_base(alvo)

        if bruto.startswith("spore_") and bruto.endswith(".json"):
            nome_seguro = Path(bruto).name
            return self._garantir_dentro_base(base / nome_seguro)

        dna_curto = _sanitizar_dna(bruto)[:8]
        return self._garantir_dentro_base(base / f"spore_{dna_curto}.json")

    def _gravar_json_atomico(self, destino: Path, payload: Mapping[str, Any]) -> Path:
        destino = self._garantir_dentro_base(destino)
        self._garantir_diretorio_seguro(destino.parent)
        dados_bytes = (
            json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode("utf-8")
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=f".{destino.stem}_",
                suffix=".tmp",
                dir=str(destino.parent),
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(dados_bytes)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            if os.name == "posix":
                os.chmod(tmp_path, 0o600)

            ultimo_erro: Optional[OSError] = None
            for tentativa in range(5):
                try:
                    os.replace(tmp_path, destino)
                    ultimo_erro = None
                    break
                except PermissionError as exc:
                    ultimo_erro = exc
                    if os.name != "nt" or tentativa == 4:
                        raise
                    time.sleep(0.01 * (tentativa + 1))

            if ultimo_erro is not None:
                raise ultimo_erro

            if os.name == "posix":
                os.chmod(destino, 0o600)
            return destino
        except Exception:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError as exc_unlink:
                    logger.debug(
                        "Falha ao remover temporário de genoma %s: %s",
                        tmp_path,
                        exc_unlink,
                    )
            raise

    def _rotacionar_historico_se_necessario(
        self, protegido: Optional[Path] = None
    ) -> int:
        arquivos = [
            p
            for p in self.diretorio_base.glob("spore_*.json")
            if p.is_file() and not p.name.startswith(".")
        ]
        excesso = len(arquivos) - self.max_arquivos_historico
        if excesso <= 0:
            return 0

        prot_resolved = protegido.resolve() if protegido is not None else None
        candidatos: List[tuple[int, str, Path]] = []
        removidos = 0
        for arq in arquivos:
            if prot_resolved is not None and arq.resolve() == prot_resolved:
                continue
            try:
                st = arq.stat()
                with open(arq, "r", encoding="utf-8") as f:
                    dados = json.load(f)
                if not isinstance(dados, dict):
                    raise ValueError(f"Genoma não é um objeto JSON em {arq}")
                status = str(dados.get("status_ciclo", "")).upper()
                if status in STATUS_CICLO_TERMINAIS:
                    candidatos.append((st.st_mtime_ns, arq.name, arq))
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                logger.warning(
                    "Genoma corrompido detectado na rotação (%s); removendo: %s",
                    arq,
                    exc,
                )
                try:
                    arq.unlink(missing_ok=True)
                    removidos += 1
                except OSError as exc_corrompido:
                    logger.warning(
                        "Falha ao remover genoma corrompido %s: %s",
                        arq,
                        exc_corrompido,
                    )

        candidatos.sort(key=lambda item: (item[0], item[1]))
        for _, _, arq_antigo in candidatos:
            if removidos >= excesso:
                break
            try:
                arq_antigo.unlink(missing_ok=True)
                removidos += 1
            except OSError as exc_del:
                logger.debug(
                    "Falha ao rotacionar genoma antigo %s: %s", arq_antigo, exc_del
                )
        return removidos

    def forjar_arquivo_genoma(
        self,
        dna: str,
        geracao: int = 1,
        casta: str = "batedor",
        peso_chassi: Optional[str] = None,
        postura: str = "RED",
        alvo: str = "",
        missao: str = "",
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
        epigenetica: Optional[Mapping[str, float]] = None,
        estado_cognitivo: Any = None,
        status_ciclo: str = "FORJANDO",
    ) -> Path:
        status_eff = str(status_ciclo or "FORJANDO").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        dna_limpo = _sanitizar_dna(dna)
        dna_curto = dna_limpo[:8]
        peso_eff = resolver_peso_chassi(peso_chassi or casta)
        postura_eff = str(postura or "RED").strip().upper() or "RED"
        agora = _agora_utc_iso()

        with self._lock:
            destino = self._garantir_dentro_base(
                self.diretorio_base / f"spore_{dna_curto}.json"
            )
            payload: Dict[str, Any] = {
                "dna": str(dna),
                "dna_curto": dna_curto,
                "geracao": int(geracao),
                "casta": str(casta),
                "peso_chassi": peso_eff,
                "postura": postura_eff,
                "alvo": str(alvo or ""),
                "missao": str(missao or ""),
                "pesos_neurais": _serializar_matriz_pesos(pesos_neurais) or [],
                "anticorpos_epigeneticos": {
                    str(k): _validar_float_finito(v, f"epigenetica[{k!r}]")
                    for k, v in (epigenetica or {}).items()
                },
                "estado_cognitivo": _serializar_estado_cognitivo(estado_cognitivo),
                "status_ciclo": status_eff,
                "caminho_arquivo": str(destino),
                "criado_em_utc": agora,
                "atualizado_em_utc": agora,
                "recompensa_final": None,
                "delta_sinaptico": None,
                "resumo_final": None,
                "historico_micro_decisoes": [],
                "metadados": {},
            }
            self._gravar_json_atomico(destino, payload)
            self._rotacionar_historico_se_necessario(protegido=destino)
            return destino

    def carregar_genoma(self, caminho_ou_dna: Union[str, Path]) -> Dict[str, Any]:
        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            with open(destino, "r", encoding="utf-8") as f:
                dados = json.load(f)
            if not isinstance(dados, dict):
                raise ValueError(f"Conteúdo de genoma inválido em {destino}")
            return dict(dados)

    def atualizar_genoma_vivo(
        self,
        caminho_ou_dna: Union[str, Path],
        *,
        status_ciclo: str,
        estado_cognitivo: Any,
        micro_decisao: Optional[Mapping[str, Any]] = None,
        metadados: Optional[Mapping[str, Any]] = None,
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
    ) -> Path:
        status_eff = str(status_ciclo or "").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            payload = self.carregar_genoma(destino)
            payload["status_ciclo"] = status_eff
            payload["estado_cognitivo"] = _serializar_estado_cognitivo(estado_cognitivo)
            payload["atualizado_em_utc"] = _agora_utc_iso()
            if pesos_neurais is not None:
                payload["pesos_neurais"] = _serializar_matriz_pesos(pesos_neurais) or []
            if micro_decisao is not None:
                historico = list(payload.get("historico_micro_decisoes") or [])
                historico.append(dict(micro_decisao))
                payload["historico_micro_decisoes"] = historico[-_MAX_MICRO_DECISOES:]
            if metadados:
                meta_atual = dict(payload.get("metadados") or {})
                meta_atual.update(dict(metadados))
                payload["metadados"] = meta_atual
            return self._gravar_json_atomico(destino, payload)

    def finalizar_genoma(
        self,
        caminho_ou_dna: Union[str, Path],
        *,
        status_ciclo: str,
        estado_cognitivo: Any,
        recompensa: float,
        delta_sinaptico: Optional[Sequence[Sequence[float]]] = None,
        resumo: Optional[str] = None,
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
    ) -> Path:
        status_eff = str(status_ciclo or "").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            payload = self.carregar_genoma(destino)
            payload["status_ciclo"] = status_eff
            payload["estado_cognitivo"] = _serializar_estado_cognitivo(estado_cognitivo)
            payload["recompensa_final"] = round(
                _validar_float_finito(recompensa, "recompensa"), 4
            )
            payload["atualizado_em_utc"] = _agora_utc_iso()
            if delta_sinaptico is not None:
                payload["delta_sinaptico"] = _serializar_matriz_pesos(delta_sinaptico)
            if resumo is not None:
                payload["resumo_final"] = str(resumo)
            if pesos_neurais is not None:
                payload["pesos_neurais"] = _serializar_matriz_pesos(pesos_neurais) or []
            self._gravar_json_atomico(destino, payload)
            self._rotacionar_historico_se_necessario(protegido=destino)
            return destino

    def listar_genomas(self, apenas_ativos: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            arquivos = [
                p
                for p in self.diretorio_base.glob("spore_*.json")
                if p.is_file() and not p.name.startswith(".")
            ]
            arquivos.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
            resultado: List[Dict[str, Any]] = []
            for arq in arquivos:
                try:
                    with open(arq, "r", encoding="utf-8") as f:
                        dados = json.load(f)
                    if not isinstance(dados, dict):
                        continue
                    status = str(dados.get("status_ciclo", "")).upper()
                    if apenas_ativos and status in STATUS_CICLO_TERMINAIS:
                        continue
                    resultado.append(dados)
                except (OSError, json.JSONDecodeError, ValueError) as exc:
                    logger.debug("Falha ao listar genoma %s: %s", arq, exc)
            return resultado
