"""
========================================================================================
HIVEMIND — COFRE ISOLADO DE ARTEFATOS & EVIDÊNCIAS 0o600 (FASE 2 — ETAPA 3)
Arquivo: Core/cofre_artefatos.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades e Isolamento Estrutural:
- Grava snapshots pré-remediação, provas de rollback e artefatos brutos coletados de
  hosts exclusivamente em `artefatos_missoes/<MISSAO_ID>_artefatos.json` com permissão
  POSIX `0o600` (diretório `0o700`, escrita atômica `tmp` + `chmod 0o600` + `os.replace`);
- ZERO imports de `sqlite3` (garantia estrutural de que nenhum conteúdo bruto do host
  contamina `hivemind.db` ou `hivemind_cortex.db`);
- Verificação criptográfica `SHA-256` fail-closed ao recuperar bytes (`recuperar_bytes_verificados`),
  impedindo restauração de snapshot adulterado ou corrompido durante rollback;
- Exposição de metadados sem conteúdo bruto (`listar_metadados_sem_conteudo`,
  `ler_metadados_ro`) com redação OPSEC obrigatória via `OPSEC_REDACTOR_CANONICO`.

Conformidade:
- 100% Python stdlib, zero mocks, zero `'/tmp'` fixo, zero `NotImplementedError`.
========================================================================================
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Tuple

try:
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
except ImportError:
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore

logger = logging.getLogger("Hivemind.CofreArtefatos")

VERSAO_ESQUEMA_COFRE: str = "1.0"
SUBDIRETORIO_COFRE_PADRAO: str = "artefatos_missoes"
MAX_BYTES_TEXTO_UTF8_DIRETO: int = 64 * 1024  # 64 KiB

TIPOS_ARTEFATO_COFRE_VALIDOS: frozenset[str] = frozenset(
    {
        "SNAPSHOT_PRE_PATCH",
        "EVIDENCIA_POS_PATCH",
        "ROLLBACK_CONFIRMACAO",
        "ARTEFATO_AUDITORIA",
    }
)

_RE_MISSAO_ID_COFRE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")
_RE_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def validar_missao_id_cofre(missao_id: str) -> str:
    """Valida estritamente `missao_id` para impedir path traversal no cofre de artefatos."""
    mid = str(missao_id or "").strip()
    if not _RE_MISSAO_ID_COFRE.match(mid) or ".." in mid or "/" in mid or "\\" in mid:
        raise ValueError(f"missao_id inválido para CofreArtefatosMissao: {missao_id!r}.")
    return mid


def resolver_diretorio_cofre(
    *,
    diretorio_base: Optional[str | Path] = None,
    diretorio_cofre: Optional[str | Path] = None,
) -> Path:
    """Resolve o diretório raiz `artefatos_missoes/` sem criar arquivos em modo read-only."""
    if diretorio_cofre is not None:
        return Path(diretorio_cofre).expanduser().resolve()
    base = (
        Path(diretorio_base).expanduser().resolve()
        if diretorio_base is not None
        else Path(__file__).resolve().parent.parent
    )
    return (base / SUBDIRETORIO_COFRE_PADRAO).resolve()


def _resolver_caminho_arquivo_cofre(missao_id: str, dir_cofre: Path) -> Path:
    mid = validar_missao_id_cofre(missao_id)
    arq = (dir_cofre / f"{mid}_artefatos.json").resolve()
    try:
        arq.relative_to(dir_cofre.resolve())
    except ValueError as exc:
        raise ValueError(f"Path traversal detectado no caminho do cofre para '{mid}'.") from exc
    return arq


@dataclass(frozen=True)
class RegistroArtefatoCofre:
    """Metadados verificáveis de um artefato armazenado no cofre `0o600` (sem conteúdo bruto)."""

    artefato_id: str
    tipo: str  # SNAPSHOT_PRE_PATCH | EVIDENCIA_POS_PATCH | ROLLBACK_CONFIRMACAO | ARTEFATO_AUDITORIA
    caminho_alvo: str
    modo_octal: str
    owner_group: str
    uid_execucao: Optional[int]
    sha256: str
    tamanho_bytes: int
    codificacao: str  # utf-8 | base64
    coletado_em: str
    metadados: Dict[str, Any]

    def to_metadata_dict(self) -> Dict[str, Any]:
        """Retorna visão segura sem campo `conteudo`, com metadados OPSEC-redigidos."""
        meta_red = OPSEC_REDACTOR_CANONICO.redigir_estrutura(dict(self.metadados or {}))
        return {
            "artefato_id": self.artefato_id,
            "tipo": self.tipo,
            "caminho_alvo": self.caminho_alvo,
            "modo_octal": self.modo_octal,
            "owner_group": self.owner_group,
            "uid_execucao": self.uid_execucao,
            "sha256": self.sha256,
            "tamanho_bytes": int(self.tamanho_bytes),
            "codificacao": self.codificacao,
            "coletado_em": self.coletado_em,
            "metadados": meta_red if isinstance(meta_red, dict) else {},
        }


class CofreArtefatosMissao:
    """
    Cofre isolado de artefatos por missão (`artefatos_missoes/<MISSAO_ID>_artefatos.json`, `0o600`).
    Garante isolamento total dos bancos SQLite (`hivemind.db` e `hivemind_cortex.db`).
    """

    def __init__(
        self,
        missao_id: str,
        *,
        diretorio_base: Optional[str | Path] = None,
        diretorio_cofre: Optional[str | Path] = None,
    ) -> None:
        self.missao_id: str = validar_missao_id_cofre(missao_id)
        self.diretorio_cofre: Path = resolver_diretorio_cofre(
            diretorio_base=diretorio_base,
            diretorio_cofre=diretorio_cofre,
        )
        self.caminho_arquivo: Path = _resolver_caminho_arquivo_cofre(self.missao_id, self.diretorio_cofre)

    def _garantir_diretorio(self) -> None:
        self.diretorio_cofre.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.diretorio_cofre, 0o700)

    def _carregar_documento(self) -> Dict[str, Any]:
        if not self.caminho_arquivo.is_file():
            agora = _agora_iso()
            return {
                "versao_esquema": VERSAO_ESQUEMA_COFRE,
                "missao_id": self.missao_id,
                "criado_em": agora,
                "atualizado_em": agora,
                "artefatos": [],
            }
        try:
            bruto = self.caminho_arquivo.read_text(encoding="utf-8")
            dados = json.loads(bruto)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cofre de artefatos corrompido em '{self.caminho_arquivo.name}': {exc}") from exc
        if not isinstance(dados, dict) or not isinstance(dados.get("artefatos"), list):
            raise ValueError(f"Estrutura inválida no cofre '{self.caminho_arquivo.name}'.")
        return dados

    def _gravar_documento_atomico(self, doc: Dict[str, Any]) -> None:
        self._garantir_diretorio()
        doc["atualizado_em"] = _agora_iso()
        payload = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_path_str = tempfile.mkstemp(
            prefix=f".{self.missao_id}_",
            suffix=".tmp",
            dir=str(self.diretorio_cofre),
        )
        tmp_path = Path(tmp_path_str)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.caminho_arquivo)
            if os.name == "posix":
                os.chmod(self.caminho_arquivo, 0o600)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError as exc_u:
                    logger.debug("[COFRE] Falha ao remover temporário %s: %s", tmp_path, exc_u)
            raise

    @staticmethod
    def _codificar_bytes(dados_bytes: bytes) -> Tuple[str, str]:
        if len(dados_bytes) <= MAX_BYTES_TEXTO_UTF8_DIRETO and b"\x00" not in dados_bytes:
            try:
                texto = dados_bytes.decode("utf-8")
                return "utf-8", texto
            except UnicodeDecodeError as exc_u:
                logger.debug("[COFRE] Conteúdo não UTF-8 (%s); serializando em base64.", exc_u)
        return "base64", base64.b64encode(dados_bytes).decode("ascii")

    @staticmethod
    def _decodificar_bytes(codificacao: str, conteudo: str) -> bytes:
        cod = str(codificacao or "").strip().lower()
        if cod == "utf-8":
            return str(conteudo).encode("utf-8")
        if cod == "base64":
            return base64.b64decode(str(conteudo).encode("ascii"), validate=True)
        raise ValueError(f"Codificação desconhecida no cofre: {codificacao!r}.")

    @staticmethod
    def _item_para_registro(item: Mapping[str, Any]) -> RegistroArtefatoCofre:
        return RegistroArtefatoCofre(
            artefato_id=str(item.get("artefato_id") or ""),
            tipo=str(item.get("tipo") or ""),
            caminho_alvo=str(item.get("caminho_alvo") or ""),
            modo_octal=str(item.get("modo_octal") or ""),
            owner_group=str(item.get("owner_group") or ""),
            uid_execucao=int(item["uid_execucao"]) if item.get("uid_execucao") is not None else None,
            sha256=str(item.get("sha256") or ""),
            tamanho_bytes=int(item.get("tamanho_bytes") or 0),
            codificacao=str(item.get("codificacao") or "base64"),
            coletado_em=str(item.get("coletado_em") or ""),
            metadados=dict(item.get("metadados") or {}) if isinstance(item.get("metadados"), Mapping) else {},
        )

    def registrar_bytes(
        self,
        tipo: str,
        caminho_alvo: str,
        dados_bytes: bytes,
        *,
        modo_octal: str = "",
        owner_group: str = "",
        uid_execucao: Optional[int] = None,
        metadados: Optional[Mapping[str, Any]] = None,
    ) -> RegistroArtefatoCofre:
        """
        Registra bytes brutos no cofre isolado `0o600` com hash `SHA-256` íntegro.
        Usa `utf-8` para texto puro `<= 64 KiB` sem nulos, ou `base64` para binários/maiores.
        """
        tipo_norm = str(tipo or "").strip().upper()
        if tipo_norm not in TIPOS_ARTEFATO_COFRE_VALIDOS:
            raise ValueError(
                f"Tipo de artefato inválido: {tipo!r} (permitidos: {sorted(TIPOS_ARTEFATO_COFRE_VALIDOS)})."
            )
        if not isinstance(dados_bytes, (bytes, bytearray)):
            raise TypeError("dados_bytes deve ser bytes.")
        bruto = bytes(dados_bytes)
        cam_str = str(caminho_alvo or "").strip()
        if not cam_str:
            raise ValueError("caminho_alvo obrigatório ao registrar artefato no cofre.")

        sha256_hex = hashlib.sha256(bruto).hexdigest()
        codificacao, conteudo_ser = self._codificar_bytes(bruto)
        artefato_id = f"ART-{secrets.token_hex(6).upper()}"
        coletado_em = _agora_iso()
        meta_segura = OPSEC_REDACTOR_CANONICO.redigir_estrutura(dict(metadados or {}))
        meta_dict = meta_segura if isinstance(meta_segura, dict) else {}

        entrada = {
            "artefato_id": artefato_id,
            "tipo": tipo_norm,
            "caminho_alvo": cam_str,
            "modo_octal": str(modo_octal or ""),
            "owner_group": str(owner_group or ""),
            "uid_execucao": int(uid_execucao) if uid_execucao is not None else None,
            "sha256": sha256_hex,
            "tamanho_bytes": len(bruto),
            "codificacao": codificacao,
            "coletado_em": coletado_em,
            "conteudo": conteudo_ser,
            "metadados": meta_dict,
        }
        doc = self._carregar_documento()
        doc["artefatos"].append(entrada)
        self._gravar_documento_atomico(doc)
        return self._item_para_registro(entrada)

    def recuperar_bytes_verificados(self, artefato_id: str) -> Tuple[bytes, RegistroArtefatoCofre]:
        """
        Recupera bytes do cofre e valida criptograficamente `SHA-256` em tempo constante.
        Lança `ValueError` fail-closed em caso de adulteração, corrupção ou digest divergente.
        """
        aid = str(artefato_id or "").strip()
        if not aid:
            raise ValueError("artefato_id obrigatório.")
        doc = self._carregar_documento()
        for item in doc["artefatos"]:
            if not isinstance(item, Mapping):
                continue
            if str(item.get("artefato_id") or "") != aid:
                continue
            sha_esperado = str(item.get("sha256") or "").strip().lower()
            if not _RE_SHA256_HEX.match(sha_esperado):
                raise ValueError(f"Digest SHA-256 inválido para artefato '{aid}' no cofre.")
            dados_bytes = self._decodificar_bytes(
                str(item.get("codificacao") or ""),
                str(item.get("conteudo") or ""),
            )
            sha_calc = hashlib.sha256(dados_bytes).hexdigest()
            if not hmac.compare_digest(sha_calc, sha_esperado):
                raise ValueError(
                    f"Integridade SHA-256 violada no artefato '{aid}' do cofre: "
                    f"esperado={sha_esperado[:16]}... calculado={sha_calc[:16]}..."
                )
            return dados_bytes, self._item_para_registro(item)
        raise KeyError(f"Artefato '{aid}' não encontrado no cofre da missão '{self.missao_id}'.")

    def listar_metadados_sem_conteudo(self) -> List[Dict[str, Any]]:
        """
        Retorna exclusivamente metadados redigidos (nunca o campo `conteudo`).
        Única visão autorizada para persistência em DB, logs, SSE ou API HTTP.
        """
        if not self.caminho_arquivo.is_file():
            return []
        doc = self._carregar_documento()
        saida: List[Dict[str, Any]] = []
        for item in doc["artefatos"]:
            if not isinstance(item, Mapping):
                continue
            reg = self._item_para_registro(item)
            saida.append(reg.to_metadata_dict())
        return saida

    @classmethod
    def ler_metadados_ro(
        cls,
        missao_id: str,
        *,
        diretorio_base: Optional[str | Path] = None,
        diretorio_cofre: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        """Leitura estritamente read-only dos metadados do cofre (jamais cria arquivos)."""
        cofre = cls(missao_id, diretorio_base=diretorio_base, diretorio_cofre=diretorio_cofre)
        existe = cofre.caminho_arquivo.is_file()
        permissao_octal = ""
        if existe and os.name == "posix":
            permissao_octal = oct(cofre.caminho_arquivo.stat().st_mode & 0o777)
        artefatos = cofre.listar_metadados_sem_conteudo() if existe else []
        return {
            "missao_id": cofre.missao_id,
            "cofre_existe": existe,
            "caminho_cofre": str(cofre.caminho_arquivo),
            "permissao_octal": permissao_octal,
            "total_artefatos": len(artefatos),
            "artefatos": artefatos,
        }


__all__ = [
    "CofreArtefatosMissao",
    "MAX_BYTES_TEXTO_UTF8_DIRETO",
    "RegistroArtefatoCofre",
    "SUBDIRETORIO_COFRE_PADRAO",
    "TIPOS_ARTEFATO_COFRE_VALIDOS",
    "VERSAO_ESQUEMA_COFRE",
    "resolver_diretorio_cofre",
    "validar_missao_id_cofre",
]
