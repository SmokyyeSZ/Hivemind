"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DO SINTETIZADOR DE VERIFICAÇÕES OODA
Arquivo: tests/test_sintetizador_payloads.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Cobertura determinística 100% Python stdlib (zero unittest.mock, zero monkeypatch,
zero sqlite3 no sintetizador, servidores ThreadingHTTPServer reais em 127.0.0.1 AF_INET,
SessaoPTYLocal POSIX real, CofreArtefatosMissao 0o600 real, 0 ResourceWarning):
  1. Parser (`JSONArtifactParser`): `dados={}` + `raw` válido, `dados` incompleto + `raw`
     em markdown, chaves literais `{}` em `codigo_fonte`, artefato C com `{ARQUIVO_TMP}` e
     `{ARQUIVO_BINARIO}`, bloqueio anti-ReDoS (>256 chars, NUL, quantificadores aninhados);
  2. Escopo e `DRY_RUN`: normalização de URL/`host:porta`/IPv6, rejeição de `porta=True`,
     custódia íntegra `0o600` (`recuperar_bytes_verificados()`, `etapa="pre_execucao"`),
     `erro == ""` no `DRY_RUN`;
  3. `DeadlineContext` & CPU-only: propagação de `ErroDeadlineExpirado` sem embrulhar em
     `GatewayError`; bloqueio de dupla chamada (`permitir_fallback_json=False` padrão) e
     fallback explícito quando `permitir_fallback_json=True`;
  4. Reparo opcional (`max_tentativas_reparo=1`): retry com histórico `assistant`/`user`
     preservando `_system_prompt` byte-idêntico;
  5. `CONTROLLED`: negação fail-closed sem política; política enriquecida recebendo
     `solicitacao` e `argv` expandidos; execução benigna real em `SessaoPTYLocal` com
     staging configurável, custódia dupla `0o600` (`pre_execucao` + `evidencia_execucao`),
     remoção dos arquivos `.hm_*` no `finally` e resiliência de limpeza sob negação de `rm`
     ou gancho `remover_arquivo`;
  6. Auditoria AST: zero `sqlite3`, zero `except ...: pass` e zero literal `"/tmp"` em
     `Core/sintetizador_payloads.py`.
========================================================================================
"""

from __future__ import annotations

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.cofre_artefatos import CofreArtefatosMissao
from Core.deadline_context import DeadlineContext, ErroDeadlineExpirado
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import CastaSporeMissao, EnvelopeMandatoMissao
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.session_transport import SessaoPTYLocal
from Core.sintetizador_payloads import (
    ArtefatoSintetizado,
    ExecutionDenied,
    GatewayError,
    JSONArtifactParser,
    LinguagemArtefato,
    ModoExecucao,
    ScopeViolation,
    SinteseValidationError,
    SintetizadorVerificacaoOODA,
    SolicitacaoSintese,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL


class _ServidorOllamaLoopbackTeste:
    """Servidor HTTP loopback real (127.0.0.1 AF_INET) para exercitar OllamaAdapter."""

    def __init__(
        self,
        resolvedor: Callable[[Dict[str, Any], int], Tuple[int, Mapping[str, Any]]],
        *,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self._resolvedor = resolvedor
        self.modelo = modelo
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, obj: Mapping[str, Any]) -> None:
                raw = json.dumps(dict(obj), ensure_ascii=False).encode("utf-8")
                self.send_response(int(status))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/ps"):
                    self._send(200, {"models": [{"name": owner.modelo, "model": owner.modelo}]})
                    return
                if self.path.startswith("/api/tags"):
                    self._send(200, {"models": [{"name": owner.modelo, "size": 1_000_000}]})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                corpo = self.rfile.read(cl) if cl > 0 else b""
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                status, payload = owner._resolvedor(req_obj, idx)
                self._send(status, payload)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._httpd.server_address[1])
        self.url: str = f"http://127.0.0.1:{self.porta}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _GatewayContabilizadorTeste:
    """Adaptador fino em memória sobre chamadas schema/json para testar política de fallback."""

    def __init__(
        self,
        *,
        on_schema: Optional[Callable[[str, Sequence[dict[str, str]], Mapping[str, Any]], dict[str, Any]]] = None,
        on_json: Optional[Callable[[str, Sequence[dict[str, str]]], dict[str, Any]]] = None,
    ) -> None:
        self._on_schema = on_schema
        self._on_json = on_json
        self.chamadas_schema: int = 0
        self.chamadas_json: int = 0

    def chamar_chat_schema(
        self,
        system_prompt: str,
        mensagens: Sequence[dict[str, str]],
        json_schema: Mapping[str, Any],
        *,
        deadline: Optional[Any] = None,
        temperature: float = 0.0,
        think: bool = False,
        tipo_auditoria: str = "hierarquia_cognitiva",
        **kwargs: Any,
    ) -> dict[str, Any]:
        self.chamadas_schema += 1
        if self._on_schema is None:
            raise RuntimeError("Falha simulada controlada no canal schema.")
        return self._on_schema(system_prompt, mensagens, json_schema)

    def chamar_chat_json(
        self,
        system_prompt: str,
        mensagens: Sequence[dict[str, str]],
        *,
        deadline: Optional[Any] = None,
        temperature: float = 0.1,
        think: bool = False,
        tipo_auditoria: str = "json_estruturado",
        **kwargs: Any,
    ) -> dict[str, Any]:
        self.chamadas_json += 1
        if self._on_json is None:
            raise RuntimeError("Canal JSON indisponível.")
        return self._on_json(system_prompt, mensagens)


class _PoliticaValidacaoAuditada:
    """Política determinística explícita de teste que registra todos os parâmetros recebidos."""

    instrucao_sintese = "Apenas verificações benignas autorizadas em laboratório local."

    def __init__(self, *, permitir: bool = True) -> None:
        self.permitir = permitir
        self.chamadas: List[Dict[str, Any]] = []

    def validar(
        self,
        artefato: ArtefatoSintetizado,
        solicitacao: SolicitacaoSintese,
        *,
        argv_compilacao: Tuple[str, ...] = (),
        argv_execucao: Tuple[str, ...] = (),
    ) -> None:
        self.chamadas.append(
            {
                "artefato": artefato,
                "solicitacao": solicitacao,
                "argv_compilacao": argv_compilacao,
                "argv_execucao": argv_execucao,
            }
        )
        if not self.permitir:
            raise ExecutionDenied("Negado explicitamente pela política de teste.")


class _SessaoComRemoverArquivoWrapper:
    """Envolve uma `SessaoPTYLocal` real expondo o gancho opcional `remover_arquivo(caminho)`."""

    def __init__(self, sessao_base: SessaoPTYLocal) -> None:
        self._base = sessao_base
        self.removidos: List[str] = []

    def estado_atual(self) -> Any:
        return self._base.estado_atual()

    def executar(
        self,
        argv: Sequence[str],
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[Any] = None,
        cwd: Optional[str] = None,
        redigir_saida: bool = True,
    ) -> Any:
        return self._base.executar(
            argv,
            timeout_s=timeout_s,
            deadline=deadline,
            cwd=cwd,
            redigir_saida=redigir_saida,
        )

    def escrever_arquivo_atomico(
        self,
        caminho: str,
        conteudo: bytes,
        *,
        modo_octal: Optional[str] = None,
        deadline: Optional[Any] = None,
    ) -> Any:
        return self._base.escrever_arquivo_atomico(
            caminho,
            conteudo,
            modo_octal=modo_octal,
            deadline=deadline,
        )

    def remover_arquivo(self, caminho: str) -> bool:
        p = Path(caminho)
        if p.exists():
            p.unlink()
        self.removidos.append(caminho)
        return True


def _payload_artefato_valido(
    *,
    linguagem: str = "argv",
    codigo_fonte: str = "",
    argv_compilacao: Sequence[str] = (),
    argv_execucao: Sequence[str] = ("printf", "ok_hivemind"),
    padrao_esperado: str = "ok_hivemind",
    justificativa: str = "Verificação determinística básica.",
) -> Dict[str, Any]:
    return {
        "linguagem": linguagem,
        "codigo_fonte": codigo_fonte,
        "argv_compilacao": list(argv_compilacao),
        "argv_execucao": list(argv_execucao),
        "padrao_esperado": padrao_esperado,
        "justificativa": justificativa,
    }


class TestSintetizadorPayloads(unittest.TestCase):
    """Suíte determinística zero-mocks de `Core/sintetizador_payloads.py`."""

    def test_01_parser_dados_vazio_markdown_chaves_literais_c_e_anti_redos(self) -> None:
        # 1) dados={} + raw válido
        valido_argv = _payload_artefato_valido()
        art1 = JSONArtifactParser.parse({"dados": {}, "raw": json.dumps(valido_argv)})
        self.assertEqual(art1.linguagem, "argv")
        self.assertEqual(art1.argv_execucao, ("printf", "ok_hivemind"))

        # 2) dados incompleto + raw em bloco markdown
        raw_md = "Segue o artefato:\n```json\n" + json.dumps(valido_argv, ensure_ascii=False) + "\n```\nFim."
        art2 = JSONArtifactParser.parse({"dados": {"linguagem": "argv"}, "raw": raw_md})
        self.assertEqual(art2.padrao_esperado, "ok_hivemind")

        # 3) Chaves literais `{` e `}` dentro de `codigo_fonte` com prosa antes e depois
        art_py_dict = _payload_artefato_valido(
            linguagem="python3",
            codigo_fonte='dados = {"chave": {"interna": 1}}\nprint("verificacao_chaves_ok")\n',
            argv_execucao=["python3", "{ARQUIVO_TMP}"],
            padrao_esperado="verificacao_chaves_ok",
        )
        raw_prosa = "Análise inicial: " + json.dumps(art_py_dict, ensure_ascii=False) + " — concluído."
        art3 = JSONArtifactParser.parse({"dados": {}, "raw": raw_prosa})
        self.assertEqual(art3.linguagem, "python3")
        self.assertIn('{"interna": 1}', art3.codigo_fonte)

        # 4) Artefato C exige {ARQUIVO_TMP} e {ARQUIVO_BINARIO}
        art_c_ok = JSONArtifactParser.parse(
            _payload_artefato_valido(
                linguagem="c",
                codigo_fonte='#include <stdio.h>\nint main(void) { puts("ok_c"); return 0; }\n',
                argv_compilacao=["cc", "{ARQUIVO_TMP}", "-o", "{ARQUIVO_BINARIO}"],
                argv_execucao=["{ARQUIVO_BINARIO}"],
                padrao_esperado="ok_c",
            )
        )
        self.assertEqual(art_c_ok.linguagem, "c")

        # C sem {ARQUIVO_TMP} em argv_compilacao -> rejeitado
        with self.assertRaises(SinteseValidationError):
            JSONArtifactParser.parse(
                _payload_artefato_valido(
                    linguagem="c",
                    codigo_fonte="int main(void) { return 0; }",
                    argv_compilacao=["cc", "fixo.c", "-o", "{ARQUIVO_BINARIO}"],
                    argv_execucao=["{ARQUIVO_BINARIO}"],
                )
            )
        # C sem {ARQUIVO_BINARIO} em argv_compilacao -> rejeitado
        with self.assertRaises(SinteseValidationError):
            JSONArtifactParser.parse(
                _payload_artefato_valido(
                    linguagem="c",
                    codigo_fonte="int main(void) { return 0; }",
                    argv_compilacao=["cc", "{ARQUIVO_TMP}"],
                    argv_execucao=["{ARQUIVO_BINARIO}"],
                )
            )
        # C sem {ARQUIVO_BINARIO} em argv_execucao -> rejeitado
        with self.assertRaises(SinteseValidationError):
            JSONArtifactParser.parse(
                _payload_artefato_valido(
                    linguagem="c",
                    codigo_fonte="int main(void) { return 0; }",
                    argv_compilacao=["cc", "{ARQUIVO_TMP}", "-o", "{ARQUIVO_BINARIO}"],
                    argv_execucao=["{ARQUIVO_TMP}"],
                )
            )

        # 5) Bloqueio anti-ReDoS (>256 chars, byte NUL, quantificadores aninhados)
        for padrao_perigoso in (
            "a" * 257,
            "ok\x00fim",
            r"(a+)+$",
            r"([a-z0-9]+)*_end",
            r"(x{1,5})+",
        ):
            with self.assertRaises(SinteseValidationError):
                JSONArtifactParser.parse(_payload_artefato_valido(padrao_esperado=padrao_perigoso))

    def test_02_escopo_normalizacao_url_host_porta_ipv6_e_dry_run_cofre_0600(self) -> None:
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("https://usr@127.0.0.1:8443/painel?a=1"), "127.0.0.1")
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("127.0.0.1:3000"), "127.0.0.1")
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("[::1]:8080"), "::1")
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("::1"), "::1")
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("2001:db8::1"), "2001:db8::1")
        self.assertEqual(SintetizadorVerificacaoOODA._normalizar_alvo("10.0.0.0/24"), "10.0.0.0/24")

        with tempfile.TemporaryDirectory(prefix="hm_sint_t02_") as td:
            td_p = Path(td)
            cofre = CofreArtefatosMissao("MISSAO-SINT-02", diretorio_base=td_p)
            env = EnvelopeMandatoMissao(
                alvos_autorizados=("127.0.0.1", "::1"),
                portas_autorizadas=(3000, 8443),
                permitir_alvo_sem_porta=False,
                castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
            )
            gw_mem = _GatewayContabilizadorTeste()
            sint = SintetizadorVerificacaoOODA(llm_gateway=gw_mem, cofre=cofre, envelope=env)
            art = JSONArtifactParser.parse(_payload_artefato_valido())

            # Rejeição fail-closed de porta booleana e alvo fora do envelope
            with self.assertRaises(ScopeViolation):
                sint.executar(
                    SolicitacaoSintese("MISSAO-SINT-02", "H01", "127.0.0.1", True, "obj", "ctx"),  # type: ignore[arg-type]
                    art,
                    None,  # type: ignore[arg-type]
                    modo=ModoExecucao.DRY_RUN,
                )
            with self.assertRaises(ScopeViolation):
                sint.executar(
                    SolicitacaoSintese("MISSAO-SINT-02", "H01", "192.0.2.99", 3000, "obj", "ctx"),
                    art,
                    None,  # type: ignore[arg-type]
                    modo=ModoExecucao.DRY_RUN,
                )

            # Aceita alvo informado como URL / host:porta quando normaliza para host autorizado
            sol_url = SolicitacaoSintese(
                missao_id="MISSAO-SINT-02",
                hipotese_id="H01",
                alvo="https://127.0.0.1:8443/api/status",
                porta=8443,
                objetivo_verificacao="Confirmar resposta local",
                contexto_observado="status=200",
            )
            res_dry = sint.executar(sol_url, art, None, modo=ModoExecucao.DRY_RUN)  # type: ignore[arg-type]
            self.assertEqual(res_dry.modo, ModoExecucao.DRY_RUN)
            self.assertFalse(res_dry.confirmado)
            self.assertEqual(res_dry.erro, "")
            self.assertTrue(res_dry.artefato_fonte_id)
            self.assertEqual(len(res_dry.artefato_fonte_sha256), 64)
            self.assertEqual(cofre.caminho_arquivo.stat().st_mode & 0o777, 0o600)

            raw_bytes, reg = cofre.recuperar_bytes_verificados(res_dry.artefato_fonte_id)
            self.assertEqual(reg.tipo, "ARTEFATO_AUDITORIA")
            self.assertEqual(reg.metadados.get("etapa"), "pre_execucao")
            self.assertEqual(json.loads(raw_bytes.decode("utf-8"))["linguagem"], "argv")

    def test_03_deadline_expirado_sem_gateway_error_e_controle_fallback_cpu(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_sint_t03_") as td:
            cofre = CofreArtefatosMissao("MISSAO-SINT-03", diretorio_base=Path(td))
            env = EnvelopeMandatoMissao(
                alvos_autorizados=("127.0.0.1",),
                permitir_alvo_sem_porta=True,
                castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
            )
            sol = SolicitacaoSintese("MISSAO-SINT-03", "H03", "127.0.0.1", None, "Verificar versão", "ctx")

            # 1) Deadline expirado antes da chamada -> propaga ErroDeadlineExpirado (jamais GatewayError)
            dl_exp = DeadlineContext.de_prazo_monotonic(time.monotonic() - 1.0, origem="teste_expirado")
            gw_ok = _GatewayContabilizadorTeste(
                on_schema=lambda _s, _m, _sch: {"dados": _payload_artefato_valido()}
            )
            sint_dl = SintetizadorVerificacaoOODA(llm_gateway=gw_ok, cofre=cofre, envelope=env)
            with self.assertRaises(ErroDeadlineExpirado):
                sint_dl.sintetizar(sol, {"aberta": True}, deadline=dl_exp)
            self.assertEqual(gw_ok.chamadas_schema, 0)

            # 2) ErroDeadlineExpirado lançado durante o gateway também não é embrulhado em GatewayError
            def _schema_expira(_s: str, _m: Sequence[dict[str, str]], _sch: Mapping[str, Any]) -> dict[str, Any]:
                raise ErroDeadlineExpirado("Prazo estourado no gateway.")

            gw_dl = _GatewayContabilizadorTeste(on_schema=_schema_expira)
            sint_dl2 = SintetizadorVerificacaoOODA(llm_gateway=gw_dl, cofre=cofre, envelope=env)
            with self.assertRaises(ErroDeadlineExpirado):
                sint_dl2.sintetizar(sol, {"aberta": True}, deadline=DeadlineContext.criar(30.0))

            # 3) Padrão CPU-only (permitir_fallback_json=False): erro em schema NÃO chama chamar_chat_json
            gw_fail = _GatewayContabilizadorTeste(
                on_schema=None,
                on_json=lambda _s, _m: {"dados": _payload_artefato_valido()},
            )
            sint_no_fb = SintetizadorVerificacaoOODA(llm_gateway=gw_fail, cofre=cofre, envelope=env)
            with self.assertRaises(GatewayError):
                sint_no_fb.sintetizar(sol, {"aberta": True})
            self.assertEqual(gw_fail.chamadas_schema, 1)
            self.assertEqual(gw_fail.chamadas_json, 0)

            # 4) Com permitir_fallback_json=True: aciona chamar_chat_json explicitamente
            gw_fb = _GatewayContabilizadorTeste(
                on_schema=None,
                on_json=lambda _s, _m: {"dados": _payload_artefato_valido()},
            )
            sint_fb = SintetizadorVerificacaoOODA(
                llm_gateway=gw_fb,
                cofre=cofre,
                envelope=env,
                permitir_fallback_json=True,
            )
            art_fb = sint_fb.sintetizar(sol, {"aberta": True})
            self.assertEqual(art_fb.linguagem, "argv")
            self.assertEqual(gw_fb.chamadas_schema, 1)
            self.assertEqual(gw_fb.chamadas_json, 1)

    def test_04_reparo_opcional_slm_preserva_system_prompt_via_ollama_adapter(self) -> None:
        def _rot(req: Dict[str, Any], idx: int) -> Tuple[int, Mapping[str, Any]]:
            if idx == 0:
                # 1ª resposta: estruturalmente inválida (argv_execucao vazio)
                invalido = _payload_artefato_valido(argv_execucao=[])
                content = json.dumps(invalido, ensure_ascii=False)
            else:
                # 2ª resposta (reparo): válida
                valido = _payload_artefato_valido(
                    linguagem="argv",
                    argv_execucao=["printf", "reparo_ok"],
                    padrao_esperado="reparo_ok",
                )
                content = json.dumps(valido, ensure_ascii=False)
            return 200, {
                "model": "qwen2.5-coder:3b",
                "done": True,
                "message": {"role": "assistant", "content": content},
                "prompt_eval_count": 80,
                "eval_count": 40,
                "prompt_eval_duration": 10_000_000,
                "eval_duration": 15_000_000,
            }

        srv = _ServidorOllamaLoopbackTeste(_rot)
        adapter = OllamaAdapter(
            endpoint_url=srv.url,
            modelo="qwen2.5-coder:3b",
            timeout_segundos=10.0,
            max_tentativas=1,
            usar_urllib=True,
            auditoria_interna=False,
        )
        try:
            with tempfile.TemporaryDirectory(prefix="hm_sint_t04_") as td:
                cofre = CofreArtefatosMissao("MISSAO-SINT-04", diretorio_base=Path(td))
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    permitir_alvo_sem_porta=True,
                    castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
                )
                sol = SolicitacaoSintese("MISSAO-SINT-04", "H04", "127.0.0.1", None, "Checar reparo", "ctx")
                sint = SintetizadorVerificacaoOODA(
                    llm_gateway=adapter,
                    cofre=cofre,
                    envelope=env,
                    max_tentativas_reparo=1,
                )
                art = sint.sintetizar(sol, {"aberta": True}, deadline=DeadlineContext.criar(15.0))
                self.assertEqual(art.padrao_esperado, "reparo_ok")
                self.assertEqual(len(srv.chamadas_chat), 2)

                msgs_0 = srv.chamadas_chat[0]["messages"]
                msgs_1 = srv.chamadas_chat[1]["messages"]
                # _system_prompt estático byte-idêntico entre tentativa 1 e reparo
                self.assertEqual(msgs_0[0]["content"], msgs_1[0]["content"])
                # Tentativa 2 contém assistant (resposta anterior) + user (erro de validação)
                self.assertEqual(msgs_1[2]["role"], "assistant")
                self.assertEqual(msgs_1[3]["role"], "user")
                self.assertIn("argv_execucao", msgs_1[3]["content"])
        finally:
            adapter.fechar()
            srv.fechar()

    def test_05_controlled_fail_closed_pty_staging_custodia_dupla_e_limpeza_finally(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_sint_t05_") as td:
            td_p = Path(td)
            staging_dir = td_p / "staging_seguro"
            staging_dir.mkdir(parents=True, exist_ok=True)
            gw_db = GerenciadorSQLiteWAL(str(td_p / "f2_sint.db"))
            try:
                pe = PolicyEngine(gw_db)
                pe.criar_regra(
                    nome="allow_sint_pty_t05",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                )
                cofre = CofreArtefatosMissao("MISSAO-SINT-05", diretorio_base=td_p)
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    permitir_alvo_sem_porta=True,
                    castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
                )
                sol = SolicitacaoSintese(
                    missao_id="MISSAO-SINT-05",
                    hipotese_id="H05",
                    alvo="127.0.0.1",
                    porta=None,
                    objetivo_verificacao="Confirmar execução controlada e limpeza",
                    contexto_observado="ambiente local",
                )
                art_py = JSONArtifactParser.parse(
                    _payload_artefato_valido(
                        linguagem="python3",
                        codigo_fonte='print("verificacao_controlled_ok")\n',
                        argv_execucao=[sys.executable, "{ARQUIVO_TMP}"],
                        padrao_esperado="verificacao_controlled_ok",
                    )
                )
                gw_mem = _GatewayContabilizadorTeste()

                with SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1", cwd_inicial=td_p) as sess:
                    sess.abrir()

                    # 1) Sem política -> fail-closed ExecutionDenied
                    sint_sem_pol = SintetizadorVerificacaoOODA(
                        llm_gateway=gw_mem,
                        cofre=cofre,
                        envelope=env,
                        diretorio_staging=str(staging_dir),
                    )
                    with self.assertRaises(ExecutionDenied):
                        sint_sem_pol.executar(sol, art_py, sess, modo=ModoExecucao.CONTROLLED)
                    self.assertEqual(list(staging_dir.glob(".hm_*")), [])

                    # 2) Com política auditada -> valida assinatura enriquecida, executa, custodia dupla 0o600 e limpa .hm_*
                    pol_ok = _PoliticaValidacaoAuditada(permitir=True)
                    sint_ok = SintetizadorVerificacaoOODA(
                        llm_gateway=gw_mem,
                        cofre=cofre,
                        envelope=env,
                        politica_execucao=pol_ok,
                        diretorio_staging=str(staging_dir),
                    )
                    res = sint_ok.executar(
                        sol,
                        art_py,
                        sess,
                        modo=ModoExecucao.CONTROLLED,
                        deadline=DeadlineContext.criar(15.0),
                    )
                    self.assertTrue(res.confirmado)
                    self.assertEqual(res.returncode, 0)
                    self.assertEqual(res.erro, "")
                    self.assertEqual(len(pol_ok.chamadas), 1)
                    cham = pol_ok.chamadas[0]
                    self.assertEqual(cham["solicitacao"], sol)
                    self.assertTrue(cham["argv_execucao"][1].startswith(str(staging_dir) + "/.hm_"))

                    # Nenhum arquivo temporário .hm_* remanescente após o finally
                    self.assertEqual(list(staging_dir.glob(".hm_*")), [])

                    # Custódia dupla verificada no Cofre 0o600
                    self.assertEqual(cofre.caminho_arquivo.stat().st_mode & 0o777, 0o600)
                    _, reg_pre = cofre.recuperar_bytes_verificados(res.artefato_fonte_id)
                    ev_bytes, reg_pos = cofre.recuperar_bytes_verificados(res.evidencia_id)
                    self.assertEqual(reg_pre.tipo, "ARTEFATO_AUDITORIA")
                    self.assertEqual(reg_pre.metadados.get("etapa"), "pre_execucao")
                    self.assertEqual(reg_pos.tipo, "ARTEFATO_AUDITORIA")
                    self.assertEqual(reg_pos.metadados.get("etapa"), "evidencia_execucao")
                    ev_doc = json.loads(ev_bytes.decode("utf-8"))
                    self.assertTrue(ev_doc["confirmado"])
                    self.assertEqual(ev_doc["erro_limpeza"], "")

                    # 3) Gancho opcional remover_arquivo() na sessão
                    sess_wrap = _SessaoComRemoverArquivoWrapper(sess)
                    res_wrap = sint_ok.executar(
                        sol,
                        art_py,
                        sess_wrap,
                        modo=ModoExecucao.CONTROLLED,
                        deadline=DeadlineContext.criar(15.0),
                    )
                    self.assertTrue(res_wrap.confirmado)
                    self.assertEqual(len(sess_wrap.removidos), 1)
                    self.assertEqual(list(staging_dir.glob(".hm_*")), [])

                    # 4) Resiliência no finally quando PolicyEngine nega `rm`: erro_limpeza populado sem invalidar confirmado
                    pe.criar_regra(
                        nome="deny_rm_t05",
                        efeito=EfeitoPolitica.DENY,
                        escopo_alvos=("127.0.0.1",),
                        ferramentas=("rm",),
                        prioridade=200,
                    )
                    res_deny_rm = sint_ok.executar(
                        sol,
                        art_py,
                        sess,
                        modo=ModoExecucao.CONTROLLED,
                        deadline=DeadlineContext.criar(15.0),
                    )
                    self.assertTrue(res_deny_rm.confirmado)
                    ev_deny_bytes, _ = cofre.recuperar_bytes_verificados(res_deny_rm.evidencia_id)
                    ev_deny = json.loads(ev_deny_bytes.decode("utf-8"))
                    self.assertTrue(ev_deny["confirmado"])
                    self.assertTrue(bool(ev_deny["erro_limpeza"]))
            finally:
                gw_db.fechar()

    def test_06_auditoria_ast_zero_sqlite3_zero_except_pass_zero_tmp_literal(self) -> None:
        arq = RAIZ_PROJETO / "Core" / "sintetizador_payloads.py"
        arvore = ast.parse(arq.read_text(encoding="utf-8"), filename="Core/sintetizador_payloads.py")
        for node in ast.walk(arvore):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "sqlite3")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "sqlite3")
            elif isinstance(node, ast.ExceptHandler):
                self.assertFalse(
                    len(node.body) == 1 and isinstance(node.body[0], ast.Pass),
                    f"except ...: pass detectado na linha {node.lineno}",
                )
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertFalse(
                    node.value == "/tmp" or node.value.startswith("/tmp/"),
                    f"Literal '/tmp' fixo detectado na linha {node.lineno}: {node.value!r}",
                )


if __name__ == "__main__":
    unittest.main()
