"""
Testes Zero-Mocks — Anti-Alucinação no OODA (Constrained Decoding + Grounding + Reflexion)
& Fix de Persistência na Escalação Fail-Closed (`MotorMissaoFSM._persistir`).

Valida empiricamente (100% Python stdlib, ThreadingHTTPServer em 127.0.0.1 AF_INET com
teardown shutdown + server_close, SQLite WAL real, PolicyEngine real e 0 ResourceWarning):
1. `_SYSTEM_PROMPT_CICLO_OODA` sem exemplos literais web/porta 8080 (fim do example copying)
   e preservação byte-exata (SHA-256) dos dois system prompts congelados;
2. Constrained Decoding (`format` como JSON Schema dinâmico ancorado ao `envelope_mandato`)
   + `temperature: 0.0` em `/api/chat`, além de fallback transparente para `format="json"`
   quando o servidor rejeita objeto schema com HTTP 400;
3. Retry silencioso Reflexion (1 tentativa) guiado por verificador determinístico:
   - autocorreção de proposta fora do Envelope sem intenção explícita -> conclui sem falsa escalação;
   - descarte seguro (`DESCARTAR_ALUCINACAO_OODA`) quando alucinação contraditória persiste após retry;
   - escalação imediata (sem retry desperdiçado) quando há `requer_escalacao_envelope=True`
     + `justificativa_escalacao` factual e casta coerente;
4. Fix de persistência em `MotorMissaoFSM._persistir()`: ao transitar
   `DESPACHO_SPORES -> REVISAO_OPERADOR` (e `editar_estrategia -> PRE_FLIGHT_POLICY -> REVISAO_OPERADOR`),
   preserva integralmente `status_execucao='CONCLUIDA'`, `resultado_json` (incluindo
   `react_host_passos`, `react_host_motivo_parada`, `duracao_ms` e `provas_confirmadas`)
   e eventuais tarefas dinâmicas OODA já executadas no SQLite.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    MOTIVO_PARADA_ESCALACAO_ENVELOPE,
    STATUS_TAREFA_CONCLUIDA,
)
from Core.motor_missao_fsm import EstadoMissaoFSM, MotorMissaoFSM
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    NivelPrivilegioMandato,
    ObjetivoEstrategico,
    PlanejadorEstrategiaMissao,
    _SYSTEM_PROMPT_CICLO_OODA,
    calcular_sha256_estrategia,
    construir_json_schema_ciclo_ooda,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.servicos_missao import executar_missao, obter_relatorio_missao_ro
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import SintetizadorSondasOllama


class _ServidorHTTPLoopbackAntiAluc:
    """Servidor HTTP real em 127.0.0.1 AF_INET com teardown shutdown + server_close."""

    def __init__(
        self,
        roteador: Callable[[str, str, Dict[str, str], bytes, int], Tuple[int, Dict[str, str], bytes]],
    ) -> None:
        self._roteador = roteador
        self._lock = threading.Lock()
        self.requisicoes: List[Tuple[str, str]] = []
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def _tratar(self, metodo: str) -> None:
                comp = int(self.headers.get("Content-Length", "0") or "0")
                corpo_in = self.rfile.read(comp) if comp > 0 else b""
                hdrs_in = {k.lower(): v for k, v in self.headers.items()}
                with owner._lock:
                    owner.requisicoes.append((metodo, self.path))
                    seq_idx = len(owner.requisicoes)
                status, hdrs_out, corpo_out = owner._roteador(metodo, self.path, hdrs_in, corpo_in, seq_idx)
                try:
                    self.send_response(int(status))
                    for hk, hv in hdrs_out.items():
                        self.send_header(str(hk), str(hv))
                    self.send_header("Content-Length", str(len(corpo_out)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if corpo_out:
                        self.wfile.write(corpo_out)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                self._tratar("GET")

            def do_POST(self) -> None:
                self._tratar("POST")

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def total_requisicoes(self) -> int:
        with self._lock:
            return len(self.requisicoes)

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _ServidorOllamaControladoAntiAluc:
    """Servidor Ollama HTTP loopback real em 127.0.0.1 com controle de status HTTP e captura de payloads."""

    def __init__(
        self,
        resolvedor_chat: Callable[[Dict[str, Any], int], Tuple[int, Mapping[str, Any]]],
        *,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self._resolvedor = resolvedor_chat
        self._modelo = modelo
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        owner = self

        def _rotear(
            metodo: str,
            path: str,
            _hdrs: Dict[str, str],
            corpo: bytes,
            _seq: int,
        ) -> Tuple[int, Dict[str, str], bytes]:
            if metodo == "GET" and path.startswith("/api/ps"):
                body = json.dumps({"models": [{"name": owner._modelo, "model": owner._modelo}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "GET" and path.startswith("/api/tags"):
                body = json.dumps({"models": [{"name": owner._modelo, "size": 2_000_000_000}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "POST" and path.startswith("/api/chat"):
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                status_http, resp_obj = owner._resolvedor(req_obj, idx)
                if status_http != 200:
                    return status_http, {"Content-Type": "application/json"}, json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                env = {
                    "model": str(req_obj.get("model") or owner._modelo),
                    "done": True,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(dict(resp_obj), ensure_ascii=False),
                    },
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(env, ensure_ascii=False).encode("utf-8")
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        self._srv = _ServidorHTTPLoopbackAntiAluc(_rotear)
        self.porta: int = self._srv.porta

    def fechar(self) -> None:
        self._srv.fechar()


def _preparar_fsm_aprovada(
    gw: GerenciadorSQLiteWAL,
    pe: PolicyEngine,
    estrategia_obj: Any,
    tmp_dir: Path,
) -> MotorMissaoFSM:
    arq_plano = tmp_dir / f"plano_{estrategia_obj.estrategia_id}.json"
    arq_plano.write_text(json.dumps(estrategia_obj.to_dict(), ensure_ascii=False), encoding="utf-8")
    sha = calcular_sha256_estrategia(estrategia_obj)
    fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe, postura=estrategia_obj.postura, postura_forcada=True)
    fsm.aprovar_plano_arquivo_verificado(arq_plano, sha)
    return fsm


class TestOODAAntiAlucinacaoEPersistencia(unittest.TestCase):
    """Cobertura zero-mocks dos 4 pilares de anti-alucinação OODA e persistência na escalação."""

    def test_01_prompt_ooda_neutro_sem_example_copying_e_prompts_congelados_intactos(self) -> None:
        # 1) Nenhum exemplo literal web/porta 8080 em _SYSTEM_PROMPT_CICLO_OODA
        for proibido in ("SPORE_WEB_VALIDACAO", "127.0.0.1", "8080", "validador_ofensivo"):
            self.assertNotIn(proibido, _SYSTEM_PROMPT_CICLO_OODA)
        for placeholder in (
            "<CASTA_AUTORIZADA_NO_ENVELOPE>",
            "<ALVO_DO_ENVELOPE>",
            "<PORTA_DO_ENVELOPE_OU_NULL>",
            "<FERRAMENTA_DA_CASTA>",
            "requer_escalacao_envelope",
            "justificativa_escalacao",
        ):
            self.assertIn(placeholder, _SYSTEM_PROMPT_CICLO_OODA)

        # 2) Os dois system prompts congelados mantêm SHA-256 exato
        p_react = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(len(p_react), 1666)
        self.assertEqual(
            hashlib.sha256(p_react.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )
        p_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(p_sint), 1709)
        self.assertEqual(
            hashlib.sha256(p_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

    def test_02_constrained_decoding_json_schema_dinamico_temperature_zero_e_fallback(self) -> None:
        env_ssh = EnvelopeMandatoMissao(
            alvos_autorizados=("10.64.184.13",),
            portas_autorizadas=(22,),
            permitir_alvo_sem_porta=False,
            castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
            nivel_privilegio_max=NivelPrivilegioMandato.PRIVILEGIADO_HOST,
            max_ciclos_ooda=4,
            max_passos_react_host=2,
            persistir_sintetizadas=True,
        )
        schema = construir_json_schema_ciclo_ooda(env_ssh, max_propostas=3)
        ramos = schema["properties"]["propostas"]["items"]["oneOf"]
        self.assertEqual(len(ramos), 2)
        ramo_in, ramo_esc = ramos[0], ramos[1]
        self.assertEqual(ramo_in["properties"]["requer_escalacao_envelope"]["const"], False)
        self.assertEqual(ramo_in["properties"]["casta_spore"]["enum"], ["SPORE_HOST_LPE"])
        self.assertEqual(ramo_in["properties"]["alvo_recurso"]["enum"], ["10.64.184.13"])
        self.assertEqual(ramo_in["properties"]["porta"]["enum"], [22])
        self.assertEqual(ramo_in["properties"]["ferramenta_ou_modo"]["enum"], ["host_declarativo"])
        self.assertEqual(ramo_esc["properties"]["requer_escalacao_envelope"]["const"], True)
        self.assertGreaterEqual(ramo_esc["properties"]["justificativa_escalacao"]["minLength"], 12)

        objs = (ObjetivoEstrategico(objetivo_id="OBJ1", descricao="Auditar LPE SSH.", prioridade=1),)

        # Caso A: servidor aceita JSON Schema estruturado + temperature=0.0
        def _chat_schema_ok(_req: Dict[str, Any], _idx: int) -> Tuple[int, Mapping[str, Any]]:
            return 200, {
                "decisao_ciclo": "ENCERRAR_SATURADO",
                "racional": "Todas as provas de host foram coletadas dentro do envelope SSH.",
                "propostas": [],
            }

        srv_ok = _ServidorOllamaControladoAntiAluc(_chat_schema_ok)
        try:
            plan_ok = PlanejadorEstrategiaMissao(ollama_host="127.0.0.1", ollama_porta=srv_ok.porta, timeout_s=15.0)
            dec_ok = plan_ok.propor_acoes_ciclo_ooda(
                ciclo_atual=2,
                envelope_mandato=env_ssh,
                objetivos=objs,
                grafo_hipoteses=[],
                evidencias_observadas={"total_provas_confirmadas": 3},
            )
            self.assertEqual(dec_ok.decisao_ciclo, "ENCERRAR_SATURADO")
            self.assertTrue(dec_ok.format_schema_usado)
            self.assertEqual(len(srv_ok.chamadas_chat), 1)
            req0 = srv_ok.chamadas_chat[0]
            self.assertEqual(req0["options"]["temperature"], 0.0)
            self.assertIsInstance(req0["format"], dict)
            self.assertEqual(
                req0["format"]["properties"]["propostas"]["items"]["oneOf"][0]["properties"]["porta"]["enum"],
                [22],
            )
        finally:
            srv_ok.fechar()

        # Caso B: servidor rejeita format=dict com HTTP 400 -> fallback transparente para format="json"
        def _chat_rejeita_schema(req: Dict[str, Any], _idx: int) -> Tuple[int, Mapping[str, Any]]:
            if isinstance(req.get("format"), dict):
                return 400, {"error": "json schema format not supported"}
            return 200, {
                "decisao_ciclo": "ENCERRAR_SATURADO",
                "racional": "Fallback json simples concluido com sucesso.",
                "propostas": [],
            }

        srv_fb = _ServidorOllamaControladoAntiAluc(_chat_rejeita_schema)
        try:
            plan_fb = PlanejadorEstrategiaMissao(ollama_host="127.0.0.1", ollama_porta=srv_fb.porta, timeout_s=15.0)
            dec_fb = plan_fb.propor_acoes_ciclo_ooda(
                ciclo_atual=2,
                envelope_mandato=env_ssh,
                objetivos=objs,
                grafo_hipoteses=[],
                evidencias_observadas={"total_provas_confirmadas": 3},
            )
            self.assertEqual(dec_fb.decisao_ciclo, "ENCERRAR_SATURADO")
            self.assertFalse(dec_fb.format_schema_usado)
            self.assertEqual(len(srv_fb.chamadas_chat), 2)
            self.assertIsInstance(srv_fb.chamadas_chat[0]["format"], dict)
            self.assertEqual(srv_fb.chamadas_chat[1]["format"], "json")
            self.assertEqual(srv_fb.chamadas_chat[1]["options"]["temperature"], 0.0)
        finally:
            srv_fb.fechar()

    def test_03_reflexion_retry_silencioso_autocorrige_e_bloqueia_alucinacao_persistente(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_ooda_ref_") as td:
            td_p = Path(td)
            dir_host = td_p / "sondas_host"
            dir_host.mkdir(parents=True, exist_ok=True)
            sonda_uname = {
                "id": "host_uname_ref",
                "descricao": "Identifica sistema operacional local via uname",
                "categoria_lpe": "POSTURA_SISTEMA",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "BAIXA",
                "vetor": "uname_local",
                "argv": ["uname", "-s"],
                "criterios": {"regex_evidencia": "Linux", "codigos_saida_aceitos": [0], "min_linhas_match": 1},
                "ativo": True,
            }
            (dir_host / "01_uname.json").write_text(json.dumps(sonda_uname), encoding="utf-8")

            def _base_est(eid: str) -> Any:
                return validar_esquema_estrategia_bruta(
                    {
                        "estrategia_id": eid,
                        "postura": "RED",
                        "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 60.0, "max_tarefas": 4},
                        "envelope_mandato": {
                            "alvos_autorizados": ["local"],
                            "portas_autorizadas": [],
                            "permitir_alvo_sem_porta": True,
                            "castas_autorizadas": ["SPORE_HOST_LPE"],
                            "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                            "max_ciclos_ooda": 2,
                            "max_passos_react_host": 0,
                            "persistir_sintetizadas": False,
                        },
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar LPE local.", "prioridade": 1}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_HOST_LPE",
                                "hipotese": "Coletar postura do host local.",
                                "alvo_recurso": "local",
                                "porta": None,
                                "ferramenta_ou_modo": "host_declarativo",
                                "parametros": {"diretorio": str(dir_host)},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 15.0, "max_passos": 2},
                            }
                        ],
                    }
                )

            alucinacao_web_8080 = {
                "decisao_ciclo": "APROFUNDAR",
                "racional": "Tentar aprofundar achados do host.",
                "propostas": [
                    {
                        "hipotese": "Verificar arquivos com permissoes inseguras e vetores SUID no servidor.",
                        "casta_spore": "SPORE_WEB_VALIDACAO",
                        "alvo_recurso": "local",
                        "porta": 8080,
                        "ferramenta_ou_modo": "validador_ofensivo",
                        "parametros": {},
                        "nivel_privilegio_requerido": "AUTENTICADO",
                        "criterio_evidencia": "Confirmar permissoes",
                        "orcamento": {"timeout_s": 20, "max_passos": 2},
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                    }
                ],
            }

            gw = GerenciadorSQLiteWAL(str(td_p / "reflexion.db"))
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_host_ref",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["host_declarativo", "uname"],
                    prioridade=10,
                )

                # Caso A: 1ª chamada alucina SPORE_WEB_VALIDACAO:8080 -> Reflexion retry corrige para ENCERRAR_SATURADO
                def _chat_autocorrige(_req: Dict[str, Any], idx: int) -> Tuple[int, Mapping[str, Any]]:
                    if idx == 0:
                        return 200, alucinacao_web_8080
                    return 200, {
                        "decisao_ciclo": "ENCERRAR_SATURADO",
                        "racional": "Corrigido apos feedback deterministico: nao ha servico web 8080 observado.",
                        "propostas": [],
                    }

                srv_a = _ServidorOllamaControladoAntiAluc(_chat_autocorrige)
                try:
                    fsm_a = _preparar_fsm_aprovada(gw, pe, _base_est("EST-REFA"), td_p)
                    plan_a = PlanejadorEstrategiaMissao(ollama_host="127.0.0.1", ollama_porta=srv_a.porta, timeout_s=15.0)
                    desp_a = DespachanteSporesMissao(policy_engine=pe, planejador_ooda=plan_a)
                    res_a = desp_a.despachar(fsm_a)
                    self.assertFalse(res_a.escalada_operador)
                    self.assertEqual(len(srv_a.chamadas_chat), 2)
                    prompt_retry = srv_a.chamadas_chat[1]["messages"][-1]["content"]
                    self.assertIn("REFLEXION", prompt_retry)
                    self.assertIn("PORTA_FORA_ENVELOPE:8080", prompt_retry)
                    self.assertIn("CASTA_INCOMPATIVEL_HIPOTESE", prompt_retry)
                finally:
                    srv_a.fechar()

                # Caso B: Alucinação contraditória persiste após retry -> descartada com DESCARTAR_ALUCINACAO_OODA
                srv_b = _ServidorOllamaControladoAntiAluc(lambda _r, _i: (200, alucinacao_web_8080))
                try:
                    fsm_b = _preparar_fsm_aprovada(gw, pe, _base_est("EST-REFB"), td_p)
                    plan_b = PlanejadorEstrategiaMissao(ollama_host="127.0.0.1", ollama_porta=srv_b.porta, timeout_s=15.0)
                    desp_b = DespachanteSporesMissao(policy_engine=pe, planejador_ooda=plan_b)
                    res_b = desp_b.despachar(fsm_b)
                    self.assertFalse(res_b.escalada_operador)
                    self.assertEqual(len(srv_b.chamadas_chat), 2)
                    acoes_b = [tr.acao for tr in res_b.trace_ooda]
                    self.assertIn("DESCARTAR_ALUCINACAO_OODA", acoes_b)
                    self.assertNotIn("ESCALAR_ENVELOPE", acoes_b)
                finally:
                    srv_b.fechar()

                # Caso C: Escalação explícita coerente (requer_escalacao_envelope=True + justificativa) -> 1 chamada direta
                escalacao_legitima = {
                    "decisao_ciclo": "PIVOTAR",
                    "racional": "Evidencia de rede local indicou servico HTTP interno na porta 8080.",
                    "propostas": [
                        {
                            "hipotese": "Mapear endpoints HTTP do servico web interno descoberto na porta 8080.",
                            "casta_spore": "SPORE_WEB_SUPERFICIE",
                            "alvo_recurso": "127.0.0.1",
                            "porta": 8080,
                            "ferramenta_ou_modo": "web_sonda",
                            "parametros": {"modo_web": "rapida"},
                            "nivel_privilegio_requerido": "PADRAO",
                            "criterio_evidencia": "Confirmar status HTTP na porta 8080",
                            "orcamento": {"timeout_s": 10, "max_passos": 1},
                            "requer_escalacao_envelope": True,
                            "justificativa_escalacao": "ss -tulpn revelou servico HTTP ativo em 127.0.0.1:8080 fora do envelope.",
                        }
                    ],
                }
                srv_c = _ServidorOllamaControladoAntiAluc(lambda _r, _i: (200, escalacao_legitima))
                try:
                    fsm_c = _preparar_fsm_aprovada(gw, pe, _base_est("EST-REFC"), td_p)
                    plan_c = PlanejadorEstrategiaMissao(ollama_host="127.0.0.1", ollama_porta=srv_c.porta, timeout_s=15.0)
                    desp_c = DespachanteSporesMissao(policy_engine=pe, planejador_ooda=plan_c)
                    res_c = desp_c.despachar(fsm_c)
                    self.assertTrue(res_c.escalada_operador)
                    self.assertEqual(res_c.motivo_parada_ooda, MOTIVO_PARADA_ESCALACAO_ENVELOPE)
                    self.assertEqual(fsm_c.estado, EstadoMissaoFSM.REVISAO_OPERADOR)
                    # Sem retry desperdiçado pois a intenção de escalação veio explícita e coerente
                    self.assertEqual(len(srv_c.chamadas_chat), 1)
                finally:
                    srv_c.fechar()
            finally:
                gw.fechar()

    def test_04_escalacao_revisao_operador_preserva_t01_e_react_motivo_no_sqlite(self) -> None:
        """
        Reproduz o fluxo completo de `SPORE_HOST_LPE` (`T01` com `max_passos_react_host=2`) seguido de
        escalação legítima no Ciclo 2 (`DESPACHO_SPORES -> REVISAO_OPERADOR`) e comprova que:
        1) `missao_tarefas_spores` preserva `status_execucao == 'CONCLUIDA'` e `resultado_json`
           completo de `T01` (incluindo `react_host_passos`, `react_host_motivo_parada`,
           `duracao_ms` e `provas_confirmadas`);
        2) `resumo_redigido` expõe o motivo do ReAct Host (`CONCLUIDO_LLM`);
        3) `editar_estrategia()` (`REVISAO_OPERADOR -> PRE_FLIGHT_POLICY -> REVISAO_OPERADOR`)
           na mesma versão continua preservando o resultado já executado de `T01`.
        """
        with tempfile.TemporaryDirectory(prefix="hm_ooda_pers_") as td:
            td_p = Path(td)
            dir_host = td_p / "sondas_host"
            dir_host.mkdir(parents=True, exist_ok=True)
            sonda_uname = {
                "id": "host_uname_pers",
                "descricao": "Identifica kernel Linux local para ancorar ReAct Host.",
                "categoria_lpe": "POSTURA_SISTEMA",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "MEDIA",
                "vetor": "uname_local",
                "argv": ["uname", "-a"],
                "criterios": {"regex_evidencia": "Linux", "codigos_saida_aceitos": [0], "min_linhas_match": 1},
                "ativo": True,
            }
            (dir_host / "01_uname.json").write_text(json.dumps(sonda_uname), encoding="utf-8")

            def _chat_host_e_escalacao(req: Dict[str, Any], _idx: int) -> Tuple[int, Mapping[str, Any]]:
                msgs = req.get("messages") or []
                sys_txt = str(msgs[0].get("content") or "") if msgs else ""
                if "Host ReAct" in sys_txt:
                    return 200, {
                        "acao": "CONCLUIR",
                        "raciocinio": "Evidencia inicial de kernel Linux suficiente sem pistas adicionais.",
                        "objetivo": "Encerrar investigacao preservando provas declarativas",
                        "argv": [],
                        "alvo_pista": "local",
                        "conclusao_final": "Kernel Linux confirmado; nenhuma acao extra necessaria no host.",
                    }
                return 200, {
                    "decisao_ciclo": "PIVOTAR",
                    "racional": "Servico HTTP auxiliar identificado na porta 8081 fora do envelope.",
                    "propostas": [
                        {
                            "hipotese": "Mapear endpoints HTTP do servico web interno na porta 8081.",
                            "casta_spore": "SPORE_WEB_SUPERFICIE",
                            "alvo_recurso": "127.0.0.1",
                            "porta": 8081,
                            "ferramenta_ou_modo": "web_sonda",
                            "parametros": {"modo_web": "rapida"},
                            "nivel_privilegio_requerido": "PADRAO",
                            "criterio_evidencia": "Confirmar servico web em 127.0.0.1:8081",
                            "orcamento": {"timeout_s": 10, "max_passos": 1},
                            "requer_escalacao_envelope": True,
                            "justificativa_escalacao": "Servico HTTP interno em 127.0.0.1:8081 precisa de expansao do envelope.",
                        }
                    ],
                }

            srv_ol = _ServidorOllamaControladoAntiAluc(_chat_host_e_escalacao)
            try:
                db_path = str(td_p / "persist_esc.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_host_pers",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["local", "127.0.0.1"],
                        portas=[],
                        ferramentas=["host_declarativo", "uname", "web_sonda"],
                        prioridade=10,
                    )
                    est = validar_esquema_estrategia_bruta(
                        {
                            "estrategia_id": "EST-PERSESC",
                            "postura": "RED",
                            "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 60.0, "max_tarefas": 4},
                            "envelope_mandato": {
                                "alvos_autorizados": ["local"],
                                "portas_autorizadas": [],
                                "permitir_alvo_sem_porta": True,
                                "castas_autorizadas": ["SPORE_HOST_LPE"],
                                "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                                "max_ciclos_ooda": 2,
                                "max_passos_react_host": 2,
                                "persistir_sintetizadas": False,
                            },
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar host local.", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_HOST_LPE",
                                    "hipotese": "Confirmar postura do host local.",
                                    "alvo_recurso": "local",
                                    "porta": None,
                                    "ferramenta_ou_modo": "host_declarativo",
                                    "parametros": {"diretorio": str(dir_host)},
                                    "depende_de": [],
                                    "orcamento": {"timeout_s": 30.0, "max_passos": 2},
                                }
                            ],
                        }
                    )
                    fsm_ini = _preparar_fsm_aprovada(gw, pe, est, td_p)
                    mid = fsm_ini.missao_id
                finally:
                    gw.fechar()

                res_exec = executar_missao(
                    db_path,
                    mid,
                    diretorio_sondas_host=dir_host,
                    ollama_endpoint=f"http://127.0.0.1:{srv_ol.porta}",
                    timeout_llm_s=30.0,
                    habilitar_sintetizador=False,
                )
                self.assertTrue(res_exec["escalada_operador"])
                self.assertEqual(res_exec["estado_fsm"], EstadoMissaoFSM.REVISAO_OPERADOR.value)

                # 1) Inspeção direta (?mode=ro) em missao_tarefas_spores: T01 intacta (NÃO resetada para PLANEJADA/{})
                conn_ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    row_t01 = conn_ro.execute(
                        "SELECT status_execucao, resultado_json FROM missao_tarefas_spores "
                        "WHERE missao_id = ? AND tarefa_id = 'T01'",
                        (mid,),
                    ).fetchone()
                finally:
                    conn_ro.close()

                self.assertIsNotNone(row_t01)
                assert row_t01 is not None
                self.assertEqual(row_t01[0], STATUS_TAREFA_CONCLUIDA)
                res_t01_db = json.loads(row_t01[1])
                self.assertEqual(res_t01_db["react_host_passos"], 0)
                self.assertEqual(res_t01_db["react_host_motivo_parada"], "CONCLUIDO_LLM")
                self.assertIn("react_passos=0/2 (CONCLUIDO_LLM)", res_t01_db["resumo_redigido"])
                self.assertGreater(float(res_t01_db["duracao_ms"]), 0.0)
                self.assertGreaterEqual(len(res_t01_db["provas_confirmadas"]), 1)

                # 2) Relatório RO também enxerga T01 concluída e provas preservadas
                rel_ro = obter_relatorio_missao_ro(db_path, mid)
                t01_rel = next(t for t in rel_ro["tarefas_spores"] if t["tarefa_id"] == "T01")
                self.assertEqual(t01_rel["status_execucao"], STATUS_TAREFA_CONCLUIDA)
                self.assertEqual(t01_rel["resultado"]["react_host_motivo_parada"], "CONCLUIDO_LLM")

                # 3) Editar estratégia após escalação (PRE_FLIGHT_POLICY -> REVISAO_OPERADOR) mantém T01 preservada
                gw2 = GerenciadorSQLiteWAL(db_path)
                try:
                    pe2 = PolicyEngine(gw2)
                    fsm2 = MotorMissaoFSM.carregar(mid, db_gateway=gw2, policy_engine=pe2)
                    fsm2.editar_estrategia(
                        adicionar_alvos_envelope=["127.0.0.1"],
                        adicionar_portas_envelope=[8081],
                        adicionar_castas_envelope=["SPORE_WEB_SUPERFICIE"],
                    )
                    tarefas_pos_edit = gw2.listar_tarefas_spores_missao(mid, versao_estrategia=fsm2.versao_estrategia)
                    t01_pos = next(t for t in tarefas_pos_edit if t["tarefa_id"] == "T01")
                    self.assertEqual(t01_pos["status_execucao"], STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(t01_pos["resultado"]["react_host_motivo_parada"], "CONCLUIDO_LLM")
                finally:
                    gw2.fechar()
            finally:
                srv_ol.fechar()


if __name__ == "__main__":
    unittest.main()
