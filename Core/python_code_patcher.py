"""
python_code_patcher.py — Construtor de Payloads Python de Assimilação via Reflexão em Runtime.
HIVEMIND — FACOM/UFU.

Gera os scripts Python injetados remotamente via PyRun_SimpleString para modificar o
comportamento do interpretador CPython em tempo de execução sem reiniciar o processo.
Utiliza a API oficial code.replace() (introduzida no Python 3.8) e o coletor de lixo (gc)
para localizar e alterar a tupla co_consts do PyCodeObject de funções ativas em heap.
"""

import logging

logger = logging.getLogger("Hivemind.PythonCodePatcher")

AVISO_PYTHON_3_12_PLUS = (
    "Em CPython 3.12–3.15+, PyEval_InitThreads foi depreciada (3.9) e removida/no-op (3.13+); "
    "em regime estável, threads criadas via CreateRemoteThread operam normalmente sem import "
    "prévio de 'threading' no alvo. Porém, durante Py_FinalizeEx (Py_IsFinalizing() != 0), "
    "PyGILState_Ensure pode travar aguardando o GIL, enquanto a API PEP 788 (Python 3.15+: "
    "PyInterpreterView_FromMain + PyThreadState_EnsureFromView) retorna NULL de forma segura."
)


class PythonCodePatcher:
    """
    Construtor e validador de payloads de código Python injetáveis via C API.
    """

    # Validado em PoC 1 (Python 3.15.0): importar `threading` dentro do código já sob
    # PyRun_SimpleString é redundante após aquisição do GIL/ThreadState e polui sys.modules.
    TEMPLATE_ASSIMILAR_FUNCAO = (
        "import gc;"
        "[setattr(o,'__code__',o.__code__.replace("
        "co_consts=tuple({!r} if c=={!r} else c for c in o.__code__.co_consts)"
        ")) for o in gc.get_objects() "
        "if callable(o) and getattr(o,'__name__','')=={!r}]"
    )

    def construir_codigo_assimilacao(
        self,
        nome_funcao: str,
        valor_original: str,
        valor_assimilado: str,
    ) -> str:
        """
        Gera o código Python de assimilação de função via co_consts.replace().
        Verifica localmente que o código gerado é sintaticamente válido antes de retornar.
        """
        codigo = self.TEMPLATE_ASSIMILAR_FUNCAO.format(
            valor_assimilado, valor_original, nome_funcao
        )
        if not self.validar_codigo_python(codigo):
            raise SyntaxError(f"Código Python gerado para assimilação contém erros de sintaxe:\n{codigo}")
        return codigo

    def validar_codigo_python(self, codigo: str) -> bool:
        """
        Compila o código localmente com compile() para garantir que é Python válido
        antes de qualquer tentativa de injeção em processo remoto.
        Retorna True se for sintaticamente válido, False em caso de SyntaxError.
        """
        try:
            compile(codigo, "<assimilacao_remota>", "exec")
            return True
        except SyntaxError as e:
            logger.error("Falha de compilação do payload Python: %s", e)
            return False

    def construir_codigo_verificacao(
        self,
        nome_funcao: str,
        valor_esperado: str,
        arquivo_resultado: str = "assimilacao_verificada.txt",
    ) -> str:
        """
        Gera código Python que verifica remotamente se a assimilação teve sucesso
        (se a constante esperada está presente em co_consts da função) e grava
        o status ('SUCESSO' ou 'FALHA') em um arquivo em disco.
        """
        codigo = (
            "import gc\n"
            "res = 'FALHA'\n"
            "for o in gc.get_objects():\n"
            f"    if callable(o) and getattr(o, '__name__', '') == {nome_funcao!r}:\n"
            "        if hasattr(o, '__code__'):\n"
            f"            if {valor_esperado!r} in o.__code__.co_consts:\n"
            "                res = 'SUCESSO'\n"
            "                break\n"
            f"with open({arquivo_resultado!r}, 'w', encoding='utf-8') as f:\n"
            "    f.write(res)\n"
        )
        if not self.validar_codigo_python(codigo):
            raise SyntaxError(f"Código de verificação gerado contém erro de sintaxe:\n{codigo}")
        return codigo
