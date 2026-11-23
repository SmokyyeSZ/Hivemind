"""Catálogo curricular e rastreabilidade dos livros técnicos do HIVEMIND.

Registra os 17 PDFs do acervo local (``Hivemind/Livros/``) com metadados
verificados por hash SHA-256, páginas, macro-fase do plano diretor, ciclo
alvo, status de implementação e módulos correspondentes no núcleo.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


STATUS_IMPLEMENTADO = "IMPLEMENTADO"
STATUS_PLANEJADO = "PLANEJADO"
STATUS_FASE_2_ESTRATEGIAS = "FASE_2_ESTRATEGIAS"
STATUS_DUPLICATA = "DUPLICATA"
STATUS_BLOQUEADO_ENCRYPT = "BLOQUEADO_ENCRYPT"

STATUS_ESPECIALIDADE_VALIDOS: Tuple[str, ...] = (
    STATUS_IMPLEMENTADO,
    STATUS_PLANEJADO,
    STATUS_FASE_2_ESTRATEGIAS,
    STATUS_DUPLICATA,
    STATUS_BLOQUEADO_ENCRYPT,
)


@dataclass(frozen=True)
class EspecialidadeLivroSpec:
    """Especificação imutável de um livro técnico do currículo do HIVEMIND."""

    id_livro: str
    arquivo_pdf: str
    titulo: str
    autores: str
    sha256: str
    tamanho_bytes: int
    paginas: int
    macro_fase: str
    ciclo_alvo: str
    status: str
    dominio: str
    resumo_escopo: str
    capitulos_foco: Tuple[str, ...] = ()
    modulos_hivemind: Tuple[str, ...] = ()
    observacao: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id_livro": self.id_livro,
            "arquivo_pdf": self.arquivo_pdf,
            "titulo": self.titulo,
            "autores": self.autores,
            "sha256": self.sha256,
            "tamanho_bytes": int(self.tamanho_bytes),
            "paginas": int(self.paginas),
            "macro_fase": self.macro_fase,
            "ciclo_alvo": self.ciclo_alvo,
            "status": self.status,
            "dominio": self.dominio,
            "resumo_escopo": self.resumo_escopo,
            "capitulos_foco": list(self.capitulos_foco),
            "modulos_hivemind": list(self.modulos_hivemind),
            "observacao": self.observacao,
        }


CATALOGO_LIVROS_ACERVO: Tuple[EspecialidadeLivroSpec, ...] = (
    EspecialidadeLivroSpec(
        id_livro="LIVRO-01-WAHH-2E",
        arquivo_pdf=(
            "The Web Application Hacker's Handbook - Finding and Exploiting "
            "Security Flaws, 2nd Edition by Dafydd Stuttard, Marcus Pinto.pdf"
        ),
        titulo="The Web Application Hacker's Handbook (2nd Edition)",
        autores="Dafydd Stuttard, Marcus Pinto",
        sha256="e37e236f576e2ac7b770238e7c7adcf9e33e7a606c0374550748eda7f19e151c",
        tamanho_bytes=14171674,
        paginas=914,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 008",
        status=STATUS_IMPLEMENTADO,
        dominio="analise_web",
        resumo_escopo=(
            "Mapeamento completo da superfície HTTP/HTTPS (robots.txt, sitemap.xml, "
            "security.txt, OpenID, rotas críticas, crawling same-origin, formulários, "
            "scripts, comentários HTML, cookies, CORS, stack traces) com correlação E×I."
        ),
        capitulos_foco=(
            "Cap. 3-4: Web App Technologies & Mapping the Application",
            "Cap. 5-7: Client Controls, Authentication & Session Tokens",
            "Cap. 8-11: Access Control, Back-End Data Stores & SSRF",
            "Cap. 12-16: Users (XSS/CSRF/DOM), Application Logic & Automation",
        ),
        modulos_hivemind=(
            "Core/analise_web_superficie.py",
            "Core/analisador_servidor.py",
            "Core/skill_registry_especialidades.py",
            "Core/console_soberano.py",
        ),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-02-ATTACKING-NETWORK-PROTOCOLS",
        arquivo_pdf="attackingnetworkprotocols_ebook.pdf",
        titulo="Attacking Network Protocols",
        autores="James Forshaw",
        sha256="349094958486bd00e9f2c447a2556283ef8a642f130d8c8410a2c3b57a72f6f6",
        tamanho_bytes=7613936,
        paginas=340,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 009",
        status=STATUS_PLANEJADO,
        dominio="protocolos_rede",
        resumo_escopo=(
            "Dissecação de protocolos binários/texto em sockets brutos, parsers TLV, "
            "captura e análise estrutural de tráfego além de HTTP/TLS."
        ),
        capitulos_foco=(
            "Cap. 1-4: Networking Foundations & Active Network Analysis",
            "Cap. 5-8: Reverse Engineering Text & Binary Protocols",
            "Cap. 9-12: Protocol Surface Discovery & Vulnerability Analysis",
        ),
        modulos_hivemind=("Core/analisador_servidor.py",),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-03-ANP-PARCIAL",
        arquivo_pdf="Attacking Network Protocols PDF.pdf",
        titulo="Attacking Network Protocols (Edição Parcial)",
        autores="James Forshaw",
        sha256="701e92eac7ac745883b83c494308019a3027b2879f968fe4b44abb1ee8f14d34",
        tamanho_bytes=2285017,
        paginas=151,
        macro_fase="Acervo Auxiliar / Duplicata Parcial",
        ciclo_alvo="Ciclo 009",
        status=STATUS_DUPLICATA,
        dominio="protocolos_rede",
        resumo_escopo="Edição condensada/parcial de Attacking Network Protocols (151 páginas).",
        observacao="Subconjunto parcial de attackingnetworkprotocols_ebook.pdf (340 págs).",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-04-WINDOWS-INTERNALS-7E-P1",
        arquivo_pdf="Windows System Internals 7e Part 1.pdf",
        titulo="Windows Internals, Part 1 (7th Edition)",
        autores="Pavel Yosifovich, Alex Ionescu, Mark E. Russinovich, David A. Solomon",
        sha256="058d7677bc338246f1df73c66785d2e7275f5d0e025ba117bac9c33f95c96298",
        tamanho_bytes=46775818,
        paginas=1120,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 010",
        status=STATUS_PLANEJADO,
        dominio="arquitetura_windows",
        resumo_escopo=(
            "Sondas de postura interna Windows x64 (tokens, ACLs, processos/threads, "
            "serviços, gerenciamento de memória e referência de segurança SRM)."
        ),
        capitulos_foco=(
            "Cap. 1-3: Architecture, Processes, Threads & Jobs",
            "Cap. 4-5: Memory Management & Virtual Address Translation",
            "Cap. 6-7: I/O System & Security Reference Monitor",
        ),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-05-ART-OF-MEMORY-FORENSICS",
        arquivo_pdf="The_Art_of_Memory_Forensics.pdf",
        titulo="The Art of Memory Forensics",
        autores="Michael Hale Ligh, Andrew Case, Jamie Levy, AAron Walters",
        sha256="276a3c262140958ff1cd2ac94605dfb3b509f436cd6c23819e04a0c5beac7196",
        tamanho_bytes=27880052,
        paginas=914,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 011",
        status=STATUS_PLANEJADO,
        dominio="forense_memoria",
        resumo_escopo=(
            "Inspeção forense de RAM e processos em Linux/Windows (anomalias live "
            "/proc/<pid>/maps rwx/(deleted), comm≠cmdline, drivers e sockets ocultos)."
        ),
        capitulos_foco=(
            "Aquisição Volátil & Perfis de Kernel",
            "Estruturas EPROCESS / task_struct / VAD / Sockets em Memória",
            "Detecção de Rootkits & Injeção em Memória",
        ),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-06-PRACTICAL-BINARY-ANALYSIS",
        arquivo_pdf="practicalbinaryanalysis.pdf",
        titulo="Practical Binary Analysis",
        autores="Dennis Andriesse",
        sha256="8ee1f98c345a64d729cf2af979f9366e08a4ce9c3681293e6d6d74dc2f92c242",
        tamanho_bytes=34539953,
        paginas=460,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 011",
        status=STATUS_PLANEJADO,
        dominio="binarios_elf_pe",
        resumo_escopo=(
            "Análise estática estrutural de binários ELF/PE, seções, símbolos, "
            "loaders, instrumentação e heurísticas de superfície binária."
        ),
        capitulos_foco=(
            "Cap. 1-4: Formatos ELF/PE & Carregamento Binário",
            "Cap. 5-8: Disassembly, Instrumentação & Análise de Fluxo",
        ),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-07-PRACTICAL-MALWARE-ANALYSIS",
        arquivo_pdf="Practical Malware Analysis The Hands-on Guide to Dissecting Malicious Software.pdf",
        titulo="Practical Malware Analysis",
        autores="Michael Sikorski, Andrew Honig",
        sha256="4394226c34f0c2f6ae0f433f08d5b23a62dd9f477bba7d799a858cdd8fb1450d",
        tamanho_bytes=9904822,
        paginas=802,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 011",
        status=STATUS_PLANEJADO,
        dominio="analise_malware",
        resumo_escopo=(
            "Triagem forense e reversa de artefatos suspeitos coletados no alvo "
            "(IAT/EAT, entropia, strings, packers, anti-análise e indicadores YARA)."
        ),
        capitulos_foco=(
            "Análise Estática/Dinâmica Contida",
            "Headers PE, Imports/Exports, Packers & API Hashing",
            "Mecanismos de Persistência & Indicadores Comportamentais",
        ),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-08-PRACTICAL-MALWARE-ESPELHO",
        arquivo_pdf="practicalmalwareanalysis.pdf",
        titulo="Practical Malware Analysis (Edição Alternativa)",
        autores="Michael Sikorski, Andrew Honig",
        sha256="c8899ed736f1ce4d5a0910012f0567b7a12de6a7d3ab97895da1dd0d51a36053",
        tamanho_bytes=10010878,
        paginas=802,
        macro_fase="Acervo Auxiliar / Duplicata Parcial",
        ciclo_alvo="Ciclo 011",
        status=STATUS_DUPLICATA,
        dominio="analise_malware",
        resumo_escopo="Empacotamento PDF alternativo de Practical Malware Analysis (802 págs).",
        observacao="Mesmos capítulos da obra LIVRO-07 com empacotamento PDF distinto.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-09-BLACK-HAT-PYTHON-2E",
        arquivo_pdf="Black Hat Python, 2nd Edition by Justin Seitz  Tim Arnold [Justin Seitz].pdf",
        titulo="Black Hat Python (2nd Edition)",
        autores="Justin Seitz, Tim Arnold",
        sha256="b73600384384fa3e46c7078419cec950524c1e10a6cca13edd17560ce7d3fa1a",
        tamanho_bytes=3828179,
        paginas=276,
        macro_fase="Macro-Fase 2 — Estratégias, Automação e Ofensiva",
        ciclo_alvo="Fase 2",
        status=STATUS_FASE_2_ESTRATEGIAS,
        dominio="automacao_ofensiva_python",
        resumo_escopo=(
            "Sockets brutos, captura/scapy, proxies TCP, automação web, ctypes/Win32 "
            "e módulos avançados de atuação programática."
        ),
        observacao="Capítulos read-only (Cap. 2-3, 5, 11) servem de referência auxiliar nos Ciclos 009 e 011.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-10-BLACK-HAT-PYTHON-2E-COPIA",
        arquivo_pdf="Black Hat Python, 2nd Edition by Justin Seitz  Tim Arnold [Justin Seitz] (1).pdf",
        titulo="Black Hat Python, 2nd Edition (Cópia Bit-Idêntica)",
        autores="Justin Seitz, Tim Arnold",
        sha256="b73600384384fa3e46c7078419cec950524c1e10a6cca13edd17560ce7d3fa1a",
        tamanho_bytes=3828179,
        paginas=276,
        macro_fase="Acervo Auxiliar / Duplicata Bit-Idêntica",
        ciclo_alvo="Fase 2",
        status=STATUS_DUPLICATA,
        dominio="automacao_ofensiva_python",
        resumo_escopo="Cópia bit-a-bit idêntica de LIVRO-09-BLACK-HAT-PYTHON-2E.",
        observacao="Mesmo SHA-256 b73600384384fa3e... da cópia principal.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-11-TESTES-DE-INVASAO",
        arquivo_pdf="Testes de Invasão Uma introdução prática ao hacking (Weidman, G.).pdf",
        titulo="Testes de Invasão: Uma Introdução Prática ao Hacking",
        autores="Georgia Weidman",
        sha256="db06828cb749082e0885060f2a3ff23ee8a175b78f7d6dfefe184bb172b735bd",
        tamanho_bytes=12857472,
        paginas=575,
        macro_fase="Macro-Fase 2 — Estratégias, Automação e Ofensiva",
        ciclo_alvo="Fase 2",
        status=STATUS_FASE_2_ESTRATEGIAS,
        dominio="pentest_metodologia",
        resumo_escopo=(
            "Cadeias táticas de validação de exploração, pós-exploração e "
            "movimentação controlada em laboratório."
        ),
        observacao="Capítulos read-only de OSINT/inventário (Cap. 5-7, 13) apoiam os Ciclos 009 e 010.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-12-EVADING-EDR",
        arquivo_pdf="Evading_EDR (1)-.pdf",
        titulo="Evading EDR: The Definitive Guide to Defeating Endpoint Detection Systems",
        autores="Matt Hand",
        sha256="c26610089499d1f366abbc12851b5cc636feb9f7c6e309b3baabb85a362a8b34",
        tamanho_bytes=13830270,
        paginas=315,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 012",
        status=STATUS_PLANEJADO,
        dominio="telemetria_defesa",
        resumo_escopo=(
            "Auditoria defensiva somente-leitura de cobertura de sensores EDR: "
            "minifiltros (fltmc), ELAM, WFP, ETW-TI/Sysmon, AMSI e mitigações ativas."
        ),
        capitulos_foco=(
            "Cap. 1-12: Telemetria ETW-TI, Minifiltros, Callbacks & Visibilidade Defensiva",
        ),
        observacao="Aplicação em visibilidade defensiva no Ciclo 012; medição Purple Team em VM na Macro-Fase 2/3.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-13-EVASIVE-MALWARE-APPENDIX-A",
        arquivo_pdf="EvasiveMalware_AppendixA.pdf",
        titulo="Evasive Malware — Appendix A",
        autores="Acervo Complementar",
        sha256="c7aafe10df2512a4cfdd5a7fd7796b8cc57a9c3779a357a292c5af1bd4bc8a73",
        tamanho_bytes=2074616,
        paginas=42,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 012",
        status=STATUS_PLANEJADO,
        dominio="telemetria_defesa",
        resumo_escopo=(
            "Checklist de arquitetura isolada de laboratório/VMs e higiene "
            "pré-voo para ambientes controlados."
        ),
        capitulos_foco=("Appendix A: Arquitetura Isolada de Laboratório & VMs",),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-14-RED-TEAM-OPERATIONS-PT1",
        arquivo_pdf="Red Team Operations – Development PT 1.pdf",
        titulo="Red Team Operations — Development Part 1",
        autores="Acervo Red Team",
        sha256="cb665046097c1126e90d120cde878505478a22be72c8461ea4cb11a88dca62d5",
        tamanho_bytes=1383247,
        paginas=25,
        macro_fase="Macro-Fase 2 — Estratégias, Automação e Ofensiva",
        ciclo_alvo="Fase 2",
        status=STATUS_FASE_2_ESTRATEGIAS,
        dominio="desenvolvimento_red_team",
        resumo_escopo="Glossário RoE, taxonomia TTP e fundamentos estruturais para Macro-Fases 2 e 3.",
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-15-FROM-DAY-ZERO-TO-ZERO-DAY",
        arquivo_pdf="FromDayZerotoZeroDay_SampleChapter.pdf",
        titulo="From Day Zero to Zero Day (Sample Chapter)",
        autores="Eugene Lim",
        sha256="19f1bfab0d14bf20dcd3ffdb623c0985418a53bb6332a4f530bc0b630e74696b",
        tamanho_bytes=3350757,
        paginas=38,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 012",
        status=STATUS_PLANEJADO,
        dominio="auditoria_configs",
        resumo_escopo=(
            "Metodologia source-to-sink aplicada à auditoria estática somente-leitura "
            "de configurações e scripts de serviço."
        ),
        capitulos_foco=("Sample Chapter: Metodologia Source-to-Sink em Revisão Estática",),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-16-SAMPLE-9780135462409",
        arquivo_pdf="9780135462409_Sample.pdf",
        titulo="Windows Internals, Part 2 (7th Edition) — Sample",
        autores="Andrea Allievi, Alex Ionescu, Mark E. Russinovich, David A. Solomon",
        sha256="80ba718a18476b3420c85fac1ea0523cfd155ad47b6237eae559fea383619c6f",
        tamanho_bytes=1938926,
        paginas=77,
        macro_fase="Macro-Fase 1 — Análise e Reconhecimento",
        ciclo_alvo="Ciclo 010",
        status=STATUS_PLANEJADO,
        dominio="arquitetura_windows",
        resumo_escopo=(
            "Capítulo de amostra (ISBN 978-0-13-546240-9) cobrindo segurança interna "
            "Windows Server, VBS/HVCI, Credential Guard e mitigações."
        ),
        capitulos_foco=("Part 2 Cap. 9: Windows Security, VBS/HVCI & Credential Guard",),
    ),
    EspecialidadeLivroSpec(
        id_livro="LIVRO-17-HACKER-PLAYBOOK-3",
        arquivo_pdf="The Hacker Playbook 3 - Practical Guide To Penetration Testing by Peter Kim.pdf",
        titulo="The Hacker Playbook 3: Practical Guide to Penetration Testing",
        autores="Peter Kim",
        sha256="0d16e56ace337ddbe89520586b0d62c090e2563ebdd43c459b84d3ead193baf4",
        tamanho_bytes=9427082,
        paginas=0,
        macro_fase="Acervo Bloqueado (Criptografado)",
        ciclo_alvo="N/A",
        status=STATUS_BLOQUEADO_ENCRYPT,
        dominio="pentest_red_team_bloqueado",
        resumo_escopo=(
            "Arquivo protegido por criptografia AES-128; aguardando desbloqueio "
            "ou substituição pelo operador antes de eventual incorporação."
        ),
        observacao="PDF criptografado com AES-128; não legível sem chave.",
    ),
)


def listar_catalogo_livros(
    *,
    incluir_duplicatas: bool = True,
    status: Optional[str] = None,
    ciclo: Optional[str] = None,
) -> List[EspecialidadeLivroSpec]:
    """Filtra o catálogo curricular de livros preservando a ordem canônica."""
    itens: List[EspecialidadeLivroSpec] = []
    status_norm = status.strip().upper() if status else ""
    ciclo_norm = ciclo.strip().lower() if ciclo else ""
    for spec in CATALOGO_LIVROS_ACERVO:
        if not incluir_duplicatas and spec.status == STATUS_DUPLICATA:
            continue
        if status_norm and spec.status.upper() != status_norm:
            continue
        if ciclo_norm and spec.ciclo_alvo.lower() != ciclo_norm:
            continue
        itens.append(spec)
    return itens


def _resolver_diretorio_livros_padrao() -> Path:
    """Resolve `Hivemind/Livros` relativo à árvore do projeto sem caminhos fixos."""
    # Core/especialidades_catalogo.py -> Hivemind/Hivemind/Core/... -> subir até Hivemind/Livros
    raiz_codigo = Path(__file__).resolve().parent.parent
    candidato_irmao = raiz_codigo.parent / "Livros"
    if candidato_irmao.is_dir():
        return candidato_irmao
    return raiz_codigo / "Livros"


def resumo_curriculo(livros_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Retorna telemetria estruturada do currículo técnico e cobertura por fase."""
    por_status: Dict[str, int] = {st: 0 for st in STATUS_ESPECIALIDADE_VALIDOS}
    por_ciclo: Dict[str, List[str]] = {}
    hashes_unicos = {spec.sha256 for spec in CATALOGO_LIVROS_ACERVO}

    for spec in CATALOGO_LIVROS_ACERVO:
        por_status[spec.status] = por_status.get(spec.status, 0) + 1
        por_ciclo.setdefault(spec.ciclo_alvo, []).append(spec.id_livro)

    pasta_livros = Path(livros_dir) if livros_dir is not None else _resolver_diretorio_livros_padrao()
    acervo_presente = pasta_livros.is_dir()
    arquivos_disco = len(list(pasta_livros.glob("*.pdf"))) if acervo_presente else 0

    return {
        "total_arquivos_catalogados": len(CATALOGO_LIVROS_ACERVO),
        "total_hashes_unicos": len(hashes_unicos),
        "implementados": por_status.get(STATUS_IMPLEMENTADO, 0),
        "planejados_fase_1": por_status.get(STATUS_PLANEJADO, 0),
        "fase_2_estrategias": por_status.get(STATUS_FASE_2_ESTRATEGIAS, 0),
        "duplicatas": por_status.get(STATUS_DUPLICATA, 0),
        "bloqueados_encrypt": por_status.get(STATUS_BLOQUEADO_ENCRYPT, 0),
        "por_status": por_status,
        "por_ciclo": por_ciclo,
        "acervo_local_presente": acervo_presente,
        "arquivos_encontrados_disco": arquivos_disco,
        "catalogo": [spec.to_dict() for spec in CATALOGO_LIVROS_ACERVO],
    }


def formatar_mapa_curricular(incluir_duplicatas: bool = True) -> str:
    """Formata o mapa curricular para exibição em CLI e no quadrante Q4 da TUI."""
    resumo = resumo_curriculo()
    itens = listar_catalogo_livros(incluir_duplicatas=incluir_duplicatas)
    linhas = [
        "=== CURRÍCULO TÉCNICO HIVEMIND (ACERVO DE ESPECIALIDADES) ===",
        (
            f"Catalogados: {resumo['total_arquivos_catalogados']} PDFs "
            f"({resumo['total_hashes_unicos']} SHA-256 únicos) | "
            f"Implementado: {resumo['implementados']} | "
            f"Fase 1 Planejados: {resumo['planejados_fase_1']} | "
            f"Fase 2: {resumo['fase_2_estrategias']} | "
            f"Duplicatas: {resumo['duplicatas']} | "
            f"Bloqueados (AES-128): {resumo['bloqueados_encrypt']}"
        ),
        "",
    ]

    badges = {
        STATUS_IMPLEMENTADO: "[IMPLEMENTADO]",
        STATUS_PLANEJADO: "[PLANEJADO]",
        STATUS_FASE_2_ESTRATEGIAS: "[FASE-2]",
        STATUS_DUPLICATA: "[DUPLICATA]",
        STATUS_BLOQUEADO_ENCRYPT: "[BLOQUEADO]",
    }

    for spec in itens:
        badge = badges.get(spec.status, f"[{spec.status}]")
        pags = f"{spec.paginas}p" if spec.paginas > 0 else "N/D"
        linhas.append(
            f"- {badge} {spec.id_livro} | {spec.titulo} ({spec.ciclo_alvo}, {pags}) "
            f"[sha256:{spec.sha256[:12]}]"
        )
        linhas.append(f"  Escopo: {spec.resumo_escopo}")
        if spec.modulos_hivemind:
            linhas.append(f"  Módulos: {', '.join(spec.modulos_hivemind)}")
        if spec.observacao:
            linhas.append(f"  Nota: {spec.observacao}")

    return "\n".join(linhas)


__all__ = [
    "CATALOGO_LIVROS_ACERVO",
    "EspecialidadeLivroSpec",
    "STATUS_BLOQUEADO_ENCRYPT",
    "STATUS_DUPLICATA",
    "STATUS_ESPECIALIDADE_VALIDOS",
    "STATUS_FASE_2_ESTRATEGIAS",
    "STATUS_IMPLEMENTADO",
    "STATUS_PLANEJADO",
    "formatar_mapa_curricular",
    "listar_catalogo_livros",
    "resumo_curriculo",
]
