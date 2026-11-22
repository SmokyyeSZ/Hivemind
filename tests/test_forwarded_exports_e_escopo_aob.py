"""
========================================================================================
HIVEMIND — TESTES DE FORWARDED EXPORTS PE32+ E ESCOPO SELETIVO DE MÓDULO AOB
Arquivo: tests/test_forwarded_exports_e_escopo_aob.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
Rastreabilidade: # HIVEMIND-PE-FORWARDER-AOB-SCOPE
========================================================================================
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Core.symbol_resolver_base import (
    SimboloResolvido,
    SymbolNotFoundError,
)

if sys.platform == "win32":
    from Core.native_resolver_win32 import (
        APISET_HOST_CANDIDATES,
        MAX_FORWARD_DEPTH,
        NativeResolverWin32,
    )
    from Core.pattern_scanner_win32 import (
        AmbiguousPatternError,
        PatternScannerWin32,
    )

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    # Tipagem estrita de GetProcAddress e GetModuleHandleA
    kernel32.GetModuleHandleA.argtypes = [ctypes.c_char_p]
    kernel32.GetModuleHandleA.restype = wintypes.HMODULE

    kernel32.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
    kernel32.GetProcAddress.restype = ctypes.c_void_p

    # Tipagem de VirtualAlloc, VirtualProtect, VirtualFree para injeção controlada de duplicatas
    kernel32.VirtualAlloc.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.VirtualAlloc.restype = ctypes.c_void_p

    kernel32.VirtualProtect.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.VirtualProtect.restype = wintypes.BOOL

    kernel32.VirtualFree.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        wintypes.DWORD,
    ]
    kernel32.VirtualFree.restype = wintypes.BOOL

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20


# HIVEMIND-PE-FORWARDER-AOB-SCOPE
@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 PE32+ e Win32 MMU")
class TestForwardedExportsEEscopoAOB(unittest.TestCase):
    """
    Suíte de validação de baixo nível para resolução de Forwarded Exports PE32+
    (incluindo Windows ApiSet Schema) e escopo seletivo de módulo (modulo_hint)
    no PatternScannerWin32 sem uso de mocks.
    """

    def setUp(self) -> None:
        self.resolver_nativo = NativeResolverWin32()
        self.scanner = PatternScannerWin32()
        self.pid_atual = os.getpid()

    def test_forwarded_export_direto_kernel32_heapalloc_para_ntdll(self) -> None:
        """
        Teste 1: Resolve kernel32.dll!HeapAlloc (forwarded para NTDLL.RtlAllocateHeap)
        e comprova que o endereço aponta para instruções x64 e coincide com GetProcAddress.
        """
        sim_heap = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "kernel32.dll", "HeapAlloc"
        )
        sim_rtl = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "ntdll.dll", "RtlAllocateHeap"
        )

        # 1. Comprova equivalência de endereço entre o forward de kernel32 e a função real em ntdll
        self.assertEqual(sim_heap.endereco_virtual, sim_rtl.endereco_virtual)

        # 2. Comprova com GetProcAddress real do kernel32
        h_k32 = kernel32.GetModuleHandleA(b"kernel32.dll")
        self.assertNotEqual(h_k32, 0)
        proc_heap = kernel32.GetProcAddress(h_k32, b"HeapAlloc")
        self.assertEqual(sim_heap.endereco_virtual, proc_heap)

        # 3. Lê os primeiros 16 bytes no endereço resolvido e comprova que NÃO são a string ASCII "NTDLL.RtlAllocateHeap"
        buf = (ctypes.c_char * 16)()
        ctypes.memmove(buf, ctypes.c_void_p(sim_heap.endereco_virtual), 16)
        bytes_iniciais = bytes(buf)
        self.assertFalse(
            bytes_iniciais.startswith(b"NTDLL."),
            "Endereço resolvido deve apontar para código de máquina em ntdll, não para a string ASCII de forward.",
        )

        # 4. Verifica rastreabilidade diagnóstica via ler_cadeia_forward
        cadeia = self.resolver_nativo.ler_cadeia_forward(
            self.pid_atual, "kernel32.dll", "HeapAlloc"
        )
        self.assertGreaterEqual(len(cadeia), 2)
        self.assertEqual(cadeia[0], "kernel32.dll!HeapAlloc")
        self.assertTrue(
            any("NTDLL.RtlAllocateHeap" in etapa for etapa in cadeia),
            f"Cadeia deve registrar o forward para NTDLL.RtlAllocateHeap: {cadeia}",
        )

    def test_forwarded_export_apiset_schema_kernel32_adddlldirectory(self) -> None:
        """
        Teste 2: Resolve kernel32.dll!AddDllDirectory encaminhado via contrato virtual
        api-ms-win-core-libraryloader-l1-1-0.AddDllDirectory e comprova resolução contra GetProcAddress.
        """
        sim_add = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "kernel32.dll", "AddDllDirectory"
        )
        self.assertGreater(sim_add.endereco_virtual, 0)

        # Validação contra GetProcAddress
        h_k32 = kernel32.GetModuleHandleA(b"kernel32.dll")
        proc_add_k32 = kernel32.GetProcAddress(h_k32, b"AddDllDirectory")
        self.assertEqual(sim_add.endereco_virtual, proc_add_k32)

        h_kbase = kernel32.GetModuleHandleA(b"kernelbase.dll")
        if h_kbase:
            proc_add_kbase = kernel32.GetProcAddress(h_kbase, b"AddDllDirectory")
            self.assertEqual(sim_add.endereco_virtual, proc_add_kbase)

        # Diagnóstico da cadeia documentando a passagem pelo contrato ApiSet
        cadeia = self.resolver_nativo.ler_cadeia_forward(
            self.pid_atual, "kernel32.dll", "AddDllDirectory"
        )
        self.assertGreaterEqual(len(cadeia), 2)
        self.assertEqual(cadeia[0], "kernel32.dll!AddDllDirectory")
        self.assertTrue(
            any("api-ms-win-core-libraryloader" in etapa.lower() for etapa in cadeia),
            f"Cadeia deve documentar passagem pelo contrato ApiSet: {cadeia}",
        )

    def test_resolucao_por_ordinal_real_e_tamanho_modulo_sizeofimage(self) -> None:
        """
        Teste 3: Comprova que simbolo.tamanho_modulo reflete o SizeOfImage real de kernel32.dll
        e que a resolução por ordinal '#<num>' coincide exatamente com a resolução por nome.
        """
        sim_va = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "kernel32.dll", "VirtualAllocEx"
        )
        # SizeOfImage de kernel32.dll x64 é tipicamente > 0x50000 bytes (320 KB+)
        self.assertGreater(
            sim_va.tamanho_modulo,
            0x50000,
            f"tamanho_modulo ({hex(sim_va.tamanho_modulo)}) deve refletir SizeOfImage do cabeçalho PE.",
        )

        # Localiza o ordinal de NtClose em ntdll.dll consultando a export table
        h_proc = kernel32.OpenProcess(0x0410, False, self.pid_atual)
        try:
            catalogo = self.resolver_nativo._construir_catalogo_modulos(h_proc, self.pid_atual)
            mod_base, _ = self.resolver_nativo._localizar_modulo_no_catalogo(catalogo, "ntdll.dll")
            # Lê DOS header e NT header para pegar export_rva
            dos_hdr = (ctypes.c_char * 64)()
            kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base), dos_hdr, 64, None)
            e_lfanew = int.from_bytes(dos_hdr[0x3C:0x40], "little")
            nt_hdr = (ctypes.c_char * 256)()
            kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base + e_lfanew), nt_hdr, 256, None)
            export_rva = int.from_bytes(nt_hdr[136:140], "little")

            exp_dir = (ctypes.c_char * 40)()
            kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base + export_rva), exp_dir, 40, None)
            export_base = int.from_bytes(exp_dir[16:20], "little")
            num_names = int.from_bytes(exp_dir[24:28], "little")
            rva_names = int.from_bytes(exp_dir[32:36], "little")
            rva_ordinals = int.from_bytes(exp_dir[36:40], "little")

            names_raw = (ctypes.c_char * (num_names * 4))()
            kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base + rva_names), names_raw, num_names * 4, None)
            ords_raw = (ctypes.c_char * (num_names * 2))()
            kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base + rva_ordinals), ords_raw, num_names * 2, None)

            ordinal_ntclose = None
            for idx in range(num_names):
                name_rva = int.from_bytes(names_raw[idx * 4 : (idx + 1) * 4], "little")
                s_buf = (ctypes.c_char * 64)()
                kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(mod_base + name_rva), s_buf, 64, None)
                nome = s_buf.value.split(b"\x00")[0].decode("latin1", errors="ignore")
                if nome == "NtClose":
                    ordinal_idx = int.from_bytes(ords_raw[idx * 2 : (idx + 1) * 2], "little")
                    ordinal_ntclose = export_base + ordinal_idx
                    break

            self.assertIsNotNone(ordinal_ntclose, "Ordinal de NtClose deve ser localizado.")

            # Resolve por ordinal "#<num>" e por nome, comprovando correspondência exata
            sim_por_nome = self.resolver_nativo.resolver_por_nome(self.pid_atual, "ntdll.dll", "NtClose")
            sim_por_ord = self.resolver_nativo.resolver_por_nome(self.pid_atual, "ntdll.dll", f"#{ordinal_ntclose}")
            self.assertEqual(sim_por_nome.endereco_virtual, sim_por_ord.endereco_virtual)
        finally:
            kernel32.CloseHandle(h_proc)

    def test_protecao_ciclo_e_profundidade_forward_invalido(self) -> None:
        """
        Teste 4: Comprova que guardas de ciclo e profundidade máxima (> MAX_FORWARD_DEPTH)
        em _resolver_simbolo_interno lançam SymbolNotFoundError deterministicamente.
        """
        h_proc = kernel32.OpenProcess(0x0410, False, self.pid_atual)
        try:
            catalogo = self.resolver_nativo._construir_catalogo_modulos(h_proc, self.pid_atual)

            # 1. Teste de excesso de profundidade
            with self.assertRaises(SymbolNotFoundError) as ctx_depth:
                self.resolver_nativo._resolver_simbolo_interno(
                    h_process=h_proc,
                    pid=self.pid_atual,
                    catalogo_modulos=catalogo,
                    nome_modulo="kernel32.dll",
                    nome_funcao="HeapAlloc",
                    nome_funcao_original="HeapAlloc",
                    profundidade=MAX_FORWARD_DEPTH + 1,
                    visitados=set(),
                    cadeia_forward=[],
                )
            self.assertIn("Excesso de profundidade", str(ctx_depth.exception))

            # 2. Teste de ciclo de visitação
            with self.assertRaises(SymbolNotFoundError) as ctx_cycle:
                self.resolver_nativo._resolver_simbolo_interno(
                    h_process=h_proc,
                    pid=self.pid_atual,
                    catalogo_modulos=catalogo,
                    nome_modulo="kernel32.dll",
                    nome_funcao="HeapAlloc",
                    nome_funcao_original="HeapAlloc",
                    profundidade=0,
                    visitados={("kernel32.dll", "heapalloc")},
                    cadeia_forward=[],
                )
            self.assertIn("Ciclo de forward", str(ctx_cycle.exception))
        finally:
            kernel32.CloseHandle(h_proc)

    def test_pattern_scanner_escopo_seletivo_modulo_hint_reduz_regioes_e_bytes(self) -> None:
        """
        Teste 5: Executa varredura de NtAllocateVirtualMemory com modulo_hint="ntdll.dll"
        vs modulo_hint="" e comprova redução estrita de regiões e bytes lidos com mesmo endereço resolvido.
        """
        sim_real = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "ntdll.dll", "NtAllocateVirtualMemory"
        )
        buf = (ctypes.c_char * 16)()
        ctypes.memmove(buf, ctypes.c_void_p(sim_real.endereco_virtual), 16)
        padrao_nt_alloc = " ".join(f"{b:02X}" for b in bytes(buf))

        # Varredura seletiva restrita a ntdll
        sim_restrito = self.scanner.resolver_por_assinatura(
            self.pid_atual,
            padrao_nt_alloc,
            "NtAllocateVirtualMemory",
            modulo_hint="ntdll.dll",
            escopo_estrito_modulo=True,
        )
        tele_restrito = self.scanner.ultima_telemetria
        self.assertIsNotNone(tele_restrito)

        # Varredura global no processo inteiro
        sim_global = self.scanner.resolver_por_assinatura(
            self.pid_atual,
            padrao_nt_alloc,
            "NtAllocateVirtualMemory",
            modulo_hint="",
        )
        tele_global = self.scanner.ultima_telemetria
        self.assertIsNotNone(tele_global)

        # Ambos encontram o mesmo endereço virtual exato de NtAllocateVirtualMemory
        self.assertEqual(sim_restrito.endereco_virtual, sim_real.endereco_virtual)
        self.assertEqual(sim_global.endereco_virtual, sim_real.endereco_virtual)

        # A varredura restrita deve ler estritamente menos regiões e bytes que a varredura global
        self.assertLess(
            tele_restrito.regioes_varridas,
            tele_global.regioes_varridas,
            "Varredura com modulo_hint deve varrer menos regiões que o processo completo.",
        )
        self.assertLess(
            tele_restrito.bytes_lidos,
            tele_global.bytes_lidos,
            "Varredura com modulo_hint deve ler menos bytes que o processo completo.",
        )

    def test_pattern_scanner_modulo_hint_elimina_ambiguidade_entre_modulos(self) -> None:
        """
        Teste 6: Cria uma duplicata idêntica dos 24 bytes de ntdll!NtAllocateVirtualMemory em uma página executável privada.
        Comprova que modulo_hint="" lança AmbiguousPatternError, enquanto modulo_hint="ntdll.dll"
        resolve sem ambiguidade para o endereço canônico em ntdll.dll.
        """
        sim_ntalloc = self.resolver_nativo.resolver_por_nome(
            self.pid_atual, "ntdll.dll", "NtAllocateVirtualMemory"
        )
        buf_stub = (ctypes.c_char * 24)()
        ctypes.memmove(buf_stub, ctypes.c_void_p(sim_ntalloc.endereco_virtual), 24)
        bytes_stub = bytes(buf_stub)
        padrao_ntalloc = " ".join(f"{b:02X}" for b in bytes_stub)

        # Aloca uma página executável privada e injeta os 24 bytes idênticos fora de ntdll.dll
        tam_aloc = 4096
        pagina_duplicata = kernel32.VirtualAlloc(
            None, tam_aloc, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
        )
        self.assertIsNotNone(pagina_duplicata)
        self.assertNotEqual(pagina_duplicata, 0)

        old_prot = wintypes.DWORD()
        try:
            # Escreve o stub idêntico na página privada
            ctypes.memmove(ctypes.c_void_p(pagina_duplicata), bytes_stub, 24)
            # Torna executável (PAGE_EXECUTE_READ)
            ok = kernel32.VirtualProtect(
                ctypes.c_void_p(pagina_duplicata), tam_aloc, PAGE_EXECUTE_READ, ctypes.byref(old_prot)
            )
            self.assertTrue(ok)

            # 1. Comprova que varredura global (sem modulo_hint) detecta ambiguidade (2 ocorrências)
            with self.assertRaises(AmbiguousPatternError) as ctx_ambig:
                self.scanner.resolver_por_assinatura(
                    self.pid_atual,
                    padrao_ntalloc,
                    "NtAllocateVirtualMemory",
                    modulo_hint="",
                )
            self.assertGreaterEqual(len(ctx_ambig.exception.enderecos), 2)
            self.assertIn(sim_ntalloc.endereco_virtual, ctx_ambig.exception.enderecos)
            self.assertIn(pagina_duplicata, ctx_ambig.exception.enderecos)

            # 2. Comprova que com modulo_hint="ntdll.dll", a ambiguidade externa é eliminada
            sim_desambiguado = self.scanner.resolver_por_assinatura(
                self.pid_atual,
                padrao_ntalloc,
                "NtAllocateVirtualMemory",
                modulo_hint="ntdll.dll",
                escopo_estrito_modulo=True,
            )
            self.assertEqual(sim_desambiguado.endereco_virtual, sim_ntalloc.endereco_virtual)
        finally:
            kernel32.VirtualFree(ctypes.c_void_p(pagina_duplicata), 0, MEM_RELEASE)


if __name__ == "__main__":
    unittest.main()
