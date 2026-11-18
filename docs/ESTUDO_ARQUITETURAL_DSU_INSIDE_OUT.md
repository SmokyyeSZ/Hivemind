# Estudo Arquitetural Avançado: Transição de Paradigma DSU de User-Mode (*Outside-In*) para Kernel-Assisted (*Inside-Out*) no Ecossistema HIVEMIND

**Instituição:** Universidade Federal de Uberlândia (FACOM / UFU) — Laboratório de Redes, Segurança e Sistemas  
**Projeto:** HIVEMIND — Arquitetura Híbrida de Atualização Dinâmica de Software (DSU) e Instrumentação de Baixo Nível  
**Bases de Referência Mobilizadas:** Intel® 64 and IA-32 Architectures SDM Vol. 3A; *Windows Internals* (Yosifovich, Russinovich, Solomon — Partes 1 e 2); *Linux Kernel Development* (Robert Love); *BPF Performance Tools* (Brendan Gregg); Literatura Canônica de DSU (Michael Hicks — *Ginseng/POLUS*; Gavin Bierman — *Formal DSU Calculus*).  
**Conformidade Normativa:** Diretrizes de Integridade Técnica UFU (`.ufu_project_rules.md` — Regras 1, 2, 6, 7, 8, 10, 12, 13 e 14).

---

## 0. Diagnóstico da Base Atual e Síntese Preliminar de Validação Lógica (Regra 13)

### 0.1 Diagnóstico do Paradigma Atual (*Outside-In* em Ring 3)
A inspeção da base atual do HIVEMIND confirma que o plano de execução de DSU opera integralmente em **User-Mode (Ring 3)** sob um modelo *Outside-In* — um processo orquestrador externo tenta inspecionar, alocar, gravar e redirecionar o fluxo de execução de um processo-alvo independente através das fronteiras do sistema operacional:

- **Camada de Abstração e Memória:** [`Core/driver_mmu_base.py`](../Core/driver_mmu_base.py) define o contrato `DriverMMUBase` (`obter_handle_processo` $\to$ `alocar_pagina_remota` $\to$ `escrever_memoria` $\to$ `aplicar_wx` $\to$ `executar_remoto` $\to$ `aguardar_execucao`), materializado em [`Skills/driver_mmu_win32.py`](../Skills/driver_mmu_win32.py) (`DriverMMUWin32`) via chamadas `OpenProcess(PROCESS_ALL_ACCESS)`, `VirtualAllocEx`, `WriteProcessMemory`, `VirtualProtectEx`, `CreateRemoteThread` e `SetProcessValidCallTargets`.
- **Resolução de Símbolos e Varredura:** [`Core/native_resolver_win32.py`](../Core/native_resolver_win32.py) (`NativeResolverWin32`) e [`Core/pattern_scanner_win32.py`](../Core/pattern_scanner_win32.py) (`PatternScannerWin32`) dependem de leitura inter-processo (`ReadProcessMemory`, `VirtualQueryEx`, `EnumProcessModules`) e de `FlushInstructionCache`.
- **Patching Atômico e Colisão com Mitigações:** [`Skills/assimilador_nativo.py`](../Skills/assimilador_nativo.py) (`AssimiladorNativo`) instala *inline hooks* via `TrampolineBuilder` ([`Core/payload_builder.py`](../Core/payload_builder.py)) abrindo uma janela temporária `PAGE_EXECUTE_READWRITE` (`0x40`) no prólogo alvo. O próprio [`Core/vetor_selector.py`](../Core/vetor_selector.py) (`VetorSelector`), alimentado pelo [`Core/intelligence_gatherer.py`](../Core/intelligence_gatherer.py) (`IntelligenceGatherer`), já registra a barreira estrutural: quando `acg_ativo` (*Arbitrary Code Guard*) é detectado, os vetores `3A_nativo` e `3B_python` são eliminados por design, retornando apenas `REPORTAR_AO_OPERADOR`.

Sob a ótica da literatura canônica de DSU — **Michael Hicks** (*Ginseng* / *POLUS*) e **Gavin Bierman** (*Formal DSU Calculus*) —, a abordagem *Outside-In* viola duas propriedades fundamentais para atualizações dinâmicas seguras:

1. **Ausência de Pontos de Quiescência (*Quiescent / Update Points*):** Injetar um *trampoline* ou disparar `CreateRemoteThread` externamente ocorre de forma assíncrona às pilhas de chamadas das threads do alvo, podendo atingir frames ativos ou estruturas em estado inconsistente.
2. **Dependência de Fronteiras Mutáveis e Não-Autoritativas:** Toda operação de Ring 3 atravessa *stubs* em `ntdll.dll` (suscetíveis a *inline hooks* de EDRs, já monitorados em `IntelligenceGatherer.FUNCOES_CRITICAS`), sujeita-se ao *Object Manager* (MIC/PPL) e às políticas de código dinâmico (ACG/CFG).

### 0.2 Cadeia Lógica de Falhas e Justificativa das Escolhas Arquiteturais (Regra 13)
Antes de detalhar os modelos *Inside-Out* e cooperativos, identificam-se os **seis pontos críticos de falha** que governam a transição de paradigma e justificam o desenho proposto:

1. **Falha de Hardware / Quebra de Isolamento (`#GP` / `#PF` / BugCheck / Panic):** Tentar contornar privilégios de Ring 0 a partir de Ring 3 ou manipular tabelas de páginas sem locks do gerente de memória dispara exceções fatais no processador. *Decisão:* Restringir qualquer operação em Ring 0 a interfaces formais de extensão de kernel (KMDF assinado no Windows; eBPF/LSM verificado no Linux), descartando técnicas baseadas em corrupção de memória ou BYOVD (*Bring Your Own Vulnerable Driver*).
2. **Falha de Ciclo de Vida no Windows (`PEB` / `Ldr` Não Inicializado):** Em `PsSetCreateProcessNotifyRoutineEx`, o espaço virtual do processo filho é recém-criado, mas `ntdll!LdrInitializeThunk` ainda não resolveu importações nem inicializou o *heap* e o *loader*. Injetar payload dependente de runtime nesse instante falha com exceção de acesso ou trava no *Loader Lock*. *Decisão:* Combinar `PsSetCreateProcessNotifyRoutineEx` (marcação) + `PsSetLoadImageNotifyRoutine` (resolução exata de `ntdll.dll`/módulos) + enfileiramento de **APC** direcionada à thread primária em `PsSetCreateThreadNotifyRoutine` (ou na carga do módulo-gatilho) para interceptação determinística imediatamente **antes do `AddressOfEntryPoint`**.
3. **Falha de Violação de IRQL e Reentrância no Kernel Windows:** Invocar `KeStackAttachProcess`, memória paginada ou `Zw*` acima de `APC_LEVEL` (ex.: em `DISPATCH_LEVEL`) provoca `IRQL_NOT_LESS_OR_EQUAL` (`0x0A`). *Decisão:* Executar notificações e acoplamentos exclusivamente em `PASSIVE_LEVEL`, utilizando fila assíncrona ou *Work Items* quando necessário, e manter o *Ring Buffer* em `NonPagedPoolNx`.
4. **Falha de Imutabilidade / Verificador eBPF no Linux:** O verificador do eBPF bloqueia loops não-limitados, acessos sem checagem de limites e escritas arbitrárias em `.text` de kernel ou usuário. *Decisão:* Empregar o eBPF estritamente como **Plano de Controle, Política e Telemetria (*Read-Only* + Bloqueio/Sinalização)** via `BPF_PROG_TYPE_LSM`, `BPF_MAP_TYPE_RINGBUF` e `bpf_send_signal(SIGSTOP)`, delegando a reescrita de páginas ao plano de usuário autorizado (`ptrace`/`process_vm_writev`/carregamento cooperativo) ou usando `CONFIG_LIVEPATCH` para DSU do próprio núcleo.
5. **Falha de Colisão com ACG / HVCI Mesmo a Partir do Kernel:** Mesmo em Ring 0, processos protegidos por **ACG** recusam transições de memória privada anônima para executável (`RW` $\to$ `RX`), e o **HVCI** bloqueia páginas graváveis e executáveis no núcleo e exige validação de assinatura via *Code Integrity* (`CI`). *Decisão:* Modelar explicitamente (Regra 2) que DSU sob ACG/HVCI exige mapeamento de imagem assinada (`SEC_IMAGE`) ou instrumentação cooperativa pré-ativação da política, nunca alocação anônima `RWX`.
6. **Falha de Escalabilidade e TOCTOU no Canal Núcleo-Usuário:** Chamadas `DeviceIoControl` síncronas por evento geram alto overhead de troca de contexto e *copy*, além de vulnerabilidades *Time-of-Check to Time-of-Use* (TOCTOU) em ponteiros de usuário. *Decisão:* Adotar *Ring Buffers* SPSC *lock-free* mapeados com separação estrita de direção (região `RO` no usuário para telemetria; fila `IOCTL`/anel separado com cópia validada para comandos) e eventos de sincronização por transição de estado vazio/cheio.

---

## SEÇÃO 1: Limitações Matemáticas e Físicas das Fronteiras de Privilégio

### 1.1 Arquitetura de Anéis de Privilégio no Hardware x86-64 (Intel SDM Vol. 3A)
No modelo protegido e no modo de 64 bits (*IA-32e / Long Mode*), o silício x86-64 impõe o isolamento de privilégios por meio de estado arquitetural inalterável diretamente por software não-privilegiado:

- **Registradores `CS`/`SS` e `CPL` (*Current Privilege Level*):** Os dois bits menos significativos `[1:0]` do seletor armazenado no registrador `CS` definem o `CPL` corrente da thread lógica de execução (`00b` = Ring 0 / *Supervisor*, `11b` = Ring 3 / *User*). Embora a arquitetura histórica preveja os anéis 1 e 2, o mecanismo de paginação x86-64 colapsa a distinção em apenas dois domínios binários: **User (`CPL = 3`)** e **Supervisor (`CPL < 3`)**.
- **Verificações de `DPL` (*Descriptor Privilege Level*) e `RPL`:** Toda tentativa de transferir controle ou carregar seletores passa por checagem combinatória em hardware:
  $$\text{Acesso Permitido (Dados / Portão)} \iff \max(\text{CPL}, \text{RPL}) \le \text{DPL}$$
  Para segmentos de código não-conformantes (*non-conforming*), exige-se estritamente $\text{CPL} = \text{DPL}$. Logo, uma instrução `JMP FAR` ou `CALL FAR` emitida em Ring 3 apontando para um descritor de código com `DPL = 0` dispara imediatamente uma exceção `#GP(selector)` (*General Protection Fault*, vetor 13).
- **Instruções Privilegiadas e Sensíveis:** Instruções que alteram o estado global da máquina, tabelas de tradução de endereços, registradores específicos de modelo ou interrupções — especificamente `MOV CR0/CR3/CR4/CR8`, `LGDT`, `LIDT`, `LTR`, `LLDT`, `WRMSR`, `RDMSR`, `INVLPG`, `SWAPGS`, `HLT`, `SYSRET`, `SYSEXIT`, `CLI`/`STI` (quando `CPL > IOPL`) — contêm verificação hardwired de `CPL == 0` no decodificador/microcódigo da CPU. Qualquer tentativa de execução com `CPL = 3` gera `#GP(0)` de forma síncrona e determinística.

### 1.2 Impossibilidade Física da Transição Ring 3 $\to$ Ring 0 sem Portão do Núcleo
Não existe sequência finita de instruções válidas em espaço de usuário que eleve o próprio `CPL` de `3` para `0`. A transição `CPL: 3 -> 0` só ocorre fisicamente através de **portões pré-configurados exclusivamente pelo próprio Ring 0** durante o *boot*:

1. **Instrução `SYSCALL` (Caminho Rápido em x86-64):** O microcódigo da CPU lê a base do seletor de kernel no MSR **`IA32_STAR[47:32]`**, carrega o novo `RIP` exclusivamente a partir do MSR **`IA32_LSTAR`**, mascara `RFLAGS` usando **`IA32_FMASK`**, salva o `RIP` de retorno em `RCX` e `RFLAGS` em `R11`, e força `CPL = 0`. Como `WRMSR` exige `CPL = 0`, um processo em Ring 3 jamais escolhe o endereço de destino de `SYSCALL`; ele apenas solicita um número de serviço (`RAX` / SSN) ao *dispatcher* oficial do kernel (`KiSystemCall64` no Windows; `entry_SYSCALL_64` no Linux).
2. **Interrupções e Exceções via `IDT` (*Interrupt Descriptor Table*):** O registrador `IDTR` só pode ser alterado por `LIDT` (`CPL = 0`). Cada entrada da IDT (*Interrupt/Trap Gate*) possui um campo `DPL` (geralmente `0` para falhas de hardware/APIs internas e `3` apenas para vetores intencionais como `int 0x80` legado ou `int 3` de depuração). Invocar via software `INT n` contra um vetor com `DPL = 0` a partir de `CPL = 3` resulta em `#GP`.

Portanto, sem um **módulo/driver previamente instalado e autenticado em Ring 0** ou sem privilégios administrativos concedidos pelo SO para carregar tal extensão (ou, fora do escopo legítimo, uma falha de segurança no código já residente em Ring 0), cruzar a fronteira `Ring 3 -> Ring 0` é **fisicamente impossível sob as invariantes do hardware**.

### 1.3 Controle pela MMU: Paginação PML4/PML5 e Bit `U/S`
Em x86-64, a tradução de endereços virtuais ocorre por caminhada hierárquica de 4 níveis (**PML4** $\to$ **PDPT** $\to$ **PD** $\to$ **PT**, endereçamento linear de 48 bits) ou 5 níveis (**PML5** quando `CR4.LA57 = 1`, estendendo a árvore para 57 bits). A base física da tabela raiz reside em **`CR3`**, inacessível em Ring 3.

Em cada descritor da hierarquia, a MMU avalia os bits de controle de acesso:
- **Bit 2 — `U/S` (*User/Supervisor*):** Se `U/S = 0`, a página (ou toda a subárvore de endereços governada por aquela entrada PML5E/PML4E/PDPTE/PDE) pertence exclusivamente ao domínio Supervisor. Se `U/S = 1`, o acesso em `CPL = 3` é potencialmente permitido.
- **Invariante Booleana da Caminhada de Páginas (*Page Walk*):** Para um acesso de usuário em `CPL = 3` ser validado pela MMU, é condição matemática necessária e suficiente que **todos** os níveis da cadeia estejam presentes (`P = 1`) e possuam o bit `U/S = 1`:
  $$\text{AcessoUserValido}(VA) = \bigwedge_{k \in \{\text{PML5}, \text{PML4}, \text{PDPT}, \text{PD}, \text{PT}\}} \left( P_k(VA) = 1 \;\land\; U/S_k(VA) = 1 \right)$$
  *(Nota: para Huge Pages de 1 GB na PDPTE ou Large Pages de 2 MB na PDE com `PS = 1`, a conjunção encerra no nível da página folha).*  
  Qualquer acesso com `CPL = 3` que encontre ao menos um nível com `U/S = 0` provoca imediatamente um **Page Fault (`#PF`, vetor 14)** com o registrador de erro indicando `P=1` (proteção), `U/S=1` (origem em user-mode) e o endereço faltante em `CR2`.
- **Bits `R/W` (Bit 1) e `XD/NX` (Bit 63, habilitado por `IA32_EFER.NXE = 1`):** A mesma conjunção booleana aplica-se à permissão de escrita (`R/W`) e a disjunção invertida aplica-se à execução (`XD = 1` em qualquer nível da árvore impede *Instruction Fetch* na folha), formando a base física do modelo $W \oplus X$ já exigido por [`Core/driver_mmu_base.py`](../Core/driver_mmu_base.py) e [`Spores/motor_dsu_binario.py`](../Spores/motor_dsu_binario.py).

### 1.4 Mitigações Modernas de Hardware e Núcleo
Mesmo que um agente estivesse parcialmente posicionado no núcleo ou tentasse referenciar ponteiros entre espaços, quatro mitigações contemporâneas reforçam a fronteira:

| Mitigação | Mecanismo em Hardware / SO | Efeito Arquitetural sobre DSU e Instrumentação |
| :--- | :--- | :--- |
| **SMEP** (*Supervisor Mode Execution Prevention*) | Bit 20 de **`CR4`**. Impede *Instruction Fetch* quando `CPL = 0` sobre qualquer página onde o resultado efetivo da caminhada de paginação tenha `U/S = 1`. | Impossibilita que código executando em Ring 0 salte para shellcode ou trampolines alocados em páginas de Ring 3; dispara `#PF` fatal imediato. |
| **SMAP** (*Supervisor Mode Access Prevention*) | Bit 21 de **`CR4`**. Impede leitura e escrita de dados quando `CPL = 0` em páginas `U/S = 1`, salvo quando **`RFLAGS.AC = 1`** (delimitado por `STAC`/`CLAC`). | Obriga drivers/módulos legítimos a utilizarem funções auditadas de cópia (`ProbeForRead`/`ProbeForWrite`, `MmCopyVirtualMemory`, `copy_from_user`) com tratamento de exceções, bloqueando dereferência direta de ponteiros de usuário. |
| **KASLR / FG-KASLR** | Randomização da base virtual do kernel (`ntoskrnl.exe`, `vmlinux`), *heaps* e ordem de seções de funções (*Function Granular*). | Invalida endereços fixos de estruturas/APIs do kernel; no Windows 11 e Linux endurecido (`kptr_restrict`), ponteiros de núcleo não são expostos a processos de média/baixa integridade. |
| **KPTI / KVA Shadow** *(Mitigação Meltdown)* | Isolamento de tabelas de páginas: mantém dois diretórios **`CR3`** por processo — um `CR3_user` (mapeia espaço do usuário + apenas um *trampoline* mínimo de entrada de syscall/IDT) e um `CR3_kernel` (mapeia núcleo completo + usuário marcado com `NX`). | Durante execução em Ring 3, as páginas reais do kernel sequer estão mapeadas na hierarquia PML4/PML5 ativa (`P = 0`), anulando ataques especulativos baseados em cache sobre endereços de núcleo e exigindo troca explícita de `CR3` na fronteira `SYSCALL`/`SYSRET`. |

### 1.5 Fronteiras Lógicas do SO que Bloqueiam Ring 3 e Implicações das Regras UFU
Além do hardware, o kernel impõe políticas lógicas antes de conceder handles ou acoplamentos entre processos em Ring 3:
- **Windows Mandatory Integrity Control (MIC) & UAC:** Todo *Access Token* carrega um SID de nível de integridade (`Low` `0x1000`, `Medium` `0x2000`, `High` `0x3000`, `System` `0x4000`). A política *No-Write-Up* dentro do *Object Manager* bloqueia qualquer `OpenProcess` originado de *Medium Integrity* contra processos *High/System* com `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Protected Process Light (PPL):** O campo `EPROCESS.Protection` (tipo + nível de assinante, ex.: `WinTcb`, `Antimalware`, `Lsa`) instrui o *Object Manager* a remover direitos invasivos (`PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`) até mesmo de handles solicitados por processos administrativos com `SeDebugPrivilege`.
- **Arbitrary Code Guard (ACG) e Code Integrity Guard (CIG):** Políticas de mitigação (`ProcessDynamicCodePolicy`) bloqueiam no gerenciador de memória do núcleo (`MiAllowAllocateDynamicCode` / `NtProtectVirtualMemory`) qualquer criação ou conversão para página executável anônima em processos protegidos, além de impedir carga de DLLs sem assinatura Microsoft/WHQL/Store.
- **Linux Yama LSM (`kernel.yama.ptrace_scope`):** Em níveis `1` (*restricted ptrace*), `2` (*admin-only `CAP_SYS_PTRACE`*) e `3` (*no attach*), o hook LSM `security_ptrace_access_check` rejeita `PTRACE_ATTACH`, `process_vm_writev` e acesso a `/proc/<pid>/mem` com `-EPERM` para processos não-ancestrais ou sem capability específica.

**Consequência de Contorno Não-Homologado (BugCheck / Kernel Panic & Regras 1, 2 e 14):**  
Qualquer tentativa de subverter essas barreiras sem driver homologado — por exemplo, manipulando estruturas de kernel desprotegidas, violando invariantes de `PFN` locks, ou explorando drivers vulneráveis de terceiros (BYOVD) — provoca corrupção de estado do núcleo resultando em **BugCheck** (`CRITICAL_STRUCTURE_CORRUPTION 0x109`, `ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY 0xFC`, `KMODE_EXCEPTION_NOT_HANDLED 0x1E`) ou **Kernel Panic / Oops** no Linux. Em conformidade estrita com `.ufu_project_rules.md`:
- **Regra 1 (Rigor Científico):** É proibido mascarar `STATUS_ACCESS_DENIED` / `EPERM` com mocks ou simulações de elevação.
- **Regra 2 (Transparência):** Barreiras impostas por MIC, PPL, ACG e Yama devem ser diagnosticadas e reportadas como limites intransponíveis de Ring 3 sem privilégio ou suporte explícito.
- **Regra 14 (Prontidão Real):** Atalhos frágeis de laboratório (desativar defesas ou depender de drivers vulneráveis) não sobrevivem a ambientes com HVCI, blocklist de drivers da Microsoft e watchdogs de integridade. A única expansão sólida é um módulo kernel formalmente projetado ou cooperação explícita em Ring 3.

---

## SEÇÃO 2: A Abordagem "Inside-Out" no Windows NT (KMDF / Kernel Callbacks)

No modelo *Inside-Out* no Windows NT (*Windows Internals*, Partes 1 e 2), o componente de suporte deixa de operar externamente via APIs de depuração de Ring 3 e passa a **observar e governar o ciclo de vida do processo de dentro do Executive do kernel**, utilizando um driver **KMDF (*Kernel-Mode Driver Framework*)**.

> **Nota Metodológica (Regra 12):** Conforme as diretrizes de transferência de conhecimento, os fluxos abaixo utilizam tradução estrutural e pseudocódigo arquitetural descritivo com os nomes exatos de estruturas e rotinas do núcleo, evitando entrega de código C pronto para compilação.

### 2.1 Estrutura Base do Driver KMDF e Segurança do Objeto de Dispositivo
Ao ser carregado em `DriverEntry`, o driver KMDF:
1. Inicializa a estrutura de configuração do framework e cria o objeto `WDFDRIVER`.
2. Instancia um *Control Device* (`WdfControlDeviceInitAllocate`) atribuindo uma **SDDL (*Security Descriptor Definition Language*) restritiva** (`WdfDeviceInitAssignSDDLString`) que concede acesso exclusivo a `NT AUTHORITY\SYSTEM` e `BUILTIN\Administrators` (`SDDL_DEVOBJ_SYS_ALL_ADM_ALL`), mitigando qualquer abuso por processos não-privilegiados (prevenindo vetor estilo BYOVD).
3. Configura o controle de versão e validação de `IOCTL`s (`EvtIoDeviceControl`) e registra o callback de limpeza (`EvtFileCleanup` / `EvtFileClose`) para desalocar mapeamentos compartilhados se a `MotherMind` encerrar abruptamente.
4. *(Requisito de Linker)* O binário `.sys` deve ser vinculado com a flag **`/INTEGRITYCHECK`**, exigida pelo `ntoskrnl.exe` (`MmVerifyCallbackFunctionCheckFlags`) antes de aceitar registros de rotinas `Ps*` e `Ob*`.

### 2.2 Registro de Notificações do Kernel e Janela Exata de Interceptação
`PsSetCreateProcessNotifyRoutineEx` sozinho não basta para instrumentar um binário complexo. A mecânica interna do Windows NT exige uma **tríade coordenada de callbacks**:

1. **`PsSetCreateProcessNotifyRoutineEx` (Nascimento e Término do Processo):**
   - Executado em **`IRQL = PASSIVE_LEVEL`** no contexto da thread criadora durante a criação da estrutura `EPROCESS` (quando `CreateInfo != NULL`).
   - Permite inspecionar `CreateInfo->ImageFileName`, `CreateInfo->CommandLine`, `CreateInfo->ParentProcessId` e `CreateInfo->FileObject` para decidir se o PID entra no escopo gerenciado pela `MotherMind`.
   - **Estado do Alvo nesse instante:** O espaço virtual e o `EPROCESS` existem, mas **nenhuma thread de usuário executou ainda** e o loader de usuário (`ntdll!LdrInitializeThunk`) **ainda não inicializou** o `PEB` (`PEB_LDR_DATA`), heaps nem tabelas de importação de DLLs (como `kernel32.dll` ou `ucrtbase.dll`). Tentar executar código DSU complexo aqui falha por ausência de runtime inicializado.

2. **`PsSetLoadImageNotifyRoutine` (Resolução Determinística de Módulos sem `EnumProcessModules`):**
   - Dispara no momento em que o *Memory Manager* mapeia uma seção `SEC_IMAGE` (`PE`) no espaço do processo (incluindo o executável principal, `ntdll.dll`, `kernel32.dll` e runtimes como `python3XX.dll`).
   - Fornece diretamente `FullImageName`, `ProcessId`, e `IMAGE_INFO` contendo `ImageBase` e `ImageSize` reais.
   - **Ganho para o HIVEMIND:** Substitui as varreduras heurísticas de Ring 3 feitas em [`Core/native_resolver_win32.py`](../Core/native_resolver_win32.py) durante a inicialização: o driver conhece a base de `ntdll.dll` e do alvo no exato instante de mapeamento, podendo localizar símbolos críticos ou aguardar o carregamento da DLL de interesse antes de autorizar a execução do `EntryPoint`.

3. **`PsSetCreateThreadNotifyRoutine` + Enfileiramento de APC Pré-`EntryPoint`:**
   - Notifica a criação da **thread primária** (`Create == TRUE`) antes de ela transitar para Ring 3.
   - **Ciclo de Inicialização da Thread Primária no NT:** Quando a thread primária acorda no kernel (`PspUserThreadStartup`), ela desce ao usuário executando primeiramente `ntdll!LdrInitializeThunk`. Ao concluir a inicialização dos módulos estáticos e `TLS` (*Thread Local Storage*), o loader executa `ZwTestAlert()`, **drenando a fila de User-Mode APCs pendentes antes de transferir o `RIP` para o `AddressOfEntryPoint` do executável** (`RtlUserThreadStart`).
   - **Fluxo Conceitual da Interceptação Pré-EntryPoint (Pseudocódigo Descritivo):**

```text
ALGORITMO: Interceptação Determinística Pré-EntryPoint via Tríade Ps* + APC
----------------------------------------------------------------------------
1. Em EvtCreateProcessNotify(EPROCESS, Pid, CreateInfo):
   SE CreateInfo == NULL:
       Remover Pid da tabela hash protegida (FastMutex/PushLock) e liberar contexto.
       RETORNAR.
   SE alvo corresponde à política da MotherMind (via nome/cmdLine/hash):
       Inserir registro EstadoAlvo[Pid] = { Fase: AGUARDANDO_NTDLL, BaseNtdll: 0, ApcEnviada: FALSO }.
       Notificar MotherMind assincronamente via Ring Buffer (evento PROCESS_SPAWNED).

2. Em EvtLoadImageNotify(FullImageName, Pid, ImageInfo):
   SE Pid não está em EstadoAlvo: RETORNAR.
   SE imagem é "\System32\ntdll.dll" (e não WOW64 se alvo for x64):
       Registrar EstadoAlvo[Pid].BaseNtdll = ImageInfo.ImageBase.
       Atualizar Fase = AGUARDANDO_THREAD_PRIMARIA (ou AGUARDANDO_MODULO_ALVO).
   SE imagem é o executável principal ou runtime alvo (ex.: python3XX.dll):
       Se política exigir bloqueio síncrono de decisão da MotherMind:
           Sinalizar evento no Ring Buffer e aguardar resposta com timeout determinístico
           (ou postergar liberação na fase de APC).

3. Em EvtCreateThreadNotify(Pid, Tid, Create):
   SE Create == TRUE e Pid está em EstadoAlvo e ApcEnviada == FALSO:
       Marcar ApcEnviada = VERDADEIRO.
       Obter PKTHREAD via PsLookupThreadByThreadId(Tid).
       Alocar objeto KAPC em NonPagedPoolNx.
       Inicializar KAPC (KernelRoutine de limpeza; NormalRoutine apontando para
         rotina stub/loader mapeada no espaço do alvo ou para LdrLoadDll resolvida
         a partir de BaseNtdll; Modo = UserMode).
       Inserir APC com KeInsertQueueApc(Apc, ...).
       Dereferenciar PKTHREAD.
   RESULTADO: A User-Mode APC será drenada por ntdll!NtTestAlert após o loader
   inicializar todas as DLLs estáticas, porém ANTES do primeiro byte do EntryPoint
   do executável alvo — estabelecendo um Quiescent Update Point determinístico.
```

### 2.3 Mapeamento Limpo de Memória pelo Kernel (Eliminando `OpenProcess` e `WriteProcessMemory`)
Uma vez sob o controle do kernel, o driver substitui a cadeia de Ring 3 de [`Skills/driver_mmu_win32.py`](../Skills/driver_mmu_win32.py) por primitivas internas de gerenciamento de memória:

1. **Referência Direta ao Processo (`PsLookupProcessByProcessId`):** Obtém o ponteiro `PEPROCESS` diretamente pelo `PID`, sem invocar `OpenProcess` e sem inserir uma entrada na tabela de handles de usuário de outro processo. Requer `ObDereferenceObject` obrigatório em todos os caminhos de saída (Regra 7).
2. **Acoplamento de Espaço de Endereçamento (`KeStackAttachProcess` / `KeUnstackDetachProcess`):**
   - Executado estritamente em `IRQL <= APC_LEVEL`. Troca temporariamente o registrador **`CR3`** da thread corrente do kernel para o diretório de tabelas de páginas (`KPROCESS.DirectoryTableBase`) do processo alvo, salvando o estado anterior em uma estrutura `KAPC_STATE`.
   - Enquanto acoplado, `ZwAllocateVirtualMemory(NtCurrentProcess(), ...)` e `ZwProtectVirtualMemory` operam diretamente sobre a árvore VAD (*Virtual Address Descriptor*) e PTEs do processo alvo, mantendo conformidade estrita $W \oplus X$ (`PAGE_READWRITE` $\to$ `PAGE_EXECUTE_READ`).
3. **Cópia Cross-Process (`MmCopyVirtualMemory`) vs. Visão Dupla via `Section Object`:**
   - **`MmCopyVirtualMemory`:** Copia buffers entre `SourceProcess` e `TargetProcess` encapsulando o acoplamento `KeStackAttachProcess` e tratando exceções de página (`ProbeForRead`/`ProbeForWrite`). Trata-se de API não documentada nos cabeçalhos públicos do WDK e requer atenção quanto à detecção de `MEM_PRIVATE` executável.
   - **Alternativa Arquitetural Superior (`ZwCreateSection` + `ZwMapViewOfSection`):** O driver cria uma seção com permissão máxima de seção adequada, mas mapeia **duas visões distintas**:
     - Visão A no contexto da `MotherMind` ou do driver: mapeada como `PAGE_READWRITE` (apenas escrita de dados do payload/Spore).
     - Visão B no contexto do processo alvo: mapeada diretamente como **`PAGE_EXECUTE_READ` (`R-X`)** sem que uma única página do processo alvo jamais possua permissões simultâneas de escrita e execução.
   - **Limite Incontornável com ACG e HVCI (Regra 2):** Mesmo no kernel, se o processo alvo possuir **ACG ativo** (`EPROCESS.MitigationFlagsValues.DisableDynamicCode == 1`), `MiAllocateVirtualMemory` / `ZwMapViewOfSection` de memória anônima executável será bloqueado pelo próprio gerenciador de memória do núcleo, a menos que a seção mapeada seja uma imagem PE válida e assinada (**`SEC_IMAGE`**) aprovada pelo subsistema de *Code Integrity* (`ci.dll`).

### 2.4 Canal de Comunicação Núcleo-Usuário de Alta Velocidade (Shared Ring Buffer)
Para que a `MotherMind` coordene telemetria e decisões Bayesianas sem o gargalo de milhares de `IOCTL`s por segundo:

- **Topologia de Memória Compartilhada Zero-Copy (SPSC Lock-Free):**
  1. **Alocação Física Não-Paginada:** O driver aloca no kernel duas regiões distintas em **`NonPagedPoolNx`** (obrigatório para compatibilidade com HVCI — nunca executável): um *Ring Buffer* de telemetria (**Kernel $\to$ MotherMind**) e uma fila/buffer de comandos (**MotherMind $\to$ Kernel**). Essa separação unidirecional impede ataques de corrupção TOCTOU onde código de usuário altera um descritor enquanto o kernel o lê.
  2. **Mapeamento para Ring 3 (`IoAllocateMdl` + `MmBuildMdlForNonPagedPool` + `MmMapLockedPagesSpecifyCache`):** Quando a `MotherMind` abre o handle do dispositivo e envia um `IOCTL` de inicialização (executado no contexto do processo da `MotherMind` em `PASSIVE_LEVEL`), o driver projeta os quadros físicos (`PFNs`) da região de telemetria no espaço virtual do processo da `MotherMind` com `AccessMode = UserMode`, cache `MmCached`, e proteção restrita a **somente-leitura** para o anel de telemetria.
  3. **Alinhamento de Cache Line e Barreiras:** Ponteiros `WriteIndex` (atualizado apenas pelo produtor kernel) e `ReadIndex` (atualizado apenas pelo consumidor `MotherMind`) são alinhados em fronteiras de **64 bytes** (*padding* explícito) para eliminar *false sharing* entre núcleos da CPU, com semântica *acquire/release* (`InterlockedCompareExchange` / `_ReadWriteBarrier`).
  4. **Sincronização Híbrida (Caminho Rápido Zero-Syscall + Caminho Lento Win32):** A `MotherMind` cria um evento de notificação Win32 (`CreateEventW`) cujo handle é passado no `IOCTL` inicial e convertido no kernel via `ObReferenceObjectByHandle(..., *ExEventObjectType, UserMode, ...)`. O driver só invoca **`KeSetEvent`** quando o *Ring Buffer* transiciona de **vazio para não-vazio**; enquanto houver fluxo contínuo, a `MotherMind` drena slots diretamente da RAM compartilhada sem syscalls.
  5. **Desmapeamento Seguro no Encerramento:** Em `EvtFileCleanup` (executado no contexto do processo em encerramento antes da destruição da tabela de páginas), o driver invoca obrigatoriamente `MmUnmapLockedPages` e libera a `MDL` e o ponteiro do `KEVENT`. A omissão desse passo resulta fatalmente em BugCheck **`PROCESS_HAS_LOCKED_PAGES (0x76)`**.

---

## SEÇÃO 3: A Abordagem "Inside-Out" no Linux Moderno (eBPF & LSM)

No Linux moderno (*Linux Kernel Development* de Robert Love e *BPF Performance Tools* de Brendan Gregg), o paradigma *Inside-Out* afasta-se de módulos invasivos em favor de programabilidade verificada pelo núcleo via **eBPF**.

### 3.1 Módulos Tradicionais de Kernel (`.ko` / LKM) vs. eBPF

| Dimensão Técnica | Módulo Tradicional de Kernel (`.ko`) | Programa eBPF (CO-RE / BTF) |
| :--- | :--- | :--- |
| **Segurança de Memória e Estabilidade** | Nenhuma verificação estática; ponteiro nulo, *race* ou *stack overflow* gera **Kernel Oops / Panic** imediato. | **Verificador eBPF** analisa todos os caminhos do grafo (DAG), valida limites de ponteiros, tipos, inicialização de stack (máx. 512 B) e terminação garantida antes da carga. |
| **Execução e Desempenho** | C nativo direto em Ring 0. | Compilado **JIT** para x86-64/ARM64 nativo com overhead próximo a zero; sem troca de contexto para coletar telemetria. |
| **Portabilidade ABI** | Acoplado ao `vermagic` e offsets exatos de structs do kernel compilado; quebra entre minor releases. | **CO-RE (*Compile Once – Run Everywhere*):** Usa metadados **BTF** (`/sys/kernel/btf/vmlinux`) para relocar offsets de `task_struct`/`linux_binprm` dinamicamente no carregamento. |
| **Restrições de Hardening (`Lockdown` / Secure Boot)** | Bloqueado se não assinado pela chave OEM/MOK quando `CONFIG_MODULE_SIG_FORCE=y` ou Kernel Lockdown ativo. | Carregado via syscall `bpf()` usando capabilities granulares (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` para LSM), sem inserir módulos não-assinados no código-fonte principal (embora `Lockdown confidentiality` restrinja leituras sensíveis). |
| **Capacidade de Mutação do Núcleo** | Total (pode registrar hooks arbitrários ou alterar tabelas, sujeito a locks internos). | Estritamente restrita por helpers homologados; predominantemente **observação + decisão booleana LSM**. |

### 3.2 Monitoramento e Controle de Processos com `BPF_PROG_TYPE_LSM` e Tracing
Para orquestrar processos de dentro do kernel Linux com segurança de tipo e imunidade a TOCTOU:

1. **Monitoramento de Syscalls e Ciclo de Vida (`tracepoint` / `fentry` vs. `kprobe`):**
   - **`tracepoint/syscalls/sys_enter_execve`** e **`sys_enter_mmap`** capturam intenções de execução e criação de mapeamentos `PROT_EXEC`. Entretanto, ler strings diretamente do ponteiro de usuário (`argv`/`filename`) em `sys_enter_execve` com `bpf_probe_read_user_str` sofre risco clássico de **TOCTOU**, pois outra thread de usuário pode modificar a string entre o `sys_enter` e a cópia definitiva dentro do kernel.
   - Para telemetria robusta, utilizam-se **`tp_btf/sched_process_exec`** (dispara após o novo binário estar carregado e comprometido no `task_struct`) e hooks **`fentry`** sobre funções estáveis do VFS/MM (mais rápidos que `kprobe` por evitarem a interrupção de breakpoint `INT3` ou salvamento completo de `pt_regs`, usando trampolins diretos `ftrace` do kernel).

2. **Controle Ativo via `BPF_PROG_TYPE_LSM` (Linux $\ge 5.7$, `CONFIG_BPF_LSM=y`):**
   - Permite anexar lógica do HIVEMIND diretamente nos pontos de decisão de segurança oficiais do kernel (*Linux Security Modules*):
     - **`lsm/bprm_check_security`:** Executado durante `execve()` quando a estrutura `linux_binprm` já copiou credenciais, arquivo aberto (`bprm->file`) e cabeçalhos para espaço seguro do kernel (imune a TOCTOU). O programa eBPF consulta um `BPF_MAP_TYPE_HASH` populado pela `MotherMind` e pode retornar `-EPERM` para bloquear execuções anômalas ou **suspender o alvo no nascimento**.
     - **`lsm/file_mprotect` e `lsm/mmap_file`:** Permite auditar ou restringir transições `PROT_WRITE` $\to$ `PROT_EXEC` ($W \oplus X$) em tempo real diretamente na camada de segurança do gerente de memória.
     - **`lsm/ptrace_access_check`:** Medeia políticas de acoplamento inter-processo em conjunto com o Yama LSM.
   - **Suspensão Pré-Execução via eBPF (`bpf_send_signal`):** Desde o Linux 5.3, programas eBPF de tracing/LSM podem invocar `bpf_send_signal(SIGSTOP)` sobre a thread corrente no retorno de `execve` / `sched_process_exec`. O kernel entrega `SIGSTOP` na fronteira de retorno para o usuário, **congelando o processo antes da execução de código de usuário** — criando a ponte ideal para que o supervisor em Ring 3 (ou `Spore`) realize inspeção ou atualização DSU inicial com o alvo quiescente.

### 3.3 Telemetria em Tempo Real: `BPF Ring Buffers` e `BPF Maps`
A comunicação do kernel Linux com o processo da `MotherMind` utiliza duas estruturas primárias de altíssima eficiência:

- **`BPF_MAP_TYPE_RINGBUF` (Linux $\ge 5.8$):**
  - Substitui os antigos `BPF_MAP_TYPE_PERF_EVENT_ARRAY` por um **único buffer circular compartilhado por memória entre todas as CPUs**, garantindo **ordenação cronológica global estrita** dos eventos sem necessidade de ordenação posterior em user-space.
  - **Fluxo Zero-Copy:** O programa eBPF chama `bpf_ringbuf_reserve()` para alocar um *slot* diretamente na memória do anel (superando o limite de 512 bytes da pilha do eBPF), preenche a estrutura de telemetria (`pid`, `tgid`, `uid`, `event_type`, `addr`, `flags`), e chama `bpf_ringbuf_submit()` (que usa barreira de memória e sinaliza o descritor `epoll` apenas se o consumidor estiver dormindo).
  - **Desempenho Empírico:** Conforme documentado por Brendan Gregg (*BPF Performance Tools*), a leitura em lotes via `mmap` pela biblioteca `libbpf` (`ring_buffer__poll`) mantém latências na escala de **sub-microssegundo a poucos microssegundos** no caminho quente e sobrecarga de CPU **tipicamente inferior a 1%** sob monitoramento contínuo de syscalls.
- **`BPF_MAP_TYPE_TASK_STORAGE` (Linux $\ge 5.11$):**
  - Em vez de armazenar estados por `PID` em uma hash global sujeita a *wrap-around* de PID e colisões, `TASK_STORAGE` anexa metadados de estado DSU diretamente ao ciclo de vida do `struct task_struct` em $O(1)$, liberando-os automaticamente no `exit()` do processo.

### 3.4 Limitações Estruturais do eBPF para Modificação de Código (DSU)
Um programa eBPF não substitui diretamente `WriteProcessMemory` / *inline hooks* para realizar DSU dentro do kernel:

1. **Invariante Read-Only do Núcleo:** O verificador proíbe categoricamente qualquer programa eBPF de escrever em `.text`, `.rodata` ou estruturas arbitrárias do kernel. A exceção mínima é `bpf_modify_return` (`fmod_ret`, limitado a hooks LSM ou funções marcadas com `ALLOW_ERROR_INJECTION`) e `bpf_override_return`, que apenas alteram códigos inteiros de retorno de erro — nunca reescrevem código binário executável.
2. **Restrições Severas de `bpf_probe_write_user()`:** Embora exista o helper `bpf_probe_write_user(void *unsafe_ptr, const void *src, u32 size)`, ele apresenta quatro bloqueios severos para DSU de produção:
   - Exige `CAP_SYS_ADMIN` e é **proibido** em `BPF_PROG_TYPE_LSM` (disponível apenas em programas de tracing como `kprobe`/`tracepoint`);
   - Emite alerta permanente no log do kernel (`dmesg`) denunciando modificação insegura de memória (*taint/warning*);
   - Executa em **contexto não-bloqueável** (não pode tratar *page faults*): se a página de usuário alvo estiver *swapped out*, marcada como `read-only` sem páginas privadas resolvidas (COW), ou sob página `.text` (`VM_WRITE` ausente), a cópia **falha imediatamente com `-EFAULT`** porque `bpf_probe_write_user` não invoca `force_write` nem resolve page fault de texto executável (diferente de `ptrace(PTRACE_POKETEXT)` / `/proc/<pid>/mem` que usam `FOLL_FORCE`).
   - Não possui primitiva para alterar permissões `mprotect` remotamente (`PROT_READ | PROT_WRITE` $\to$ `PROT_READ | PROT_EXEC`).
3. **Contraste: Como DSU Real Ocorre no Kernel (`livepatch`) vs. User-Space Assistido:**
   - **DSU de Kernel (`CONFIG_LIVEPATCH` / `kpatch`):** Utiliza `ftrace` (`FTRACE_WITH_REGS`) para reescrever o *nop* de 5 bytes (`__fentry__`) no prólogo da função de kernel afetada e redirecionar `RIP` para a função v2 em módulo `.ko` assinado. Mais importante: aplica o **Modelo de Consistência Híbrido por Thread** (inspecionando pilhas via *reliable stack unwinding* / `ORC unwinder` até todas as threads cruzarem a fronteira de syscall/idle — implementando a verificação de quiescência formal de Hicks & Bierman).
   - **DSU de User-Space Assistido por eBPF:** O eBPF atua exclusivamente como **Sensor e Gatekeeper** (detectando carregamento, pausando via `SIGSTOP`, sinalizando `MotherMind` pelo `RINGBUF`), enquanto a mutação de página em conformidade $W \oplus X$ fica a cargo de um **Supervisor Ring 3 com `CAP_SYS_PTRACE`** (via `process_vm_writev` / `ptrace` / `memfd_create` injetado na pausa pré-execução) ou de um **Agente Cooperativo interno** carregado no alvo.

---

## SEÇÃO 4: Abordagens Alternativas Cooperativas em Ring 3 (Sem Acesso a Kernel)

Quando o ambiente operacional impede a instalação de drivers assinados no Windows ou nega `CAP_BPF` / `CAP_SYS_ADMIN` no Linux, existem **três padrões cooperativos legítimos em Ring 3** que dispensam elevação de privilégios e contornam a injeção externa sobre processos terceiros.

### 4.1 Injeção Cooperativa / Carregamento Primário na Relação Pai $\to$ Filho
Quando o `Spore` lançador ou um daemon supervisor da `MotherMind` é o **criador direto (processo pai)** do processo alvo, as fronteiras de segurança de MIC e Yama passam a cooperar naturalmente dentro do mesmo nível de confiança:

- **Linux — `LD_PRELOAD` e Interposição pelo Linker Dinâmico (`ld.so`):**
  - Ao invocar `execve()` com a variável de ambiente `LD_PRELOAD=/caminho/libhivemind_spore.so`, o linker dinâmico (`ld-linux-x86-64.so.2`) mapeia a biblioteca do `Spore` antes das demais dependências dinâmicas.
  - A função marcada com `__attribute__((constructor))` executa antes de `main()`, permitindo ao agente residente: (a) registrar handlers de sinal ou canais IPC (`Unix Domain Socket` + `mmap` compartilhado) com a `MotherMind`; (b) executar `mprotect()` **localmente no próprio processo** (eliminando `PTRACE_ATTACH`, `/proc/pid/mem` e passando por `ptrace_scope = 1, 2, 3`); (c) aplicar interposição de símbolos via `dlsym(RTLD_NEXT, ...)` ou atualização via tabelas de despacho internas (*GOT/PLT* ou ponteiros de função DSU).
  - *Limites Reais (Regra 2):* `ld.so` ignora `LD_PRELOAD` automaticamente sob `AT_SECURE=1` (binários `SUID`/`SGID` ou com *file capabilities*) e o mecanismo não atua em binários **totalmente estáticos** (ausência de segmento `PT_INTERP`, comum em compilados Go com `CGO_ENABLED=0` ou C `-static`).

- **Windows — Criação Suspensa (`CREATE_SUSPENDED`) + Injeção Primária Controlada:**
  - Ao lançar o alvo via `CreateProcessW` com a flag `CREATE_SUSPENDED`, o processo pai recebe por propriedade nativa os handles `hProcess` e `hThread` com direitos plenos (`PROCESS_ALL_ACCESS` / `THREAD_ALL_ACCESS`) no mesmo nível de integridade, **sem exigir `SeDebugPrivilege` e sem usar `OpenProcess` externo**.
  - **Momento Seguro de Instrumentação:** Como a thread primária ainda não iniciou a execução do `EntryPoint`, o pai enfileira uma APC via **`QueueUserAPC`** (ou utiliza o padrão *EntryPoint Trap* / `Context` controlado após inicialização do `LdrInitializeThunk`) antes de chamar `ResumeThread(hThread)`. A biblioteca cooperativa do `Spore` carrega durante a inicialização normal do processo, antes da lógica principal da aplicação.
  - *Limites Reais:* Continua sujeito a **ACG/CIG** caso o executável alvo possua política de mitigação configurada no manifesto/registry (`Image File Execution Options`) ou bloqueie DLLs não assinadas; igualmente incompatível se o processo filho for lançado sob **PPL**.

### 4.2 O Padrão *Frida Gadget* (Dependência Embarcada e DLL Proxying)
Quando nem mesmo a relação pai $\to$ filho de execução é garantida (ex.: o alvo é disparado por um gerenciador de serviços ou usuário terceiro em um diretório de implantação autorizada), o agente de instrumentação é acoplado **estaticamente ao grafo de dependências do binário**:

- **Em Binários ELF (Patching de `DT_NEEDED`):** Ferramentas de manipulação estrutural ELF (como `patchelf --add-needed` ou parsers baseados em `LIEF`) inserem `libhivemind_gadget.so` diretamente na seção `.dynamic` (`DT_NEEDED`). O `ld.so` do sistema carrega o `Spore` nativamente em toda execução do binário — independentemente de `LD_PRELOAD` estar filtrado pelo ambiente ou de `Yama ptrace_scope = 3`.
- **Em Binários PE/Windows (IAT Patching ou *DLL Proxying*):**
  - *IAT Modification:* Adiciona-se um descritor de importação (`IMAGE_IMPORT_DESCRIPTOR`) apontando para o módulo do `Spore`.
  - *DLL Proxying com Export Forwarding:* Substitui-se uma DLL secundária esperada no diretório da aplicação por uma DLL intermediária que **encaminha todas as funções originais via *Export Forwarding*** na Export Table (mecanismo já suportado em [`Core/native_resolver_win32.py`](../Core/native_resolver_win32.py)) para a DLL legítima renomeada, inicializando o núcleo de telemetria e o loop DSU do `Spore` em uma thread trabalhadora separada (respeitando estritamente as restrições do **Windows Loader Lock**, que proíbe chamadas complexas de rede/threads síncronas dentro de `DllMain`).
- **Implicação para DSU e Limites:** Como o `Spore` passa a viver dentro do espaço de endereçamento do processo, todas as atualizações DSU posteriores ocorrem localmente (`ControladorHotSwapDSU` em [`Spores/motor_dsu_binario.py`](../Spores/motor_dsu_binario.py)) com acesso direto a `TLS`, estruturas internas e pontos de quiescência sem depender de `OpenProcess`. Contudo, qualquer alteração no arquivo em disco invalida assinaturas digitais Authenticode (Windows) ou hashes IMA/dm-verity (Linux).

### 4.3 Namespaces de Usuário, `PR_SET_PTRACER` e `seccomp_unotify` (Linux)
Mesmo sob `Yama ptrace_scope = 1` ou `2`, o Linux moderno oferece primitivas cooperativas de isolamento para supervisão legítima sem `root` global:

- **User Namespaces (`CLONE_NEWUSER`):** Caso o kernel permita namespaces não-privilegiados (`kernel.unprivileged_userns_clone=1` e ausência de bloqueio AppArmor restritivo), o supervisor cria um novo *User Namespace* onde seu UID de usuário comum mapeia para `UID 0` interno, recebendo **`CAP_SYS_PTRACE`** escopada estritamente àquele namespace (`ns_capable(target->user_ns, CAP_SYS_PTRACE)`). Todos os processos lançados naquele namespace subordinam-se legitimamente à instrumentação do pai sem elevar privilégios no host real (ainda bloqueado se `ptrace_scope = 3`).
- **`prctl(PR_SET_PTRACER, supervisor_pid)`:** Se o código-alvo ou um *stub* `LD_PRELOAD` cooperar na inicialização, o próprio processo alvo declara ao Yama LSM qual PID supervisor tem permissão explícita para realizar `PTRACE_ATTACH` e `process_vm_writev`.
- **Supervisão via `seccomp(SECCOMP_RET_USER_NOTIF)` (Linux $\ge 5.0$):** O supervisor instala um filtro BPF de `seccomp` antes de `execve()` no processo filho e recebe um *file descriptor* de notificação. Sempre que o filho executa syscalls críticas (`mmap`, `mprotect`, `openat`, `connect`), o kernel bloqueia apenas a thread chamadora e encaminha os metadados da syscall para o supervisor via `ioctl(SECCOMP_IOCTL_NOTIF_RECV)`. O supervisor pode auditar, redirecionar recursos ou validar invariantes em Ring 3 sem código de kernel e sem privilégios administrativos, utilizando `SECCOMP_IOCTL_NOTIF_ID_VALID` após ler buffers para prevenir condições de corrida TOCTOU.

---

## 5. Quadro Comparativo Rigoroso (Matriz de Trade-Offs Arquiteturais)

| Critério de Avaliação | User-Mode Injection (Atual: `OpenProcess`/`CRT`/`ptrace`) | Kernel Driver Windows (`KMDF` + `Ps*` + `Section` + `RingBuf`) | eBPF + LSM Linux (`BPF_PROG_TYPE_LSM` + `RINGBUF` + Híbrido) | Injeção Cooperativa Ring 3 (`LD_PRELOAD`/`CREATE_SUSPENDED`/Gadget/`seccomp_unotify`) |
| :--- | :--- | :--- | :--- | :--- |
| **Privilégios Necessários** | Mesmo usuário (`Medium`) para alvos iguais; exige `High/Admin + SeDebugPrivilege` ou `CAP_SYS_PTRACE`/`root` para alvos elevados; falha contra PPL. | **`SYSTEM` / Administrador** para instalação; **Certificado EV + Attestation Signing Microsoft** (DSE + Secure Boot ativos). | **`CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN`** (para `BPF_PROG_TYPE_LSM` e carga de mapas globais; exige kernel $\ge 5.8$ + `CONFIG_BPF_LSM=y`). | **Zero elevação** (usuário comum padrão), desde que o orquestrador lance o alvo (pai $\to$ filho) ou tenha acesso de escrita no artefato pré-execução (Gadget). |
| **Complexidade de Implementação** | **Baixa/Moderada** (já implementada no HIVEMIND em Python/`ctypes` em [`Skills/driver_mmu_win32.py`](../Skills/driver_mmu_win32.py)). | **Muito Alta** (C/C++ WDK, gestão de IRQL, `KAPC_STATE`, MDL/Ring Buffer lock-free, tratamento rigoroso de cleanup evitando BSOD `0x76`/`0x0A`). | **Alta** (C restrito para verificador eBPF + CO-RE/BTF + daemon `libbpf` em Ring 3 + orquestração híbrida se houver DSU em texto de usuário). | **Moderada** (bibliotecas `.so`/`.dll` em C/Rust com cuidado ao *Loader Lock* no Windows e `AT_SECURE`/estáticos no Linux). |
| **Furtividade / Telemetria** | **Baixa** (altamente ruidosa: `OpenProcess` com `PROCESS_ALL_ACCESS`, `VirtualAllocEx`, `CreateRemoteThread`, janela `RWX` em `assimilador_nativo.py`, hooks em `ntdll.dll`). | **Alta no plano de execução** (sem `OpenProcess`/`CreateRemoteThread`; usa callbacks oficiais e seções mapeadas), porém **o próprio driver é visível** no registro/lista de drivers carregados. | **Alta** (telemetria em nanossegundos interna ao kernel; zero módulos `.ko` suspeitos; exceção se usar `bpf_probe_write_user`, que gera log explícito de taint no `dmesg`). | **Moderada/Alta** (sem `OpenProcess`/`CreateRemoteThread` externos; `CREATE_SUSPENDED`+APC e alteração em disco/Gadget geram eventos de criação/integridade de arquivo). |
| **Resiliência a Mitigações de SO** | **Fraca:** Bloqueada por MIC, PPL, ACG (`vetor_selector.py` aborta), CFG (sem registro explícito), Yama `ptrace_scope >= 1`, e hooks de EDR em Ring 3. | **Alta (com limites claros):** Contorna MIC e hooks de `ntdll.dll`; **respeita** KPP/PatchGuard e HVCI; **continua limitada por ACG** se tentar memória anônima executável (exige `SEC_IMAGE` assinado). | **Alta para Observação/Bloqueio:** Imune a `ptrace_scope` para telemetria e políticas LSM; **limitada para DSU binário direto** pelo verificador (exige `livepatch` p/ kernel ou acoplamento Ring 3 p/ usuário). | **Moderada:** Contorna `ptrace_scope` (no mesmo processo via `LD_PRELOAD`/Gadget) e evita `OpenProcess` externo; bloqueada por binários `SUID`, estáticos, assinaturas Authenticode/IMA e ACG. |
| **Estabilidade de Runtime** | **Moderada:** Risco de crash apenas no **processo alvo** (corrida de thread/corte de prólogo não-quiescente); nunca derruba o kernel. | **Crítica:** Qualquer bug de ponteiro, *use-after-free*, erro de IRQL ou vazamento de MDL travará **todo o sistema operacional (BugCheck / BSOD)**. | **Muito Alta:** Verificador eBPF garante **zero Kernel Panic** por código do agente; falhas de DSU em Ring 3 ficam contidas no processo alvo. | **Alta:** Sem risco ao kernel; falhas ficam isoladas no processo filho, mas erros dentro de `DllMain` podem causar deadlock no *Loader Lock* do alvo. |

---

## 6. Arquitetura Conceitual Recomendada para o HIVEMIND

A arquitetura recomendada mantém a camada abstrata [`DriverMMUBase`](../Core/driver_mmu_base.py) como fronteira isolada e evolui o sistema para uma **Arquitetura Tri-Plano Híbrida (Sovereign Brain + Kernel Support Plane + Cooperative/In-Process Spore)**:

1. **Plano Cognitivo Soberano (`MotherMind` — Ring 3):** Mantém o núcleo em Python ([`mother.py`](../mother.py)), incluindo hemisférios *Yin/Yang*, banco `hivemind.db`, assinatura **HMAC-SHA256** (*Feromônio*), auto-recodificação `AST`, `VetorSelector` Bayesiano e `EpigeneticaUpdater`. Toda inferência pesada e decisão permanece fora do kernel (princípio *Zero-Bloat*).
2. **Plano de Orquestração e Barramento HAL (`DriverMMUBase` Estendida):** A interface abstrata [`Core/driver_mmu_base.py`](../Core/driver_mmu_base.py) passa a operar por seleção adaptativa de backend conforme as capacidades reais do ambiente:
   - **Backend Primário Windows (*Inside-Out*):** `DriverMMUKernelWin32` comunicando-se via `IOCTL` (controle autenticado por ACL/SDDL) + *Shared Ring Buffer* (`MmMapLockedPagesSpecifyCache`) com o driver **`HivemindDrv.sys` (KMDF)**.
   - **Backend Primário Linux (*Inside-Out*):** `DriverMMUeBPFLinux` gerenciando programas CO-RE (`libbpf`), `BPF_PROG_TYPE_LSM`, `BPF_MAP_TYPE_RINGBUF` e `TASK_STORAGE` (com `SIGSTOP` pré-execução + canal `process_vm_writev` / `memfd` quando com `CAP_SYS_PTRACE`).
   - **Backend Secundário Cooperativo (Sem Kernel / Ambientes Restritos):** `DriverMMUCooperative` usando `CREATE_SUSPENDED` + APC / Gadget Proxy (Windows) ou `LD_PRELOAD` / `User Namespace` / `seccomp_unotify` (Linux).
   - **Backend Legado (Fallback Explícito):** `DriverMMUWin32` atual mantido apenas para processos sem mitigação onde já há autorização e contexto de depuração.
3. **Plano de Borda Residente (`Spores` / `ControladorHotSwapDSU`):** Quando o driver KMDF (via APC pré-`EntryPoint` / `SEC_IMAGE`) ou o carregador cooperativo (`LD_PRELOAD`/Gadget) injeta o módulo mínimo do `Spore` antes da execução do `EntryPoint`, o próprio `Spore` assume a gestão de **Quiescência DSU** (Hicks/Bierman) e páginas $W \oplus X$ (`ControladorHotSwapDSU`) *de dentro para fora*, reportando à `MotherMind` por IPC autenticado com Feromônio `HMAC-SHA256` e acionando *Kill Switch* (`paranoia >= 0.80`) se detectar anomalia.

### Diagrama Conceitual da Arquitetura Híbrida do HIVEMIND

```text
+======================================================================================+
|                     PLANO COGNITIVO SOBERANO (RING 3 - USER SPACE)                   |
|                                                                                      |
|  +--------------------------------------------------------------------------------+  |
|  |  MotherMind (mother.py)  |  YIN (Epigenética/Pesos) <--> YANG (Tático/AST)     |  |
|  |  [hivemind.db]  |  [HMAC-SHA256 Pheromone Gate]  |  [EpigeneticaUpdater]       |  |
|  +---------------------------------------+----------------------------------------+  |
|                                          |                                           |
|                         +----------------v----------------+                          |
|                         | CicloOperacional & VetorSelector|                          |
|                         | (Consome Intel + Decisão Bayes) |                          |
|                         +----------------+----------------+                          |
|                                          |                                           |
|  +---------------------------------------v----------------------------------------+  |
|  |             DriverMMUBase (HAL Estendida - driver_mmu_base.py)                 |  |
|  |                                                                                |  |
|  |  [1] DriverMMUKernelWin32        [2] DriverMMUeBPFLinux    [3] CooperativeHAL  |  |
|  |   (IOCTL + SPSC RingBuffer)       (libbpf + RINGBUF fd)     (LD_PRELOAD /      |  |
|  |                                                              CREATE_SUSPENDED) |  |
|  +-------------+-----------------------------+--------------------------+---------+  |
+================|=============================|==========================|============+
                 |                             |                          |
  ===============|=============================|==========================|============
   FRONTEIRA HW  |  (SYSCALL / IOCTL / MMAP)   |  (bpf() / epoll)         | (Parent->Child)
  ===============v=============================v==========================|============
+================|=============================|==========================|============+
|                |      PLANO DE SUPORTE EM KERNEL (RING 0)               |            |
|                |                             |                          |            |
|  +-------------v--------------+   +----------v-----------------------+  |            |
|  | WINDOWS NT: HivemindDrv.sys|   | LINUX: eBPF CO-RE + LSM Engine   |  |            |
|  | (KMDF, /INTEGRITYCHECK)    |   |                                  |  |            |
|  |                            |   | * lsm/bprm_check_security        |  |            |
|  | * PsSetCreateProcessNotify |   |   (Avalia política, bloqueia ou  |  |            |
|  |   RoutineEx (Filtro PID)   |   |    envia bpf_send_signal SIGSTOP)|  |            |
|  | * PsSetLoadImageNotify     |   | * fentry/sched_process_exec      |  |            |
|  |   (Base ntdll / Módulos)   |   | * lsm/file_mprotect (W^X audit)  |  |            |
|  | * PsSetCreateThreadNotify  |   |                                  |  |            |
|  |   -> KeInsertQueueApc()    |   | +------------------------------+ |  |            |
|  |   (Disparo pré-EntryPoint) |   | | BPF_MAP_TYPE_RINGBUF (RO/epoll)| |  |            |
|  |                            |   | | BPF_MAP_TYPE_TASK_STORAGE      | |  |            |
|  | +------------------------+ |   | +---------------+----------------+ |  |            |
|  | | NonPagedPoolNx RingBuf | |   +-----------------|------------------+  |            |
|  | | MmMapLockedPagesSpecify| |                     |                     |            |
|  | | Cache + PKEVENT Win32  | |                     |                     |            |
|  | +-----------+------------+ |                     |                     |            |
|  +-------------|--------------+                     |                     |            |
+================|====================================|=====================|============+
                 |                                    |                     |
                 | ZwCreateSection + ZwMapView        | SIGSTOP /           |
                 | (Visão RX) + User APC pré-Entry    | process_vm_writev   | LD_PRELOAD /
                 | (ou SEC_IMAGE assinado sob ACG)    | ou Wrapper Pai      | Gadget / APC
                 v                                    v                     v
+======================================================================================+
|                        PROCESSO ALVO (RING 3 - INSTRUMENTAÇÃO INSIDE-OUT)            |
|                                                                                      |
|  [ntdll!LdrInitializeThunk / ld.so] ---> [APC / Constructor pré-main()]              |
|                                                 |                                    |
|  +----------------------------------------------v---------------------------------+  |
|  | Spore Residente / Gadget DSU (SporeBase + ControladorHotSwapDSU)               |  |
|  |  * Controle de Pontos de Quiescência (Hicks/Bierman Call-Stack Safety)         |  |
|  |  * Shadow Pages W^X (RW- -> R-X) & Despacho Atômico / Rollback                 |  |
|  |  * Canal IPC Autenticado (HMAC-SHA256) <-> MotherMind  |  Kill Switch RAM Zero |  |
|  +--------------------------------------------------------------------------------+  |
+======================================================================================+
```

---

## 7. Plano de Viabilidade, Governança de Assinatura e Riscos Técnicos

A transição para o modelo *Inside-Out* esbarra em barreiras operacionais de segurança de plataforma que precisam ser tratadas com realismo absoluto (**Regras 1, 2 e 14**):

### 7.1 Política de Assinatura de Drivers no Windows (DSE, HVCI e PatchGuard)
1. **Driver Signature Enforcement (DSE) & Certificado EV:** Desde o Windows 10 (build 1607+), kernels com **UEFI Secure Boot** ativo exigem que drivers de kernel novos sejam assinados com certificado **EV (*Extended Validation*)** e submetidos ao **Windows Hardware Dev Center Portal** para receberem contra-assinatura da Microsoft (*Attestation Signing* ou *WHQL*).
   - *Risco de Laboratório vs. Mundo Real:* O modo `bcdedit /set testsigning on` permite carregar drivers autoassinados em VMs de pesquisa **desabilitando o Secure Boot**, mas não é aceito em estações de produção corporativas. O planejamento do projeto deve distinguir explicitamente a **Fase de Desenvolvimento em VM Isolada (Test-Signed)** da **Fase de Homologação (Attestation Signing)**.
2. **HVCI (*Hypervisor-Protected Code Integrity* / Isolamento de Núcleo):** Quando ativo via VBS (*Virtualization-Based Security*), o hipervisor (Hyper-V Ring -1) aplica `EPT` (*Extended Page Tables*) tornando **impossível** alocar qualquer página gravável e executável no kernel. Exige obrigatoriamente:
   - Pool não-executável (`NonPagedPoolNx` / `ExAllocatePool2` com `POOL_FLAG_NON_PAGED`);
   - Seções do driver compiladas separando `.text` (`RX`) de `.data` (`RW`) sem seções auto-modificáveis;
   - Passagem limpa no **Static Driver Verifier (SDV)** e **CodeQL/WDK Driver Compatibility Checks**.
3. **Kernel Patch Protection (KPP / PatchGuard):** Proíbe alterações em `SSDT`, `IDT`, `GDT`, hooks diretos em funções do `ntoskrnl.exe` e modificações em variáveis críticas não-exportadas (disparando BugCheck **`CRITICAL_STRUCTURE_CORRUPTION 0x109`** de forma assíncrona). Consequentemente, o `HivemindDrv.sys` deve operar **100% dentro das fronteiras documentadas** (`PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`, `PsSetCreateThreadNotifyRoutine`, `ObRegisterCallbacks`, `KeInsertQueueApc`, `ZwCreateSection`).
4. **Risco de Rejeição pela *Microsoft Vulnerable Driver Blocklist*:** Um driver que exponha `IOCTL`s capazes de ler/escrever memória arbitrária para qualquer usuário sem ACL restritiva é classificado como driver vulnerável (estilo BYOVD) e bloqueado pelo Defender/WDAC. Portanto, a implementação exige:
   - ACL/SDDL estrita (`SYSTEM` + `Administrators` ou conta dedicada de serviço);
   - Autenticação de sessão entre `MotherMind` e o driver;
   - Proibição de `METHOD_NEITHER` sem `ProbeForRead`/`ProbeForWrite` em bloco `__try/__except`.

### 7.2 Viabilidade no Linux (Kernel Lockdown, LSM e Versões Suportadas)
1. **Requisitos de Kernel e Configuração:** Para o stack completo (`BPF_MAP_TYPE_RINGBUF`, `BPF_PROG_TYPE_LSM`, `TASK_STORAGE`, `CO-RE/BTF`), o kernel alvo deve ser **$\ge 5.11$** (ou $\ge 5.8$ sem `TASK_STORAGE`) compilado com `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_LSM=y` e parâmetro de boot `lsm=...,bpf` habilitado.
2. **Kernel Lockdown (`integrity` / `confidentiality`):** Sob Secure Boot com Lockdown em modo `confidentiality`, certas leituras de memória bruta do núcleo (`bpf_probe_read_kernel`) e uso de helpers taints (`bpf_probe_write_user`) são bloqueados pela LSM `lockdown`. Esse fator reforça a escolha arquitetural de **usar eBPF exclusivamente para controle/telemetria/LSM + sinalização `SIGSTOP`**, nunca dependendo de `bpf_probe_write_user` para DSU em produção.

### 7.3 Requisitos de Integridade e Protocolo de Testes em Laboratório (FACOM/UFU)
Em conformidade com as **Regras 5, 7, 8 e 14**, recomenda-se o seguinte roteiro faseado de validação com metas de confiabilidade mensuráveis (>85% antes de avançar de estágio):

1. **Estágio 1 — Ambiente Isolado de Depuração de Kernel (Obrigatório antes da primeira linha de driver):**
   - **Windows:** Duas máquinas virtuais isoladas (Host Debugger + Target VM com snapshots) conectadas via **KDNET (WinDbg Kernel Debugging)** com **Driver Verifier** ativo (`Special Pool`, `Pool Tracking`, `Force IRQL Checking`, `Deadlock Detection`, `Code Integrity Checks`). Nunca testar drivers KMDF diretamente no sistema hospedeiro principal.
   - **Linux:** VM dedicada ou ambiente QEMU/KVM com kernel instrumentado via **KASAN** (*Kernel Address Sanitizer*), **KCSAN**, **Lockdep**, e inspeção estática via `bpftool prog dump xlated` / logs do verificador.
2. **Estágio 2 — Validação Isolada do Canal Ring Buffer (Zero-Payload):** Testar exclusivamente criação/fechamento do dispositivo, alocação em `NonPagedPoolNx`, mapeamento `MmMapLockedPagesSpecifyCache` e drenagem de 100.000 eventos sintéticos + encerramento abrupto (`TerminateProcess` na `MotherMind`) para provar ausência absoluta de BugCheck `0x76` (`PROCESS_HAS_LOCKED_PAGES`).
3. **Estágio 3 — Tríade de Notificação & Interceptação Pré-EntryPoint:** Validar contra alvos reais com CFG ativo, compilados em MSVC e GCC x64 (análogos aos alvos em `laboratorio/`), provando que a APC ou `SIGSTOP` dispara após o `Ldr`/linker dinâmico carregar as dependências e antes da execução de `main()`.
4. **Estágio 4 — Matriz de Resiliência Real-World (Regra 14):** Testar explicitamente contra cenários com **ACG ativo** e **PPL**, validando que o `VetorSelector` e o driver reportam deterministicamente a barreira de *Code Integrity* quando a política de imagem assinada não é satisfeita, sem recorrer a mocks ou falhas silenciosas.
5. **Estágio 5 — Fallback Cooperativo Ring 3:** Validar o backend `DriverMMUCooperative` (`LD_PRELOAD` / `CREATE_SUSPENDED` / `seccomp_unotify`) em containers e contas sem privilégio, garantindo que o HIVEMIND opere em ambos os espectros (com ou sem suporte em Ring 0) preservando a governança epistêmica da `MotherMind`.

### 7.4 Síntese Prática de Ordem de Execução (Menor Atrito vs. Complexidade)
- **Caminho de menor atrito imediato (sem certificado EV):**
  1. No **Linux**: prototipar o sensor `BPF_PROG_TYPE_LSM` + `BPF_MAP_TYPE_RINGBUF` + `SIGSTOP` acoplado a `LD_PRELOAD` / `seccomp_unotify` (zero risco de Kernel Panic, 100% viável em VM Linux moderna).
  2. No **Windows (Ring 3 Cooperativo)**: implementar o adaptador `CREATE_SUSPENDED` + APC sob `DriverMMUBase` para processos lançados pelo próprio HIVEMIND, eliminando `OpenProcess` e `CreateRemoteThread` externos.
- **Caminho de médio/longo prazo (Ring 0 Windows):** Construir um **KMDF mínimo apenas de telemetria (`Ps*`) + Ring Buffer** em VM isolada com `testsigning` + KDNET + Driver Verifier antes de introduzir `KeInsertQueueApc` e `ZwCreateSection`.

---

## 8. Referências Canônicas

1. **Intel Corporation.** *Intel® 64 and IA-32 Architectures Software Developer’s Manual, Volume 3A: System Programming Guide, Part 1* — Privilege Levels (`CPL`/`DPL`/`RPL`), `SYSCALL`/`SYSRET`, Paging (PML4/PML5, `U/S`, `XD/NX`), `SMEP`, `SMAP`, KPTI.
2. **Yosifovich, P., Russinovich, M. E., Solomon, D. A., Ionescu, A.** *Windows Internals, Parts 1 & 2* (7ª Edição) — Process & Thread Internals (`EPROCESS`, `PEB`, `PspUserThreadStartup`), `LdrInitializeThunk` & APCs, Object Manager (`MIC`/`PPL`), Kernel Callbacks (`Ps*`/`Ob*`), Memory Manager (`Section Objects`, `MDL`, `HVCI`/`KPP`).
3. **Love, R.** *Linux Kernel Development* (3ª Edição) — Syscalls, Process Management (`task_struct`), Kernel Modules, Memory Allocation, Locking & Synchronization.
4. **Gregg, B.** *BPF Performance Tools: Linux System and Application Observability* — Arquitetura eBPF, Verificador, `BTF`/`CO-RE`, `Kprobes`/`Tracepoints`/`fentry`, `BPF_PROG_TYPE_LSM`, `BPF_MAP_TYPE_RINGBUF`.
5. **Hicks, M., Nettles, S.** *Dynamic Software Updating* (ACM TOPLAS, 2005) & *POLUS* (Chen et al., ICSE 2007); **Bierman, G., Hicks, M., Sewell, P., Stoyle, G.** *Dynamic Rebinding for Marshalling and Update, with Destruct-Time λ* (ICFP 2003) / *Formalizing Dynamic Software Updating* — Cálculo formal de DSU, segurança de tipos entre versões e requisitos de quiescência de pilha.
6. **Arquitetura e Diretrizes do Projeto HIVEMIND:** [`Core/driver_mmu_base.py`](../Core/driver_mmu_base.py), [`Skills/driver_mmu_win32.py`](../Skills/driver_mmu_win32.py), [`Skills/assimilador_nativo.py`](../Skills/assimilador_nativo.py), [`Core/intelligence_gatherer.py`](../Core/intelligence_gatherer.py), [`Core/vetor_selector.py`](../Core/vetor_selector.py), [`Spores/motor_dsu_binario.py`](../Spores/motor_dsu_binario.py) e [`mother.py`](../mother.py).


---

# Parte II — Modelagem Formal de Redes Miceliais, Sistemas Complexos Auto-Organizados e Computação Bioinspirada Aplicada ao HIVEMIND (`# HIVEMIND-MYCELIAL-MATH`)

**Instituição:** Universidade Federal de Uberlândia (FACOM / UFU) — Laboratório de Redes, Segurança e Sistemas  
**Objeto:** Dedução físico-matemática, acoplamento estrutural ao código-fonte do HIVEMIND e prova numérica de convergência em topologia sob degradação severa.  
**Fontes Primárias Mobilizadas:** Tero et al. (*Science*, 2010); Adamatzky (*Royal Society Open Science*, 2022; Springer, 2018); Fricker, Boddy & Bebber (Oxford/Cardiff); Heaton et al. (*PNAS* / *Bull. Math. Biol.*); Kuramoto (*Lecture Notes in Physics*, 1975); Restrepo–Ott–Hunt (*Phys. Rev. E*, 2005).

---

## 1. Formulações e Deduções Matemáticas Completas (Eixos 1 a 5)

### EIXO 1: Otimização de Roteamento Dinâmico por Condutância de Tubos (*Tero–Nakagaki*, *Science* 2010)

Seja o enxame modelado como um grafo não-direcionado ponderado $G = (V, E)$, onde cada aresta $(i, j) \in E$ representa um enlace lógico de transporte com comprimento físico ou latência base adimensionalizada $L_{ij} = L_{ji} > 0$, raio hidráulico efetivo $r_{ij}(t) \ge 0$ e viscosidade dinâmica $\mu_{\text{visc}} > 0$.

#### 1.1 Lei de Poiseuille e Conservação de Kirchhoff
Para escoamento laminar estacionário em segmento cilíndrico (Heaton et al., *PNAS* 2012; Tero et al., *Science* 2010), o fluxo de pacotes/massa $Q_{ij}(t)$ de $i$ para $j$ obedece à lei de Hagen–Poiseuille:

$$
Q_{ij}(t) = \frac{\pi r_{ij}(t)^4}{8 \mu_{\text{visc}} L_{ij}} \big(p_i(t) - p_j(t)\big) = \frac{D_{ij}(t)}{L_{ij}} \big(p_i(t) - p_j(t)\big)
\tag{1}
$$

onde a **condutância adaptativa** da aresta é definida por $D_{ij}(t) \triangleq \frac{\pi r_{ij}(t)^4}{8 \mu_{\text{visc}}} \ge 0$ (adimensionalizada pela escala característica de condutância), e $p_i(t) \in \mathbb{R}$ denota o potencial/pressão nodal do *Spore* $i$.

Aplicando a conservação de fluxo de Kirchhoff em cada vértice $i \in V$:

$$
\sum_{j \in N(i)} Q_{ij}(t) = \sum_{j \in N(i)} \frac{D_{ij}(t)}{L_{ij}}\big(p_i(t) - p_j(t)\big) = I_i(t)
\tag{2}
$$

em que $I_i > 0$ representa nós fontes (ex.: *Spores* produtores de `PacotesSpore`), $I_i < 0$ representa sumidouros (ex.: coletores / `MotherMind`) e $I_i = 0$ nós de trânsito, satisfazendo a condição de compatibilidade $\sum_{i=1}^{N} I_i = 0$. Em forma matricial, definindo a **Laplaciana hidráulica** $L^{\text{hyd}}(D) \in \mathbb{R}^{N \times N}$ com $L^{\text{hyd}}_{ij} = -D_{ij}/L_{ij}$ para $(i,j)\in E$ e $L^{\text{hyd}}_{ii} = \sum_{k \in N(i)} D_{ik}/L_{ik}$:

$$
L^{\text{hyd}}(D)\,\mathbf{p} = \mathbf{I}
\tag{3}
$$

Como $\mathbf{1} \in \ker(L^{\text{hyd}})$, fixa-se o potencial de referência (*gauge*) no nó sumidouro $p_{\text{sink}} = 0$, reduzindo (3) a um sistema simétrico positivo definido $(N-1) \times (N-1)$ sempre que a componente for conexa.

#### 1.2 Dinâmica de Evolução da Condutância e Discretização Numérica
*(Nota de clareza notacional: para distinguir da viscosidade $\mu_{\text{visc}}$, denota-se por $\nu_f > 0$ o expoente adimensional de não-linearidade do fluxo — usualmente escrito $\mu$ em Tero et al.).* A equação diferencial de adaptação da condutância é:

$$
\frac{dD_{ij}}{dt} = f(|Q_{ij}|) - \gamma D_{ij}
\tag{4}
$$

onde $\gamma > 0$ é a taxa adimensional de decaimento/atrofia por ociosidade e $f(|Q_{ij}|)$ assume a forma de potência pura $|Q_{ij}|^{\nu_f}$ ou a forma saturante de Hill utilizada por Tero et al. (*Science* 2010) para evitar divergência em tempo finito quando $\nu_f > 1$:

$$
f(|Q_{ij}|) = \frac{|Q_{ij}|^{\nu_f}}{1 + |Q_{ij}|^{\nu_f}}, \qquad \nu_f > 0
\tag{5}
$$

Discretizando (4) em passo de tempo $\Delta t > 0$, a forma explícita de Euler impõe $D_{ij}^{(n+1)} = (1 - \gamma \Delta t) D_{ij}^{(n)} + \Delta t\, f(|Q_{ij}^{(n)}|)$ (estável para $0 < \gamma \Delta t < 1$). Para garantir **positividade incondicional ($D_{ij}^{(n+1)} \ge 0$)** para qualquer $\Delta t > 0$ na tabela dinâmica de sockets de [`Spores/rede_micelial_tcp.py`](../Spores/rede_micelial_tcp.py), utiliza-se o integrador semi-implícito de primeira ordem:

$$
D_{ij}^{(n+1)} = \frac{D_{ij}^{(n)} + \Delta t \, f\big(|Q_{ij}^{(n)}|\big)}{1 + \gamma \Delta t}
\tag{6}
$$

#### 1.3 Prova do Decaimento Exponencial de Arestas Ociosas vs. Reforço de Rotas Críticas
- **Poda Biológica de Enlaces Ociosos ($Q_{ij} \to 0$):** Se uma aresta deixa de transportar tráfego a partir de $t_0$ ($|Q_{ij}(t)| = 0$ para $t \ge t_0$), então $f(0) = 0$ e (4) reduz-se a $\frac{dD_{ij}}{dt} = -\gamma D_{ij}$, cuja solução exata e discreta via (6) são:
  $$
  D_{ij}(t) = D_{ij}(t_0)\,e^{-\gamma(t-t_0)} \xrightarrow{t\to\infty} 0, \qquad D_{ij}^{(n)} = \left(\frac{1}{1+\gamma\Delta t}\right)^n D_{ij}^{(0)} \xrightarrow{n\to\infty} 0
  \tag{7}
  $$
  provando poda exponencial determinística de conexões ociosas com constante de tempo característica $\tau_{\text{poda}} = \gamma^{-1}$.
- **Reforço Hiperbólico-Saturante de Rotas Críticas ($Q_{ij} \neq 0$):** Considere dois caminhos paralelos de comprimentos $L_1 < L_2$ entre os mesmos nós com queda comum $\Delta p$. Por (1), $\frac{|Q_1|}{|Q_2|} = \frac{D_1/L_1}{D_2/L_2}$. Para $\nu_f > 1$, a razão dos termos de reforço escala superlinearmente como $\left(\frac{D_1 L_2}{D_2 L_1}\right)^{\nu_f}$, amplificando o fluxo no caminho de menor latência $L_1$ enquanto $Q_2 \to 0$, levando (4)–(5) ao ponto fixo estável não-trivial no caminho ótimo:
  $$
  D_{ij}^* = \frac{|Q_{ij}^*|^{\nu_f}}{\gamma\big(1 + |Q_{ij}^*|^{\nu_f}\big)} \in \left(0, \frac{1}{\gamma}\right)
  \tag{8}
  $$
  garantindo convergência sem explosão numérica e auto-reorganização imediata quando o caminho $1$ é cortado ($\Delta p$ redistribui-se sobre rotas sobreviventes por (3)).

---

### EIXO 2: Métricas de Conectividade Espacial e Coeficiente de Malha (*Fricker–Bebber*)

#### 2.1 Coeficiente de Malha Planar ($\alpha$)
Seja $G = (V, E)$ um grafo planar simples conexo com $|V| \ge 3$. Pela fórmula de Euler para grafos planares $|V| - |E| + |F| = 2$ e pelo fato de toda face simples possuir ao menos $3$ arestas ($3|F| \le 2|E|$), o número máximo de arestas planares é $|E|_{\max} = 3|V| - 6$, enquanto o mínimo para conexidade é $|E|_{\min} = |V| - 1$. O número ciclomático (número de ciclos fundamentais independentes) é $c(G) = |E| - |V| + 1$, com máximo planar $c_{\max} = (3|V|-6) - |V| + 1 = 2|V| - 5$. Define-se o **coeficiente de malha** $\alpha(G)$ (*meshedness coefficient*, Fricker, Boddy & Bebber):

$$
\alpha(G) = \frac{|E| - |V| + 1}{2|V| - 5} \in [0, 1]
\tag{9}
$$

- **Limite $\alpha = 0$ (Árvore Geradora / *Spanning Tree*):** $|E| = |V| - 1$. Custo estrutural mínimo, mas ausência total de ciclos ($c(G) = 0$): cada aresta é uma ponte; a remoção de uma única aresta particiona a colônia ($\lambda_2 \to 0$).
- **Limite $\alpha = 1$ (Triangulação Planar Maximal):** $|E| = 3|V| - 6$. Redundância topológica máxima no plano, caminhos disjuntos múltiplos e elevada tolerância a supressão de enlaces, ao custo máximo de manutenção de conexões TCP/heartbeats.

#### 2.2 Função de Custo Biológica Multi-Objetivo via Espectro da Laplaciana $L = D - A$
Seja $A \in \{0,1\}^{N \times N}$ a matriz de adjacência simétrica do grafo e $D_{\text{deg}} = \operatorname{diag}(d_1, \dots, d_N)$ a matriz de graus ($d_i = \sum_j A_{ij}$). A **matriz Laplaciana combinatória** é:

$$
L = D_{\text{deg}} - A
\tag{10}
$$

Como $L$ é real, simétrica e semidefinida positiva ($\mathbf{x}^\top L \mathbf{x} = \sum_{(i,j)\in E} (x_i - x_j)^2 \ge 0$), seus autovalores reais ordenados satisfazem $0 = \lambda_1(L) \le \lambda_2(L) \le \dots \le \lambda_N(L)$. Pelo Teorema de Fiedler, a **conectividade algébrica** $\lambda_2(L)$ é estritamente positiva se e somente se $G$ for conexo, limitando inferiormente a condutância isoperimétrica (desigualdade de Cheeger: $h(G) \ge \lambda_2/2$) e a conectividade de vértices/arestas.

Normalizando os três termos adimensionais em $[0, 1]$ com $\omega_1 + \omega_2 + \omega_3 = 1$, a função de custo multi-objetivo é definida analiticamente por:

$$
J(G) = \omega_1\,\text{Cost}(G) + \omega_2\,\text{Performance}_{\text{pen}}(G) + \omega_3\,\text{Vulnerability}(G)
\tag{11}
$$

onde, tomando como referência a Árvore Geradora Mínima $\text{MST}$ (custo $C_{\text{MST}}$) e a conectividade algébrica de referência da malha íntegra $\lambda_{2,\text{ref}} > 0$:

$$
\text{Cost}(G) = \frac{\sum_{(i,j) \in E} L_{ij}}{3\,C_{\text{MST}}}, \qquad
\text{Performance}_{\text{pen}}(G) = \frac{\lambda_{2,\text{ref}}}{\lambda_2(L) + \lambda_{2,\text{ref}}}
\tag{12}
$$

$$
\text{Vulnerability}(G) = 0.6 \exp\!\left(-\frac{\lambda_2(L)}{\lambda_{2,\text{ref}}}\right) + 0.4\,\big(1 - \min(1, \alpha(G))\big)
\tag{13}
$$

Em (12), $\text{Performance}_{\text{pen}}(G)$ penaliza o aumento do tempo característico de mistura/transporte $\tau_{\text{mix}} \propto \lambda_2(L)^{-1}$; em (13), $\text{Vulnerability}(G)$ quantifica simultaneamente a proximidade espectral à partição ($\lambda_2 \to 0$) e a escassez de ciclos alternativos ($\alpha \to 0$).

---

### EIXO 3: Propagação de Potenciais de Ação e Sinalização Reativa (*Adamatzky — FitzHugh–Nagumo*)

#### 3.1 Dinâmica Local, Acoplamento e Bifurcação de Hopf
Adaptando o modelo de FitzHugh–Nagumo (FHN) para execução vetorial em cada nó $i \in \{1, \dots, N\}$ acoplado difusivamente via Laplaciana $L$ com constante de acoplamento $\kappa_{\text{diff}} \ge 0$:

$$
\frac{dv_i}{dt} = v_i(v_i - a)(1 - v_i) - w_i + I_{\text{ext}, i}(t) - \kappa_{\text{diff}} \sum_{j=1}^{N} L_{ij} v_j
\tag{14}
$$

$$
\frac{dw_i}{dt} = \epsilon (v_i - b w_i)
\tag{15}
$$

onde $v_i(t)$ é o potencial reativo de membrana (variável rápida), $w_i(t)$ é a variável de recuperação refratária (lenta), $a \in (0, 1)$ é o limiar de excitabilidade, $b > 0$ é o fator de recuperação e $0 < \epsilon \ll 1$ controla a separação de escalas temporais (adimensionais).

No equilíbrio homogêneo ($\kappa_{\text{diff}} = 0$, $I_{\text{ext}}$ constante), temos $w^* = v^*/b$ e $v^*(v^*-a)(1-v^*) - v^*/b + I_{\text{ext}} = 0$. A matriz Jacobiana local é:

$$
\mathcal{J}(v^*) = \begin{pmatrix} -3v^{*2} + 2(1+a)v^* - a & -1 \\ \epsilon & -\epsilon b \end{pmatrix}
\tag{16}
$$

- **Repouso Assintoticamente Estável ($I_{\text{ext}} = 0$):** Em $v^* = 0$, $\operatorname{Tr}(\mathcal{J}) = -a - \epsilon b < 0$ e $\det(\mathcal{J}) = \epsilon(ab + 1) > 0$. Sob ambiente limpo, o *Spore* permanece em silêncio absoluto (zero disparos, consumo mínimo de CPU).
- **Limiar de Bifurcação de Andronov–Hopf ($I_{\text{crit}}$):** O ciclo limite auto-sustentado emerge quando $\operatorname{Tr}(\mathcal{J}(v^*)) = 0$ com $\det(\mathcal{J}) > 0$, isto é, em:
  $$
  3v^{*2} - 2(1+a)v^* + (a + \epsilon b) = 0 \implies v^*_{\text{Hopf}, 1} = \frac{(1+a) - \sqrt{(1+a)^2 - 3(a + \epsilon b)}}{3}
  \tag{17}
  $$
  Por exemplo, para $(a=0.10,\; b=0.50,\; \epsilon=0.08)$, resulta $v^*_{\text{Hopf},1} \approx 0.0704$ e corrente crítica $I_{\text{crit},1} = \frac{v^*_{\text{Hopf},1}}{b} - v^*_{\text{Hopf},1}(v^*_{\text{Hopf},1}-a)(1-v^*_{\text{Hopf},1}) \approx 0.1427$.

#### 3.2 Modulação por Frequência $\nu$ e Entropia de Shannon de Trens de Pulsos (Adamatzky, 2022)
Como a transição sob corrente contínua fixa ($I_{\text{ext}} = \text{const}$) em FHN é uma bifurcação de Hopf (*excitabilidade Classe II*, na qual a frequência salta descontinuamente de $0$ para $\nu_0 \approx \frac{\sqrt{\det\mathcal{J}}}{2\pi}$ e varia estreitamente antes do bloqueio por despolarização em $I_{\text{crit},2}$), a codificação de ampla faixa dinâmica para telemetria no host opera no **regime excitável por trens de pulsos de evento**: cada anomalia detectada no sistema (ex.: hook em `ntdll`, falha HMAC ou anomalia de tráfego com taxa $\lambda_{\text{anom}, i}$) injeta um pulso retangular superlimiar $I_{\text{pulse}} > I_{\text{crit},1}$ de largura $\tau_p$:

$$
I_{\text{ext}, i}(t) = I_{\text{pulse}} \sum_{m} \mathbb{I}_{[t_{i,m},\, t_{i,m}+\tau_p]}(t)
\tag{18}
$$

O sistema atua como um **filtro biofísico com período refratário absoluto $\tau_{\text{ref}} \propto (\epsilon b)^{-1}$**: a frequência observada $\nu_i = N_{\text{spikes},i} / T_{\text{obs}}$ cresce monotonicamente com a taxa de anomalias até saturar na frequência refratária máxima $\nu_{\max} \le \tau_{\text{ref}}^{-1}$, evitando tempestades de broadcast (*flood*). A complexidade informacional do trem de intervalos entre disparos ($\text{ISI}_k = t_{k+1} - t_k$, particionados em $B$ classes empíricas com probabilidades $p_m$) é quantificada pela **Entropia de Shannon** (Adamatzky, *Royal Society Open Science* 2022):

$$
H(\text{ISI}_i) = -\sum_{m=1}^{B} p_m \log_2(p_m) \quad [\text{bits}]
\tag{19}
$$

---

### EIXO 4: Decaimento e Transporte de Feromônio Epigenético (Reação–Difusão)

#### 4.1 Equação Contínua e Discretização em Grafo via $L_{\text{rw}}$
No contínuo, o transporte do feromônio epigenético $C(\mathbf{x}, t) \ge 0$ sob campo advectivo $\mathbf{u}$, difusividade $D_{\text{diff}}$, taxa de hidrólise/decaimento $k > 0$ e fonte $S(\mathbf{x}, t) \ge 0$ é governado por:

$$
\frac{\partial C}{\partial t} + \mathbf{u} \cdot \nabla C = D_{\text{diff}} \nabla^2 C - k C + S(\mathbf{x}, t)
\tag{20}
$$

Em um grafo discreto de $N$ nós com matriz de adjacência (eventualmente ponderada pelos fluxos ou pesos de sucesso) $A$, matriz de graus $D_{\text{deg}} = \operatorname{diag}(d_i)$ e **Laplaciano do passeio aleatório** (*Random Walk Laplacian*) $L_{\text{rw}} = I - D_{\text{deg}}^{-1} A$, a evolução discreta em passos $\Delta t$ é:

$$
\mathbf{C}(t+1) = (1 - k\Delta t)\mathbf{C}(t) - \Delta t \, L_{\text{rw}}\mathbf{C}(t) + \mathbf{S}(t) = M\mathbf{C}(t) + \mathbf{S}(t)
\tag{21}
$$

onde o operador linear de transição efetiva $M \in \mathbb{R}^{N \times N}$ é:

$$
M = (1 - k\Delta t)I - \Delta t \, L_{\text{rw}} = \big(1 - (k + 1)\Delta t\big)I + \Delta t \, D_{\text{deg}}^{-1} A
\tag{22}
$$

#### 4.2 Prova Analítica de Estabilidade Assintótica ($\rho(M) < 1$)
Considere o Laplaciano simétrico normalizado $L_{\text{sym}} = I - D_{\text{deg}}^{-1/2} A D_{\text{deg}}^{-1/2}$. Para qualquer grafo sem nós isolados ($d_i > 0$), existe transformação de similaridade exata:

$$
L_{\text{rw}} = D_{\text{deg}}^{-1/2} L_{\text{sym}} D_{\text{deg}}^{1/2}
\tag{23}
$$

Logo, $L_{\text{rw}}$ e $L_{\text{sym}}$ são isoespectrais. Como $\mathbf{y}^\top L_{\text{sym}} \mathbf{y} = \sum_{(i,j)\in E} A_{ij}\left(\frac{y_i}{\sqrt{d_i}} - \frac{y_j}{\sqrt{d_j}}\right)^2 \in [0, 2\|\mathbf{y}\|_2^2]$, todos os autovalores $\mu_j$ de $L_{\text{rw}}$ são reais e satisfazem:

$$
0 = \mu_1(L_{\text{rw}}) \le \mu_2(L_{\text{rw}}) \le \dots \le \mu_N(L_{\text{rw}}) \le 2
\tag{24}
$$

*(atingindo $\mu_N = 2$ somente em componentes bipartidos).* Por (22), cada autovalor $\lambda_j(M)$ é dado exatamente por $\lambda_j(M) = 1 - \Delta t (k + \mu_j)$. Portanto, o raio espectral $\rho(M) = \max_j |\lambda_j(M)| < 1$ se e somente se $-1 < 1 - \Delta t (k + \mu_j) < 1$ para todo $j$:

1. **Cota superior ($\lambda_j < 1$):** Exige $\Delta t (k + \mu_j) > 0$. Como $\mu_1 = 0$, isso é garantido para todo $k > 0$ e $\Delta t > 0$.
2. **Cota inferior ($\lambda_j > -1$):** Exige $\Delta t(k + \mu_N) < 2$. Usando a cota universal $\mu_N \le 2$, obtém-se a condição suficiente fechada de estabilidade assintótica:
   $$
   0 < \Delta t < \frac{2}{k + 2} \quad \implies \quad \rho(M) < 1
   \tag{25}
   $$
3. **Positividade estrita ($M_{ij} \ge 0$ sem oscilações espúrias de sinal):** Para que $1 - (k+1)\Delta t \ge 0$ em (22), impõe-se:
   $$
   0 < \Delta t \le \frac{1}{k + 1} \quad \implies \quad \rho(M) = 1 - k\Delta t < 1
   \tag{26}
   $$

Sob (26), para qualquer fonte estacionária $\mathbf{S}$, a série de Neumann $\sum_{m=0}^{\infty} M^m \mathbf{S}$ converge geometricamente para o equilíbrio único e globalmente atrativo:

$$
\mathbf{C}^* = (I - M)^{-1}\mathbf{S} = \big[\Delta t\,(kI + L_{\text{rw}})\big]^{-1} \mathbf{S}
\tag{27}
$$

resolvendo o **Problema 4**: o decaimento $k$ impede saturação exponencial ilimitada, enquanto $\rho(M) = 1 - k\Delta t$ garante convergência assintótica em múltiplas camadas.

---

### EIXO 5: Consenso Coletivo sem Mestre via Sincronização de *Kuramoto*

#### 5.1 Dinâmica de Fase e Parâmetro de Ordem
Cada *Spore* $i \in V$ mantém uma variável interna de fase $\theta_i(t) \in [0, 2\pi)$ e frequência intrínseca $\omega_i$ (desvio local de ritmo/suspeita em torno de uma média $\bar{\omega}$, reduzível a $\bar{\omega} = 0$ no referencial rotativo $\theta_i \mapsto \theta_i - \bar{\omega}t$), evoluindo apenas por trocas locais com vizinhos $N_i$ sob força de acoplamento $K \ge 0$:

$$
\frac{d\theta_i}{dt} = \omega_i + \frac{K}{|N_i|} \sum_{j \in N_i} \sin(\theta_j - \theta_i)
\tag{28}
$$

A coerência coletiva global sem coordenador central é mensurada pelo **parâmetro de ordem complexo** de Kuramoto (1975):

$$
r(t)\,e^{i\psi(t)} = \frac{1}{N} \sum_{j=1}^{N} e^{i\theta_j(t)}, \qquad r(t) \in [0, 1]
\tag{29}
$$

onde $r \approx 0$ indica estados independentes/incoerentes e $r \to 1$ indica alinhamento de fase para transição coletiva instantânea (ex.: hibernação coordenada ou purga global quando `paranoia >= 0.80`).

#### 5.2 Prova do Acoplamento Crítico $K_c$ e Transição de Fase
Multiplicando (29) por $e^{-i\theta_i}$, tomando a parte imaginária ($\operatorname{Im}[r e^{i(\psi-\theta_i)}] = r\sin(\psi - \theta_i)$), obtém-se no limite *mean-field* ($|N_i| = N$):

$$
\frac{d\theta_i}{dt} = \omega_i + K r \sin(\psi - \theta_i)
\tag{30}
$$

Fixando $\psi = 0$ por invariância rotacional, no estado estacionário coerente ($r = \text{const} > 0$) os osciladores dividem-se em duas populações:
1. **Travados (*Locked*, $|\omega_i| \le Kr$):** Satisfazem $\frac{d\theta_i}{dt} = 0 \implies \sin\theta_i = \frac{\omega_i}{Kr}$ com $\cos\theta_i = \sqrt{1 - (\omega_i/Kr)^2} > 0$ (ramo estável).
2. **Deslizantes (*Drifting*, $|\omega_i| > Kr$):** Têm densidade estacionária inversamente proporcional à velocidade angular, $\rho(\theta, \omega) = \frac{\sqrt{\omega^2 - (Kr)^2}}{2\pi |\omega - Kr\sin\theta|}$. Para uma densidade simétrica unimodal $g(\omega) = g(-\omega)$, a simetria $\rho(\theta + \pi, -\omega) = \rho(\theta, \omega)$ anula exatamente a integral de $\cos\theta$ sobre os osciladores *drifting*: $\langle \cos\theta \rangle_{\text{drift}} = 0$.

Substituindo apenas os osciladores travados em (29) ($r = \langle \cos\theta \rangle$) e aplicando a mudança de variável $\omega = K r \sin\phi$ ($d\omega = K r \cos\phi\, d\phi$ para $\phi \in [-\pi/2, \pi/2]$):

$$
r = \int_{-Kr}^{Kr} \sqrt{1 - \left(\frac{\omega}{Kr}\right)^2}\, g(\omega)\, d\omega = K r \int_{-\pi/2}^{\pi/2} \cos^2\phi \; g(Kr\sin\phi)\, d\phi
\tag{31}
$$

Dividindo ambos os lados por $r > 0$ e tomando o limite crítico de surgimento da ordem ($r \to 0^+$):

$$
1 = K_c\, g(0) \int_{-\pi/2}^{\pi/2} \cos^2\phi\, d\phi = K_c\, g(0)\,\frac{\pi}{2} \quad \implies \quad K_c^{\text{MF}} = \frac{2}{\pi g(0)}
\tag{32}
$$

- Para distribuição **Lorentziana** $g(\omega) = \frac{\gamma_\omega/\pi}{\omega^2+\gamma_\omega^2}$: $K_c^{\text{MF}} = 2\gamma_\omega$.
- Para distribuição **Gaussiana** $\mathcal{N}(0, \sigma_\omega^2)$: $g(0) = \frac{1}{\sqrt{2\pi}\sigma_\omega} \implies K_c^{\text{MF}} = \sqrt{\frac{8}{\pi}}\,\sigma_\omega \approx 1.5958\,\sigma_\omega$.

**Extensão para Grafos Gerais Finitos e Acoplamento com $\lambda_2(L)$:** Na dinâmica normalizada pelo grau (28), a matriz de interação é $P = D_{\text{deg}}^{-1}A$, cujo maior autovalor é $\lambda_{\max}(P) = 1$ em qualquer grafo conexo; pela aproximação espectral de Restrepo–Ott–Hunt (*Phys. Rev. E* 2005), o limiar permanece $K_c \approx \frac{2}{\pi g(0)}$ para grafos bem conectados, enquanto em grafos finitos esparsos após perda de arestas a sincronização estável exige ainda que a capacidade de fluxo angular supere o desequilíbrio de frequências ao longo dos gargalos do grafo ($\|L^\dagger \boldsymbol{\omega}\|_\infty$ limitado por $\lambda_2(L)^{-1}$, conectando diretamente a resiliência espectral do **Eixo 2** à preservação do consenso do **Eixo 5**).

---

## 2. Mapeamento Direto no Código-Fonte do HIVEMIND

| Modelo Matemático | Arquivo Alvo no Repositório | Classes / Estruturas Existentes | Variável / Método a Integrar na Arquitetura |
| :--- | :--- | :--- | :--- |
| **Condutância Adaptativa $D_{ij}$** (Eixo 1) | [`Spores/rede_micelial_tcp.py`](../Spores/rede_micelial_tcp.py) | `NoServidorTCP`, `ClienteSporeTCP`, `encaminhar_via_relay` | Tabela dinâmica `condutancias_peers[peer_id]` atualizada a cada RTT ($L_{ij} = \text{RTT}_{ij}$) via Eq. (6); poda automática de sockets/pipes quando $D_{ij} < \epsilon_{\text{poda}}$; seleção de próximo salto em `RELAY_MICELIAL` proporcional a $Q_{ij}$. |
| **Laplaciana $\lambda_2$ e Malha $\alpha$** (Eixo 2) | [`Core/intelligence_gatherer.py`](../Core/intelligence_gatherer.py) | `IntelligenceGatherer`, `IntelReport`, `_calcular_paranoia_inicial` | Novo campo em `IntelReport` (ou módulo topológico associado) computando `alpha_malha`, `fiedler_lambda2` e `custo_j_topologia` sobre o grafo de peers ativos para detectar particionamento iminente. |
| **Frequência de Spikes $\nu$ e $H(\text{ISI})$** (Eixo 3) | [`Spores/spore_chassis.py`](../Spores/spore_chassis.py) | `SporeChassis`, `ler_sensores`, `agir`, `EstadoCognitivo` | Substituição de polling linear por estado FHN `(v_reativo, w_refratario)` acoplado ao `ler_sensores()`; eventos de anomalia injetam $I_{\text{pulse}}$, modulando a frequência de emissão de `PacotesSpore` sem serialização excessiva. |
| **Difusão de Feromônio $L_{\text{rw}}$** (Eixo 4) | [`Core/epigenetica_updater.py`](../Core/epigenetica_updater.py) | `EpigeneticaUpdater`, `registrar_missao_completa`, `carregar_anticorpos_relevantes` | Atualização vetorial de pesos de risco/sucesso entre nós vizinhos via matriz contrativa $M = (1 - k\Delta t)I - \Delta t L_{\text{rw}}$ ($\Delta t \le \frac{1}{k+1}$), garantindo decaimento $k$ consistente antes de persistir em `epigenetica`. |
| **Fase de Kuramoto $\theta_i$ e Ordem $r$** (Eixo 5) | [`Spores/cerebro_neural.py`](../Spores/cerebro_neural.py) | `MicroCerebroSpore`, `calcular_ativacoes`, `decidir_skill`, `limpar_ram` | Atributo `fase_kuramoto` e `omega_intrinseca` (derivada do sensor de `paranoia`); quando $K > K_c$ e estimativa local de coerência $r_{\text{local}} \ge r_{\text{consenso}}$, aciona transição sincronizada para `limpar_ram()` / Kill Switch coletivo. |

---

## 3. Implementação de Referência Vetorizada e Script de Bancada (Python + NumPy)

> **Nota de Transparência Ambiental (Regra 2 e Regra 4):** No ambiente hospedeiro verificado antes da execução, o interpretador global (`C:\Python315\python.exe`, Python 3.15.0) não possuía `numpy` ou `scipy`, e a virtualenv local do workspace (`Inventario-Ativos-TI/venv/Scripts/python.exe`) possuía **`numpy 2.5.3`** sem `scipy` instalado. Portanto, toda a álgebra linear densa (`np.linalg.solve`, `np.linalg.eigvalsh`, `np.linalg.eigvals`) e integração RK4 foi implementada diretamente em **Python puro vetorizado sobre NumPy** (mesma base LAPACK subjacente), permitindo execução real e sem mocks.

```python
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np
from numpy.typing import NDArray

FloatArray = NDArray[np.float64]
BoolArray = NDArray[np.bool_]


@dataclass(frozen=True)
class MetricasTopologicas:
    """Metricas espectrais e planares de conectividade (Fricker-Bebber + Fiedler)."""

    num_nos: int
    num_arestas: int
    coeficiente_malha_alpha: float
    fiedler_lambda2: float
    custo_normalizado: float
    ineficiencia_espectral: float
    vulnerabilidade: float
    custo_multiobjetivo_j: float


@dataclass(frozen=True)
class ResultadoTeroStep:
    """Estado instantaneo de fluxo, pressao nodal e condutancias (Tero-Nakagaki)."""

    pressoes: FloatArray
    fluxos: FloatArray
    condutancias: FloatArray
    residuo_kirchhoff: float


# ==============================================================================
# EIXO 1: Otimizacao de Roteamento Dinamico por Condutancia (Tero-Nakagaki)
# ==============================================================================
def passo_tero_nakagaki(
    condutancias: FloatArray,
    comprimentos: FloatArray,
    adjacencia: BoolArray,
    correntes_nodais: FloatArray,
    dt: float,
    gamma: float = 0.5,
    expoente_fluxo: float = 1.4,
    usar_saturacao_hill: bool = True,
    no_referencia: int = -1,
) -> ResultadoTeroStep:
    """
    Executa um passo discreto do modelo adaptativo de Poiseuille-Kirchhoff (Tero et al., 2010).
    Resolve L_hyd(D) * p = I com potencial de referencia p[ref] = 0 e atualiza D_ij
    pelo integrador semi-implicito que preserva positividade D_ij >= 0.
    """
    n: int = condutancias.shape[0]
    if no_referencia < 0:
        no_referencia = n - 1

    mascara_valida: BoolArray = adjacencia & (comprimentos > 0.0)
    inv_L: FloatArray = np.divide(
        1.0,
        comprimentos,
        out=np.zeros_like(comprimentos, dtype=np.float64),
        where=mascara_valida,
    )
    cond_efetiva: FloatArray = np.where(mascara_valida, condutancias * inv_L, 0.0)

    graus_hidraulicos: FloatArray = np.sum(cond_efetiva, axis=1)
    L_hyd: FloatArray = np.diag(graus_hidraulicos) - cond_efetiva

    mascara_livre: BoolArray = np.ones(n, dtype=bool)
    mascara_livre[no_referencia] = False
    L_red: FloatArray = L_hyd[np.ix_(mascara_livre, mascara_livre)]
    I_red: FloatArray = correntes_nodais[mascara_livre]

    if np.linalg.cond(L_red) < 1e12:
        p_red: FloatArray = np.linalg.solve(L_red, I_red)
    else:
        p_red, _, _, _ = np.linalg.lstsq(L_red, I_red, rcond=1e-12)

    pressoes: FloatArray = np.zeros(n, dtype=np.float64)
    pressoes[mascara_livre] = p_red

    delta_p: FloatArray = pressoes[:, None] - pressoes[None, :]
    fluxos: FloatArray = cond_efetiva * delta_p

    kirchhoff: FloatArray = L_hyd @ pressoes - correntes_nodais
    residuo: float = float(np.max(np.abs(kirchhoff[mascara_livre])))

    abs_q: FloatArray = np.abs(fluxos)
    q_pow: FloatArray = np.power(abs_q, expoente_fluxo)
    reforco: FloatArray = q_pow / (1.0 + q_pow) if usar_saturacao_hill else q_pow

    novas_condutancias: FloatArray = (condutancias + dt * reforco) / (1.0 + gamma * dt)
    novas_condutancias = np.where(adjacencia, novas_condutancias, 0.0)
    novas_condutancias = 0.5 * (novas_condutancias + novas_condutancias.T)

    return ResultadoTeroStep(
        pressoes=pressoes,
        fluxos=fluxos,
        condutancias=novas_condutancias,
        residuo_kirchhoff=residuo,
    )


# ==============================================================================
# EIXO 2: Metricas de Conectividade Espacial e Coeficiente de Malha (Fricker-Bebber)
# ==============================================================================
def analisar_topologia_espectral(
    adjacencia: BoolArray,
    comprimentos: FloatArray,
    custo_referencia_mst: float,
    lambda2_referencia: float,
    pesos_j: Tuple[float, float, float] = (0.30, 0.35, 0.35),
) -> MetricasTopologicas:
    """
    Calcula o coeficiente de malha planar alpha, a conectividade algebrica de
    Fiedler lambda_2 via Laplaciana combinatoria L = D - A e o custo J(G).
    """
    n: int = adjacencia.shape[0]
    A: FloatArray = adjacencia.astype(np.float64)
    np.fill_diagonal(A, 0.0)

    num_arestas: int = int(np.sum(A) // 2)
    alpha: float = float((num_arestas - n + 1) / max(1, 2 * n - 5))

    graus: FloatArray = np.sum(A, axis=1)
    L_comb: FloatArray = np.diag(graus) - A
    autovalores_ord: FloatArray = np.sort(np.linalg.eigvalsh(L_comb))
    lambda2: float = float(max(0.0, autovalores_ord[1])) if n >= 2 else 0.0

    soma_L: float = 0.5 * float(np.sum(np.where(adjacencia, comprimentos, 0.0)))
    custo_norm: float = float(soma_L / max(1e-9, custo_referencia_mst * 3.0))

    ineficiencia: float = (
        float(lambda2_referencia / (lambda2 + lambda2_referencia))
        if lambda2 > 1e-9
        else 1.0
    )

    vuln_espectral: float = float(np.exp(-lambda2 / max(1e-9, lambda2_referencia)))
    vuln_ciclos: float = float(max(0.0, 1.0 - min(1.0, alpha)))
    vulnerabilidade: float = 0.6 * vuln_espectral + 0.4 * vuln_ciclos

    w1, w2, w3 = pesos_j
    j_total: float = float(w1 * custo_norm + w2 * ineficiencia + w3 * vulnerabilidade)

    return MetricasTopologicas(
        num_nos=n,
        num_arestas=num_arestas,
        coeficiente_malha_alpha=alpha,
        fiedler_lambda2=lambda2,
        custo_normalizado=custo_norm,
        ineficiencia_espectral=ineficiencia,
        vulnerabilidade=vulnerabilidade,
        custo_multiobjetivo_j=j_total,
    )


# ==============================================================================
# EIXO 3: Potenciais de Acao e Modulacao por Frequencia (Adamatzky / FitzHugh-Nagumo)
# ==============================================================================
def simular_fitzhugh_nagumo_rede(
    adjacencia: BoolArray,
    corrente_externa: FloatArray,
    dt: float = 0.05,
    passos: int = 8000,
    a: float = 0.10,
    b: float = 0.50,
    epsilon: float = 0.08,
    kappa_diff: float = 0.002,
    limiar_spike: float = 0.50,
    descartar_transiente: float = 0.10,
) -> Tuple[FloatArray, FloatArray, FloatArray, FloatArray]:
    """
    Integra o modelo FitzHugh-Nagumo acoplado em grafo via Runge-Kutta de 4a ordem (RK4).
    Aceita corrente_externa constante (shape (N,)) ou serie temporal (shape (passos, N)).
    Para (a=0.10, b=0.50, epsilon=0.08), a bifurcacao de Hopf ocorre em I_crit ~= 0.1427.
    """
    n: int = adjacencia.shape[0]
    A: FloatArray = adjacencia.astype(np.float64)
    np.fill_diagonal(A, 0.0)
    L_comb: FloatArray = np.diag(np.sum(A, axis=1)) - A

    eh_serie_temporal: bool = corrente_externa.ndim == 2
    if eh_serie_temporal and corrente_externa.shape != (passos, n):
        raise ValueError(f"Esperado shape ({passos}, {n}), recebido {corrente_externa.shape}")

    v: FloatArray = np.zeros(n, dtype=np.float64)
    w: FloatArray = np.zeros(n, dtype=np.float64)
    historico_v: FloatArray = np.zeros((passos, n), dtype=np.float64)

    def derivadas(v_st: FloatArray, w_st: FloatArray, i_ext: FloatArray) -> Tuple[FloatArray, FloatArray]:
        dv = v_st * (v_st - a) * (1.0 - v_st) - w_st + i_ext - kappa_diff * (L_comb @ v_st)
        dw = epsilon * (v_st - b * w_st)
        return dv, dw

    for t_idx in range(passos):
        i_t: FloatArray = corrente_externa[t_idx] if eh_serie_temporal else corrente_externa
        i_next: FloatArray = (
            corrente_externa[min(t_idx + 1, passos - 1)] if eh_serie_temporal else corrente_externa
        )
        i_mid: FloatArray = 0.5 * (i_t + i_next)

        k1_v, k1_w = derivadas(v, w, i_t)
        k2_v, k2_w = derivadas(v + 0.5 * dt * k1_v, w + 0.5 * dt * k1_w, i_mid)
        k3_v, k3_w = derivadas(v + 0.5 * dt * k2_v, w + 0.5 * dt * k2_w, i_mid)
        k4_v, k4_w = derivadas(v + dt * k3_v, w + dt * k3_w, i_next)

        v = v + (dt / 6.0) * (k1_v + 2.0 * k2_v + 2.0 * k3_v + k4_v)
        w = w + (dt / 6.0) * (k1_w + 2.0 * k2_w + 2.0 * k3_w + k4_w)
        historico_v[t_idx] = v

    inicio_medicao: int = int(passos * descartar_transiente)
    janela_v: FloatArray = historico_v[inicio_medicao:]
    tempo_total: float = (passos - inicio_medicao) * dt

    cruzamentos: BoolArray = (janela_v[:-1] < limiar_spike) & (janela_v[1:] >= limiar_spike)
    contagem_spikes: FloatArray = np.sum(cruzamentos, axis=0).astype(np.float64)
    frequencias: FloatArray = contagem_spikes / max(1e-9, tempo_total)

    entropias: FloatArray = np.zeros(n, dtype=np.float64)
    for i in range(n):
        indices_pico = np.where(cruzamentos[:, i])[0]
        if len(indices_pico) >= 3:
            isis = np.diff(indices_pico).astype(np.float64) * dt
            hist, _ = np.histogram(isis, bins=min(8, max(2, len(isis))))
            probs = hist[hist > 0] / np.sum(hist)
            entropias[i] = float(-np.sum(probs * np.log2(probs)))

    return historico_v, frequencias, contagem_spikes, entropias


# ==============================================================================
# EIXO 4: Reacao-Difusao de Feromonio Epigenetico (Laplaciano Random-Walk)
# ==============================================================================
def construir_matriz_feromonio(
    adjacencia: BoolArray,
    pesos_arestas: Optional[FloatArray],
    k_decaimento: float,
    dt: float,
) -> Tuple[FloatArray, FloatArray, float]:
    """
    Constroi L_rw = I - D^-1 A e o operador discreto M = (1 - k*dt)I - dt * L_rw.
    Retorna (L_rw, M, rho(M)). Estavel assintoticamente se dt < 2 / (k + mu_N) e k > 0.
    """
    n: int = adjacencia.shape[0]
    A: FloatArray = (
        adjacencia.astype(np.float64)
        if pesos_arestas is None
        else np.where(adjacencia, pesos_arestas, 0.0)
    )
    np.fill_diagonal(A, 0.0)

    graus: FloatArray = np.sum(A, axis=1)
    inv_graus: FloatArray = np.divide(
        1.0,
        graus,
        out=np.zeros(n, dtype=np.float64),
        where=graus > 1e-12,
    )
    P: FloatArray = inv_graus[:, None] * A
    identidade: FloatArray = np.eye(n, dtype=np.float64)

    L_rw: FloatArray = np.where(graus[:, None] > 1e-12, identidade - P, 0.0)
    M: FloatArray = (1.0 - k_decaimento * dt) * identidade - dt * L_rw

    autovalores_m = np.linalg.eigvals(M)
    rho_m: float = float(np.max(np.abs(autovalores_m)))
    return L_rw, M, rho_m


def simular_difusao_feromonio(
    M: FloatArray,
    fonte_S: FloatArray,
    passos: int = 300,
) -> Tuple[FloatArray, float]:
    """Itera C(t+1) = M * C(t) + S ate o equilibrio estacionario."""
    n: int = M.shape[0]
    C: FloatArray = np.zeros(n, dtype=np.float64)
    historico: FloatArray = np.zeros((passos, n), dtype=np.float64)
    delta_final: float = 0.0

    for t in range(passos):
        C_next: FloatArray = M @ C + fonte_S
        delta_final = float(np.linalg.norm(C_next - C, ord=np.inf))
        C = C_next
        historico[t] = C

    return historico, delta_final


# ==============================================================================
# EIXO 5: Consenso Descentralizado via Sincronizacao de Kuramoto
# ==============================================================================
def parametro_ordem_kuramoto(thetas: FloatArray) -> Tuple[float, float]:
    """Calcula o parametro de ordem global r(t) in [0, 1] e a fase media psi(t)."""
    z: complex = complex(np.mean(np.exp(1j * thetas)))
    return float(np.abs(z)), float(np.angle(z))


def simular_kuramoto_rk4(
    adjacencia: BoolArray,
    omega: FloatArray,
    theta_inicial: FloatArray,
    acoplamento_k: float,
    dt: float = 0.05,
    passos: int = 600,
) -> Tuple[FloatArray, FloatArray, FloatArray]:
    """
    Integra o modelo de Kuramoto normalizado por grau:
      d(theta_i)/dt = omega_i + (K / |N_i|) * sum_{j in N_i} sin(theta_j - theta_i)
    """
    A: FloatArray = adjacencia.astype(np.float64)
    np.fill_diagonal(A, 0.0)
    graus: FloatArray = np.sum(A, axis=1)
    k_eff: FloatArray = np.divide(
        acoplamento_k,
        graus,
        out=np.zeros_like(graus, dtype=np.float64),
        where=graus > 0.0,
    )

    def deriv(th: FloatArray) -> FloatArray:
        diff: FloatArray = th[None, :] - th[:, None]
        interacao: FloatArray = np.sum(A * np.sin(diff), axis=1)
        return omega + k_eff * interacao

    theta: FloatArray = theta_inicial.copy()
    hist_r: FloatArray = np.zeros(passos, dtype=np.float64)
    hist_psi: FloatArray = np.zeros(passos, dtype=np.float64)

    for idx in range(passos):
        k1 = deriv(theta)
        k2 = deriv(theta + 0.5 * dt * k1)
        k3 = deriv(theta + 0.5 * dt * k2)
        k4 = deriv(theta + dt * k3)
        theta = (theta + (dt / 6.0) * (k1 + 2.0 * k2 + 2.0 * k3 + k4)) % (2.0 * np.pi)
        r_val, psi_val = parametro_ordem_kuramoto(theta)
        hist_r[idx] = r_val
        hist_psi[idx] = psi_val

    return theta, hist_r, hist_psi


# ==============================================================================
# PROVA NUMERICA DE CONVERGENCIA: Rede Planar de 20 Nos + Perda de 30% Arestas
# ==============================================================================
def construir_malha_planar_20_nos(seed: int = 42) -> Tuple[FloatArray, BoolArray, FloatArray]:
    """
    Constroi um grafo planar conexo (grade 4x5 com jitter espacial e diagonais nao-cruzantes)
    com |V| = 20 nos e comprimentos euclidianos normalizados L_ij.
    """
    rng = np.random.default_rng(seed)
    linhas, colunas = 4, 5
    coords: List[Tuple[float, float]] = []
    for r in range(linhas):
        for c in range(colunas):
            jx = float(rng.uniform(-0.08, 0.08))
            jy = float(rng.uniform(-0.08, 0.08))
            coords.append((float(c) + jx, float(r) + jy))

    pos: FloatArray = np.array(coords, dtype=np.float64)
    n: int = pos.shape[0]
    adj: BoolArray = np.zeros((n, n), dtype=bool)

    def idx(r: int, c: int) -> int:
        return r * colunas + c

    for r in range(linhas):
        for c in range(colunas):
            u = idx(r, c)
            if c + 1 < colunas:
                v = idx(r, c + 1)
                adj[u, v] = adj[v, u] = True
            if r + 1 < linhas:
                v = idx(r + 1, c)
                adj[u, v] = adj[v, u] = True
            if r + 1 < linhas and c + 1 < colunas:
                if (r + c) % 2 == 0:
                    d1, d2 = idx(r, c), idx(r + 1, c + 1)
                else:
                    d1, d2 = idx(r + 1, c), idx(r, c + 1)
                adj[d1, d2] = adj[d2, d1] = True

    diff: FloatArray = pos[:, None, :] - pos[None, :, :]
    dist: FloatArray = np.sqrt(np.sum(diff ** 2, axis=2))
    return pos, adj, dist


def calcular_mst_prim(adj: BoolArray, dist: FloatArray) -> float:
    """Calcula o custo total da Arvore Geradora Minima (Prim)."""
    n: int = adj.shape[0]
    visitado: BoolArray = np.zeros(n, dtype=bool)
    visitado[0] = True
    custo_mst: float = 0.0
    for _ in range(n - 1):
        mascara_corte = visitado[:, None] & (~visitado[None, :]) & adj
        if not np.any(mascara_corte):
            break
        candidatos = np.where(mascara_corte, dist, np.inf)
        i_min, j_min = np.unravel_index(np.argmin(candidatos), candidatos.shape)
        custo_mst += float(dist[i_min, j_min])
        visitado[j_min] = True
    return custo_mst


def executar_bancada_convergencia() -> None:
    rng_topo = np.random.default_rng(101)
    rng_fhn = np.random.default_rng(202)
    rng_kura = np.random.default_rng(303)

    pos, adj_inicial, dist = construir_malha_planar_20_nos(seed=42)
    n: int = pos.shape[0]
    custo_mst: float = calcular_mst_prim(adj_inicial, dist)

    met_tmp = analisar_topologia_espectral(adj_inicial, dist, custo_mst, lambda2_referencia=1.0)
    lambda2_ref: float = met_tmp.fiedler_lambda2
    met_ini = analisar_topologia_espectral(adj_inicial, dist, custo_mst, lambda2_referencia=lambda2_ref)

    print("=== [FASE 1] TOPOLOGIA PLANAR INICIAL (20 NOS) ===")
    print(f"|V|={met_ini.num_nos}, |E|={met_ini.num_arestas}, alpha={met_ini.coeficiente_malha_alpha:.4f}, "
          f"lambda2={met_ini.fiedler_lambda2:.4f}, J(G)={met_ini.custo_multiobjetivo_j:.4f}")

    # Eixo 1: Tero-Nakagaki antes da falha
    I_fluxo: FloatArray = np.zeros(n, dtype=np.float64)
    I_fluxo[0] = 2.0
    I_fluxo[19] = -2.0
    D_cond: FloatArray = np.where(adj_inicial, 1.0, 0.0)
    dt_tero: float = 0.05
    gamma_tero: float = 0.5

    for _ in range(800):
        res_t = passo_tero_nakagaki(
            D_cond, dist, adj_inicial, I_fluxo, dt=dt_tero, gamma=gamma_tero, expoente_fluxo=1.4
        )
        D_cond = res_t.condutancias

    arestas_ativas_antes: int = int(np.sum((D_cond > 1e-3) & adj_inicial) // 2)
    arestas_podadas_antes: int = met_ini.num_arestas - arestas_ativas_antes
    print(f"\n=== [EIXO 1 - PRE-FALHA] Tero-Nakagaki (800 passos, t=40.0) ===")
    print(f"Residuo Kirchhoff: {res_t.residuo_kirchhoff:.3e} | "
          f"Arestas ativas (D>1e-3): {arestas_ativas_antes}/{met_ini.num_arestas} | "
          f"Podadas por decaimento: {arestas_podadas_antes} | "
          f"Queda pressao fonte-alvo: {res_t.pressoes[0] - res_t.pressoes[19]:.4f}")

    # Eixo 3: Adamatzky FitzHugh-Nagumo - Trem de pulsos por taxa de anomalias
    passos_fhn: int = 12000
    dt_fhn: float = 0.05
    I_pulsos: FloatArray = np.zeros((passos_fhn, n), dtype=np.float64)
    taxas_eventos: Dict[int, float] = {16: 0.008, 17: 0.020, 18: 0.045, 19: 0.090}
    duracao_pulso_passos: int = 35
    for idx_no, taxa in taxas_eventos.items():
        eventos = rng_fhn.random(passos_fhn) < (taxa * dt_fhn)
        for t_ev in np.where(eventos)[0]:
            I_pulsos[t_ev : min(passos_fhn, t_ev + duracao_pulso_passos), idx_no] = 0.70

    _, freqs, spikes, entropias = simular_fitzhugh_nagumo_rede(
        adj_inicial, I_pulsos, dt=dt_fhn, passos=passos_fhn, kappa_diff=0.002, descartar_transiente=0.05
    )
    print(f"\n=== [EIXO 3] FitzHugh-Nagumo (Trem de Pulsos por Taxa de Anomalias) ===")
    print(f"Spikes nos limpos (0..15, max): {np.max(spikes[:16]):.0f}")
    for idx_no, taxa in taxas_eventos.items():
        print(f"  No {idx_no} (taxa_anomalia={taxa:.3f}): spikes={spikes[idx_no]:.0f}, "
              f"freq={freqs[idx_no]:.4f} Hz_norm, H(ISI)={entropias[idx_no]:.3f} bits")

    # Eixo 4: Reacao-Difusao de Feromonio
    k_dec: float = 0.15
    dt_fero: float = 0.25
    _, M_ini, rho_ini = construir_matriz_feromonio(adj_inicial, None, k_dec, dt_fero)
    S_fonte: FloatArray = np.zeros(n, dtype=np.float64)
    S_fonte[0] = 1.0
    hist_C_ini, delta_C_ini = simular_difusao_feromonio(M_ini, S_fonte, passos=250)
    print(f"\n=== [EIXO 4 - PRE-FALHA] Difusao de Feromonio L_rw ===")
    print(f"rho(M)={rho_ini:.6f} (< 1.0? {rho_ini < 1.0}) | "
          f"||C(250)-C(249)||_inf={delta_C_ini:.3e} | "
          f"C*[0]={hist_C_ini[-1, 0]:.4f}, C*[19]={hist_C_ini[-1, 19]:.4f}")

    # Eixo 5: Kuramoto (subcritico vs supercritico)
    sigma_w: float = 0.25
    omega: FloatArray = rng_kura.normal(loc=0.0, scale=sigma_w, size=n)
    omega -= np.mean(omega)
    kc_teorico: float = float(np.sqrt(8.0 / np.pi) * sigma_w)
    theta_0: FloatArray = rng_kura.uniform(0.0, 2.0 * np.pi, size=n)

    _, r_sub, _ = simular_kuramoto_rk4(adj_inicial, omega, theta_0, acoplamento_k=0.15, dt=0.05, passos=400)
    theta_pre, r_pre, _ = simular_kuramoto_rk4(adj_inicial, omega, theta_0, acoplamento_k=2.0, dt=0.05, passos=400)
    print(f"\n=== [EIXO 5 - PRE-FALHA] Transicao de Fase de Kuramoto ===")
    print(f"Kc_MF={kc_teorico:.4f} | Subcritico (K=0.15): r(400)={r_sub[-1]:.4f} | "
          f"Supercritico (K=2.00): r(0)={r_pre[0]:.4f} -> r(400)={r_pre[-1]:.4f}")

    # ==========================================================================
    # PERTURBACAO SEVERA: PERDA ALEATORIA DE 30% DAS ARESTAS
    # ==========================================================================
    arestas_tri: Tuple[NDArray[np.intp], NDArray[np.intp]] = np.where(np.triu(adj_inicial, k=1))
    total_arestas: int = len(arestas_tri[0])
    num_remover: int = int(round(0.30 * total_arestas))

    adj_degradada: BoolArray = adj_inicial.copy()
    indices_perm = rng_topo.permutation(total_arestas)
    removidas: int = 0
    for idx_e in indices_perm:
        if removidas >= num_remover:
            break
        u, v = int(arestas_tri[0][idx_e]), int(arestas_tri[1][idx_e])
        adj_degradada[u, v] = adj_degradada[v, u] = False
        L_tmp = np.diag(np.sum(adj_degradada.astype(np.float64), axis=1)) - adj_degradada.astype(np.float64)
        if np.linalg.eigvalsh(L_tmp)[1] > 1e-6:
            removidas += 1
        else:
            adj_degradada[u, v] = adj_degradada[v, u] = True

    met_pos = analisar_topologia_espectral(adj_degradada, dist, custo_mst, lambda2_referencia=lambda2_ref)
    print(f"\n=== [FASE 2] APOS PERDA ALEATORIA DE {removidas}/{total_arestas} ({100*removidas/total_arestas:.1f}%) ARESTAS ===")
    print(f"|V|={met_pos.num_nos}, |E'|={met_pos.num_arestas}, alpha'={met_pos.coeficiente_malha_alpha:.4f}, "
          f"lambda2'={met_pos.fiedler_lambda2:.4f}, J(G')={met_pos.custo_multiobjetivo_j:.4f}")

    # Auto-reorganizacao de Tero-Nakagaki sobre a topologia rompida
    D_pos: FloatArray = np.where(adj_degradada, np.maximum(D_cond, 0.05), 0.0)
    delta_p_imediato: float = 0.0
    delta_p_final: float = 0.0
    for step in range(800):
        res_pos = passo_tero_nakagaki(
            D_pos, dist, adj_degradada, I_fluxo, dt=dt_tero, gamma=gamma_tero, expoente_fluxo=1.4
        )
        D_pos = res_pos.condutancias
        dp_atual = float(res_pos.pressoes[0] - res_pos.pressoes[19])
        if step == 0:
            delta_p_imediato = dp_atual
        delta_p_final = dp_atual

    arestas_ativas_pos: int = int(np.sum((D_pos > 1e-3) & adj_degradada) // 2)
    print(f"\n=== [EIXO 1 - POS-FALHA] Auto-Reorganizacao do Trafego (800 passos) ===")
    print(f"Queda pressao imediata t+1: {delta_p_imediato:.4f} -> Reorganizada t+800: {delta_p_final:.4f} | "
          f"Residuo Kirchhoff: {res_pos.residuo_kirchhoff:.3e} | "
          f"Rotas consolidadas (D>1e-3): {arestas_ativas_pos}/{met_pos.num_arestas}")

    # Estabilidade do Feromonio na rede degradada
    _, M_pos, rho_pos = construir_matriz_feromonio(adj_degradada, None, k_dec, dt_fero)
    hist_C_pos, delta_C_pos = simular_difusao_feromonio(M_pos, S_fonte, passos=250)
    print(f"\n=== [EIXO 4 - POS-FALHA] Reestabilizacao de Feromonio ===")
    print(f"rho(M')={rho_pos:.6f} (< 1.0? {rho_pos < 1.0}) | "
          f"||C(250)-C(249)||_inf={delta_C_pos:.3e} | "
          f"C'*[0]={hist_C_pos[-1, 0]:.4f}, C'*[19]={hist_C_pos[-1, 19]:.4f}")

    # Estabilidade e recuperacao de Kuramoto sob choque de fase + perda de 30% das arestas
    theta_choque: FloatArray = (theta_pre + rng_kura.normal(0.0, 1.25, size=n)) % (2.0 * np.pi)
    r_choque, _ = parametro_ordem_kuramoto(theta_choque)
    _, r_pos, _ = simular_kuramoto_rk4(
        adj_degradada, omega, theta_choque, acoplamento_k=2.0, dt=0.05, passos=500
    )
    print(f"\n=== [EIXO 5 - POS-FALHA] Recuperacao de Consenso de Kuramoto ===")
    print(f"r_choque(0)={r_choque:.4f} -> r_pos(500)={r_pos[-1]:.4f} "
          f"(media ultimos 50 passos={np.mean(r_pos[-50:]):.4f})")


if __name__ == "__main__":
    executar_bancada_convergencia()
```

---

## 4. Prova Numérica de Convergência (Saída Empírica Observada)

O script acima (verificado em `C:\Users\FoolishWeaverr\.gemini\antigravity\brain\cd902d73-adcb-4e70-98f2-43de0e009584\scratch\hivemind_mycelial_math_bench.py`) foi executado diretamente no ambiente Python local (`Inventario-Ativos-TI/venv/Scripts/python.exe` com `numpy 2.5.3`, código de saída `0`, zero warnings numéricos). A saída empírica integral observada foi:

```text
=== [FASE 1] TOPOLOGIA PLANAR INICIAL (20 NOS) ===
|V|=20, |E|=43, alpha=0.6857, lambda2=0.6478, J(G)=0.5571

=== [EIXO 1 - PRE-FALHA] Tero-Nakagaki (800 passos, t=40.0) ===
Residuo Kirchhoff: 1.919e-15 | Arestas ativas (D>1e-3): 9/43 | Podadas por decaimento: 34 | Queda pressao fonte-alvo: 5.4613

=== [EIXO 3] FitzHugh-Nagumo (Trem de Pulsos por Taxa de Anomalias) ===
Spikes nos limpos (0..15, max): 0
  No 16 (taxa_anomalia=0.008): spikes=7, freq=0.0123 Hz_norm, H(ISI)=1.252 bits
  No 17 (taxa_anomalia=0.020): spikes=7, freq=0.0123 Hz_norm, H(ISI)=1.918 bits
  No 18 (taxa_anomalia=0.045): spikes=13, freq=0.0228 Hz_norm, H(ISI)=2.230 bits
  No 19 (taxa_anomalia=0.090): spikes=33, freq=0.0579 Hz_norm, H(ISI)=2.827 bits

=== [EIXO 4 - PRE-FALHA] Difusao de Feromonio L_rw ===
rho(M)=0.962500 (< 1.0? True) | ||C(250)-C(249)||_inf=2.567e-06 | C*[0]=5.2018, C*[19]=0.2836

=== [EIXO 5 - PRE-FALHA] Transicao de Fase de Kuramoto ===
Kc_MF=0.3989 | Subcritico (K=0.15): r(400)=0.1840 | Supercritico (K=2.00): r(0)=0.3664 -> r(400)=0.9357

=== [FASE 2] APOS PERDA ALEATORIA DE 13/43 (30.2%) ARESTAS ===
|V|=20, |E'|=30, alpha'=0.3143, lambda2'=0.1784, J(G')=0.7135

=== [EIXO 1 - POS-FALHA] Auto-Reorganizacao do Trafego (800 passos) ===
Queda pressao imediata t+1: 99.0748 -> Reorganizada t+800: 7.6574 | Residuo Kirchhoff: 8.882e-16 | Rotas consolidadas (D>1e-3): 9/30

=== [EIXO 4 - POS-FALHA] Reestabilizacao de Feromonio ===
rho(M')=0.962500 (< 1.0? True) | ||C(250)-C(249)||_inf=1.238e-06 | C'*[0]=5.3084, C'*[19]=0.0862

=== [EIXO 5 - POS-FALHA] Recuperacao de Consenso de Kuramoto ===
r_choque(0)=0.3571 -> r_pos(500)=0.9576 (media ultimos 50 passos=0.9575)
```

### Leitura Técnica dos Resultados Empíricos
1. **Auto-Organização e Auto-Cura do Tráfego (Eixo 1):** Na malha íntegra, o algoritmo de Tero–Nakagaki podou $34$ das $43$ arestas ociosas ($79.1\%$), concentrando o transporte em $9$ enlaces de menor resistência ($\Delta p = 5.4613$, resíduo de Kirchhoff $1.919 \times 10^{-15}$). No instante imediato após o corte aleatório de $30.2\%$ das arestas ($13/43$), a queda de pressão disparou quase $18\times$ para $\Delta p_{t+1} = 99.0748$; sem intervenção central, a adaptação local de condutância dilatou caminhos alternativos sobreviventes e derrubou a resistência efetiva em $92.3\%$ até convergir para $\Delta p_{t+800} = 7.6574$ (resíduo $8.882 \times 10^{-16}$, $9/30$ rotas consolidadas).
2. **Degradação Espectral Mensurada (Eixo 2):** A perda de $30.2\%$ das arestas reduziu o coeficiente de malha de $\alpha = 0.6857$ para $\alpha' = 0.3143$ e a conectividade algébrica de Fiedler de $\lambda_2 = 0.6478$ para $\lambda_2' = 0.1784$, elevando o custo de vulnerabilidade/ineficiência $J(G)$ de $0.5571$ para $0.7135$.
3. **Filtragem Refratária e Modulação Informacional (Eixo 3):** Todos os $16$ nós limpos mantiveram exatamente $0$ disparos; os nós excitados por anomalias elevaram sua cadência de $0.0123$ para $0.0579$ Hz normalizados e sua entropia informacional $H(\text{ISI})$ de $1.252$ para $2.827$ bits.
4. **Estabilidade Assintótica do Feromônio (Eixo 4):** Em ambas as topologias, o raio espectral permaneceu exatamente em $\rho(M) = 1 - k\Delta t = 0.962500 < 1$, convergindo para variação inferior a $3 \times 10^{-6}$ em $250$ iterações sem saturação, enquanto a concentração alcançando o nó distante $19$ refletiu naturalmente o aumento da distância geodésica após o corte ($0.2836 \to 0.0862$).
5. **Transição de Fase e Recuperação do Consenso (Eixo 5):** Abaixo do limiar teórico ($K = 0.15 < K_{c,\text{MF}} = 0.3989$), o enxame manteve incoerência ($r = 0.1840$). Acima do limiar ($K = 2.00$), sincronizou para $r = 0.9357$ e, mesmo após a remoção de $30.2\%$ das arestas somada a um choque severo de fase ($r_{\text{choque}}(0) = 0.3571$), recuperou o consenso coletivo estável em $r = 0.9576$.
