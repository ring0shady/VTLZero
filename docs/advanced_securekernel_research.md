# Advanced Secure Kernel Exploitation and VTL Boundary Attacks (2020-2026)

## Research Document for VTLZero Framework

**Scope:** Deep technical analysis of Secure Kernel (securekernel.exe) exploitation, VTL boundary attacks, and VBS security research from 2020 through 2026. Each section identifies the original researcher, exact technical mechanism, required setup, current patch status, and VTLZero detection/assessment recommendations.

---

## Table of Contents

1. [Saar Amar's Secure Kernel Exploitation Chain (BH USA 2020)](#1-saar-amars-secure-kernel-exploitation-chain)
2. [Radboud/Computest Thesis Vulnerability Analysis (Jagt 2025)](#2-radboudcomputest-thesis-vulnerability-analysis)
3. [CVE-2024-38106 Deep Analysis](#3-cve-2024-38106-deep-analysis)
4. [Secure Kernel Heap Exploitation](#4-secure-kernel-heap-exploitation)
5. [HyperGuard (SKPG) Bypass Research](#5-hyperguard-skpg-bypass-research)
6. [Secure Pool Attack Surface](#6-secure-pool-attack-surface)
7. [VTL0-to-VTL1 Information Leaks](#7-vtl0-to-vtl1-information-leaks)
8. [Trustlet Exploitation](#8-trustlet-exploitation)
9. [Hyper-V Hypercall Fuzzing and Attack Surface](#9-hyper-v-hypercall-fuzzing-and-attack-surface)
10. [Hardware-Based VTL Bypass](#10-hardware-based-vtl-bypass)

---

## 1. Saar Amar's Secure Kernel Exploitation Chain

**Researcher:** Saar Amar (MSRC), Daniel King, Shawn Denbow (Microsoft)
**Venue:** Black Hat USA 2020
**Source:** https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf
**Video:** https://www.youtube.com/watch?v=pm1ejZ3LkYU
**Additional:** https://github.com/microsoft/MSRC-Security-Research/blob/master/presentations/2020_08_BlackHatUSA/Breaking_VSM_by_Attacking_SecureKernel.pdf

### 1.1 CVE-2020-0917: OOB Write in Hot Patch Undo Table

**Mechanism:** Out-of-bounds write vulnerability in `SkmmObtainHotPatchUndoTable`. The function processes a `TransferMdl` structure passed from VTL0 without properly validating the `ByteCount` field. VTL1 must validate every field it reads from VTL0 shared memory, and this field was missed, allowing a VTL0 attacker to supply an oversized `ByteCount` that causes the Secure Kernel to write beyond the intended buffer.

**Technical Details:**
- Entry point: Secure call from VTL0 to VTL1 through hot-patch management interface
- The `TransferMdl->ByteCount` value is controlled by VTL0
- Secure Kernel trusted the VTL0-provided length without bounds checking
- Resulted in controllable out-of-bounds write in VTL1 heap

**Patch Status:** FIXED (June 2020 Patch Tuesday)

### 1.2 CVE-2020-0918: MDL Design Flaw

**Mechanism:** Design flaw in `SkmmUnmapMdl` and `SkmiReleaseUnknownPtes`. The PTE range comparison logic in `SkmiReleaseUnknownPtes` allowed a fully controlled MDL from VTL0 to drive PTE clearing operations in VTL1. The bug was in the MDL unmap path where insufficient validation of MDL-linked structures allowed corruption.

**Technical Details:**
- `SkmmUnmapMdl` processes MDL (Memory Descriptor List) structures shared between VTL0 and VTL1
- The PTE allocator uses a bitmap with a hint mechanism for tracking free PTEs
- By manipulating the bitmap hint, an attacker can influence which PTEs are allocated/freed
- MDL linked list corruption allows redirecting unmap operations to arbitrary PTE ranges
- Combined with the bitmap hint manipulation, this yields arbitrary PTE write in VTL1

**Exploitation Chain (Full):**
1. **VS Heap Shaping:** Shape the Variable Size (VS) heap in Secure Kernel to position allocations predictably
2. **MDL Linked List Corruption:** Corrupt MDL linked list entries through the shared VTL0/VTL1 communication channel
3. **PTE Allocator Bitmap Hint Manipulation:** Manipulate the bitmap hint used by the PTE allocator to control which PTE entries are modified
4. **Arbitrary Write to VTL1:** Achieve arbitrary write by combining MDL corruption with PTE manipulation
5. **Page Permission Alteration:** Change page permissions of VTL1 memory pages (make writable or executable)
6. **Callback Pointer Overwrite:** Overwrite a Secure Kernel callback pointer to redirect execution

### 1.3 The 4 W+X Addresses

The researchers discovered 4 addresses in the Secure Kernel that were simultaneously Writable and Executable (W+X). These represented a critical weakness because:
- They could serve as direct shellcode targets without needing to manipulate page permissions
- They violated the W^X invariant expected of a secure kernel

**Post-Fix:** Microsoft reduced these 4 W+X regions to execute-only (X) permissions after the disclosure. This eliminated the most trivial code execution path.

### 1.4 Shared Memory VTL0/VTL1 Communication

The Secure Kernel uses shared memory pages for communication between VTL0 and VTL1. Key shared structures:
- Shared page mapped at `0xfffff78000000000` (VTL1) corresponding to `0xfffff78000007000` (VTL0)
- MDL structures shared across the VTL boundary
- TransferMdl buffers used for data exchange during secure calls

**Critical Design Principle:** VTL1 must treat ALL data from VTL0 as untrusted, including MDL fields, buffer sizes, and pointer values.

### 1.5 Hyperseed Fuzzer Methodology

**Tool:** Hyperseed, an internal Microsoft hypercall/secure-call fuzzer
**Approach:**
- Targeted the secure-call interface (`IumInvokeSecureService` dispatcher)
- Combined with static code review of securekernel.exe
- Found ~10 vulnerabilities in approximately two weeks, with 5 receiving CVE assignments
- Focused on parameter validation gaps in SSCN (Secure System Call Number) handlers

**Results:** The fuzzer identified that VTL0-controlled inputs were insufficiently validated across multiple secure call handlers, particularly in MDL handling, hot-patch management, and memory management paths.

### VTLZero Assessment Recommendations:
- **Detect:** Enumerate W+X pages in VTL1 (should be zero post-fix)
- **Assess:** Validate that shared memory pages between VTL0/VTL1 have proper access controls
- **Test:** Probe secure call handlers with malformed MDL structures to verify input validation
- **Monitor:** Track PTE allocator bitmap integrity and hint values

---

## 2. Radboud/Computest Thesis Vulnerability Analysis

**Researcher:** Jonathan Jagt (Radboud University / Computest)
**Venue:** Master Thesis, 2025
**Source:** https://pvib.nl/cms/public/files/2025-09/scriptie-jonathan-jagt.pdf
**Mirror:** https://www.cs.ru.nl/masters-theses/2025/J_Jagt___Analysis_of_Windows_Secure_Kernel_security_bugs.pdf

### 2.1 CVE-2024-43528: Heap Buffer Overflow in SkmmRegisterFailureLog

**SSCN:** 252
**CVSS:** 7.8
**Patched:** October 8, 2024 (KB5046633)

**Exact Mechanism:**
- The vulnerable function is `SkmmRegisterFailureLog` (SSCN 252)
- Patch diffing revealed a single changed function
- In the unpatched version, variable `v57` (a 32-bit value referring to `a1` directly) was used
- The patched version replaces this with `v9 = a1 & 0xFFF` (64-bit), adding a bounds check
- The patch adds validation: `v9 + 48` must be less than 4096
- Assembly change: one `lea` instruction split into `lea` + `add`
- A `cmova` instruction clamps `r14d` to 2, limiting one branch of the overflow

**Reaching the Vulnerable Code:**
- Gated by the global `SkmiFailureLog` (logging buffer and gating variable, shared with VTL0)
- The function runs only once at boot
- Resetting the gate requires `SkmmFreeFailureLog`, reached through:
  - `SkPrepareForHibernate` (SSCN 259)
  - `HvlPrepareForSecureHibernate`
- This path is blocked by `SkpValidateHiberCrashCaller`, which checks:
  - IRQL must be <= 2
  - `IumHiberCrashContext != 2`
  - The latter is set by `SkAllocateHibernateResources` (SSCN 36)

**Exploitation Difficulty:** HIGH. Requires hibernation support (unavailable in VMs), making the trigger path extremely difficult to reach in typical research environments.

**Secure Call Path:**
```
VslRegisterLogPages -> VslpLockPagesForTransfer -> VslpEnterIumSecureMode(2, 252, 0, payload) -> SkmmRegisterFailureLog
```

**Patch Status:** FIXED (October 2024). Note: KB reference inconsistencies found; five CVEs share KB5046633 on Windows 11 22H2, and 21H2 patch reference is incorrect.

### 2.2 IumCrypto TOCTOU: SkpMarshalCryptoParamsOut Double-Fetch

**No CVE assigned.** Patched silently between KB5041585 and KB5044285.

**Exact Mechanism:**
- The vulnerable function is `SkpMarshalCryptoParamsOut`, called only from `IumCrypto`
- Classic double-fetch (TOCTOU) vulnerability:
  1. First dereference: `ProbeForWrite` on the output pointer to validate writability
  2. Second dereference: `memmove` using the same pointer to copy data
  3. Between the two operations, a racing thread can remap the output pointer
- The patch copies the pointer to the stack first, closing the race window

**Reaching the Code:**
- `IumCrypto` is the ONLY Secure System Call reachable from a VBS Enclave (per Outflank research)
- Reachable through `EnclaveSealData` and `EnclaveUnsealData` APIs
- The output pointer is passed in a register
- Researchers reimplemented the vertdll.dll syscall stub in their own enclave (stub is not exported, requiring hardcoded offset specific to vertdll.dll version)

**Triggering the Race:**
- Test setup: 4 vCPUs, multiple racing threads
- Success rate: ~1,000 to 10,000 attempts required
- Time per attempt: 1 to 30 seconds
- Successful trigger produces "SECURE KERNEL ERROR" bug check
- Enclave-sealed buffers can only be unsealed once (complicating repeated attempts)

**Test Environment:**
- Windows 11 22H2
- securekernel.exe downgraded to KB5041585 build via recovery mode

**Patch Status:** FIXED (silently, no CVE). The fix copies the pointer to a local stack variable before use.

### 2.3 SkpspTlsReplaceVector Zero-Day (UNPATCHED at time of thesis)

**CVE:** None assigned
**Status at thesis publication:** UNPATCHED

**Exact Mechanism:**
- Identical double-fetch (TOCTOU) pattern as the IumCrypto bug
- Located in `SkpspTlsReplaceVector`
- The `ProbeForWrite` and `memmove` pointers resolve to the same location but are computed differently
- Called only through `SkpspSetTlsInformation`
- Reached via `NtSetInformationProcess` (Secure System Call 28)

**Attack Surface Limitation:**
- Per Outflank research, syscall 28 is only available to Trustlets (IUM processes)
- Not reachable from VBS Enclaves (returns error)
- Requires a compromised or malicious Trustlet to trigger

**Why Not Reported:**
- MSRC requires a working PoC before reviewing a report
- Researchers could not reach the code from an Enclave context
- Exploitation would require Trustlet-level access

**Current Status:** Potentially still unpatched. The same code pattern that was fixed in IumCrypto remains in SkpspTlsReplaceVector.

### 2.4 Memory Snapshot Fuzzing Methodology

**Approach (proposed by Jagt):**
1. Set breakpoint at `IumInvokeSecureService` (the hypercall handler in securekernel.exe)
2. When breakpoint hits, dump complete CPU state and Secure Kernel memory
3. Use the snapshot as input for mutation-based fuzzing with "what the fuzz" framework
4. Mutate secure call parameters and memory state
5. Replay against the snapshot to detect crashes

**Advantage:** Avoids the need for a full VBS-enabled VM for each fuzzing iteration, dramatically increasing throughput.

### 2.5 SSCN Analysis Summary

The thesis analyzed **134 Secure System Call Numbers (SSCNs)** implemented in `IumInvokeSecureService`. Key SSCNs identified:

| SSCN | Function | Purpose |
|------|----------|---------|
| 28 | NtSetInformationProcess (via SkpspSetTlsInformation) | Process information setting (Trustlet-only) |
| 36 | SkAllocateHibernateResources | Hibernate resource allocation |
| 252 | SkmmRegisterFailureLog | Failure log registration |
| 259 | SkPrepareForHibernate | Hibernate preparation |
| 262 | SECURESERVICE_REGISTER_PROTECTED_PAGE | KDP page registration (26H2) |
| 274 | SECURESERVICE_PROTECT_KERNEL_DATA_PAGE | SLAT read-only protection (26H2) |
| 0x80000001 | IumSetTrustletInstance | Trustlet instance GUID binding |

**Calling Convention:** `VslpEnterIumSecureMode(2, sscn, 0, payload)` where sscn is the Secure System Call Number.

### VTLZero Assessment Recommendations:
- **Detect:** Scan securekernel.exe for double-fetch patterns (ProbeForWrite followed by memmove/memcpy on same pointer)
- **Assess:** Enumerate all 134 SSCNs and audit input validation
- **Test:** Implement memory snapshot fuzzing against IumInvokeSecureService
- **Monitor:** Check if SkpspTlsReplaceVector has been patched in current builds

---

## 3. CVE-2024-38106 Deep Analysis

**Researcher:** Pixie Point Security (analysis), Exploited ITW (unknown actor)
**Source:** https://www.pixiepointsecurity.com/blog/nday-cve-2024-38106/
**CVSS:** 7.0
**Patched:** August 2024 Patch Tuesday
**Status:** CISA Known Exploited Vulnerability

### 3.1 Race Condition in VslGetSetSecureContext

**Mechanism:** Race condition in `VslGetSetSecureContext` related to secure mode entry. The vulnerability exists in the interaction between worker factory creation/configuration and VBS secure context management.

**Patch Fix:**
- The patched version calls `VslpLockPagesForTransfer()` BEFORE entering secure mode via `VslpEnterIumSecureMode()`
- After secure mode exit, `VslpUnlockPagesForTransfer()` is called
- This proper locking prevents the race between VTL0 page manipulation and VTL1 access

### 3.2 Worker Factory Race

**Attack Flow:**
1. `NtSetInformationWorkerFactory(WorkerFactoryIdleTimeout)` configures the worker factory and embeds a timer object
2. `NtShutdownWorkerFactory()` calls `ExpShutdownWorkerFactory()`, which sets a shutdown flag
3. A race exists between object construction (via `NtSetInformationWorkerFactory`) and destruction (via shutdown)
4. The shutdown path sets a flag at offset 0x21 from a sub-structure
5. The patched version checks this flag and returns early if set

### 3.3 Use-After-Free

**Crash Details:**
- Bugcheck: `IRQL_NOT_LESS_OR_EQUAL`
- Crash location: `KiInsertTimer2WithCollectionLockHeld()` during `KeSetTimer2()`
- The worker factory object and its embedded timer have already been freed
- Memory is in special pool at the time of access

**Triggering:**
- Race worker factory creation across threads
- Simultaneous `NtSetInformationWorkerFactory()` calls
- `NtClose()` on the factory handle triggers the use-after-free
- Requires precise timing between multiple threads

**Structures:**
- `WORKER_FACTORY_BASIC_INFORMATION`
- Worker factory object with embedded timer
- VTL secure context state

### 3.4 VTL Relevance

This vulnerability is in the VTL0 kernel (ntoskrnl.exe), not securekernel.exe directly. However, it involves the VBS secure context management path (`VslGetSetSecureContext`, `VslpEnterIumSecureMode`), making it relevant for VTL boundary security. The race allows manipulation of pages that are being transferred to VTL1, potentially corrupting the VTL transition.

**Patch Status:** FIXED (August 2024)

### VTLZero Assessment Recommendations:
- **Detect:** Verify that VslpLockPagesForTransfer/VslpUnlockPagesForTransfer are called around VslpEnterIumSecureMode
- **Assess:** Audit all VTL transition paths for proper locking
- **Test:** Race condition testing on worker factory + VTL context interactions
- **Monitor:** Check for the shutdown flag validation in NtSetInformationWorkerFactory

---

## 4. Secure Kernel Heap Exploitation

**Primary Researcher:** Yarden Shafir (PagedOut / Windows Internals)
**Venue:** Black Hat USA 2021
**Source:** https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Windows-Heap-Backed-Pool-The-Good-The-Bad-And-The-Encoded.pdf
**Additional:** https://labs.bluefrostsecurity.de/blog.html/2022/08/16/windows-segment-heap-attacking-the-vs-allocator/ (Blue Frost Security)

### 4.1 Segment Heap in VTL1

The Secure Kernel uses the same segment heap design as the normal kernel. The pool is managed by a `SEGMENT_HEAP` structure with two `HEAP_SEG_CONTEXT` structures, plus LFH (Low Fragmentation Heap) and VS (Variable Size) contexts.

**Allocation Size Routing:**
- Small allocations: LFH subsegments
- Medium allocations: VS subsegments
- Large allocations: Bitmap-tracked segments

### 4.2 HeapKey Encoding

**LFH Subsegments:**
```
DecodedData = EncodedData ^ LfhKey ^ (SubsegmentAddr >> 12)
```
- `EncodedData`: The encoded `BlockOffsets` field in the LFH subsegment header
- `LfhKey`: Per-heap random key stored in a non-exported kernel global
- `SubsegmentAddr >> 12`: Page-frame-number of the subsegment address
- Used to encode block sizes and offsets in LFH allocations

**VS Subsegments:**
```
DecodedData = Sizes.HeaderBits ^ HeapKey ^ ChunkHeader
```
- `HEAP_VS_CHUNK_HEADER` contains encoded `Sizes` field (UnsafeSize, UnsafePrevSize)
- `HeapKey`: 8-byte per-heap random value
- `ChunkHeader`: Address of the chunk header itself
- Subsegment lists are encoded for VS but NOT for LFH

### 4.3 HEAP_PAGE_SEGMENT Leak

Each segment has a 256-entry descriptor array and an encoded Signature. The `HEAP_PAGE_SEGMENT` structure **still leaks** the secure pool address and the secure kernel metadata heap address (as of Shafir's research). This is because:
- The segment structures contain pointers back to their parent contexts
- These pointers are in VTL0-readable memory when the pool straddles the VTL boundary
- The signature encoding is hard to reverse without the key, but the pointer values leak layout

### 4.4 Can HeapKey Be Derived from VTL0?

**Assessment:**
- The `HeapKey` is stored in a non-exported, non-shared kernel global within VTL1
- VTL0 cannot directly read VTL1 memory (enforced by SLAT/EPT)
- However, if the `SEGMENT_HEAP` structure was previously mapped into VTL0-visible memory (Flaw 1 of Secure Pool, now FIXED), the key would be exposed
- Current state: HeapKey should NOT be derivable from VTL0 after the SEGMENT_HEAP was removed from the VTL0-visible region
- **Caveat:** Any information leak from VTL1 (side channels, timing, shared structures) could potentially reveal enough to reconstruct or brute-force the key

### 4.5 VS Allocator Attack Techniques (Blue Frost Security)

**Free Structures:**
- Freed VS chunks can reside in: dynamic lookaside, delayed free list, or FreeChunkTree (searched best-fit)
- `_HEAP_VS_CHUNK_FREE_HEADER` uses a red-black tree node header

**Coalescing:**
- Freeing a chunk triggers coalescing with neighboring free chunks
- Uses size and previous-size fields to locate neighbors
- Corrupting these fields can cause fake coalescing with adjacent allocated chunks, creating overlapping allocations

**Exploitation Requirements:**
- Faking a VS header requires a leaked HeapKey AND the exact header address
- Overflows and heap spraying are harder than with NT heap
- Failed metadata corruption attempts cause bug checks (`0x13A KERNEL_MODE_HEAP_CORRUPTION`)

### VTLZero Assessment Recommendations:
- **Detect:** Verify SEGMENT_HEAP is not mapped in VTL0-visible memory
- **Assess:** Check HEAP_PAGE_SEGMENT for residual pointer leaks
- **Test:** Attempt to derive HeapKey through side channels or shared structures
- **Implement:** Heap metadata integrity validator for VTL1 segment heap structures

---

## 5. HyperGuard (SKPG) Bypass Research

**Primary Researcher:** Yarden Shafir (Windows Internals)
**Source Part 1:** https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-1-skpg-initialization/
**Source Part 2:** https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-2-skpg-extents/

### 5.1 SKPG Architecture Overview

HyperGuard (Secure Kernel Patch Guard, SKPG) is implemented entirely in securekernel.exe with the `Skpg` prefix. It protects VTL0 kernel integrity from VTL1.

**Initialization (Two Phases):**

1. **SkpgInitSystem (Phase 1):** Called during `SkInitSystem` via `SECURESERVICE_PHASE3_INIT`. Sets up:
   - `SkpgPatchGuardCallback` -> `SkpgPatchGuardCallbackRoutine`
   - `SkpgPatchGuardTimer` -> `SkpgPatchGuardTimerRoutine` (randomized interval)
   - Extension table and intercept pointers
   - HyperGuard is "dormant" until `SkpgConnect` runs

2. **SkpgConnect (Activation):** Three activation paths:
   - **PatchGuard path (primary):** `SECURESERVICE_CONNECT_SW_INTERRUPT` from `VslConnectSwInterrupt` -> `KiConnectSwInterrupt` -> `IumpConnectSwInterrupt` -> `SkpgConnect`
   - **Phase 1 path:** From `PsNotifyCoreDriversInitialized` with empty inputs
   - **Phase 3 path:** `SECURESERVICE_REGISTER_SYSTEM_DLLS` from `PspInitPhase3`

### 5.2 Intercept Handlers

| Handler | Function | Intercepts |
|---------|----------|------------|
| MSR Intercept | `ShvlpHandleMsrIntercept` -> `SkpgxInterceptMsr` | MSR read/write from VTL0 |
| Register Intercept | `ShvlpHandleRegisterIntercept` -> `SkpgxInterceptRegister` | Control register/descriptor table changes |
| Rep Hypercall | `ShvlpHandleRepHypercallIntercept` -> `SkpgInterceptRepHypercall` | Repeated hypercall operations |

**Secure Intercept Control (HvX64RegisterCrInterceptControl):**
```c
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 Cr0Write : 1;
        UINT64 Cr4Write : 1;
        UINT64 XCr0Write : 1;
        UINT64 IA32MiscEnableRead : 1;
        UINT64 IA32MiscEnableWrite : 1;
        UINT64 MsrLstarRead : 1;
        UINT64 MsrLstarWrite : 1;
        UINT64 MsrStarRead : 1;
        UINT64 MsrStarWrite : 1;
        UINT64 MsrCstarRead : 1;
        UINT64 MsrCstarWrite : 1;
        UINT64 ApicBaseMsrRead : 1;
        UINT64 ApicBaseMsrWrite : 1;
        UINT64 MsrEferRead : 1;
        UINT64 MsrEferWrite : 1;
        UINT64 GdtrWrite : 1;
        UINT64 IdtrWrite : 1;
        UINT64 LdtrWrite : 1;
        UINT64 TrWrite : 1;
        UINT64 MsrSysenterCsWrite : 1;
        UINT64 MsrSysenterEipWrite : 1;
        UINT64 MsrSysenterEspWrite : 1;
        UINT64 MsrSfmaskWrite : 1;
        UINT64 MsrTscAuxWrite : 1;
        UINT64 MsrSgxLaunchControlWrite : 1;
        UINT64 RsvdZ : 39;
    };
} HV_REGISTER_CR_INTERCEPT_CONTROL;
```

### 5.3 SkpgContext Structure

**Minimum size:** 0x378 bytes (grows across Windows builds)
**Total size:** Minimum + runtime-computed amount from `SkpgComputeContextSize` (based on extent array size)

**Key Fields:**
- `TimerRoutine` (offset ~0x250): Points to `SkpgHyperguardTimerRoutine`
- `RuntimeCheckRoutine` (offset ~0x268): Points to `SkpgHyperguardRuntime`
- `ExtentOffset`: Points to start of the extent array at end of context
- PTE and paging fields for protected region management

**Attack Significance:**
- The `RuntimeCheckRoutine` pointer is a known attack target
- Overwriting it gives RIP control in VTL1
- Execution occurs minutes later from a timer context the attacker does not control
- Microsoft has NOT hardened these callback pointers beyond KASLR
- An arbitrary write + VTL1 address leak = RIP control in Secure Kernel

### 5.4 SKPG_EXTENT Structure

```c
typedef struct {
    USHORT Type;          // Extent type identifier
    USHORT Flags;         // Control flags (e.g., Protected)
    ULONG  Size;          // Size of protected region
    PVOID  Base;          // Base address of protected region
    ULONG64 Hash;         // Integrity hash
    UCHAR  TypeSpecificData[0x18]; // Type-dependent data
} SKPG_EXTENT;
```

**Extent Types:**

| Type | Name | Protection Target |
|------|------|-------------------|
| 0x1000 | SkpgExtentInit | Hotpatch hashes, retpoline pages (not copied to array) |
| 0x1001 | SkpgExtentMemory | General kernel memory pages |
| 0x1002 | SkpgExtentImagePage | Loaded module image pages |
| 0x1009 | SkpgExtentUnknownMemoryType | Unclassified memory |
| 0x100A | SkpgExtentOverlayMemory | Overlay pages |
| 0x100D | SkpgExtentSecureMemory | Currently: GDT of each SKPRCB processor |
| 0x1014 | SkpgExtentPartialMemory | Multi-page extent continuation |
| 0x1016 | SkpgExtentSecureModule | Secure kernel module sections |

**Key Behaviors:**
- Normal kernel pages must be valid and non-writable (read or execute only)
- Each protected page is independently hashed
- Multi-page extents split into one extent per page (first keeps type, rest become 0x1014)
- `Protected` flag causes `SkmmPinNormalKernelAddressRange` to pin the range
- `SkpgExtentSecureMemory` currently only covers each processor's GDT (SKPRCB), setting "accessed" bit in `KGDTENTRY64`, skipping TSS at offset 0x40

### 5.5 TABLERO Section

The `.TABLERO` section in securekernel.exe holds critical globals:
- `SkiSecureServiceTable`: Secure service dispatch table
- `SkiSecureArgumentTable`: Argument validation table for secure services
- `SkpgContext`: HyperGuard context structure
- `SkmiNtPteBase`: Normal kernel PTE base address

**Protection:** `SkpgCreateSecureModuleExtents` calls `SkmmProtectKernelImageSubsection` to make TABLERO pages read-only. Only this section is explicitly protected; other sections are monitored but not protected.

### 5.6 Can SkpgContext Be Corrupted from VTL0?

**Current Assessment:**
- SkpgContext resides in VTL1 memory, protected by SLAT
- VTL0 cannot directly write to it
- However, with an arbitrary write primitive in VTL1 (e.g., via a secure call bug), the `RuntimeCheckRoutine` and `TimerRoutine` pointers are viable overwrite targets
- Neither pointer is covered by SKPG's own verification (they are in SkpgContext itself)
- An attacker needs: (1) VTL1 arbitrary write, (2) SkpgContext address leak

### 5.7 Comparison with VTL0 PatchGuard Bypass

| Feature | VTL0 PatchGuard | HyperGuard (SKPG) |
|---------|----------------|---------------------|
| Runs in | ntoskrnl.exe (VTL0) | securekernel.exe (VTL1) |
| Protection | Software only | Hardware-backed (SLAT + VTL isolation) |
| Timer | Randomized, can be predicted | Randomized, harder to predict from VTL0 |
| Bypass difficulty | Many known techniques | No public bypasses |
| Extent integrity | Hash-based | Hash-based with SLAT protection |
| Code modification | Attackers can patch PG code | Cannot patch from VTL0 |

### VTLZero Assessment Recommendations:
- **Detect:** Enumerate SKPG extents and verify completeness (gaps = unprotected areas)
- **Assess:** Verify SkpgContext callback pointer integrity
- **Test:** Check if SkpgContext address is predictable or leakable
- **Monitor:** Verify TABLERO section is read-only and all extent hashes are valid

---

## 6. Secure Pool Attack Surface

**Primary Researcher:** Yarden Shafir (Windows Internals)
**Source:** https://windows-internals.com/secure-pool/
**Follow-up:** https://windows-internals.com/?p=557931 (Goodbye Secure Pool, Hello KDP Pool)

### 6.1 Original Design (Build 20124)

Secure Pool was VTL1-managed kernel pool where `securekernel.exe` manages allocations and VTL0 code cannot modify them directly.

**Key Parameters:**
- Fixed VTL1 address: `0xFFFF9B0000000000`
- VTL0 address: ASLR-randomized
- Maximum size: 256 GB (capped from 512 GB request)
- Base alignment: 16 MB
- Address translation: `SkmiSecurePoolStart`

**Lifecycle:**
```
ExCreatePool -> ExAllocatePool3 -> ExSecurePoolUpdate -> ExFreePool2 -> ExDestroyPool
```

### 6.2 Three Design Flaws (All FIXED in Build 20161)

**Flaw 1: SEGMENT_HEAP Leak (FIXED)**
- The `SEGMENT_HEAP` structure was allocated INSIDE the secure pool
- This meant it was mapped into the VTL0-visible region
- It held pointers to heap-manager functions in securekernel.exe
- **Impact:** Leaked the ASLR'd VTL1 base address
- **Fix:** SEGMENT_HEAP no longer mapped into VTL0 region

**Flaw 2: Forgeable Pool Handle (FIXED)**
- Original handle was XOR of virtual addresses
- Secure Kernel did not use ASLR at the time, making addresses predictable
- An attacker could compute valid handles
- **Fix:** Handle now comes from Secure Kernel Object Manager (`SkobCreateObject` / `SkobCreateHandle`)
- A stolen handle could still corrupt VTL0 data but cannot give VTL1 arbitrary writes

**Flaw 3: Forgeable Allocation Header (FIXED)**
- Each allocation has a 0x10-byte `SK_SECURE_POOL_HEADER`
- Signature: `Cookie ^ Tag ^ SecurePoolHandle`
- All three inputs were caller-known, so the header could be faked
- **Fix:** Bitmap tracking (`SecurePoolAllocTrackerSetBit` / `IsAlloc`) validates legitimacy
- Fake header pointing at untracked block now causes crash

### 6.3 ExSecurePoolUpdate Attack Surface

**Function Signature:** `ExSecurePoolUpdate(PoolHandle, Tag, Address, Cookie, Offset, Size, SourceBuffer)`

**Validation Steps:**
1. Validate pool handle (now via SK Object Manager)
2. Check bitmap (allocation tracker)
3. Confirm signature (Cookie ^ Tag ^ Handle)
4. Require `SECURE_POOL_FLAGS_MODIFIABLE` flag
5. Validate non-zero size
6. Check offset and offset+size within bounds
7. Failures cause bugcheck `0x13A` (KERNEL_MODE_HEAP_CORRUPTION)

### 6.4 Allocation Internals

- `ExAllocatePool3` takes `POOL_EXTENDED_PARAMETER` of type `PoolExtendedParameterSecurePool`
- Requires exactly one extended parameter and `POOL_FLAG_NON_PAGED`
- Allocation is 0x10 bytes larger than requested (for SK_SECURE_POOL_HEADER)
- Secure Kernel writes the caller's initial data
- `ExFreePool2` zeroes contents, frees via `RtlpHpFreeHeap`, decrements `PoolAllocs`
- Frees require `SECURE_POOL_FLAGS_FREEABLE` flag
- `ExDestroyPool` requires `PoolAllocs == 0` and unmodified `SegmentHeap` pointer

### 6.5 Can VTL0 Still Read Secure Pool Contents?

**Post-Fix Assessment:**
- SEGMENT_HEAP no longer in VTL0-visible region (FIXED)
- Pool handle no longer forgeable (FIXED)
- Allocation headers no longer fakeable (FIXED)
- **Remaining concern:** HEAP_PAGE_SEGMENT structures may still leak allocation metadata
- The underlying allocation DATA in the secure pool should be inaccessible to VTL0 via SLAT enforcement

### 6.6 Transition to KDP Pool (Windows 26H2)

**Current State (Windows 26H2 Preview):**
- Dynamic KDP "Secure Pool" has been REMOVED
- Replaced by "KDP Pool" (internal to ntoskrnl.exe)
- Uses `.KDPRO` section (0x2000 bytes, two pages) placed after `.CFGRO`
- NO new kernel or hypervisor functionality added
- Protection via SLAT: `MiProtectKernelRoDataSectionsSlat` and `MiProtectKernelRoDataSectionsVa`

**KDP Pool Protection Mechanism:**
1. `ExKdproPoolAllocate` aligns requests to 0x10, adds to `ExKdpPoolCurrentSize`
2. Total must stay under 0x1000 bytes
3. `MiProtectDriverSectionPte` -> `KeSetPagePrivilege(0x80)` -> `VslRegisterProtectedPage`
4. SSCN 262: `SECURESERVICE_REGISTER_PROTECTED_PAGE` creates NTE in VTL1
5. SSCN 274: `SECURESERVICE_PROTECT_KERNEL_DATA_PAGE` makes page read-only in SLAT

**Currently Protected Items (26H2):**
- Well-known, user, trust, and capability SIDs
- Privilege values (e.g., `SeDebugPrivilege`)
- Default ACLs (`SePublicDefaultDacl`, `SeSystemDefaultDacl`, `SeMediumSacl`)

**Limitations:**
- No randomization (only ntoskrnl writes during early boot)
- No free API (data stays resident for system lifetime)
- Fixed size cap (0x1000 bytes)
- Tokens and dynamic security descriptors remain in normal pools
- Some default SDs (e.g., `WmipDefaultAccessSd` for WMI/ETW) not moved

### VTLZero Assessment Recommendations:
- **Detect:** Verify secure pool / KDP pool migration status on target system
- **Assess:** Check HEAP_PAGE_SEGMENT for residual information leaks
- **Test:** Probe ExSecurePoolUpdate with manipulated handles and signatures
- **Monitor:** Verify KDPRO section SLAT protection is active

---

## 7. VTL0-to-VTL1 Information Leaks

### 7.1 Leak Inventory (Current State)

| Leak | Status | Details |
|------|--------|---------|
| SEGMENT_HEAP in secure pool | **FIXED** (Build 20161) | No longer mapped in VTL0 region |
| HEAP_PAGE_SEGMENT structures | **UNCLEAR/ACTIVE** | May still leak secure pool address and SK metadata heap address |
| SK lacks full ASLR | **ACTIVE** (improving) | Historically fixed addresses; current builds have 2-9 bytes of randomness per region |
| SkpgContext fixed address | **PARTIALLY FIXED** | Now ASLR'd, but with limited entropy |
| SecureKernel base printed during boot | **ACTIVE** | Boot debug output includes SK base address |
| Secure call return values/timing | **ACTIVE** (side channel) | Return codes and timing can leak state information |
| Shared libraries same PA (iumdll.dll) | **ACTIVE** | Libraries mapped at same physical address in both VTLs |
| HvGetVirtualProcessorRegisters | **BY DESIGN** | Parent partition can query VTL1 register state |

### 7.2 Secure Kernel KASLR State (Jagt 2025 Analysis)

As of the thesis research on current builds:

| Component | Randomness | Example Address |
|-----------|-----------|-----------------|
| `SkmiFailureLog` | ~2 bytes of per-boot randomness | Varies |
| `SkmiSystemPtes` | 4-9 bytes of randomness | `0xffffe00000000000` range |
| `SkmiIoPtes` | 4-9 bytes | Varies |
| `SkmiImagePtes` | 4-9 bytes | Varies |
| `SkmiNonPagedPtes` | 4-9 bytes | Varies |
| `SkpgContext` | Randomized (amount unspecified) | `0xffff9a0000000000` range |

**Key Finding:** The 2020 fixed addresses (from Amar's research) are no longer present in current builds. KASLR has been significantly strengthened, but remains weaker than typical usermode ASLR.

### 7.3 Shared Page Communication

- Shared page at `0xfffff78000000000` (VTL1) maps to `0xfffff78000007000` (VTL0)
- Used for VTL0/VTL1 data exchange during secure calls
- Contents of this page are readable from VTL0 and may leak VTL1 state

### 7.4 HvGetVirtualProcessorRegisters for VTL1

Per the Hyper-V TLFS, the parent partition can use `HvCallGetVpRegisters` to query virtual processor state including registers in higher VTLs. This is a by-design capability for partition management. Combined with knowledge of VTL transition points, this can recover:
- VTL1 RIP (instruction pointer at time of VTL return)
- VTL1 RSP (stack pointer)
- VTL1 control registers (CR0, CR3, CR4)

**Quarkslab Methodology (Falcon):** Used the Hyper-V GDB stub to access VTL1 state:
1. Breakpoint on `HvCallVtlReturn` handler in hvix64.exe
2. Follow Hyper-V structures: VP + 0x2A8/0x2B0 -> VTLs[0]/[1]
3. VTL + 0xE90 -> State, State + 0x188 -> VMCS_physical
4. VMCS: CR3 at 0x8B0, RSP at 0x918, RIP at 0x920
5. Translate VTL1 virtual addresses through page tables from CR3
6. Scan backward from return address page-by-page for PE header

### VTLZero Assessment Recommendations:
- **Detect:** Enumerate all VTL0-visible structures that may contain VTL1 pointers
- **Assess:** Test KASLR entropy of each SK region (randomness quality)
- **Test:** Attempt VTL1 base address recovery via boot logs, shared pages, and register queries
- **Implement:** Timing side-channel analysis against secure call return patterns

---

## 8. Trustlet Exploitation

**Sources:**
- Alex Ionescu, Black Hat 2015: http://publications.alex-ionescu.com/BlackHat/BlackHat%202015%20-%20Battle%20of%20SKM%20and%20IUM.pdf
- Rafal Wojtczuk, Black Hat 2016: https://blackhat.com/docs/us-16/materials/us-16-Wojtczuk-Analysis-Of-The-Attack-Surface-Of-Windows-10-Virtualization-Based-Security-wp.pdf
- Quarkslab (Francisco Falcon): https://blog.quarkslab.com/debugging-windows-isolated-user-mode-ium-processes.html
- Outflank (Van Bockhaven): https://www.outflank.nl/blog/2025/02/03/secure-enclaves-for-offensive-operations-part-i/
- Akamai (Ori David): https://www.akamai.com/blog/security-research/2025-february-abusing-vbs-enclaves-evasive-malware
- Doyensec: https://blog.doyensec.com/2026/10/13/Sfape.html
- Parag Mali: https://paragmali.com/blog/vbs-trustlets-what-actually-runs-in-the-secure-kernel/

### 8.1 LsaIso.exe Attack Surface

**Trustlet ID:** 1
**Agent:** lsass.exe (VTL0 broker)
**ALPC Port:** `\RPC Control\LSA_ISO_RPC_SERVER`

**Interface:**
- `EncryptData` / `DecryptData`: Operate on opaque blobs
- `NtlmIum*` functions: NTLM credential operations
- Credential Guard stores NTLM hashes and Kerberos TGTs

**Attack Vectors:**
- RPC demarshalling in the ALPC channel
- Pass-the-Challenge (Oliver Lyak, 2022): Authentication responses can be obtained without the hash itself, acting as an "NTLM oracle"
- The VTL0 broker process (lsass.exe) is the primary attack surface; compromising it allows relay of authentication requests

**Limitation:** Plaintext credentials can be captured at logon unless smart-card authentication is used. A compromised user session can keep authenticating while the machine stays up.

### 8.2 vmsp.exe: VM Security Process

**Trustlet ID:** 2
**Agent:** vmwp.exe (VTL0, VM worker process)
**Function:** Host-side Hyper-V virtual TPM, one instance per guest partition

**Primitives:**
- **Mailbox:** Protected by per-instance Security Cookie
- **Secure Storage:** Produces Ingress and Egress blobs using per-instance key material
- Instance GUID = Partition GUID (scopes vTPM keys to that partition)
- Used by shielded VMs and BitLocker-sealed volume keys

### 8.3 Known Trustlet IDs

| ID | Trustlet | Function |
|----|----------|----------|
| 0 | Secure Kernel Process | Device Guard / HVCI policy decisions |
| 1 | LsaIso.exe | Credential Guard (NTLM/Kerberos) |
| 2 | vmsp.exe | Virtual TPM per guest partition |
| 3 | vTPM Provisioning | Writes initial secrets for vmsp.exe |
| -- | ESS Face Matcher | Windows Hello facial recognition |
| -- | Administrator Protection | Token issuer for elevation |

### 8.4 Trustlet Load Gates

A trustlet must pass five gates:
1. `PsAttributeSecureProcess` with Trustlet ID via `NtCreateUserProcess` (Win32 `CreateProcess` cannot)
2. Two EKUs: Windows System Component Verification (`1.3.6.1.4.1.311.10.3.6`) + IUM (`1.3.6.1.4.1.311.10.3.37`), Signature Level >= 12
3. `.tpolicy` PE section exporting `s_IumPolicyMetadata` (version 1, matching Trustlet ID), parsed by `SkpspFindPolicy`
4. Trustlet Instance GUID bound via `IumSetTrustletInstance` (SSCN 0x80000001)
5. Stripped-down loader (`LdrpIsSecureProcess`): skips AppVerifier, IFEO, SxS, CSRSS; refuses DLL loads from VTL0

### 8.5 48 IUM System Calls

IUM processes (trustlets) have access to approximately 48 system calls (versus ~480 in NT). This dramatically reduced syscall surface is intentional for security, but each allowed call represents attack surface for privilege escalation within VTL1.

**SkCapabilities Access Control:**
- Restricts which Trustlet IDs may call which secure-storage operations
- ID 2 may call `SecureStorageGet`
- ID 3 may call `SecureStorageSet`
- No public audit of the full SkCapabilities table exists

### 8.6 Trustlet Debugging (Quarkslab Methodology)

**Setup:** Nested virtualization with VMware Workstation GDB stub

**Steps:**
1. Level 1 VM: Windows under VMware with Hyper-V role
2. Level 2 VM: Nested Windows under Hyper-V with vTPM
3. Use VMware GDB stub to debug hvix64.exe in Level 1
4. Breakpoint on `HvCallVtlReturn` (hypercall 0x12) handler
5. Follow structures: VP -> VTLs[1] -> State -> VMCS
6. Read VTL1 RSP from VMCS, translate to physical
7. Find SecureKernel.exe base by scanning backward from return address
8. **Patch `SkpsIsProcessDebuggingEnabled`** in physical memory: replace `mov al, bl` with `mov al, 1` in function epilogue
9. Attach WinDbg to IUM process

**Key Function:** `SkpsIsProcessDebuggingEnabled` controls whether debugging is allowed for IUM processes. Patching it in physical memory bypasses the check.

**Alternative:** Debug-policy patching in the trustlet PE's `.tpolicy` section can enable debugging, but requires test-signing or Secure Boot bypass.

### 8.7 VBS Enclave Exploitation

**SFAPE.dll Bug (CVE-2026-83498, Doyensec):**
- Vulnerability in Microsoft Defender SmartScreen's Enhanced Phishing Protection enclave
- Repeated `Initialize` call wrote status value to host-controlled address without validation
- Chained with other enclave flaws for VTL1 code execution in test setup
- Fixed September 2026 (KB5124008)
- Code Integrity policy added to block older SFAPE.dll builds

**BYOVE (Bring Your Own Vulnerable Enclave, Akamai):**
- Adapts BYOVD concept to VBS enclaves
- Find Microsoft-signed enclave module with vulnerability (e.g., CVE-2023-36880 in Edge enclave)
- Edge enclave allows reading/writing arbitrary data inside enclave
- Full code execution blocked by ACG (Arbitrary Code Guard) preventing unsigned code
- Full-ROP exploit theoretically possible
- Debuggable signed modules weaken protections (Microsoft advises against shipping them)

**Mirage (Akamai):**
- Payload held in VTL1 enclave memory
- Briefly moved to VTL0 for execution, then erased
- Memory-scanning evasion concept

**Outflank Secure Enclaves Research:**
- Part I: Detailed enclave architecture, signing requirements, debugging workflow
- Part II: Beacon sleep sealing, IumCrypto usage for data protection in enclaves
- Enclaves can run code invisible to EDR/kernel-mode tools
- Primary enclave DLL: SFAPE.dll, secondary: bcrypt.dll, bcryptprimitives.dll, ucrtbase_enclave.dll, vertdll.dll

### VTLZero Assessment Recommendations:
- **Detect:** Enumerate loaded enclave modules and check for known vulnerable versions
- **Assess:** Audit SkCapabilities table for privilege escalation paths
- **Test:** Probe ALPC port of LsaIso.exe with malformed RPC messages
- **Monitor:** Track enclave API usage (CreateEnclave, LoadEnclaveImage, CallEnclave)
- **Implement:** Enclave module version checker and debuggable-flag detector

---

## 9. Hyper-V Hypercall Fuzzing and Attack Surface

**Sources:**
- Microsoft TLFS: https://learn.microsoft.com/en-au/virtualization/hyper-v-on-windows/tlfs/vsm
- HvCallModifyVtlProtectionMask: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallmodifyvtlprotectionmask
- Saar Amar, Hyperseed: https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf
- Jagt 2025 (Snapshot Fuzzing): https://pvib.nl/cms/public/files/2025-09/scriptie-jonathan-jagt.pdf
- WithSecure (Hyper-V fuzzing): https://labs.withsecure.com/publications/ventures-into-hyper-v-part-1-fuzzing-hypercalls
- CyberArk (Fuzzer V): https://www.cyberark.com/resources/threat-research/fuzzer-v

### 9.1 Microsoft Hyperseed Fuzzer

**Publicly Known Details:**
- Internal Microsoft fuzzer targeting secure-call and hypercall interfaces
- Used by Amar/King to find ~10 vulnerabilities in securekernel.exe in ~2 weeks
- Targets `IumInvokeSecureService` dispatcher
- Combined with static code review
- Found parameter validation gaps in SSCN handlers (MDL handling, hot-patch, memory management)

**Methodology:**
- Mutation-based fuzzing of secure call parameters
- Structure-aware mutations for MDL, buffer descriptors, and handle values
- Coverage-guided (details not public)

### 9.2 HvCallModifyVtlProtectionMask

**Function:** Sets memory access protections for a lower VTL from a higher VTL.

**Protection Types:**
- Read (bit 0)
- Write (bit 1)
- KMX - Kernel Mode Execute (bit 2)
- UMX - User Mode Execute (bit 3)

**Valid Combinations:** No access, R, RX, RW, RWX

**Attack Significance:**
- Higher VTLs can restrict lower VTL memory access
- VTL0 cannot call this for VTL1 memory (only higher VTLs set protections on lower)
- A bug in the hypercall handler could allow VTL0 to modify its own protection mask inappropriately
- Hierarchy: host protections -> higher VTL protections -> lower VTL protections (cascading)

**Security Properties:**
- A VTL cannot set protections for itself
- Violations by lower VTL generate intercept to the VTL that set the protection
- That VTL can return a fault or emulate the access
- Devices have VTL0 privileges (device-allocated memory is VTL0)

### 9.3 Rep Hypercall Abuse

**Mechanism:** Repeated hypercalls allow batch operations across multiple pages/regions.

**Attack Surface:**
- `SkpgInterceptRepHypercall` intercepts repeated hypercalls from VTL0
- If the rep count or parameters are insufficiently validated, it could allow bypass of per-page protections
- Race conditions between rep iterations and concurrent page state changes

### 9.4 Overlay Page Manipulation

Per the TLFS, overlay pages are maintained per-VTL. The hypercall overlay page is the primary documented overlay:
- Each VTL has its own hypercall page mapping
- Ensures higher VTLs have reliable access to hypercall interface
- The VTL call/return sequences are invoked via CALL at offsets from `HvRegisterVsmCodePageOffsets`

```c
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 VtlCallOffset : 12;
        UINT64 VtlReturnOffset : 12;
        UINT64 ReservedZ : 40;
    };
} HV_REGISTER_VSM_CODE_PAGE_OFFSETS;
```

### 9.5 Memory Snapshot Fuzzing (Jagt Proposal)

**Proposed Methodology:**
1. Breakpoint at `IumInvokeSecureService` in securekernel.exe
2. Dump complete CPU state + Secure Kernel memory at breakpoint
3. Use "what the fuzz" framework for snapshot-based mutation
4. Mutate SSCN parameters, buffer contents, and register state
5. Replay against snapshot to detect crashes
6. No full VM needed per iteration (dramatically faster)

**Coverage Target:** All 134 SSCNs in `IumInvokeSecureService`

### 9.6 Privileged Hypercall Surface

Per Wojtczuk (2016), the root partition has access to:
- 67 privileged hypercalls (vs. 14 for unprivileged child VMs)
- Additional undocumented hypercalls
- Full memory management capabilities
- VP state manipulation

### VTLZero Assessment Recommendations:
- **Detect:** Enumerate available hypercalls and their permission requirements
- **Assess:** Fuzz HvCallModifyVtlProtectionMask with boundary values
- **Test:** Implement snapshot-based fuzzing of IumInvokeSecureService
- **Monitor:** Track rep hypercall patterns for anomalous batch sizes
- **Implement:** Overlay page integrity verification

---

## 10. Hardware-Based VTL Bypass

### 10.1 Intel VT-rp / HLAT Analysis

**Source:** https://amitmoshel1.github.io/posts/Virtual-Secure-Mode-Internals-in-Hyper-V-Part-1 (Amit Moshel)

**What HLAT (Hypervisor-managed Linear Address Translation, also called HVPT) Protects:**
- HLAT paging structures are read-only in VTL0 and read/write in VTL1
- Provides hardware-enforced page table protection
- Software and hardware enable state tracked separately
- Paging-write and guest-paging-verification controls in VMCS

**What It Does NOT Protect:**
- Does not prevent all forms of VTL0-to-VTL1 information leaks
- Microarchitectural side channels bypass HLAT
- DMA-based attacks may bypass if IOMMU not properly configured

### 10.2 DMA Attacks and IOMMU Gaps

**Source:** https://github.com/Cr4sh/s6_pcie_microblaze/blob/master/python/payloads/DmaBackdoorHv/README.MD (Dmytro Oleksiuk / Cr4sh)

**DmaBackdoorHv:**
- Research tool for inspecting Hyper-V hypervisor state and running code in Secure Kernel
- Loaded at boot through hardware-based DMA, signed-bootloader abuse, or firmware modification
- Targets VBS, Credential Guard, and HVCI

**RMRR (Reserved Memory Region Reporting) Gaps:**
- RMRR regions in ACPI tables can create DMA access holes
- If IOMMU does not properly account for all RMRR regions, DMA devices may access VTL1 memory
- Mitigations: Enable Kernel DMA Protection, verify IOMMU configuration

**Mitigations:**
- UEFI Secure Boot with current dbx revocation list
- DMA protection (IOMMU / Kernel DMA Protection)
- Secure Launch (DRTM) where supported
- Monitor for unexpected bootloader changes

### 10.3 SPD Memory Aliasing ("Download More RAM")

**Researcher:** Collins et al.
**Venue:** USENIX Security 2026
**Source:** https://www.usenix.org/system/files/usenixsecurity26-collins.pdf

**Mechanism:**
- Some consumer DIMMs lack SPD (Serial Presence Detect) write protection
- SPD configuration can be rewritten from software to increase row-addressing bits
- Result: "top half of addresses become aliases for lower half"
- Creates physical memory aliasing that bypasses SLAT enforcement

**Attack Chain:**
1. Requires local admin rights
2. Rewrite SPD to create memory aliases
3. Stabilize system with boot configuration options (e.g., removememory)
4. Use signed forensic driver to map physical memory
5. Patch Secure Kernel's code integrity module via aliased writes
6. Load previously blocked vulnerable drivers for broader access

**What It Defeats:**
- VBS/HVCI guarantees
- PPL-protected AV/EDR
- Some anti-cheat checks

**Hardware Requirements:**
- Consumer UDIMMs with unprotected SPD
- Tested on AMD Ryzen system, single 8GB DIMM, Windows 11 25H2
- Three manufacturers' DIMMs affected
- Partial SPD protection blocks the attack

**Mitigations:**
- Enable SPD write protection in BIOS
- Microsoft April 2026 update blocks removememory under Secure Boot
- Systems without Secure Boot remain affected

### 10.4 Spectre / Foreshadow / MDS Across VTL Boundary

**Side Channel Concerns:**
- VTL0 and VTL1 share caches, branch predictors, and TLBs
- L1 Terminal Fault (Foreshadow/L1TF): Could allow VTL0 to read VTL1 L1 cache contents via speculative execution with non-present PTEs
- Spectre v1/v2: Branch prediction poisoning could speculatively access VTL1 data
- MDS (Microarchitectural Data Sampling): Internal CPU buffers may leak VTL1 data

**Current Mitigations:**
- IBRS (Indirect Branch Restricted Speculation)
- STIBP (Single Thread Indirect Branch Predictors)
- Retpolines (used by Secure Kernel; retpoline page addresses set in SkpgExtentInit)
- L1D flush on VTL transitions
- MDS buffer clearing on transitions

**Assessment:** No public end-to-end cross-VTL transient execution exploit has been demonstrated, but the shared microarchitectural state makes this theoretically possible. The mitigations reduce but do not eliminate risk.

### 10.5 Cache Side Channels for VTL1 Layout Recovery

**Potential Attack:**
- Flush+Reload or Prime+Probe on shared cache sets
- Could detect which VTL1 code pages are accessed (timing-based KASLR defeat)
- Shared physical pages (e.g., iumdll.dll mapped at same PA in both VTLs) are especially vulnerable
- VTL transition timing can leak information about VTL1 execution path

### 10.6 Rowhammer Across VTL Boundary

**Potential Attack:**
- Rowhammer from VTL0 targeting physically adjacent VTL1 pages
- ECC memory reduces but does not eliminate risk (ECC.fail research, USENIX 2025)
- Requires knowledge of physical memory layout
- Recent research (rhoHammer, 2025): Revived Rowhammer via prefetching on new architectures

**Mitigations:**
- ECC memory
- Target Row Refresh (TRR)
- Physical memory isolation between VTLs (not always guaranteed)

### VTLZero Assessment Recommendations:
- **Detect:** Check for SPD write protection status
- **Assess:** Verify IOMMU configuration and RMRR coverage
- **Test:** Measure cache timing across VTL transitions (side channel detection)
- **Monitor:** Track microarchitectural mitigation status (IBRS, STIBP, L1D flush)
- **Implement:** Physical memory layout analyzer for Rowhammer risk assessment

---

## Appendix A: Windows Downdate (CVE-2024-21302)

**Researcher:** Alon Leviev (SafeBreach)
**Source:** https://www.safebreach.com/blog/update-on-windows-downdate-downgrade-attacks/

**Relevance to VTL:** Windows Downdate allows replacing securekernel.exe and ci.dll with older vulnerable versions while the system reports as fully patched. This "False File Immutability" flaw enables:

- Downgrading VBS components to known-vulnerable versions
- Bypassing Trusted Installer enforcement and integrity checks
- Exploiting previously patched secure kernel vulnerabilities
- ci.dll downgrade enables Driver Signature Enforcement bypass (TOCTOU race on security catalog)

**VBS Bypass Methods:**
- VBS without UEFI lock: Registry changes sufficient
- VBS with UEFI lock: Replace VBS files (e.g., SecureKernel.exe) with invalid files, stopping VBS from loading
- VBS with UEFI lock + "Mandatory" flag: No bypass found

**Mitigation:** Enable VBS with UEFI lock AND "Mandatory" flag. Monitor for downgrade activity.

**Tested on:** Fully patched Windows 11 23H2

---

## Appendix B: VSM Architecture Quick Reference

### VTL Memory Protection Hierarchy

```
Host Protections (Hypervisor)
    |
    v
Higher VTL Protections (VTL1 sets for VTL0)
    |
    v
Lower VTL Page Tables (VTL0 own PTEs)
    |
    v
Effective Access = Intersection of all levels
```

### VTL Entry/Exit Mechanisms

| Mechanism | Direction | Trigger |
|-----------|-----------|---------|
| VTL Call (HvCallVtlCall) | VTL0 -> VTL1 | Explicit call from CPL0 |
| Secure Interrupt | VTL0 -> VTL1 | Higher-priority interrupt for VTL1 |
| Secure Intercept | VTL0 -> VTL1 | Memory/register access violation |
| VTL Return (HvCallVtlReturn) | VTL1 -> VTL0 | Voluntary return from VTL1 |

### Key Structures

```c
// VSM Partition Status
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 EnabledVtlSet : 16;
        UINT64 MaximumVtl : 4;
        UINT64 MbecEnabledVtlSet: 16;
        UINT64 ReservedZ : 28;
    };
} HV_REGISTER_VSM_PARTITION_STATUS;

// VSM VP Status
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 ActiveVtl : 4;
        UINT64 ActiveMbecEnabled : 1;
        UINT64 ReservedZ0 : 11;
        UINT64 EnabledVtlSet : 16;
        UINT64 ReservedZ1 : 32;
    };
} HV_REGISTER_VSM_VP_STATUS;

// VSM Partition Config (per VTL > 0)
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 EnableVtlProtection : 1;      // Write-once
        UINT64 DefaultVtlProtectionMask : 4;  // 0:Read, 1:Write, 2:KMX, 3:UMX
        UINT64 ZeroMemoryOnReset : 1;         // Default: on
        UINT64 DenyLowerVtlStartup : 1;
        UINT64 ReservedZ : 2;
        UINT64 InterceptVpStartup : 1;
        UINT64 ReservedZ : 54;
    };
} HV_REGISTER_VSM_PARTITION_CONFIG;

// VINA (Virtual Interrupt Notification Assist)
typedef union {
    UINT64 AsUINT64;
    struct {
        UINT64 Vector : 8;
        UINT64 Enabled : 1;
        UINT64 AutoReset : 1;
        UINT64 AutoEoi : 1;
        UINT64 ReservedP : 53;
    };
} HV_REGISTER_VSM_VINA;
```

### Private vs Shared VP State

**Private (per-VTL, saved/restored on transition):**
- RIP, RSP, RFLAGS
- CR0, CR3, CR4
- IDTR, GDTR, segment registers
- DR7 (DR6 may be shared, check capabilities)
- TSC, EFER, LSTAR, STAR, CSTAR, SFMASK
- APIC state

**Shared (accessible across VTLs):**
- General-purpose registers (parameter passing)
- FP and vector state
- Some status registers

---

## Appendix C: Comprehensive Source Index

| # | Source | Researcher | Year | Topic |
|---|--------|-----------|------|-------|
| 1 | BH USA 2020 Slides | Saar Amar, Daniel King | 2020 | Breaking VSM |
| 2 | Radboud Thesis | Jonathan Jagt | 2025 | SK Security Bugs |
| 3 | Pixie Point Security Blog | Pixie Point Security | 2024 | CVE-2024-38106 |
| 4 | BH USA 2021 Slides | Yarden Shafir | 2021 | Heap-Backed Pool |
| 5 | Windows Internals Blog (SKPG Pt1) | Yarden Shafir | 2022 | HyperGuard Init |
| 6 | Windows Internals Blog (SKPG Pt2) | Yarden Shafir | 2022 | SKPG Extents |
| 7 | Windows Internals Blog (Secure Pool) | Yarden Shafir | 2020 | Secure Pool Internals |
| 8 | Windows Internals Blog (KDP Pool) | Yarden Shafir | 2026 | KDP Pool Transition |
| 9 | BH 2016 Whitepaper | Rafal Wojtczuk | 2016 | VBS Attack Surface |
| 10 | Quarkslab Blog | Francisco Falcon | 2022 | IUM Debugging |
| 11 | Outflank Blog (Part I) | Cedric Van Bockhaven | 2025 | Enclave OffSec Pt1 |
| 12 | Akamai Blog (Feb 2025) | Ori David | 2025 | VBS Enclave Abuse |
| 13 | Akamai Blog (Aug 2025) | Ori David | 2025 | BYOVE / Weaponizing |
| 14 | Doyensec Blog | Doyensec | 2026 | SFAPE.dll CVE |
| 15 | SafeBreach Blog | Alon Leviev | 2024 | Windows Downdate |
| 16 | USENIX Security 2026 | Collins et al. | 2026 | Download More RAM |
| 17 | BSI SiSyPHuS WP6 | BSI | 2019 | VSM Analysis |
| 18 | Ionescu BH 2015 | Alex Ionescu | 2015 | SKM and IUM Battle |
| 19 | Cr4sh DmaBackdoorHv | Dmytro Oleksiuk | 2019+ | DMA Hyper-V Backdoor |
| 20 | Microsoft TLFS (VSM) | Microsoft | 2024 | VSM Architecture |
| 21 | Parag Mali Blog | Parag Mali | 2025 | SK Overview, Trustlets |
| 22 | Connor McGarr Blog | Connor McGarr | 2022 | VBS/HVCI/kCFG |
| 23 | Blue Frost Security | Blue Frost | 2022 | VS Allocator Attacks |
| 24 | Amit Moshel Blog | Amit Moshel | 2024 | VSM Internals Pt1 |
| 25 | Saar Amar Publications | Saar Amar | 2020 | VBS Internals PDF |

---

*Document generated for VTLZero framework R&D. December 2026.*
