# VTLZero: Zero-Day Hunting Strategy

## Executive Summary

This document identifies the highest-probability attack surfaces for discovering zero-day vulnerabilities in Windows Virtualization-Based Security (VBS), Hyper-V, and related components. Each section proposes a concrete VTLZero module with implementation details, target interfaces, and rationale based on historical bug patterns and gaps in existing research coverage.

The strategy is organized by attack surface area, with estimated probability of finding bugs and suggested implementation priority.

---

## 1. Secure Kernel SSCN Systematic Auditor

**Priority: CRITICAL | Probability: VERY HIGH**

### Background

The Radboud University thesis (Jagt, 2025) cataloged approximately 200 SSCNs handled by `securekernel!IumInvokeSecureService`. Of these, the thesis explicitly marks SSCNs 35, 76, 77, and 78 as "Unknown" (function not identified). The Hyperseed fuzzer (Amar/King, Black Hat 2020) found 10 bugs in just two weeks of fuzzing, but only targeted a subset of SSCNs. The vast majority of SSCNs have never been publicly audited.

### Bug Patterns to Scan For

**1.1 TOCTOU / Double-Fetch on User-Mode Pointers**

The Radboud thesis found a zero-day (`SkpspTlsReplaceVector`) by searching for the same double-fetch pattern as the n-day CVE-2024-43528. The pattern: a function reads a user-mode pointer once for `ProbeForWrite` validation and again for the actual `memmove` destination, with the two computed addresses being equivalent but calculated differently. The thesis author identified this by searching every caller of `ProbeForWrite` in `securekernel.exe`.

What to build:
- A static analysis pass (IDA/Ghidra script) that identifies every SSCN handler that:
  - Calls `ProbeForWrite` or `ProbeForRead`
  - Re-reads the validated pointer from shared memory before use
  - Has any code path between validation and use where VTL0 could modify the pointer
- Extend this to detect the SFAPE-style pattern: validating `Buffer` against `MaximumLength` but using `Length` for the operation, with both fields re-read from shared memory

**1.2 TransferMdl Field Trust**

CVE-2020-0917 was caused by `securekernel.exe` trusting `TransferMdl->ByteCount` from VTL0 without sufficient validation. CVE-2020-0918 was caused by trusting MDL fields (`MdlFlags`, `MappedSystemVa`) that drove privileged code paths including `SkmiReleaseUnknownPtes`. The Hyperseed authors stated that VTL1 "has to sanitize EVERY field it reads from VTL0."

What to build:
- Enumerate every SSCN that processes a TransferMdl
- For each, trace which MDL fields are read and whether bounds/sanity checks exist
- Flag any SSCN that uses `MdlFlags`, `Next` pointers, or derived addresses without validation

**1.3 Integer Overflow in Size/Offset Calculations**

Secure Pool's `ExSecurePoolUpdate` validates offset and size within bounds, but the interaction between offset + size could overflow. Similarly, any SSCN that computes buffer bounds from VTL0-supplied size and offset values is a candidate.

**1.4 Uninitialized Memory Disclosure**

CVE-2026-96865 is a Secure Kernel Mode Information Disclosure vulnerability patched in November 2026. This class of bug occurs when VTL1 returns data to VTL0 without fully initializing the output buffer, potentially leaking secure kernel heap contents or ASLR information. The earlier design flaw in Secure Pool (Build 20124) leaked SEGMENT_HEAP metadata including function pointers that revealed the ASLR base of `securekernel.exe`.

### Proposed Module: `sscn_auditor`

```
vtlzero/modules/sscn_auditor/
  sscn_auditor.c          - Main module: enumerate and probe all SSCNs
  sscn_patterns.c         - Pattern matching for known bug classes
  sscn_toctou_scanner.c   - Automated TOCTOU/double-fetch detection
  sscn_mdl_validator.c    - MDL field trust analysis
  sscn_coverage.c         - Track which SSCNs have been tested
  sscn_differential.c     - Cross-build SSCN comparison (detect new/changed handlers)
```

Implementation approach:
1. Build a driver that systematically calls every SSCN (0-272+) with crafted inputs
2. For each SSCN, vary TransferMdl fields: ByteCount, MdlFlags, MappedSystemVa, Next pointer, StartVa, ByteOffset
3. Monitor for bugchecks (0x13A KERNEL_MODE_HEAP_CORRUPTION is the secure pool crash code), memory corruption signatures, and information disclosure
4. Implement the Radboud thesis recommendation: snapshot-based fuzzing of `IumInvokeSecureService` using a tool like SNAFUzz adapted for VTL1

### Why It Will Find Bugs

- Only about 10 SSCNs have been publicly audited across all published research
- The Radboud thesis found a zero-day in its first systematic scan for a known pattern
- Hyperseed found 10 bugs in 2 weeks, suggesting the attack surface is rich
- New SSCNs are added with each Windows release (e.g., SSCN 262 for `SECURESERVICE_REGISTER_PROTECTED_PAGE` and 274 for `SECURESERVICE_PROTECT_KERNEL_DATA_PAGE` in 26H2)
- CVE-2026-26179 (double-free, CVSS 7.5) and CVE-2026-69846 (EoP) show that VTL1 bugs continue to be found and patched

---

## 2. VBS Enclave Deep Auditor

**Priority: CRITICAL | Probability: VERY HIGH**

### Background

Doyensec's research on SFAPE.dll (CVE-2026-83498) demonstrated that VBS enclaves have a rich attack surface. The key finding: a four-byte write (STATUS_ALREADY_INITIALIZED to `request + 0x30` without address validation), combined with a TOCTOU in `ClipboardInput` (validate `Buffer` against `MaximumLength` but use `Length`, re-reading both fields), enabled full VTL1 code execution.

The Doyensec blog listed the following enclave DLLs as targets, noting "the list is growing":
- `SFAPE.dll` (SmartScreen) - CVE-2026-83498 (patched)
- `Aetm-enclave.dll` (SQL Server Always Encrypted) - **NO PUBLIC AUDIT**
- `sfsenclave.dll` (Windows Search) - **NO PUBLIC AUDIT**
- `snapshot_support.dll` (Windows Recall) - **NO PUBLIC AUDIT**
- `settings_support.dll` (Windows Recall) - **NO PUBLIC AUDIT**
- `storage_support.dll` (Windows Recall) - **NO PUBLIC AUDIT**
- `sgrmenclave_secure.dll` (System Guard Runtime Monitor) - Code Integrity rejected researchers' builds
- `prefs_enclave_x64.dll` (Edge) - CVE-2023-36880, CVE-2024-21423 (prior research by Mirage/Outflank)

### Critical Insight: No Vulnerable Enclave Blocklist

Doyensec noted there is no vulnerable-enclave blocklist comparable to the driver blocklist. Even after the Edge enclave fix, the old vulnerable `prefs_enclave_x64.dll` remained loadable. This means BYOVE (Bring Your Own Vulnerable Enclave) is a viable technique, analogous to BYOVD.

### Bug Patterns in Enclaves

Based on the SFAPE research, the following patterns should be systematically checked in every enclave:

1. **Pointer validation gaps**: Enclave functions that accept host-supplied pointers and write to them without checking whether the target is in VTL0 or VTL1 memory
2. **TOCTOU in nested buffer processing**: Functions that validate one field (e.g., MaximumLength) but use a different field (e.g., Length), especially when both are re-read from host memory
3. **Re-initialization bugs**: Functions that handle repeated calls (Initialize, Reset, etc.) by writing status codes to host-controlled addresses
4. **Credential context / handle resolution pivots**: Functions that use host-influenced pointers to resolve internal handles or contexts
5. **VertValidTargetTable corruption**: The writable valid-target metadata in `vertdll` (count at `vertdll + 0x2CCB0`, pointer at `+0x2CCB8`) can be replaced, enabling ROP past CFG checks
6. **Host rejection failures**: Most enclaves do not reject unfamiliar hosts, so any process can load and interact with them

### Proposed Module: `enclave_auditor`

```
vtlzero/modules/enclave_auditor/
  enclave_auditor.c          - Main module: enumerate and load target enclaves
  enclave_interface_enum.c   - Enumerate all callable functions in each enclave
  enclave_ptr_validator.c    - Automated pointer validation checking
  enclave_toctou_probe.c     - Race condition probing on enclave interfaces
  enclave_reinit_scanner.c   - Re-initialization bug scanning
  enclave_vertdll_check.c    - VertValidTargetTable integrity analysis
  enclave_byove.c            - BYOVE: test loading old vulnerable enclave versions
  enclave_recall_audit.c     - Targeted analysis of Recall enclave DLLs
  enclave_sql_audit.c        - Targeted analysis of SQL Server enclave
```

Implementation approach:
1. Extract and catalog all enclave DLLs from recent Windows builds
2. For each enclave, enumerate the exported/callable interface functions
3. For each function, fuzz inputs with emphasis on:
   - Pointers that cross the VTL0/VTL1 boundary
   - Length fields that disagree with each other
   - Repeated calls with varying parameters
   - Concurrent calls from multiple threads (race conditions)
4. Build a BYOVE catalog: collect old versions of each enclave DLL and test which ones still load

### Why It Will Find Bugs

- Only 2 of 8+ known enclave DLLs have been publicly audited
- The Windows Recall enclaves (`snapshot_support.dll`, `settings_support.dll`, `storage_support.dll`) process sensitive user data and have never been security-audited publicly
- SQL Server's `Aetm-enclave.dll` handles cryptographic key material and has complex interfaces
- The SFAPE bug class (pointer validation failure on re-initialization) is a systemic design pattern likely present in other enclaves
- No BYOVE blocklist exists, so old vulnerable versions remain loadable
- CVE-2026-62903 (Microsoft.Data.SqlClient flaw exposing Always Encrypted keys) suggests the SQL enclave ecosystem has weak points

---

## 3. Hypercall Fuzzer (Open-Source Hyperseed Equivalent)

**Priority: HIGH | Probability: HIGH**

### Background

Hyperseed (Amar/King) is not publicly available, yet it found 10 bugs in 2 weeks targeting `IumInvokeSecureService`. The academic community has produced several hypervisor fuzzers (HyperMirage, Hyperpill, NecoFuzz, HyperFuzzer), but none target Hyper-V's Windows-specific interfaces.

Key research findings:
- **HyperMirage** (NDSS 2026): Direct State Manipulation technique for vCPU fuzzing. Found CVE-2023-46842, CVE-2024-45818, CVE-2025-38351, CVE-2025-38469 in Xen and KVM. Achieved 189% more coverage than Hyperpill for Xen vCPU code.
- **NecoFuzz** (EuroSys 2026): Nested virtualization fuzzer using UEFI harness VMs. Found 6 bugs including CVE-2023-30456 and CVE-2024-21106. Achieved 84.7% coverage on KVM nested Intel code.
- **Hyperpill** (USENIX Security 2024): Hardware-leveraged hypervisor fuzzing. First to use real hardware for hypervisor fuzzing.

None of these target Hyper-V hypercalls directly.

### Target Interfaces

Hyper-V exposes 80+ hypercall codes through three calling conventions:
1. Memory-based for large parameter blocks
2. Register-only fast path for small inputs
3. XMM variant carrying up to 112 bytes of input

Additionally, "rep" hypercalls take a count and start index for resumable operations.

### High-Priority Hypercall Targets

Based on attack surface analysis:
- **Overlay page manipulation**: HvCallCreateOverlay, HvCallMapOverlayPage. These manage shared memory between VTL levels and are complex state machines.
- **VTL protection mask changes**: HvCallModifyVtlProtectionMask. Controls SLAT permissions between VTLs. Incorrect validation here would directly undermine VBS isolation.
- **Memory management hypercalls**: HvCallMapGpaPages, HvCallUnmapGpaPages, HvCallInstallIntercept. These affect the guest physical address space and intercept configuration.
- **Partition creation/management**: Complex state transitions with many parameters
- **Virtual processor management**: HvCallStartVirtualProcessor, HvCallGetVpRegisters, HvCallSetVpRegisters

### Proposed Module: `hv_fuzzer`

```
vtlzero/modules/hv_fuzzer/
  hv_fuzzer.c              - Main fuzzing orchestrator
  hv_hypercall_defs.c      - Complete hypercall definition database
  hv_input_gen.c           - Structure-aware input generation
  hv_rep_fuzzer.c          - Rep hypercall specific fuzzing (count/start manipulation)
  hv_overlay_fuzzer.c      - Overlay page operation fuzzing
  hv_vtl_prot_fuzzer.c     - VTL protection mask fuzzing
  hv_msr_fuzzer.c          - Synthetic MSR write fuzzing
  hv_crash_detector.c      - Crash detection and triage
  hv_coverage.c            - Hypercall code coverage tracking
```

Implementation approach:
1. Build a kernel driver that can issue arbitrary hypercalls with controlled parameters
2. Implement structure-aware mutation for each hypercall's input format
3. Focus on:
   - Rep hypercalls with boundary count values (0, 1, MAX_REP_COUNT, overflow values)
   - Overlay page operations with conflicting VTL permissions
   - VTL protection mask changes that could create W+X pages in VTL1
   - Chained hypercall sequences (e.g., create partition, map pages, then modify protections)
4. Adapt HyperMirage's Direct State Manipulation concept for Hyper-V-specific interfaces
5. Instrument crash detection through nested virtualization debugging (ExdiKdSample + WinDbg EXDi)

### Why It Will Find Bugs

- Hyperseed's 10-bug-in-2-weeks result proves the attack surface is rich
- No public open-source hypercall fuzzer exists for Hyper-V
- Rep hypercalls are complex resumable operations with state that can go inconsistent
- VTL protection mask manipulation is security-critical and has complex validation requirements
- Each Windows update adds new hypercalls that have had minimal testing

---

## 4. Secure Pool / KDP Pool Attack Surface Analyzer

**Priority: HIGH | Probability: MEDIUM-HIGH**

### Background

The Secure Pool (`ExSecurePoolUpdate`, `ExAllocatePool3` with `PoolExtendedParameterSecurePool`) has a well-defined attack surface from VTL0: every input (handle, address, cookie, tag, offset, size, buffer) comes from VTL0. The secure kernel's defenses are the bitmap, signature checks (cookie ^ tag ^ handle), flag checks, and bounds checks.

Historical bugs in the original implementation (Build 20124, fixed in 20161):
1. **Information leak**: SEGMENT_HEAP metadata allocated inside the secure pool was mapped into VTL0, leaking function pointers that revealed ASLR base of `securekernel.exe`
2. **Forgeable handles**: XOR-obfuscated from addresses the secure kernel did not randomize
3. **Forgeable headers**: Signature depends only on caller-known values (cookie, tag, handle)

In 26H2, the Secure Pool is being replaced by **KDP Pool** (`ExKdproPoolAllocate`), which uses a different model:
- Data goes into a section named KDPRO (0x2000 bytes, two pages)
- Protected by SLAT (read-only enforcement through the hypervisor)
- No free API, no randomization
- Protection via two secure calls: SSCN 262 (`SECURESERVICE_REGISTER_PROTECTED_PAGE`) and SSCN 274 (`SECURESERVICE_PROTECT_KERNEL_DATA_PAGE`)
- Currently only used by ntoskrnl's security library for `SeDebugPrivilege`, well-known SIDs, default DACLs/SACLs

### Attack Surface Analysis

**Secure Pool (pre-26H2):**
- `ExSecurePoolUpdate` validates handle, checks bitmap allocation status, verifies header signature (cookie ^ handle ^ tag), requires modifiable flag, and bounds-checks offset and size. Failure triggers bugcheck 0x13A.
- VTL0 can read secure pool contents but cannot write. However, if the bitmap or header signature validation has edge cases (concurrent operations, integer overflow in offset+size), corruption might be possible.
- The signature check is deterministic: if an attacker knows cookie, tag, and handle, they can predict the expected signature. This is by design but means the security rests entirely on bitmap validation.

**KDP Pool (26H2+):**
- Transition from Secure Pool to KDP Pool changes the attack model significantly
- SSCN 262 and 274 are new secure calls that have likely received minimal auditing
- An attacker with kernel code execution could issue a secure call to unprotect KDP pages
- The allocator has no free path and is page-limited, reducing the attack surface but the secure call interface for protection/unprotection is new

### Proposed Module: `pool_attacker`

```
vtlzero/modules/pool_attacker/
  pool_attacker.c           - Main module
  secure_pool_probe.c       - Secure Pool edge case testing
  secure_pool_race.c        - Concurrent operation race conditions
  kdp_pool_probe.c          - KDP Pool secure call testing
  pool_info_leak.c          - Information disclosure scanning
  pool_transition_audit.c   - Secure Pool to KDP Pool transition analysis
```

Implementation approach:
1. Test `ExSecurePoolUpdate` with boundary values: offset = MAX, size = MAX, offset+size overflow
2. Test concurrent `ExSecurePoolUpdate` and `ExFreePool2` operations on the same allocation
3. Test the new SSCN 262 and 274 with malformed inputs
4. Scan for information leaks in the pool metadata visible from VTL0
5. Test whether the KDPRO section protection can be bypassed through race conditions during boot

---

## 5. Driver-to-VTL1 Attack Path Explorer

**Priority: HIGH | Probability: MEDIUM-HIGH**

### Background

BYOVD (Bring Your Own Vulnerable Driver) is well-understood for gaining VTL0 kernel access. The question is: can a vulnerable driver's primitives be used to directly attack VTL1?

### Attack Vectors

**5.1 MSR Writes to Synthetic Hyper-V MSRs**

Hyper-V uses synthetic MSRs for guest-host communication:
- `HV_X64_MSR_GUEST_OS_ID` (0x40000000): Guest OS identification
- `HV_X64_MSR_HYPERCALL` (0x40000001): Hypercall page GPA + enable bit
- SynIC MSRs (SINT0-SINT15): Interrupt configuration per vCPU
- Synthetic timer MSRs: Timer configuration

A vulnerable driver with arbitrary MSR write capability (e.g., via `wrmsr` instruction) could:
- Modify the hypercall page GPA to point to attacker-controlled memory
- Reconfigure SynIC SINTs to redirect interrupts
- Manipulate synthetic timers to create timing-based attacks

**5.2 DMA to VTL1 Memory**

If IOMMU (VT-d/AMD-Vi) enforcement has gaps:
- Devices not covered by IOMMU could DMA into VTL1 physical memory
- IOMMU configuration itself might be modifiable from VTL0 kernel
- Some systems disable IOMMU for performance, leaving DMA attack surface open

**5.3 Shared Page Manipulation**

The shared page at `0xfffff78000000000` is writable from one VTL and read-only from the other. If a vulnerable driver can write to this address:
- Modify data that VTL1 reads and trusts
- Use timing to race against VTL1's consumption of shared page data

### Proposed Module: `driver_vtl1_attack`

```
vtlzero/modules/driver_vtl1_attack/
  driver_vtl1_attack.c     - Main module
  msr_attack.c             - Synthetic MSR manipulation testing
  dma_attack.c             - DMA-based VTL1 attack testing
  shared_page_attack.c     - Shared page race condition testing
  iommu_audit.c            - IOMMU configuration analysis
  byovd_vtl1_chain.c       - BYOVD to VTL1 attack chain builder
```

Implementation approach:
1. Enumerate all synthetic Hyper-V MSRs and test which ones are writable from VTL0
2. For writable MSRs, determine what state changes affect VTL1 behavior
3. Test IOMMU enforcement: can a device's DMA target range include VTL1 pages?
4. Build a shared-page race condition framework
5. Chain: BYOVD kernel write -> MSR manipulation -> hypercall page redirect -> arbitrary hypercall -> VTL1 compromise

---

## 6. New VBS Feature Auditor (24H2/25H2/26H2)

**Priority: HIGH | Probability: HIGH**

### Background

Recent Windows releases have introduced several new VBS-related features that have received minimal security scrutiny:

**6.1 Administrator Protection (25H2/26H2)**

- Uses a "shadow administrator" account for just-in-time elevation instead of UAC
- James Forshaw (Project Zero) found nine bypasses, including a chain through `TokenLinkedToken`, per-session DOS device directory creation with `Zw` calls (which skip access checks), and timing windows in elevated process creation
- The architectural decision to use identification-level tokens that create logon sessions introduces a novel attack surface
- Whether Administrator Protection uses a VBS trustlet, VBS enclave, or another isolation mechanism is not publicly documented
- Microsoft reverted the feature in KB5067036, suggesting ongoing design issues

**6.2 KDP Pool (26H2)**

As described in Section 4, this replaces Secure Pool with SLAT-enforced read-only sections. New SSCNs 262 and 274 need auditing.

**6.3 Third-Party VBS Enclaves (24H2)**

- VBS enclaves opened to third parties in Windows 11 24H2 (Build 26100.2314+)
- Third-party enclave DLLs must be signed and pass `veiid.exe` import binding
- The `CreateEnclave`/`CallEnclave` API surface is new and complex
- Debug enclaves with `ENCLAVE_VBS_FLAG_DEBUG` create additional attack surface

**6.4 ESS Face-Matching Component**

- Windows 11+ has a VBS-isolated Enhanced Sign-in Security face-matching component
- Binary name and Trustlet ID are not publicly documented
- Processes biometric data in VTL1, creating a unique attack surface

**6.5 EnclaveCopyIntoEnclave/EnclaveCopyOutOfEnclave Changes**

Doyensec noted that `vertdll` wrappers for Secure Kernel service `0x08000019` removed earlier constraints on copies between VTL0 and VTL1. This relaxation of copy controls could introduce new vulnerabilities.

### Proposed Module: `new_feature_auditor`

```
vtlzero/modules/new_feature_auditor/
  new_feature_auditor.c     - Main module: detect and catalog new VBS features
  admin_prot_probe.c        - Administrator Protection attack surface analysis
  kdp_pool_audit.c          - KDP Pool SSCN testing
  third_party_enclave.c     - Third-party enclave loading/testing
  ess_face_probe.c          - ESS biometric trustlet discovery
  enclave_copy_audit.c      - EnclaveCopy relaxation analysis
  feature_diff.c            - Cross-build VBS feature comparison
```

---

## 7. Hypervisor Attack Surface Analyzer

**Priority: HIGH | Probability: MEDIUM-HIGH**

### Background

Recent CVEs demonstrate ongoing hypervisor vulnerabilities:
- **CVE-2024-21407** (March 2024): Hyper-V remote code execution
- **CVE-2026-21247**: Hyper-V vulnerability requiring patch
- **CVE-2026-99544**: Linux kernel out-of-bounds write in Hyper-V VMBus ring buffer
- **CVE-2017-0075** (Pwn2Own 2017): Guest-to-host escape via VMBus handler
- **CVE-2021-28476** (CVSS 9.9): `vmswitch.sys` length misvalidation in RNDIS-style request

Microsoft's bounty pays up to $250,000 for guest-to-host escapes.

### Target Interfaces

**7.1 VMBus Ring Buffer Parsing**

Each VMBus channel has two ring buffers with 4 KiB header pages containing read/write indices and control flags. The VSP (Virtual Service Provider) runs in the root partition's kernel and parses guest-supplied bytes in C/C++. CVE-2026-99544 (OOB write in VMBus ring buffer) proves this attack surface is still producing bugs.

Key targets:
- Ring buffer header manipulation (indices, flags)
- GPADL (Guest Physical Address Descriptor List) setup with malformed descriptors
- Per-guest GPADL memory cap enforcement (1280 MiB on Server 2019+)

**7.2 Synthetic Device Handlers (VSPs)**

- `storvsc`/`storvsp`: SCSI over VMBus with SRB-style commands
- `netvsc`/`vmswitch.sys`: Synthetic NIC, historically RNDIS-style frames (CVE-2021-28476 came from here)
- `vmbusrhid`: Keyboard/mouse input parsing
- `synthvid`: Synthetic framebuffer
- Utility channels: KVP, time sync, shutdown, heartbeat, balloon, VSS

**7.3 Nested Virtualization**

NecoFuzz found 6 bugs by fuzzing nested virtualization, but it explicitly excluded hypercalls. HyperMirage covered more vCPU exit reasons (76 Intel-defined exit reasons vs. prior work's ~8). Neither targeted Hyper-V.

### Proposed Module: `hv_attack_surface`

```
vtlzero/modules/hv_attack_surface/
  hv_attack_surface.c      - Main module
  vmbus_ring_fuzzer.c       - VMBus ring buffer parsing fuzzer
  vmbus_gpadl_fuzzer.c      - GPADL descriptor fuzzing
  vsp_storvsc_fuzzer.c      - Storage VSP fuzzer
  vsp_netvsc_fuzzer.c       - Network VSP fuzzer (RNDIS-style)
  vsp_hid_fuzzer.c          - HID input fuzzer
  nested_virt_probe.c       - Nested virtualization state testing
  synic_fuzzer.c            - SynIC configuration fuzzing
```

Implementation approach:
1. Build a guest-side driver that sends malformed VMBus messages
2. Focus on length fields, index values, and GPADL descriptor chains
3. For netvsc/vmswitch: generate malformed RNDIS-style frames with invalid lengths (the same class as CVE-2021-28476)
4. For storvsc: generate malformed SCSI SRB commands
5. For nested virtualization: adapt NecoFuzz's VMCS mutation approach for Hyper-V's specific VMCS requirements

---

## 8. CI Policy Binary Parser Fuzzer

**Priority: MEDIUM-HIGH | Probability: MEDIUM-HIGH**

### Background

Code Integrity policies are complex binary formats parsed at boot time:
- `driversipolicy.p7b`: Driver SI policy (HVCI enforcement rules)
- `SIPolicy.p7b`: System SI policy
- `VbsSiPolicy.p7b`: VBS-specific SI policy

These are PKCS#7 signed binary blobs containing serialized policy rules. The parser runs early in boot with elevated privileges. CVE-2025-59033 is a WDAC privilege escalation flaw, and CVE-2026-108398 describes a .NET Framework WDAC bypass via untrusted assembly search path.

### Attack Surface

The CI policy parser must handle:
- PKCS#7 envelope parsing (ASN.1 DER format)
- Policy rule deserialization (custom binary format inside the PKCS#7 payload)
- File rule matching (hash, path, publisher, file attribute rules)
- Policy merging (base + supplemental policies)
- Policy version comparison and upgrade logic

Boot-time parsers historically have poor error handling because:
- They run before full OS services are available
- Error paths are rarely tested
- They must handle legacy format versions

Additionally, attackers who control the boot volume can modify or replace policy files. If the parser has a vulnerability, it could be exploited before VBS is fully initialized.

### Proposed Module: `ci_policy_fuzzer`

```
vtlzero/modules/ci_policy_fuzzer/
  ci_policy_fuzzer.c        - Main module
  ci_policy_parser.c        - Policy binary format documentation/analysis
  ci_asn1_fuzzer.c          - ASN.1/DER envelope fuzzing
  ci_rule_fuzzer.c          - Policy rule deserialization fuzzing
  ci_merge_fuzzer.c         - Policy merging logic fuzzing
  ci_boot_replay.c          - Boot-time policy loading replay
  ci_supplemental_fuzzer.c  - Supplemental policy interaction fuzzing
```

Implementation approach:
1. Extract the CI policy parser from `ci.dll` / `skci.dll`
2. Build a harness that feeds malformed policies to the parser
3. Focus on:
   - ASN.1 length fields (classic overflow target)
   - Nested rule structures with deep recursion
   - Supplemental policies that conflict with base policies
   - Policy version fields at boundary values
   - Corrupted PKCS#7 signatures that reach the parser before signature verification rejects them (if parsing happens before verification)
4. Test the interaction between VTL0 CI (`ci.dll`) and VTL1 CI (`skci.dll`) policy validation

### Why It Will Find Bugs

- WDAC/CI policy bypasses are actively exploited (Weaponizing WDAC research, 2024)
- Complex binary parsers at boot time are historically rich targets
- The policy merging logic (base + supplemental) adds combinatorial complexity
- Nobody has published a CI policy binary format fuzzer

---

## 9. Timing Side-Channel Detector

**Priority: MEDIUM | Probability: MEDIUM**

### Background

VTL0 and VTL1 share caches, branch predictors, and TLBs. While mitigations exist (IBRS, STIBP, retpolines), they are not comprehensive. The PhotoFinish paper (November 2026) demonstrates portable, timerless probing of microarchitectural latencies, meaning even systems that restrict high-resolution timers remain vulnerable.

### Attack Vectors

**9.1 Cache Side Channels**

- VTL0 can prime the L1/L2/L3 cache, let VTL1 execute (processing secrets), then probe the cache to infer VTL1's access patterns
- This can leak: Credential Guard secrets (NTLM hashes, Kerberos TGTs), enclave computation patterns, secure kernel control flow

**9.2 Branch Predictor Attacks**

- Shared Branch Target Buffer (BTB) means VTL0 can observe VTL1's branch patterns
- This is particularly dangerous for Credential Guard, where branch patterns during hash computation can leak key material

**9.3 TLB Side Channels**

- Shared TLBs between VTL0 and VTL1 on many processors
- VTL1's memory access patterns visible through TLB eviction timing

**9.4 Interrupt Timing**

- VTL0 can measure the time VTL1 takes to handle interrupts
- Variations in timing reveal information about VTL1's current execution state

### Proposed Module: `side_channel_detector`

```
vtlzero/modules/side_channel_detector/
  side_channel_detector.c   - Main module
  cache_probe.c             - L1/L2/L3 cache timing probes
  btb_probe.c               - Branch predictor state probing
  tlb_probe.c               - TLB eviction timing
  interrupt_timing.c        - VTL1 interrupt handling timing
  credguard_leak.c          - Credential Guard secret inference
  timerless_probe.c         - PhotoFinish-style timerless probing
  noise_reduction.c         - Statistical analysis and noise reduction
```

Implementation approach:
1. Build a kernel driver that performs Flush+Reload, Prime+Probe, and Evict+Time attacks targeting VTL1's memory regions
2. Implement the PhotoFinish timerless probing technique for environments where `rdtsc` is restricted
3. Focus on:
   - `lsaiso.exe` (Credential Guard) during NTLM hash operations
   - Enclave key operations (`EnclaveSealData`/`EnclaveUnsealData`)
   - Secure kernel dispatch routines (branch pattern reveals which SSCN is being processed)
4. Implement statistical analysis to distinguish signal from noise

### Why It Will Find Bugs

- Side channels between VTL0 and VTL1 are acknowledged but under-researched
- Most Spectre-era mitigations focus on user-kernel boundaries, not VTL boundaries
- The shared microarchitectural state is an inherent design limitation
- PhotoFinish proves timerless attacks are feasible, defeating timer-based mitigations
- Information disclosure from VTL1 undermines the entire VBS security model

---

## 10. Downgrade Attack Persistence Analyzer

**Priority: MEDIUM | Probability: MEDIUM**

### Background

Windows Downdate (SafeBreach, DEF CON 32) demonstrated that downgrade attacks can totally undermine Windows security by rolling back patched components to vulnerable versions. VTLZero already detects known downgrade attacks (Windows Downdate, BlackLotus, BTR Reforged). The question is: what new downgrade vectors exist?

### New Downgrade Vectors to Research

**10.1 Enclave Version Rollback**

Since there is no BYOVE blocklist, old vulnerable enclave versions can be loaded. But can the enclave loading mechanism itself be downgraded? If `vertdll.dll` can be rolled back, the VertValidTargetTable protections may revert to a weaker state.

**10.2 Secure Kernel Binary Rollback**

Can `securekernel.exe` itself be downgraded? The Windows Downdate technique targeted the Windows Update process. If the secure kernel binary can be replaced with an older version that has known vulnerabilities (CVE-2020-0917, CVE-2020-0918), VTL1 security is compromised.

**10.3 CI Policy Rollback**

Rolling back CI policies could weaken HVCI enforcement, allowing unsigned or known-vulnerable drivers to load.

**10.4 KDP Pool to Secure Pool Rollback**

If a 26H2 system can be downgraded to use the old Secure Pool implementation with its known weaknesses (forgeable handles, information leaks), the security regression is significant.

### Proposed Module: `downgrade_hunter`

```
vtlzero/modules/downgrade_hunter/
  downgrade_hunter.c        - Main module
  enclave_rollback.c        - Enclave version rollback detection/testing
  sk_rollback.c             - Secure kernel binary rollback testing
  ci_policy_rollback.c      - CI policy downgrade testing
  kdp_rollback.c            - KDP Pool to Secure Pool rollback testing
  boot_component_audit.c    - Boot chain component version auditing
  rollback_prevention.c     - Monotonic version counter analysis
```

---

## 11. Trustlet Communication Interceptor

**Priority: MEDIUM-HIGH | Probability: MEDIUM**

### Background

Trustlets expose ALPC server ports for communication with VTL0 agents. The documented trustlets are:
- **ID 0**: Secure Kernel Process (Device Guard, HVCI policy)
- **ID 1**: `LsaIso.exe` (Credential Guard), agent `lsass.exe`, port `LSA_ISO_RPC_SERVER`
- **ID 2**: `vmsp.exe` (Hyper-V vTPM), agent `vmwp.exe`
- **ID 3**: vTPM provisioning trustlet

The trustlet roster has not been updated since Ionescu's 2015 Black Hat talk. Undocumented trustlets include the ESS face-matching component and potentially the Administrator Protection issuer.

### Attack Surface

- **ALPC message parsing**: Trustlets parse serialized messages from VTL0 agents. The serialization format and validation logic are attack surface.
- **IumSetTrustletInstance** (SSCN `0x80000001`): Binds the Instance GUID. Can this be called with conflicting parameters?
- **SkCapabilities table**: Controls which trustlet IDs can call which secure storage operations. Can this table be manipulated?
- **Cross-trustlet via shared Instance GUIDs**: A theoretical risk where trustlets share Instance GUIDs

### Proposed Module: `trustlet_interceptor`

```
vtlzero/modules/trustlet_interceptor/
  trustlet_interceptor.c    - Main module
  trustlet_enum.c           - Enumerate all running trustlets (including undocumented ones)
  alpc_fuzzer.c             - ALPC message fuzzing for trustlet ports
  trustlet_instance_probe.c - IumSetTrustletInstance manipulation
  skcapabilities_audit.c    - SkCapabilities table analysis
  credguard_relay.c         - Credential Guard relay attack testing (Pass-the-Challenge extension)
  vtpm_probe.c              - vTPM trustlet attack surface analysis
```

---

## 12. Secure Kernel Exploit Primitive Library

**Priority: MEDIUM | Probability: N/A (enabler for other modules)**

### Background

The Black Hat 2020 research documented specific exploit primitives for VTL1:
- Arbitrary write via chunk header overwriting of adjacent MDL
- Write-what-where using shared page + chained LiveDump MDL
- Relative write past PTE range bitmap
- Use-after-free on `SkmiSystemPtes` via bitmap hint
- PTE zeroing + bitmap bit clearing for page reclamation
- Shared page made RWX via PTE corruption
- `SkpgContext` timer callback hijack for shellcode execution
- ROP with controlled registers via `Prcb` structure

Additionally, Doyensec documented VBS enclave primitives:
- 16-byte read via `GetCcAttributes`
- 64-bit write via `SetCcTimeStamps`
- VertValidTargetTable replacement for CFG bypass
- `NtContinue` with captured context for multi-argument function calls

### Proposed Module: `exploit_primitives`

```
vtlzero/modules/exploit_primitives/
  exploit_primitives.c      - Main module: primitive catalog and availability checking
  pte_primitives.c          - PTE manipulation primitives
  mdl_primitives.c          - MDL-based read/write primitives
  shared_page_primitives.c  - Shared page manipulation primitives
  skpg_primitives.c         - SkpgContext exploitation primitives
  enclave_primitives.c      - VBS enclave read/write/execute primitives
  kaslr_defeat.c            - ASLR bypass techniques for VTL1
  primitive_chain.c         - Automated primitive chaining
```

This module serves as a library for other modules, providing reusable exploit primitive implementations.

---

## Implementation Roadmap

### Phase 1: Foundation (Weeks 1-4)
1. **sscn_auditor** - Systematic SSCN enumeration and TOCTOU/double-fetch scanning
2. **enclave_auditor** - Enumerate and begin fuzzing all enclave DLLs
3. **exploit_primitives** - Build the primitive library

### Phase 2: Fuzzing Infrastructure (Weeks 5-8)
4. **hv_fuzzer** - Open-source hypercall fuzzer
5. **ci_policy_fuzzer** - CI policy binary parser fuzzer
6. **pool_attacker** - Secure Pool / KDP Pool edge case testing

### Phase 3: Advanced Attacks (Weeks 9-12)
7. **driver_vtl1_attack** - Driver-to-VTL1 attack paths
8. **hv_attack_surface** - VMBus and synthetic device fuzzing
9. **new_feature_auditor** - New VBS feature audit

### Phase 4: Specialized (Weeks 13-16)
10. **side_channel_detector** - Timing side-channel probes
11. **trustlet_interceptor** - Trustlet communication fuzzing
12. **downgrade_hunter** - New downgrade vector discovery

---

## Appendix A: CVE Tracker for VTL1/VBS/Hyper-V (2020-2026)

| CVE | Component | Type | Severity | Notes |
|-----|-----------|------|----------|-------|
| CVE-2020-0917 | securekernel.exe | OOB Write (TransferMdl ByteCount) | High | Hyperseed finding |
| CVE-2020-0918 | securekernel.exe | Arbitrary MDL Unmap | High | Design flaw in SkmmUnmapMdl |
| CVE-2023-36880 | prefs_enclave_x64.dll | VBS Enclave bypass | Medium | Edge enclave |
| CVE-2024-21423 | prefs_enclave_x64.dll | VBS Enclave bypass | Medium | Edge enclave |
| CVE-2024-21407 | Hyper-V | Remote Code Execution | Critical | Guest-to-host |
| CVE-2024-43528 | securekernel.exe | Heap Buffer Overflow | High | SkmmRegisterFailureLog |
| CVE-2025-59033 | WDAC | Privilege Escalation | High | CI policy bypass |
| CVE-2026-26179 | securekernel.exe | Double-Free | 7.5 | ZDI-26-276, by "fastfail" |
| CVE-2026-69846 | securekernel.exe | Privilege Escalation | High | Secure Kernel EoP |
| CVE-2026-70017 | securekernel.exe | Type Confusion | High | Access of Resource Using Incompatible Type |
| CVE-2026-83498 | SFAPE.dll | VBS Enclave Code Exec | High | Doyensec, 4-byte write + TOCTOU |
| CVE-2026-83939 | Windows 11 26H1 | Privilege Escalation | High | VBS-related |
| CVE-2026-96865 | securekernel.exe | Information Disclosure | Medium | Secure Kernel info leak |
| CVE-2026-99544 | VMBus Ring Buffer | OOB Write | High | Linux kernel Hyper-V |
| CVE-2021-28476 | vmswitch.sys | RCE | 9.9 | Length misvalidation in RNDIS |

## Appendix B: Key References

1. Jagt, J. (2025). "Analysis of Windows Secure Kernel Security Bugs." Master Thesis, Radboud University / Computest.
2. Amar, S. & King, D. (2020). "Breaking VSM by Attacking SecureKernel." Black Hat USA 2020.
3. Doyensec (2026). "Playing It SFAPE: Code Execution in Isolated User Mode."
4. HyperMirage (NDSS 2026). "Direct State Manipulation in Hybrid Virtual CPU Fuzzing."
5. NecoFuzz (EuroSys 2026). "Effective Fuzzing of Nested Virtualization via Fuzz-Harness Virtual Machines."
6. Hyperpill (USENIX Security 2024). "Fuzzing for Hypervisor-bugs by Leveraging the Hardware."
7. Windows-Internals.com. "Secure Pool Internals: Dynamic KDP Behind The Hood."
8. Windows-Internals.com. "Goodbye Secure Pool, Hello KDP Pool."
9. Paragmali. "Windows Secure Kernel," "VBS Trustlets," "Hyper-V Enlightenments, VMBus."
10. Forshaw, J. (Project Zero, 2026). "Bypassing Windows Administrator Protection."
11. Safeguard.sh. "Windows VBS Explained: VTL1, Secure Kernel, HVCI."
12. SafeBreach. "Windows Downdate: Downgrade Attacks Using Windows Updates." DEF CON 32.
13. fkie-cad. "SNAFUzz: Windows Snapshot Fuzzer." GitHub.
14. PhotoFinish (2026). "Portable Timerless Probing of Microarchitectural Latencies."

## Appendix C: Tools and Frameworks to Build On

| Tool | Purpose | Adaptation for VTLZero |
|------|---------|----------------------|
| SNAFUzz | Windows snapshot fuzzer | Adapt for VTL1 snapshot-based SSCN fuzzing |
| HyperMirage | vCPU exit handler fuzzing | Port DSM technique for Hyper-V hypercalls |
| NecoFuzz | Nested virtualization fuzzing | Adapt VMCS mutation for Hyper-V |
| Nyx/HyperHook | Snapshot-based hypervisor fuzzing | Build harnessing for secure call entry points |
| Diaphora | Binary diffing | Automated patch diffing for securekernel.exe updates |
| BinDiff | Binary diffing | Cross-build SSCN change detection |
| veiid.exe | Enclave import binding | Understand enclave loading requirements |
| LiveCloudKd | VTL1 memory access | Base address location for secure kernel |

---

*Document generated for VTLZero framework development. All research is intended for authorized security research and responsible disclosure.*
