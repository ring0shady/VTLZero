# Advanced HVCI/kCFG/kCET Bypass Techniques: State of the Art (2025-2026)

## Research Compilation for VTLZero Framework
**Date:** December 2026
**Classification:** Authorized Security Research Only

---

## Table of Contents

1. [PTE Remapping Attacks Under HVCI](#1-pte-remapping-attacks-under-hvci)
2. [kCET Bypass via longjmp/setjmp Gadgets](#2-kcet-bypass-via-longjmpsetjmp-gadgets)
3. [VT-rp / HLAT Bypass Research](#3-vt-rp--hlat-bypass-research)
4. [SSDT Per-Process Manipulation](#4-ssdt-per-process-manipulation)
5. [Signed Driver Code Reuse Chains](#5-signed-driver-code-reuse-chains)
6. [GodFault / PPLFault Evolution](#6-godfault--pplfault-evolution)
7. [Data-Only Attacks on the Secure Kernel](#7-data-only-attacks-on-the-secure-kernel)
8. [EPT Covert Channels Between VTL0 and VTL1](#8-ept-covert-channels-between-vtl0-and-vtl1)
9. [Hypervisor Attack Surface from VTL0](#9-hypervisor-attack-surface-from-vtl0)
10. [WDAC / CI Policy Manipulation](#10-wdac--ci-policy-manipulation)

---

## 1. PTE Remapping Attacks Under HVCI

### Original Research

- **Rafal Wojtczuk (2016):** "Analysis of the Attack Surface of Windows 10 Virtualization-Based Security," Black Hat USA 2016.
  - URL: https://blackhat.com/docs/us-16/materials/us-16-Wojtczuk-Analysis-Of-The-Attack-Surface-Of-Windows-10-Virtualization-Based-Security-wp.pdf
- **Saar Amar (2020):** "Breaking VSM by Attacking Secure Kernel," Black Hat USA 2020.
  - URL: https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf
- **Satoshi Tanda (2024):** "Hunting down the HVCI bug in UEFI" (CVE-2024-21305).
  - URL: https://tandasat.github.io/blog/2024/01/15/CVE-2024-21305.html
- **zer0condition (2024):** "BusterCall" - PFN swap technique.
  - URL: https://github.com/zer0condition/BusterCall

### Technical Mechanism

#### Classic PTE Remapping (Wojtczuk 2016)

The core idea: an attacker with arbitrary kernel read/write modifies guest paging structures (CR3-rooted page tables) so that a protected linear address points to a different Guest Physical Address (GPA), one that is still writable in EPT.

Under VBS, code-integrity permissions live in EPT tables managed by VTL1. The root partition (VTL0) does not have direct access to its EPT tables. HVCI enforces that:
- Kernel pages cannot be simultaneously writable and executable (W^X)
- Pages are either RW or RX in the EPT

However, the original HVCI design did NOT enforce how the virtual address range mapping a protected region is translated. This means kernel code could modify page table entries to remap a protected GVA to a different GPA that has the wrong (attacker-favorable) permissions.

Wojtczuk identified that this was possible because EPT/SLAT enforcement doesn't apply to the guest's own page table modifications, only to the final physical access. The attacker can remap a data page to point at an RX page (or vice versa) in EPT space.

#### BusterCall PFN Swap Technique (zer0condition 2024)

BusterCall "bypasses" HVCI by swapping the Physical Frame Number (PFN) in a target PTE. The attack flow:

1. **Identify a read-only target page** (e.g., the SSDT page containing syscall handler pointers)
2. **Find a writable donor page** (e.g., a driver `.data` section such as `Beep.sys`)
3. **Copy the target page content to the donor**, modify the copy (e.g., redirect a syscall entry)
4. **Swap the PFN** in the target's PTE to point at the donor's physical page
5. **Trigger the syscall** so execution flows through the modified handler
6. **Restore the original PFN** to avoid detection

HVCI checks the PTE's R/W/X attributes, which remain unchanged during the swap. The EPT permissions are associated with the physical frame, so as long as the donor page already has the needed EPT permissions, the swap succeeds.

**Prerequisites:** A kernel virtual read/write primitive. The original implementation used an ASUS driver with physical memory write capability plus a PreviousMode exploit for virtual R/W.

**Limitations:**
- HLAT/HVPT is NOT supported (closes this attack on 24H2+)
- No TLB invalidation across all cores, risking BSODs
- PatchGuard race conditions during the swap window
- On Windows 11 24H2+, kernel pointer leaks require SeDebugPrivilege

#### CVE-2024-21305: HVCI Bypass via UEFI Memory Map Gap (Tanda 2024)

This was a non-secure HVCI configuration bug allowing arbitrary kernel-mode code execution:

- Some Guest Physical Addresses were left readable, writable, AND kernel-executable (RWX)
- These RWX GPAs corresponded to RMRR (Reserved Memory Region Reporting) structures in the DMAR ACPI table
- On buggy firmware (3 of 7 tested Intel devices, 6th to 10th gen), RMRR ranges were missing from the UEFI memory map
- When Secure Kernel set the default VTL protection to RW-without-execute, the hypervisor removed the execute bit only for frames IN the UEFI memory map; RMRR frames were skipped
- On AMD64, the hypervisor initially applies a full RWX identity mapping for RMRR ranges during IOMMU setup

**Exploitation:** Map a chosen linear address onto an RWX GPA, write shellcode there, and execute it. Under working HVCI, this would bugcheck.

**Patch (January 2024):**
1. Firmware fixed so RMRR regions appear in the UEFI memory map
2. Hypervisor strips execute from SLAT entries for initial RMRR PFNs
3. Microsoft later removed execute permission from all RMRR regions by default

### Feasibility on Windows 11 24H2

- **Classic PTE remapping for code execution:** BLOCKED by HVPT/HLAT on Intel Alder Lake+ (enabled by default on 24H2)
- **PTE remapping for data (KDP bypass):** BLOCKED by HVPT/GPV (Guest Paging Verification)
- **BusterCall PFN swap:** BLOCKED by HLAT on supported hardware, still works on CPUs without HLAT
- **CVE-2024-21305:** PATCHED since January 2024
- **On pre-Alder Lake CPUs without HLAT:** PTE remapping for data remains viable, code remapping partially viable if W+X GPAs exist (increasingly unlikely)

### Detection Methods

- Monitor for PTE modifications on pages containing critical kernel structures
- ETW events from Secure Kernel on VTL permission changes
- HyperGuard/SKPG monitors critical structures
- HVPT violations generate EPT violation VM-exits logged by the hypervisor

### VTLZero Implementation Assessment

**Priority: HIGH for pre-HLAT systems, MEDIUM overall**

The PFN swap technique (BusterCall-style) is implementable for systems without HLAT/HVPT. VTLZero should:
- Detect HLAT availability via CPUID and VMCS enumeration
- Implement PFN swap for data-only remapping on non-HLAT systems
- Include KDP bypass via page remapping where HVPT is absent
- Document that HVPT on 24H2+ closes this entire class

---

## 2. kCET Bypass via longjmp/setjmp Gadgets

### Original Research

- **Nathan Blondel / Slowerzs (2025):** "Code reuse in the age of kCET and HVCI" (KeyJumper)
  - Blog: https://blog.slowerzs.net/posts/keyjumper/
  - Code: https://github.com/Slowerzs/KeyJumper
- **Aulnette & Jullian / Synacktiv (2025):** "Analyzing the Windows kernel shadow stack mitigation," SSTIC 2025
  - URL: https://www.synacktiv.com/sites/default/files/2025-06/sstic_windows_kernel_shadow_stack_mitigation.pdf
- **Connor McGarr (2025):** "Out Of Control: How KCFG and KCET Redefine Control Flow," Black Hat USA 2025
  - URL: https://i.blackhat.com/BH-USA-25/Presentations/USA-25-McGarr-Out-Of-Control-KCFG-And-KCET.pdf

### Technical Mechanism

#### How kCET Works (Synacktiv SSTIC 2025 Analysis)

**Enablement:** `nt!KiSetControlEnforcement` runs at kernel init, checks Intel/AMD CET_SS CPUID bit, sets `nt!KiCetCapable`, sets CR4.CET (bit 23). Then `nt!KiInitializeKernelShadowStacks` reads registry values into `nt!KiKernelCetEnabled` and `nt!KiKernelCetAuditModeEnabled`, configures IA32_S_CET. SH_STK_EN is set; WR_SHSTK_EN is set only in audit mode.

**Important finding:** kCET is OFF by default on Windows 11 24H2. It must be enabled via the `KernelShadowStacks` registry key.

**Shadow Stack Allocation:** `nt!KeInitThread` calls `nt!KiCreateKernelShadowStack` per thread. Three PTEs (0x3000-byte range) reserved via `nt!MiReservePtes`, but only one page committed. The page is read-only in its PTE.

**KTHREAD fields (Windows 11 21H2+):**
- `KernelShadowStack`
- `KernelShadowStackInitial`
- `KernelShadowStackBase`
- `KernelShadowStackLimit`

**VTL1 Protection:** VTL0 requests shadow stack allocation with vmcall (rcx=0x11), which flows through `nt!VslAllocateKernelShadowStack` -> `securekernel!SkmmCreateNtKernelShadowStack`. The secure kernel calls hypercall 0xC (`securekernel!ShvlpProtectPages` / `HvModifyVtlProtectionMask`) to set EPT permissions:
- EPTE bits 0-2: R/W/X
- EPTE bits 12-51: SPA (Spa Physical Address)
- EPTE bit 60: marks a supervisor shadow stack

VTL0 and VTL1 have separate VMCSs but share the same SPA, allowing different permissions per VTL. VTL0 cannot modify EPTs directly.

**#CP (Control Protection) Fault Handling:** `nt!KiControlProtectionFault` handles shadow stack mismatches. The handler scans the shadow stack for a matching return address. If found, `nt!VslKernelShadowStackAssist` adjusts tempSSP so stack and shadow stack match at iretq. The Synacktiv authors described this handler as "quite permissive" because the scan accepts a valid return address at any position in the shadow stack.

#### longjmp Bypass Mechanism (Slowerzs/KeyJumper)

`longjmp` is a valid kCFG call target (passes the bitmap check). Its internal helper restores registers and jumps to the saved `Rip` without a CFG check. Key constraints:
- `Rip` must be a kernel address
- `Rsp` must fall within the current thread's kernel stack

The bypass sequence:
1. Use `longjmp` to redirect execution to an arbitrary kernel address (bypassing kCFG once)
2. Chain gadgets using a JOP (Jump-Oriented Programming) dispatcher

#### JOP Chain Construction (KeyJumper)

Since kCET blocks ROP (return-based chains), KeyJumper uses JOP with a dispatcher gadget:

**Dispatcher approach:** A dispatcher gadget relinks the chain after each functional gadget. Two dispatcher candidates found in `nt` (ntoskrnl.exe). A call-based loop allows `ret`-ending gadgets to work within the JOP framework.

**Chain construction details:**
- Return values are saved to memory at known offsets
- Chains are split and paged into non-paged pool via named pipe buffers
- Symbolic execution (miasm framework) and manual review used to find functions with unprotected call sites
- Forward-edge bypass achieved through functions that have indirect calls not covered by kCFG

**Proof of concept:** A keylogger built on an "admin-to-kernel" primitive from KexecDDPlus, tested on Windows 11 with kCET enabled.

#### Key Weaknesses of kCET (Combined Research)

1. **JOP remains viable:** kCET protects backward edge (returns) but not forward edge via IBT (Intel Branch Tracking). Windows does NOT use IBT, so JOP, COOP, and calling valid targets remain viable (McGarr BH USA 2025).

2. **Permissive #CP handler:** The shadow stack scan accepts matches at any position, meaning frame skipping works (Synacktiv 2025).

3. **Exception unwinding path:** `RtlRestoreContext`, `RtlUnwindEx`, `KeKernelShadowStackRestoreContext` all call `VslKernelShadowStackAssist` to fix the shadow stack, creating an alternative reset mechanism.

4. **IAT calls not covered by kCFG:** Explicitly documented as not protected. If IAT can be made writable (via PTE manipulation), arbitrary import redirection is possible (McGarr 2025).

5. **Out-of-context calls:** Calling into other valid shadow stack pointer values listed as area for future research (McGarr 2025).

6. **Kernel-mode WRMSR to IA32_S_CET:** Allowed at CPL0 but Hyper-V watches MSR accesses. Clearing the write bit led to bugcheck 0x3B in Synacktiv's tests.

### Required Privileges and Primitives

- Kernel arbitrary read/write (minimum)
- For KeyJumper: admin-to-kernel primitive (e.g., KexecDDPlus via vulnerable signed driver)
- Control of function arguments (for longjmp: control of first argument)
- Stack address leak (to satisfy RSP constraint)

### What It Bypasses

- kCET shadow stack enforcement (via JOP, not ROP)
- kCFG bitmap (via longjmp as a valid target)
- HVCI (operates within signed code only)

### Current Patch Status (Dec 2026)

- kCET remains off by default on 24H2 (must be manually enabled)
- No specific patch for the JOP/longjmp class; this is an architectural limitation
- IBT adoption in Windows kernel would close JOP, but is not implemented

### VTLZero Implementation Assessment

**Priority: CRITICAL**

This is the most viable technique for code-reuse on systems with kCET enabled. VTLZero should:
- Implement JOP chain builder using the dispatcher gadget pattern from KeyJumper
- Catalog longjmp and other legitimate ENDBR64 targets in ntoskrnl for use as chain entry points
- Build a gadget database for each Windows build (automated via miasm or similar symbolic execution)
- Implement the named pipe buffer technique for chain staging in non-paged pool
- Detect kCET status (read `nt!KiKernelCetEnabled`) before choosing attack path

---

## 3. VT-rp / HLAT Bypass Research

### Original Research

- **Satoshi Tanda (2023):** "Intel VT-rp - Part 1: remapping attack and HLAT" and "Part 2: paging-write and guest-paging verification"
  - Part 1: https://tandasat.github.io/blog/2023/07/05/intel-vt-rp-part-1.html
  - Part 2: https://tandasat.github.io/blog/2023/07/31/intel-vt-rp-part-2.html
  - Demo: https://github.com/tandasat/Hello-VT-rp
- **Microsoft (2024):** "Protecting linear address translations with Hypervisor-enforced Paging Translation (HVPT)"
  - URL: https://techcommunity.microsoft.com/blog/windowsosplatform/protecting-linear-address-translations-with-hypervisor-enforced-paging-translati/4399739
- **afflicted.sh (2026):** "HVCI, and how far down a SYSTEM shell actually gets you"
  - URL: https://afflicted.sh/blog/posts/hvci-state-2026.html

### Technical Mechanism

#### HLAT (Hypervisor-managed Linear Address Translation)

When HLAT is enabled and a Linear Address (LA) falls within the range set by the HLAT prefix size VMCS field, the processor walks paging structures from the HLATP VMCS field, NOT the guest CR3.

Key properties:
- HLAT structures use nearly the same layout as normal paging structures
- Changes to guest paging structures are ignored for HLAT-covered addresses
- The "Restart" bit (bit 11) in a paging entry aborts HLAT walking and falls back to normal guest paging (allowing selective protection)
- LA-to-GPA translation happens first, then GPA-to-PA through EPT

HLAT structures are managed by the Secure Kernel and mapped read-only to the NT kernel, read/write to the Secure Kernel.

#### Paging-Write (PW) Access Right

The processor sets accessed and dirty bits in paging structures automatically. This write operation is subject to EPT permissions, so read-only HLAT structure pages would cause EPT violations.

The PW bit in relevant EPT entries allows paging writes regardless of EPT R/W status, solving this problem. When the PWA bit is set, paging structure walks can set A/D bits without triggering a VM-exit.

#### Guest Paging Verification (GPV)

When the VGP bit is set in a leaf EPT entry, the processor verifies that every leaf EPT entry used in translating the LA has PWA=1. Otherwise, it raises an EPT violation.

This prevents aliasing attacks where a GPA is reached through an unintended LA via the guest's own CR3-rooted page tables. GPV ensures that only translations through the HLAT-protected path can reach the target GPA.

#### HVPT (Windows Implementation)

HVPT is Microsoft's deployment of VT-rp:
- Live and on by default on Windows 11 24H2 and Windows Server 2025
- Requires Intel Alder Lake+ vPro-enabled hardware
- Requires VBS and HVCI to be enabled
- Protects structures for KDP, Shadow Stacks, and CFG

**What HVPT prevents:**
- Remapping attacks (CR3 table manipulation to redirect protected GVAs)
- Aliasing attacks (mapping malicious GVAs to already-mapped GPAs)

### Known Weaknesses and Potential Bypass Vectors

1. **HLAT only protects configured ranges:** Addresses not covered by the HLAT prefix size still use guest CR3 tables. The attacker might find unprotected but security-critical mappings.

2. **Restart bit fallback:** Pages with the Restart bit set during HLAT walk fall back to normal guest paging. If the hypervisor misconfigures which pages have Restart bits, an attacker could exploit the fallback.

3. **Hardware availability:** HLAT requires Intel Alder Lake+ (12th gen+) vPro. AMD has no equivalent. Systems without it have no HVPT protection.

4. **GPV not fully deployed:** Microsoft's blog states that Windows support for GPV "will come in the future." Without GPV, aliasing attacks against non-HLAT-covered pages remain possible.

5. **Remapping still works against data:** Since RW GPAs are common, data remapping (KDP bypass) is impractical only against code pages (which require W+X GPAs). However, HVPT protects KDP structures specifically.

6. **No published bypass:** As of December 2026, no public research demonstrates a bypass of properly configured HLAT/HVPT. The technology is too new for comprehensive adversarial analysis.

### Required Privileges

- N/A for bypass (none demonstrated)
- HLAT configuration requires hypervisor-level access (VTL1+)

### What It Protects

- Against PTE remapping attacks (closes the entire class for HLAT-covered ranges)
- Against aliasing attacks (with GPV)
- KDP-protected data structures
- Shadow stack pages
- CFG bitmap

### VTLZero Implementation Assessment

**Priority: HIGH (detection and documentation)**

No bypass exists. VTLZero should:
- Detect HLAT/HVPT status via CPUID and hypervisor capabilities
- Enumerate which address ranges are HLAT-protected vs. unprotected
- Identify any security-critical structures in unprotected ranges
- Document the Restart bit behavior and check for misconfiguration
- Implement data-only attack paths that work without page remapping
- Track AMD's response (or lack thereof) to VT-rp

---

## 4. SSDT Per-Process Manipulation

### Original Research

- **Outflank / Ksawery Czapczyn'ski (2026):** "PatchGuard Peekaboo: Hiding Processes on Systems with PatchGuard in 2026"
  - URL: https://www.outflank.nl/blog/2026/01/07/patchguard-peekaboo-hiding-processes-on-systems-with-patchguard-in-2026/
- **V-i-x-x (2024):** "Executing Kernel Routines via Syscall Table Hijack"
  - URL: https://github.com/V-i-x-x/win11-kernel-execution-syscall-hijack
- **Juan Sacco (2026):** "Subverting the Windows Kernel with VBS/HVCI/kCET enabled," EuskalHack 2026
  - URL: https://euskalhack.org/securitycongress2026/PDF/Subverting_Windows_Kernel_VBS_HVCI_EuskalHack2026_JuanSacco.pdf
- **0xflux (2025):** "Hells Hollow" - SSDT hooking via Alt Syscalls
  - URL: https://github.com/0xflux/Hells-Hollow
- **Exploit Pack (2025):** "Shadow SSDT Hijacking: Achieving Kernel Code Execution via Read-Write"
  - URL: https://www.exploitpack.com/blogs/news/shadow-ssdt-hijacking-to-achieve-kernel-code-execution-via-rw-primitives

### Technical Mechanism

#### PatchGuard Evasion via EPROCESS Manipulation (Outflank 2026)

PatchGuard monitors the SSDT, IDT, GDT, and critical kernel structures. The Outflank technique doesn't directly manipulate the SSDT but instead targets the EPROCESS list:

**EPROCESS unlinking:** Hiding a process means changing its `ActiveProcessLinks` `Flink` and `Blink` pointers. `PspProcessDelete` then checks that `Flink->Blink` and `Blink->Flink` point back to the entry. A failed check raises `int 29h`, producing bugcheck 0x139.

**Timing approach:** The repair runs from a `PsSetCreateProcessNotifyRoutineEx` callback, "just microseconds" before PspProcessDelete's validation. This requires a signed driver for the callback registration.

**Limitation:** SKPG (Secure Kernel PatchGuard, running in VTL1) may still detect this approach. The author describes SKPG as "largely unexplored."

#### SSDT Syscall Hijacking (V-i-x-x, Sacco 2026)

The EuskalHack 2026 talk by Juan Sacco focuses on SSDT manipulation as a data-only attack that works with VBS/HVCI/kCET enabled:

**Core principle:** VBS, HVCI, and kCET make it harder to run new kernel code or use classic ROP, but they do NOT fully protect kernel data. The system call tables (SSDT/Shadow SSDT) are data, not code, and are a deterministic, reachable part of the kernel.

**Attack flow:**
1. Use a vulnerable signed driver that exposes physical or kernel memory read/write
2. Locate the SSDT (KeServiceDescriptorTable) and identify target entries
3. Redirect syscall entries to point at existing signed kernel functions that perform the desired operation
4. Trigger the redirected syscall from user mode
5. Restore the original entry

**PatchGuard consideration:** Direct SSDT modification triggers PatchGuard. The technique works by making modifications short-lived (restore after each use) and operating within the PatchGuard scan interval.

#### Alt Syscall / Hells Hollow Technique (0xflux)

This technique hooks the SSDT via "Alt Syscalls," a mechanism in the Windows kernel for providing alternative system call handlers. Rather than modifying the global SSDT directly (which PatchGuard monitors), the technique exploits the alternative syscall dispatch path.

#### Shadow SSDT Hijacking (Exploit Pack)

Targets the Shadow SSDT (KeServiceDescriptorTableShadow), which handles win32k syscalls. The approach:
1. Create a private copy of the SSDT page via page table manipulation
2. Modify the PTE for a specific process to point at the private copy
3. Only that process sees the modified SSDT, while PatchGuard scans see the original

This per-process approach is what makes it PatchGuard-evasive: PatchGuard checks the global SSDT page at its known PFN, while the attacking process uses a different physical page via its own page tables.

### Required Privileges

- Kernel read/write primitive (via vulnerable signed driver or other exploit)
- For process notify callback approach: signed driver loading capability
- Administrative privileges (for driver loading)

### What It Bypasses

- PatchGuard (via per-process page tables or timing-based evasion)
- HVCI (data-only, no code modification)
- kCFG/kCET (no control flow diversion needed)

### Current Patch Status

- PatchGuard continues to monitor the global SSDT
- SKPG (HyperGuard in VTL1) adds additional monitoring but coverage of per-process page table manipulation is unclear
- No specific patch for the per-process page table technique
- Windows 11 24H2 adds no specific mitigation for this class

### VTLZero Implementation Assessment

**Priority: HIGH**

Data-only SSDT manipulation that evades both PatchGuard and HVCI is highly valuable. VTLZero should:
- Implement the per-process page table duplication approach for SSDT pages
- Build a catalog of useful signed kernel function targets for SSDT redirection
- Implement short-lived SSDT modifications with automatic restoration
- Monitor HyperGuard/SKPG scan patterns to identify safe modification windows
- Support both primary SSDT and Shadow SSDT (win32k) hijacking

---

## 5. Signed Driver Code Reuse Chains

### Original Research

- **Nathan Blondel / Slowerzs (2025):** KeyJumper (JOP chains in signed drivers)
  - URL: https://blog.slowerzs.net/posts/keyjumper/
- **Juan Sacco (2026):** EuskalHack talk on signed driver code reuse
  - URL: https://euskalhack.org/securitycongress2026/PDF/Subverting_Windows_Kernel_VBS_HVCI_EuskalHack2026_JuanSacco.pdf
- **cryptoplague (2025):** "The dusk of g_CiOptions: circumventing DSE with VBS enabled"
  - URL: https://blog.cryptoplague.net/main/research/windows-research/the-dusk-of-g_cioptions-circumventing-dse-with-vbs-enabled
- **afflicted.sh (2026):** HVCI state analysis
  - URL: https://afflicted.sh/blog/posts/hvci-state-2026.html
- **wesmar (2025-2026):** KVC Framework and BootBypass
  - URL: https://github.com/wesmar/kvc
  - URL: https://github.com/wesmar/BootBypass

### Technical Mechanism

#### DSE Bypass via SeCiCallbacks (Still Works on HVCI)

The `nt!SeCiCallbacks` structure is populated during `CI!CipInitialize` and is **NOT protected by KDP**. The `CiValidateImageHeader` entry at offset 0x20 from the structure base can be swapped to a function that always returns 0 (success).

**Candidate replacement functions:** Exported functions like `ZwFlushInstructionCache` or `FsRtlSyncVolumes`, which live in the same module and return 0/success without side effects.

**Address resolution technique:**
1. Pattern-scan user-space `ntoskrnl.exe` for a `lea` instruction referencing the SeCiCallbacks structure
2. Add the kernel base address (from `NtQuerySystemInformation`)
3. The entry is at a fixed offset (0x20) from the structure
4. A single arbitrary kernel write redirects the callback

**Why this works under HVCI:** SeCiCallbacks is a data pointer, not code. HVCI prevents writing/executing new code but doesn't prevent redirecting data pointers to existing signed functions. No code is modified; only a function pointer in a data structure is changed.

#### DSE Bypass via g_CiOptions Page Remapping (Pre-HVPT only)

On non-HVPT systems, `ci!g_CiOptions` is protected by KDP, which makes the physical page read-only via EPT. However:
1. KDP checks the physical page but not the virtual-to-physical translation path
2. An attacker remaps the GVA containing g_CiOptions to a different GPA with the same content but writable EPT permissions
3. Modify the value at the new GPA
4. The kernel reads the modified value through the remapped translation

**Blocked by:** HVPT on 24H2+ Intel Alder Lake systems.

#### KVC Framework Three-Method DSE Bypass

The KVC framework (wesmar) implements three DSE bypass methods that work with VBS/HVCI:
1. **g_CiOptions patch:** Direct modification (requires non-KDP or page remapping)
2. **skci.dll hijack:** Redirect the Secure Code Integrity module's validation path
3. **SeCiCallbacks redirection:** Swap the validation callback to a no-op function

Additionally implements PP/PPL manipulation for LSASS memory dumping.

The BootBypass variant operates as a `subsystem:native` application, running at boot-time for early-phase control, implementing "smart SeCiCallbacks patching" and independent Memory Integrity settings management. The KernelResearchKit variant specifically targets Windows 11 25H2.

#### IAT Modification for Indirect Call Primitive (McGarr BH 2025)

IAT (Import Address Table) indirect calls are explicitly documented as NOT protected by kCFG. The attack:
1. Make the IAT writable (via PTE manipulation if the page is read-only)
2. Corrupt an IAT entry with an arbitrary write primitive
3. Invoke the import, redirecting execution to the attacker's chosen target

**Limitation:** Import optimization with retpoline-compiled images removes indirect IAT calls in most cases, reducing the attack surface.

### Required Privileges

- Kernel read/write primitive (from vulnerable signed driver IOCTL)
- Administrative privileges for driver loading
- For page remapping approaches: virtual R/W sufficient

### What It Bypasses

- HVCI (data-only pointer modification)
- DSE (Driver Signature Enforcement)
- kCFG (IAT calls are explicitly unprotected)
- PatchGuard (SeCiCallbacks is not monitored)

### Current Patch Status

- SeCiCallbacks redirection: NO specific patch, works on Windows 11 24H2 and 25H2
- g_CiOptions remapping: Blocked by HVPT on supported hardware
- IAT modification: Partially mitigated by retpoline/import optimization
- KVC techniques: Active development, targeting current builds

### VTLZero Implementation Assessment

**Priority: CRITICAL**

SeCiCallbacks redirection is the most reliable DSE bypass that works under HVCI. VTLZero should:
- Implement SeCiCallbacks pattern scanning across Windows builds
- Catalog no-op kernel functions suitable as replacement targets
- Build an IAT modification primitive for kCFG bypass where retpoline is not used
- Integrate with JOP chains (Section 2) for full code execution

---

## 6. GodFault / PPLFault Evolution

### Original Research

- **Gabriel Landau / Elastic Security (2022-2026):** PPLFault, GodFault, Redux, ItsNotASecurityBoundary
  - PPLFault: https://github.com/gabriellandau/PPLFault
  - Redux: https://github.com/gabriellandau/Redux
  - ItsNotASecurityBoundary: https://github.com/gabriellandau/ItsNotASecurityBoundary
  - Analysis: https://www.elastic.co/security-labs/inside-microsofts-plan-to-kill-pplfault
  - Immutable Illusion: https://elastic.co/security-labs/immutable-illusion
- **Palo Alto Unit 42 (2025-2026):** PPLhost
  - URL: https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
- **R41N3RZUF477 (2025):** PPLwindow
  - URL: https://github.com/R41N3RZUF477/PPLwindow
- **Google Project Zero (2026):** "A Deep Dive into the GetProcessHandleFromHwnd API"
  - URL: https://projectzero.google/2026/02/gphfh-deep-dive.html

### Technical Mechanism

#### PPLFault (Original, 2022-2023)

PPLFault abuses the fact that page hashes aren't validated for Protected Process Light (PPL). It uses the Cloud Filter API to violate immutability of files backing SEC_IMAGE sections:
- Admin-to-PPL escalation via TOCTOU race on cloud-filtered files
- The Cloud Filter API allows modifying files that are supposedly immutable (memory-mapped as images)
- A modified DLL is loaded into a PPL process, achieving code execution at WinTcb-Light level

#### GodFault (PPL-to-Kernel, 2023)

GodFault chains from PPLFault. After achieving WinTcb-Light code execution:
- Exploits the kernel's inherent trust of WinTcb-Light processes
- Manipulates `KTHREAD.PreviousMode` from UserMode to KernelMode
- With PreviousMode set to KernelMode, system calls skip pointer validation, giving arbitrary kernel R/W

#### Redux (PPLFault successor, 2025-2026)

Redux bypasses Microsoft's PPLFault mitigation via a new TOCTOU race in Windows Code Integrity:
- Achieves arbitrary code execution as WinTcb-Light
- GodFault-Redux variant: migrates to CSRSS, then exploits `win32k!NtUserHardErrorControlCall` (from ANGRYORCHARD/Austin Hudson) to lower `KTHREAD.PreviousMode` from UserMode to KernelMode
- Can kill protected processes including MsMpEng.exe

**Current status (February 2026):**
- Windows 11 24H2: **FIXED**
- Windows Server 2025: **FIXED**
- Windows 10 Enterprise LTSC 2021 (19044.6937): **STILL FUNCTIONAL**
- Windows Server 2022 (20348.4773): **STILL FUNCTIONAL**
- Windows Server 2019 (17763.8389): **STILL FUNCTIONAL**

#### PPLwindow (Alternative PPL bypass)

Uses `GetProcessHandleFromHwnd` API to obtain handles to PPL-protected processes. Google Project Zero published a deep dive into this API in February 2026, analyzing the handle leak primitive.

#### Microsoft's Mitigation Strategy

Build 25941 (Windows Insider Canary) added a check that enables page hash validation for images on remote devices, specifically breaking PPLFault's SMB-based payload delivery:
- Files loaded from network redirectors into PPL now fail with STATUS_IN_PAGE_ERROR (0xC0000006) if hashes don't validate
- The fix has been described as "very conservative" with memory manager changes
- Previous build 25936 is the last vulnerable Insider build

The PreviousMode mitigation (spotted in Insider November 2024) has taken over 10 months without reaching GA, suggesting Microsoft is still working on deployment.

### Required Privileges

- Administrative access (for PPLFault/Redux)
- For PPLwindow: depends on the specific handle leak primitive

### What It Bypasses

- Protected Process Light (PPL) enforcement
- PreviousMode validation (for kernel R/W)
- Process protection for security-critical processes (LSASS, MsMpEng)

### Current Patch Status (Dec 2026)

- PPLFault: Patched in Insider builds, GA status uncertain for older branches
- Redux: Patched on 24H2/Server 2025, still works on Server 2019/2022 and Win10 LTSC
- PreviousMode mitigation: In Insider, not yet fully deployed to GA
- GodFault physical memory primitive: Blocked where PreviousMode mitigation is active

### VTLZero Implementation Assessment

**Priority: MEDIUM (declining relevance on latest builds)**

VTLZero should:
- Detect PreviousMode mitigation status on the target system
- Implement Redux-style TOCTOU for older Windows versions
- Monitor for new PPL bypass techniques (this is an active research area)
- Use PPL bypass as a stepping stone to kernel access when available

---

## 7. Data-Only Attacks on the Secure Kernel

### Original Research

- **Saar Amar (2020):** "Breaking VSM by Attacking Secure Kernel," Black Hat USA 2020
  - URL: https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf
- **J. Jagt (2025):** "Analysis of Windows Secure Kernel security bugs," Radboud University Master Thesis
  - URL: https://www.cs.ru.nl/masters-theses/2025/J_Jagt___Analysis_of_Windows_Secure_Kernel_security_bugs.pdf
- **Adrian Denkiewicz / Doyensec (2026):** "Playing It SFAPE: Code Execution in Isolated User Mode"
  - URL: https://blog.doyensec.com/2026/10/13/Sfape.html
- **Akamai / Ori David (2025):** "Abusing VBS Enclaves to Create Evasive Malware"
  - URL: https://www.akamai.com/blog/security-research/abusing-vbs-enclaves-evasive-malware

### Technical Mechanism

#### Secure Kernel Architecture (Amar 2020)

Hyper-V enforces Virtual Trust Levels. The Secure Kernel (securekernel.exe) runs in ring 0 of VTL1. Communication between VTL0 and VTL1 happens through:
- **Secure calls:** `IumInvokeSecureService` with system call numbers (SSCNs)
- **Normal calls:** VTL1 calling back to VTL0
- **Shared memory pages:** Mapped at fixed addresses in both VTLs with opposite permissions

#### Shared Memory Between VTLs

A shared page is mapped at a fixed address in both VTLs, with opposite permissions in each direction:
- Direction 1: VTL0 writes, VTL1 reads
- Direction 2: VTL1 writes, VTL0 reads

These regions were used as communication channels and represent an attack surface for cross-VTL data corruption.

#### Corruptible VTL1 Structures (Amar 2020)

Identified attack targets within VTL1:
1. **MDL (Memory Descriptor List) structures:** Transfer and undo MDLs in the hot-patch path
2. **Live-dump MDL linked list:** Vulnerable to list manipulation
3. **SkpgContext HyperGuard structure:** Holds a timer and a callback pointer, checks its own integrity
4. **SK pool allocations:** VS heap, LFH, and segment heaps in VTL1 can be shaped from VTL0 by making and filling holes

#### Specific Vulnerabilities Found (Amar 2020)

- **CVE-2020-0917:** Out-of-bounds write from an unvalidated MDL byte count in a secure call handler
- **CVE-2020-0918:** Design flaw in `SkmmUnmapMdl` allowing unmapping of attacker-controlled MDLs and zeroing arbitrary PTEs

**Exploitation primitives achieved:**
- Arbitrary write in VTL1
- Repeatable write-what-where
- Controlled-data read/write

From VTL1 code execution, an attacker can disable HVCI and Credential Guard by editing VTL0 EPT permissions.

#### Secure Kernel Weaknesses (Jagt 2025)

The 2025 thesis found:
- 134 Secure System Call Numbers (SSCNs) in `IumInvokeSecureService`
- Five validation checks on GPA parameters: 8-byte alignment, no overlap or page crossing, input/output pages not overlay pages, and read/write mapping by caller
- KASLR is weak in VTL1 because many addresses are fixed
- SLAT enforcement doesn't apply to VTL1 (VTL1 PTEs are the only check on VTL1 memory layout)
- Four W+X pages were found in VTL1 and changed to X-only
- A zero-day was found by reusing a vulnerable code pattern from CVE-2024-43528

#### VBS Enclave Attacks (Doyensec SFAPE 2026)

SFAPE.dll (SmartScreen Enhanced Phishing Protection) enclave attack chain:
1. Repeated-initialization write bypasses address validation, writing to host-controlled offset
2. Corrupts cached enclave base address, breaking the range check
3. TOCTOU in ClipboardInput (host-controlled buffer changed during telemetry callback) allows zeroing arbitrary VTL1 memory
4. Redirect credential-context lookup to host-controlled fake object for constrained VTL1 R/W
5. `CallEnclave` valid-target table in vertdll was writable, allowing redirection
6. `NtContinue` used for argument control via captured CONTEXT

**Patched:** CVE-2026-83498, September 2026 Patch Tuesday.

#### VBS Enclave Evasion (Akamai 2025)

VBS enclaves run in VTL1 where VTL0 code (including the kernel) cannot read their memory. Potential abuse:
- Code running in an enclave is invisible to kernel-level memory scanners
- Enclaves can access VTL0 process memory and call back into VTL0 code
- "Mirage" concept: shift payload between VTL1 and VTL0 memory to evade scans
- Currently mostly theoretical; no debuggable signed enclave module found in the wild

### Required Privileges

- Kernel-level access in VTL0 for secure call manipulation
- For enclave attacks: user-mode code execution in the host process
- Administrative privileges for most attack paths

### What It Bypasses

- VBS isolation (achieving VTL1 code execution from VTL0)
- HVCI (can be disabled from VTL1)
- Credential Guard (can be disabled from VTL1)
- Memory scanning (via enclave memory hiding)

### Detection Methods

- Monitor secure call patterns for anomalous SSCNs
- Track MDL allocation/deallocation patterns
- Monitor for unexpected enclave loading (CreateEnclave, LoadEnclaveImageW, InitializeEnclave, CallEnclave APIs)
- Watch for loaded enclave runtime DLLs (vertdll.dll, ucrtbase_enclave.dll) in processes that shouldn't use enclaves

### Current Patch Status

- CVE-2020-0917/0918: Patched
- CVE-2024-43528: Patched
- CVE-2026-83498 (SFAPE): Patched September 2026
- Vulnerable Edge enclave: May still load (possible policy oversight per Doyensec)
- Enclave abuse for evasion: No specific mitigation

### VTLZero Implementation Assessment

**Priority: HIGH**

VTLZero should:
- Implement secure call enumeration and parameter fuzzing capability
- Catalog shared VTL0/VTL1 memory regions on each Windows build
- Monitor for new enclave vulnerabilities (CVE-2026-83498 pattern)
- Implement VBS enclave loading for payload concealment (research/detection purposes)
- Build tools to identify and audit the 134 SSCN handlers for input validation bugs

---

## 8. EPT Covert Channels Between VTL0 and VTL1

### Original Research

- **Various academic papers (2018-2025):** Spectre, Foreshadow/L1TF, MDS, and their applicability to VTL boundaries
- **BandwidthBreach (2023):** "Unleashing Covert and Side Channels through Cache"
  - URL: https://arxiv.org/pdf/2306.01996
- **New Covert Channels Based on Retirement (2023)**
  - URL: https://arxiv.org/pdf/2307.12486
- **PhotoFinish (2025):** "Portable Timerless Probing of Microarchitectural Latencies"
  - URL: https://arxiv.org/pdf/2611.09879
- **Enter, Exit, Page Fault, Leak (2025):** "Testing Isolation Boundaries for Microarchitectural Leaks"
  - URL: https://arxiv.org/pdf/2507.06039

### Technical Mechanism

#### VTL Boundary and Shared Microarchitectural State

VTL0 and VTL1 share the same physical CPU core. While EPT/SLAT provides address space isolation, the following microarchitectural resources are shared and can serve as side channels:

1. **L1 Data Cache:** VTL0 and VTL1 share L1d cache. Foreshadow/L1TF showed that speculative execution can read stale L1d entries even when EPT marks them as not-present. Intel mitigated L1TF with L1d cache flushes on VM transitions, but VTL transitions may not trigger full flushes.

2. **Branch Predictor:** The BTB (Branch Target Buffer) and PHT (Pattern History Table) are shared across VTLs. Spectre v1/v2 gadgets in VTL1 code could be triggered from VTL0 by priming the branch predictor.

3. **TLB (Translation Lookaside Buffer):** VPID (Virtual Processor ID) tags TLB entries, but VTL0 and VTL1 may share the same VPID on the same logical processor. TLB-based timing can reveal VTL1 access patterns.

4. **Retirement-based channels:** CPU retirement queues, reorder buffers, and store buffers create timing variations observable cross-VTL (New Covert Channels, 2023).

5. **Cache directory (LLC):** The last-level cache is shared across all cores and VTLs. Prime+Probe on LLC can observe VTL1 cache line access patterns.

#### Foreshadow/L1TF Applicability to VBS

Foreshadow (CVE-2018-3615, CVE-2018-3620, CVE-2018-3646) demonstrated that speculative execution reads L1d cache entries even with EPT permissions revoked. For VBS:
- VTL1 secrets in L1d could potentially be read by VTL0 code speculatively
- Intel's mitigation: flush L1d on VMRESUME/VMLAUNCH
- Hyper-V's implementation: L1d flush on VTL transitions
- Remaining concern: same-core hyperthreading allows simultaneous access

#### MDS (Microarchitectural Data Sampling) Variants

RIDL, Fallout, and ZombieLoad attack internal CPU buffers:
- Store buffers shared between hyperthreads on the same core
- Line-fill buffers
- Load ports

These affect VTL isolation when VTL0 and VTL1 run on the same physical core or hyperthreads.

#### Practical Limitations

- **Noise:** Cross-VTL side channels are extremely noisy; VTL transitions are infrequent
- **Timing precision:** Kernel-mode timing is coarser than user-mode (no rdtsc in some configs)
- **Mitigations:** Modern CPUs implement hardware fixes for most transient execution attacks
- **Intel Alder Lake+:** Partial hardware fixes for many speculative execution issues

### Required Privileges

- Kernel code execution in VTL0 (for most practical side channels)
- Some cache side channels possible from user mode against VTL1

### What It Bypasses

- VTL memory isolation (information leakage only, not code execution)
- Credential Guard secret protection (if secrets can be recovered from cache)

### Current Patch Status

- Hardware mitigations in recent CPUs (12th gen+) address most variants
- Software mitigations (L1d flush, MDS buffer clearing) in Hyper-V
- Hyperthreading remains a concern (HT disabling is recommended for highest security)

### VTLZero Implementation Assessment

**Priority: LOW (information leakage only, high complexity)**

VTLZero should:
- Implement detection of hardware mitigations (via CPUID and MSR checks)
- Catalog which transient execution mitigations are active
- Note: This is primarily useful for demonstrating VTL isolation weaknesses, not for practical exploitation
- Consider LLC Prime+Probe for VTL1 access pattern analysis as the most practical approach

---

## 9. Hypervisor Attack Surface from VTL0

### Original Research

- **Rafal Wojtczuk (2016):** VBS attack surface analysis (see Section 1)
- **Microsoft TLFS:** Hypervisor Top Level Functional Specification
- **Parag Mali (2024):** "Hyper-V Enlightenments, VMBus, and the Synthetic Device Model"
  - URL: https://paragmali.com/blog/hyper-v-enlightenments-vmbus-and-the-synthetic-device-model/
- **CVE-2024-21407:** Windows Hyper-V Remote Code Execution Vulnerability
  - URL: https://nvd.nist.gov/vuln/detail/CVE-2024-21407
- **HyperMirage (NDSS 2026):** "Direct State Manipulation in Hybrid Virtual CPU Fuzzing"
  - URL: https://www.ndss-symposium.org/wp-content/uploads/2026-s1763-paper.pdf
- **Breaking Isolation (NDSS 2026):** Cross-domain hypervisor exploitation
  - URL: https://arxiv.org/pdf/2512.04260
- **J. Jagt (2025):** Secure Kernel security bugs thesis (see Section 7)

### Technical Mechanism

#### Hypercall Interface

The root partition's hypercall surface is "much larger" than non-privileged VMs:
- 14 hypercalls for non-privileged VMs
- 67 privileged hypercalls
- Additional undocumented hypercalls
- Hypercalls use VMCALL with a call code
- Three calling conventions: memory-based, register-only fast path, XMM variant (up to 112 bytes input)

The Secure Kernel dispatches secure calls by SSCN in `IumInvokeSecureService`, with 134 documented SSCNs.

#### Synthetic MSRs

Key MSRs exposed to guests:
- `HV_X64_MSR_GUEST_OS_ID` (0x40000000): Guest OS identification
- `HV_X64_MSR_HYPERCALL` (0x40000001): Hypercall page setup
- SynIC SINT registers: `HV_X64_MSR_SINT0` through `HV_X64_MSR_SINT15`
- Synthetic timer MSRs: Four per vCPU

These MSRs are intercepted by the hypervisor and represent an attack surface for malformed values.

#### CPUID Intercepts

Guests detect Hyper-V by reading CPUID leaves at 0x40000000 and above. The hypervisor intercepts these and returns synthetic data. Malformed or unexpected CPUID queries could potentially trigger bugs in the hypervisor's handling logic.

#### VP_ASSIST_PAGE and Shared Pages

The HV_VP_ASSIST_PAGE is a per-vCPU shared page maintained by the hypervisor:
- **Reference TSC page:** Contains scale and offset values for a 10 MHz clock
- **SynIC shared message page:** Per-vCPU message delivery
- **SynIC shared event page:** Per-vCPU event flags

These pages are writable by the guest and read by the hypervisor, making them parsing targets.

#### VMBus Attack Surface

VMBus channels provide host-guest communication:
- **Ring buffers:** Each channel has two unidirectional rings with a 4 KiB header page and payload region
- **GPADLs (Guest Physical Address Descriptor Lists):** Shared memory up to ~1280 MiB
- **Double-mapping:** Rings are mapped in the guest's kernel address space

The main risk: host-side VSPs (Virtual Service Providers) run in the root partition's kernel and parse guest-controlled bytes from the rings in C/C++. Memory-safety bugs in parsers are structural.

#### Specific Hyper-V Vulnerabilities

**CVE-2024-21407 (Critical, March 2024):** Windows Hyper-V Remote Code Execution. CVSS 8.1. Required an authenticated attacker to send specially crafted file operation requests to the VM's hardware. Network-based attack vector.

**CVE-2017-0075, CVE-2021-28476 (vmswitch.sys):** Parser bugs in the VMBus network switch virtual device.

**LabGuy94 Hyper-V DMA attack:** Runtime hijack via disk-DMA to Hyper-V. IOMMU is the only control; HVPT and kCET don't address it.

#### OpenVMM/OpenHCL Rust Rewrite

Microsoft's response to the structural memory-safety problem in VMBus parsers is rewriting them in Rust (OpenVMM/OpenHCL). This reduces but doesn't eliminate the VMBus attack surface.

### Required Privileges

- Kernel-level access in VTL0 (for most hypercall attacks)
- For VMBus attacks: kernel access in a guest VM
- For CPUID/MSR attacks: kernel access

### What It Bypasses

- VBS isolation (if hypervisor is compromised)
- All VTL-based protections (hypervisor is the root of trust)
- HVCI, Credential Guard, Secure Boot (all depend on hypervisor integrity)

### Current Patch Status

- CVE-2024-21407: Patched March 2024
- OpenVMM/OpenHCL rewrite: Ongoing, reduces future parser bugs
- Hypercall interface: Continuously hardened but attack surface remains large

### VTLZero Implementation Assessment

**Priority: MEDIUM-HIGH (for comprehensive VBS security analysis)**

VTLZero should:
- Enumerate all accessible hypercalls from VTL0 and test parameter validation
- Build a synthetic MSR fuzzer for edge cases
- Monitor VMBus ring buffer parsing for memory safety issues
- Catalog GPADL shared memory regions as potential data corruption targets
- Track OpenVMM adoption (Rust parser reduces but doesn't eliminate surface)

---

## 10. WDAC / CI Policy Manipulation

### Original Research

- **Gabriel Landau / Elastic (2024):** ItsNotASecurityBoundary DSE bypass
  - URL: https://github.com/gabriellandau/ItsNotASecurityBoundary
- **SafeBreach (2024):** "Windows Downdate" downgrade attacks
  - URL: https://www.safebreach.com/blog/update-on-windows-downdate-downgrade-attacks/
- **Jonathan Beierle (2024-2025):** "Weaponizing WDAC: Killing the Dreams of EDR" and "A Nightmare on EDR Street"
  - URL: https://beierle.win/2024-12-20-Weaponizing-WDAC-Killing-the-Dreams-of-EDR/
  - URL: https://beierle.win/2025-08-28-A-Nightmare-on-EDR-Street-WDACs-Revenge/
- **Truesec (2025):** "New WDAC Exploit Technique"
  - URL: https://www.truesec.com/hub/blog/new-wdac-exploit-technique-leveraging-policies-to-disable-edrs-and-evade-detection

### Technical Mechanism

#### ItsNotASecurityBoundary DSE Bypass

The technique is a False File Immutability (FFI) class vulnerability:
- **TOCTOU race in catalog parsing:** A time-of-check to time-of-use race in `ci.dll`'s security catalog parsing
- **Downgrade vector:** The attacker downgrades `ci.dll` to an unpatched version on a fully patched Windows 11 23H2 machine
- **VBS interaction:** When VBS is running, catalog parsing moves to `skci.dll`, which parses catalogs more securely. This means the bypass works only when VBS is NOT active, or when the VTL0 ci.dll path can be reached before skci.dll validates

**CVE-2024-21302:** Patched because it crossed a security boundary. The Windows Update takeover was reported but NOT patched because Microsoft doesn't treat kernel code execution by an Administrator as a security boundary.

**Mitigation:** Enable VBS with the UEFI lock and the "Mandatory" flag.

#### Windows Downdate Attack (SafeBreach 2024)

The Windows Update process can be manipulated to downgrade individual system components:
- Target: ci.dll, ntoskrnl.exe, and other security-critical binaries
- Replace current versions with older, vulnerable versions
- The downgraded components still appear as properly signed
- The system reports as "fully patched" despite running vulnerable components

#### WDAC Policy Weaponization (Beierle 2024-2025)

WDAC policies can be deployed maliciously to block EDR from loading:
- A custom WDAC policy can block specific EDR drivers and DLLs
- Policies are stored as SIPolicy.p7b files in the Code Integrity directories
- With administrative access, an attacker can deploy a restrictive policy that allows their tools but blocks security software
- Domain-wide deployment possible through Group Policy
- MITRE ATT&CK T1562 (Impair Defenses)

**Detection challenges:**
- Detecting malicious WDAC policies is difficult
- Monitoring writes to CodeIntegrity locations is the most practical starting point

**Mitigations:**
- Enforce WDAC through Group Policy so locally overwritten policies get replaced
- Deploy audit-mode WDAC if full enforcement isn't feasible
- Restrict who can modify code integrity folders, SMB shares, and GPOs
- Use LAPS and least privilege

#### CI Policy Format and Manipulation

SIPolicy.p7b is a PKCS#7 signed policy file:
- Contains rules for allowed/denied signers, file hashes, and publishers
- Stored in `%windir%\System32\CodeIntegrity\`
- Can be deployed via Group Policy, MDM, or direct file placement
- Unsigned policies can be used in audit mode

Catalog manipulation:
- Security catalogs (.cat files) contain hashes of trusted files
- Adding entries to catalogs can whitelist arbitrary binaries
- With admin access, catalogs can be modified in `%windir%\System32\CatRoot\`

### Required Privileges

- Administrative access (for ci.dll downgrade and WDAC policy deployment)
- Domain admin (for Group Policy-based WDAC deployment)
- VBS must be disabled for ci.dll downgrade path

### What It Bypasses

- DSE (Driver Signature Enforcement) via ci.dll downgrade
- EDR protection (via WDAC policy weaponization)
- Code Integrity enforcement (via catalog manipulation)

### Current Patch Status

- CVE-2024-21302 (ci.dll downgrade): Patched
- Windows Update manipulation: NOT patched (admin-to-kernel not a security boundary per Microsoft)
- WDAC policy weaponization: By design, not a vulnerability
- Catalog manipulation: No specific mitigation

### VTLZero Implementation Assessment

**Priority: MEDIUM**

VTLZero should:
- Detect WDAC enforcement status and policy configuration
- Check for VBS UEFI lock and Mandatory flag
- Enumerate installed WDAC policies and identify gaps
- Build capability to identify downgraded system components
- Note: Many of these attacks require admin and work only without VBS, limiting relevance for VTLZero's target scenario

---

## Cross-Technique Synthesis: Recommended Attack Chains for VTLZero

### Chain 1: Full Code Execution on HVCI + kCET Systems (Most Advanced)

1. **Entry:** Vulnerable signed driver IOCTL for kernel R/W
2. **DSE Bypass:** SeCiCallbacks redirection (Section 5)
3. **Code Execution:** JOP chain via longjmp entry point (Section 2)
4. **Persistence:** Per-process SSDT manipulation (Section 4)

**Blocked by:** HVPT/HLAT (for PTE-based steps), but SeCiCallbacks + JOP works independently

### Chain 2: Data-Only Privilege Escalation (Most Reliable)

1. **Entry:** Kernel vulnerability giving R/W primitive (e.g., CVE-2024-30085)
2. **Escalation:** Token manipulation via data-only exploit (no code execution needed)
3. **DSE Bypass:** SeCiCallbacks swap to load unsigned driver
4. **Post-exploitation:** SSDT hijacking for persistent control

**Works on:** All current Windows 11 24H2 builds with HVCI

### Chain 3: VTL1 Compromise (Most Impactful)

1. **Entry:** Identify VBS enclave vulnerability (SFAPE pattern)
2. **VTL1 Access:** Enclave exploitation for IUM code execution
3. **Impact:** Disable HVCI/Credential Guard from VTL1 EPT modification
4. **Fallback:** Secure call fuzzing for new VTL0-to-VTL1 bugs

**Risk:** Requires 0day in enclave DLLs

### Priority Matrix for VTLZero Implementation

| Technique | Feasibility 24H2 | Impact | Implementation Priority |
|---|---|---|---|
| JOP/longjmp kCET bypass | HIGH | CRITICAL | P0 |
| SeCiCallbacks DSE bypass | HIGH | CRITICAL | P0 |
| Per-process SSDT manipulation | HIGH | HIGH | P1 |
| Data-only token escalation | HIGH | HIGH | P1 |
| BusterCall PFN swap (non-HLAT) | MEDIUM | HIGH | P1 |
| Secure call fuzzing (VTL1) | MEDIUM | CRITICAL | P1 |
| HVPT/HLAT detection + enumeration | HIGH | MEDIUM | P1 |
| VBS enclave attack tooling | LOW-MEDIUM | CRITICAL | P2 |
| Hypervisor attack surface tools | MEDIUM | CRITICAL | P2 |
| EPT side channels | LOW | LOW | P3 |
| WDAC policy analysis | MEDIUM | MEDIUM | P3 |
| PPLFault/Redux (older builds) | LOW (patched) | MEDIUM | P3 |

---

## References Summary

### Primary Research Sources

1. Wojtczuk, R. (2016). "Analysis of the Attack Surface of Windows 10 VBS." Black Hat USA 2016.
2. Amar, S. (2020). "Breaking VSM by Attacking Secure Kernel." Black Hat USA 2020.
3. Tanda, S. (2023). "Intel VT-rp Part 1 and Part 2." tandasat.github.io.
4. Tanda, S. (2024). "CVE-2024-21305: Hunting down the HVCI bug in UEFI." tandasat.github.io.
5. Blondel, N. / Slowerzs (2025). "Code reuse in the age of kCET and HVCI." (KeyJumper)
6. Aulnette, Jullian / Synacktiv (2025). "Analyzing the Windows kernel shadow stack mitigation." SSTIC 2025.
7. McGarr, C. (2025). "Out Of Control: How KCFG and KCET Redefine Control Flow." Black Hat USA 2025.
8. Landau, G. / Elastic (2022-2026). PPLFault, GodFault, Redux, ItsNotASecurityBoundary.
9. Sacco, J. (2026). "Subverting the Windows Kernel with VBS/HVCI/kCET enabled." EuskalHack 2026.
10. Denkiewicz, A. / Doyensec (2026). "Playing It SFAPE: Code Execution in Isolated User Mode."
11. David, O. / Akamai (2025). "Abusing VBS Enclaves to Create Evasive Malware."
12. Jagt, J. (2025). "Analysis of Windows Secure Kernel security bugs." Radboud University.
13. zer0condition (2024). BusterCall HVCI bypass. GitHub.
14. wesmar (2025-2026). KVC Framework and BootBypass. GitHub.
15. Mali, P. (2024). "Hyper-V Enlightenments, VMBus, and the Synthetic Device Model."
16. afflicted.sh (2026). "HVCI, and how far down a SYSTEM shell actually gets you."
17. cryptoplague (2025). "The dusk of g_CiOptions: circumventing DSE with VBS enabled."
18. Microsoft (2024). "Protecting linear address translations with HVPT."
19. SafeBreach (2024). "Update on Windows Downdate."
20. Beierle, J. (2024-2025). "Weaponizing WDAC" and "A Nightmare on EDR Street."
21. Outflank (2026). "PatchGuard Peekaboo."
22. ExploitReversing (2026). "Data-Only Windows Kernel Exploitation." POC 2026.
23. VMCALL.IO (2025). "Porting a Windows Kernel data-only exploit technique to 24H2."

---

## APPENDIX D: Coordinator Review - Additional Findings (Dec 2026)

### KeyJumper Deep Dive (Slowerzs blog, confirmed)
- longjmp is a valid kCFG call target; its internal helper restores saved registers and jumps to saved RIP without CFG check
- Attacker needs control of first argument (points to saved context / jmp_buf)
- KeCheckStackAndTargetAddress constraints: new RIP must be kernel address, new RSP must be within current thread's kernel stack bounds
- kCET checks return addresses against shadow stack but NOT where they were originally pushed (architectural gap exploited by JOP chain)
- Chain saves rax after each call to memory and reuses it later, pivots between payload segments
- Demo: admin-to-kernel keylogger via win32k session-state function + keyboard-state map + MDL mapping to userland
- Offsets in include/jop/offsets.h, hardcoded for Windows 11 22H2 build 22261.4890
- GitHub: https://github.com/Slowerzs/KeyJumper

### Synacktiv SSTIC 2025 (PDF confirmed)
- Paper title: "Analyzing the Windows kernel shadow stack mitigation"
- kCET activation: nt!KiInitializeKernelShadowStacks sets CR4.CET bit 23, configures IA32_S_CET MSR (SH_STK_EN bit)
- Globals: nt!KiKernelCetEnabled, nt!KiKernelCetAuditModeEnabled
- Shadow stack allocation in nt!KeInitThread
- Confirmed: "JOP gadgets can still be used (they do not modify the stack)"

### V-i-x-x Syscall Table Hijack (GitHub, confirmed)
- Temporarily hijacks KiServiceTable (SSDT) for kernel code execution
- Claims bypass of: kCFG, kCET, W^X, hypervisor protections, VBS
- "No KCET violations, as we are not overwriting any return addresses in the stack"
- Can chain multiple ROP gadgets through hijacked syscall entry

### EuskalHack 2026 - Juan Sacco (confirmed via PDF + multiple sources)
- Talk: "Subverting the Windows Kernel with VBS/HVCI/kCET enabled"
- Live demo: SYSTEM access on fully updated Windows 11 with VBS/HVCI/kCET
- Techniques: SSDT hijack, Shadow SSDT hijack, token manipulation
- All data-only: "No new kernel code, No ROP stack, Data mutation only"
- Presented again at Hack.lu 2026 as workshop: "Kernel Primitives to Code Execution on Windows 11 VBS/HVCI/kCET"
- PDF: https://euskalhack.org/securitycongress2026/PDF/Subverting_Windows_Kernel_VBS_HVCI_EuskalHack2026_JuanSacco.pdf

### Outflank PatchGuard Peekaboo (Jan 2026, confirmed)
- Key finding: "Data manipulation is the only viable path" under HVCI
- IDT is marked read-only through EPT (hook impossible from VTL0)
- PatchGuard does NOT monitor function pointers in kernel data sections or heap
- EPROCESS unlinking with microsecond-window repair demonstrated

### KVC Framework (WESMAR, 2025-2026, confirmed)
- Three DSE bypass modes on HVCI/VBS systems:
  1. Direct g_CiOptions patch (offline semantic probe, no PDB, no network)
  2. SeCiCallbacks redirection via ZwFlushInstructionCache (--safe, PatchGuard-compatible)
  3. HVCI-aware path: skci.dll rename + RunOnce (one reboot)
- "Next-Generation DSE Bypass": PatchGuard-safe SeCiCallbacks/ZwFlushInstructionCache redirection
- Heuristic kernel offset scanner: FindKernelOffsetsLocally (three independent passes)
- BootBypass: native subsystem app executing during boot, patches SeCiCallbacks before Defender loads
- Also includes PP/PPL manipulation for LSASS dumping
- 351 GitHub stars, actively maintained
- URLs: https://github.com/wesmar/kvc, https://github.com/wesmar/BootBypass, https://kvc.pl

### BTR Reforged (Check Point, Jiří Vinopal, BH USA 2026 + DEF CON 34)
- BTR.sys = Microsoft Defender Boot-Time Removal driver (signed, present on every Windows machine)
- RC4-encrypted transaction format with same hardcoded key across 18 signed builds (Windows 7 through 11 25H2)
- "Golden Window": ~3.5 minutes where filesystem is writable but Defender user-mode services haven't loaded
- Operations: arbitrary Ring 0 file delete, registry delete, file rename
- BTR_CLI PoC: constructs valid encrypted payloads to instruct BTR.sys
- Live demo at Black Hat: wiped full Defender stack off patched Windows 11 25H2 with Tamper Protection ON
- BTR.sys dropped by MpEngine.dll with randomized filename, reads config from Alternate Data Stream
- No CVE assigned, no patch planned by Microsoft
- Requires: local admin + SeLoadDriverPrivilege
- Detection: Sysmon EventIDs 6 (driver load), 11 (file create), 12/13 (registry), 15 (ADS), 23 (file delete)
- URL: https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/

### Windows Recall Enclaves (confirmed via Doyensec + multiple sources)
- Three Recall enclave DLLs: snapshot_support.dll, settings_support.dll, storage_support.dll
- storage_support.dll contains complete database schema (CREATE TABLE statements in plaintext strings)
- VBS enclave described as "rock solid" by security researchers
- Weakness is in the rendering pipeline (VTL0 side), not the enclave itself
- TotalRecall tool (xaitax) extracts data from the rendering process, not the enclave
- Enclave uses AES-256-GCM with sealed keys, TPM + VBS-linked protections
- High-value BYOVE target if vulnerable version found (handles all user screenshots)
