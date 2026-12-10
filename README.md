<p align="center">
<pre>
            ____   ____  ______  __     ______                    
            \   \ /   / |      ||  |   |      \                   
             \   V   /  |   o  ||  |   |   /  /___  _ __  ___     
              \     /   |      ||  |___|      \/ _ \| '__|/ _ \    
               \   /    |  ||  ||      |   o   | __/| |  | (_) |   
                \_/     |__||__||______|______/ \___||_|   \___/   
                                                                   
        =====================================================
              Windows VBS Security Assessment Framework
        =====================================================
</pre>
</p>

<p align="center">
  <b>Systematic security assessment of Windows Virtualization-Based Security for red teams and security researchers</b>
</p>

<p align="center">
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg?logo=windows" alt="Platform: Windows x64"></a>
  <a href="#building"><img src="https://img.shields.io/badge/Language-C-00599C.svg?logo=c" alt="Language: C"></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/Requires-Admin-red.svg" alt="Requires: Admin"></a>
  <a href="#modules"><img src="https://img.shields.io/badge/Modules-11-brightgreen.svg" alt="Modules: 11"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> |
  <a href="#features">Features</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#example-output">Output</a> |
  <a href="#modules">Modules</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#usage">Usage</a> |
  <a href="#research-references">Research</a>
</p>

---

## Overview

**VTLZero** is a Windows Virtualization-Based Security (VBS) assessment framework that gives red teams and security researchers structured visibility into the hypervisor-enforced boundary that separates VTL0 (the normal OS kernel) from VTL1 (the Secure Kernel). It enumerates the full VBS stack, probes isolation boundaries, analyzes HVCI enforcement gaps, maps the Secure Kernel attack surface, catalogs data-only bypass techniques, and produces scored assessment reports with actionable findings.

VBS is now enabled by default on Windows 11 and increasingly deployed across enterprise environments. Every red team engagement hits this boundary, yet no open-source framework exists to systematically assess it. Defenders assume VBS provides airtight isolation. VTLZero tests that assumption.

Think of it as **BloodHound for the hypervisor boundary**: where BloodHound maps Active Directory attack paths, VTLZero maps the attack surface between the normal kernel and the Secure Kernel, identifying where VBS protections are strong, where they degrade, and where they break.

### Why VTLZero Exists

VBS fundamentally changed the Windows threat model. Techniques that worked for a decade (kernel driver loading, LSASS memory dumping, runtime code patching) are blocked or degraded when VBS is properly deployed. But "properly deployed" is doing a lot of heavy lifting in that sentence.

- **HVCI enforcement has gaps.** The driver blocklist covers fewer than half of known vulnerable drivers. BYOVD remains viable on most deployments.
- **Credential Guard is not airtight.** The Remote Credential Guard protocol exposes NTLMv1 responses, and architectural limitations mean some credential operations still traverse the VTL boundary.
- **Data-only attacks bypass W^X enforcement.** HVCI prevents code injection, but kernel data structure manipulation (token swaps, callback overwrites, PTE modification) operates entirely within writable memory.
- **VBS Enclaves can be weaponized.** Defensive features become offensive tools when attackers load their own enclave code into the VTL1 isolation boundary.
- **VBS can be downgraded.** Missing UEFI locks, BCD manipulation, and registry persistence create paths to disable VBS entirely on many deployments.

VTLZero provides the systematic assessment methodology that turns "VBS is enabled, now what?" into actionable intelligence.

## Features

| Module | Command | Description |
|--------|---------|-------------|
| **Enumerate** | `vtlzero enum` | Full VBS/HVCI/Credential Guard/Secure Boot/TPM enumeration and configuration audit |
| **Probe** | `vtlzero probe` | VTL boundary probing, Credential Guard isolation testing, secure process integrity checks |
| **Hypercall** | `vtlzero hypercall` | Hyper-V hypercall interface exploration and privilege bitmap enumeration |
| **Blocklist** | `vtlzero blocklist` | HVCI driver blocklist coverage analysis, gap identification, and BYOVD surface mapping |
| **Credential Guard** | `vtlzero credguard` | Credential Guard deployment analysis, RCG NTLMv1 exposure testing, isolation scoring |
| **Enclave** | `vtlzero enclave` | VBS Enclave enumeration, loaded enclave analysis, and BYOVE attack surface assessment |
| **Downgrade** | `vtlzero downgrade` | VBS downgrade vector detection, disablement path analysis, persistence opportunity mapping |
| **Data-Only** | `vtlzero dataonly` | Data-only kernel attack catalog with mitigation detection and feasibility scoring |
| **Secure Kernel** | `vtlzero securekernel` | Secure Kernel SSCN catalog, VTL1 entry point mapping, and attack surface analysis |
| **Trustlet** | `vtlzero trustlet` | IUM trustlet enumeration, signer analysis, and VTL0-to-VTL1 communication mapping |
| **Assess** | `vtlzero assess` | **Flagship.** Comprehensive security posture assessment with cross-module scoring |

Additional meta-commands:

| Command | Description |
|---------|-------------|
| `vtlzero all` | Run every module sequentially (raw output, no scoring) |

## What's New in v2.0

VTLZero v2.0 expands from 5 modules to 11, adding six new assessment dimensions based on deep R&D into VBS attack surface areas that the original release did not cover:

| New Module | Why It Matters |
|------------|----------------|
| `enclave` | VBS Enclaves can be weaponized for evasion (Akamai DEF CON 33). No tool previously enumerated the BYOVE attack surface. |
| `downgrade` | Many VBS deployments can be disabled without physical access. This module finds the specific downgrade paths. |
| `dataonly` | HVCI blocks code injection but not data-only attacks. This module catalogs which primitives work on the target. |
| `securekernel` | The Secure Kernel accepts calls from VTL0 through SSCNs. This module maps which entry points are reachable and historically vulnerable. |
| `trustlet` | IUM trustlets in VTL1 communicate with VTL0 via ALPC. This module maps the communication channels and their exposure. |
| `assess` | Complete rewrite. Correlates findings across all 9 distinct modules with weighted scoring across 10 security dimensions. |

The `all` command runs every module sequentially for raw output collection. The `credguard` command provides a direct entry point for Credential Guard analysis.

## Quick Start

```bash
# Clone the repository
git clone https://github.com/ring0shady/VTLZero.git
cd VTLZero

# Build (requires MSVC Build Tools or Visual Studio 2022)
build.bat

# Run a full assessment (requires local administrator)
VTLZero.exe assess

# Or run individual modules
VTLZero.exe enum
VTLZero.exe blocklist
VTLZero.exe enclave
VTLZero.exe securekernel

# Run everything with JSON output
VTLZero.exe all --json
```

> **Note**: VTLZero must be run as a local administrator. Some probing operations require SYSTEM-level access and will be skipped if unavailable.

## Example Output

### Full Assessment (`VTLZero.exe assess`)

```
VTLZero v2.0.0 - Windows VBS Security Assessment Framework
===========================================================

[*] Target: YOURPC (Windows 11 Enterprise 24H2 Build 26100)
[*] Running as: YOURPC\Administrator (Elevated)

================== FULL SECURITY POSTURE ASSESSMENT ==================

[*] Running comprehensive assessment across all modules

  [*] Phase 1/9: VBS Enumeration
      Virtualization-Based Security .... Enabled (Running)
      HVCI Policy Mode ................. Enforced
      Credential Guard ................. Enabled (Running)
      Secure Boot ...................... Enabled (UEFI)
      TPM Version ...................... 2.0
  [+] VBS Enumeration .............. Done (45.2 ms)

  [*] Phase 2/9: Credential Guard
      LsaIso.exe Process .............. Running (PID 892)
      Isolation Level .................. Hardware-backed
      RCG ALPC Port ................... Available
      NTLMv1 via RCG .................. OBTAINABLE [!]
  [+] Credential Guard ............. Done (128.7 ms)

  [*] Phase 3/9: Hypercall Interface
      Hypervisor Vendor ................ Microsoft Hv
      VTL0 Accessible Hypercalls ....... 23 / 187
      Undocumented Indices ............. 4 respond
  [+] Hypercall Interface .......... Done (892.3 ms)

  [*] Phase 4/9: Driver Blocklist
      Blocklist Entries ................ 521 hashes, 47 signers
      Drivers NOT on blocklist ......... 726 (58.2%) [!]
      WRMSR-capable not blocked ........ 34 [!]
  [+] Driver Blocklist ............. Done (1204.5 ms)

  [*] Phase 5/9: VBS Enclaves
      Enclave Support .................. Available (VBS-based)
      Loaded Enclaves .................. 2 detected
      BYOVE Candidates ................ 3 exploitable [!]
  [+] VBS Enclaves ................. Done (67.1 ms)

  [*] Phase 6/9: Downgrade Detection
      UEFI Lock ....................... Enabled
      BCD Manipulation ................ Restricted
      Registry Persistence ............ 2 vectors found [!]
  [+] Downgrade Detection .......... Done (34.8 ms)

  [*] Phase 7/9: Data-Only Attacks
      Token Swap ...................... Viable (no KDP)
      Callback Overwrite .............. Viable [!]
      PTE Manipulation ................ Mitigated (KVA Shadow)
      DKOM ............................. Viable [!]
  [!] Data-Only Attacks ............ Done with warnings (156.4 ms)

  [*] Phase 8/9: Secure Kernel
      SSCN Table Entries .............. 73 secure syscalls
      VTL0-Reachable Calls ............ 31
      Known Vuln Patterns ............. 2 matches [!]
  [+] Secure Kernel ................ Done (412.6 ms)

  [*] Phase 9/9: IUM Trustlets
      Running Trustlets ............... 4
      Trustlet Signers ................ Microsoft (3), Third-party (1)
      ALPC Attack Surface ............. 7 channels mapped
  [+] IUM Trustlets ................ Done (89.2 ms)

================== ASSESSMENT SUMMARY ==================

  Overall VBS Security Score: 64 / 100 (MODERATE)

  Category Scores:
    VBS Configuration .................. 95/100  (STRONG)
    HVCI Enforcement ................... 85/100  (STRONG)
    Credential Guard Isolation ......... 55/100  (MODERATE)  [!]
    Driver Blocklist Coverage .......... 42/100  (WEAK)      [!]
    Secure Boot Chain .................. 90/100  (STRONG)
    Enclave Security ................... 60/100  (MODERATE)  [!]
    Downgrade Resistance ............... 70/100  (MODERATE)
    Data-Only Attack Surface ........... 35/100  (WEAK)      [!]
    Secure Kernel Exposure ............. 68/100  (MODERATE)
    Trustlet Isolation ................. 75/100  (STRONG)

================== FINDINGS ============================

  [CRITICAL] 0 findings
  [HIGH]     3 findings
  [MEDIUM]   5 findings
  [LOW]      4 findings
  [INFO]     8 findings

  HIGH Findings:
  +---------------------------------------------------------+
  | H-01: NTLMv1 exposure via Remote Credential Guard       |
  |       CVSSv3: 7.4 | Credential Guard bypass path        |
  |       Ref: SpecterOps "Catching Credential Guard         |
  |       Off Guard" (Oct 2025)                              |
  +---------------------------------------------------------+
  | H-02: 34 WRMSR-capable drivers absent from blocklist    |
  |       CVSSv3: 7.8 | HVCI bypass via BYOVD               |
  |       Can disable HVCI enforcement at runtime            |
  +---------------------------------------------------------+
  | H-03: 3 data-only attack primitives viable (no KDP)     |
  |       CVSSv3: 7.5 | HVCI W^X bypass via data            |
  |       Token swap, callback overwrite, DKOM all viable    |
  +---------------------------------------------------------+

  MEDIUM Findings:
  +---------------------------------------------------------+
  | M-01: NTLMv1 not restricted in Credential Guard config  |
  |       Enables downgrade attacks against isolated creds   |
  +---------------------------------------------------------+
  | M-02: 189 OEM drivers with R/W primitives not blocked   |
  |       Expands BYOVD attack surface significantly         |
  +---------------------------------------------------------+
  | M-03: 3 BYOVE-exploitable enclave images available      |
  |       VBS Enclaves weaponizable per Akamai research      |
  +---------------------------------------------------------+
  | M-04: 2 Secure Kernel vuln patterns match loaded SK      |
  |       Cross-ref with Radboud thesis findings             |
  +---------------------------------------------------------+
  | M-05: 2 registry-based VBS downgrade vectors present    |
  |       Downgrade to audit mode possible with admin        |
  +---------------------------------------------------------+

[*] Assessment complete in 3041.8 ms.
[*] Full report written to: vtlzero_report_20261206_143052.json
[*] Summary written to:     vtlzero_report_20261206_143052.txt
```

### Enclave Enumeration (`VTLZero.exe enclave`)

```
================== VBS ENCLAVE ENUMERATION ==================

  VBS Enclave Support .............. Available (VBS-based)
  Enclave API Version .............. 2
  Enclave Feature Set:
    CreateEnclave .................. Supported
    LoadEnclaveImage ............... Supported
    InitializeEnclave .............. Supported
    CallEnclave .................... Supported
    TerminateEnclave ............... Supported

  Loaded Enclaves:
    mssign32.dll (enclave) ......... Microsoft / SHA-256 signed
    contoso_secure.dll ............. Third-party / test-signed [!]

  Enclave Signer Policy:
    WDAC Enclave Policy ............ Not configured [!]
    Enclave DLL allowlist .......... Empty (any signed enclave loads)

  [!] FINDING: No WDAC enclave loading policy configured
      Any properly signed VBS enclave DLL can be loaded.
      An attacker with code execution can load a custom
      enclave for evasion (Akamai DEF CON 33 research).

  BYOVE Assessment:
    Exploitable enclaves found ..... 3
    Attack viability ............... HIGH
```

### Data-Only Attack Assessment (`VTLZero.exe dataonly`)

```
================== DATA-ONLY ATTACK ASSESSMENT ==================

  HVCI Enforcement ................. Active (W^X on kernel pages)
  Kernel Data Protection (KDP) ..... Not enabled [!]
  Kernel CET (KCET) ............... Not enabled [!]
  KVA Shadow ....................... Enabled

  Attack Viability:
  +---------------------+--------------------------+----------+
  | Attack Class        | Primitive                | Status   |
  +---------------------+--------------------------+----------+
  | Token swap          | EPROCESS.Token           | VIABLE   |
  | Callback overwrite  | PsCallback*              | VIABLE   |
  | Object type abuse   | TYPE_INDEX               | VIABLE   |
  | PTE manipulation    | Self-ref PML4            | MITIGATED|
  | DKOM                | ActiveProcessLinks       | VIABLE   |
  +---------------------+--------------------------+----------+

  [!] FINDING: 4 of 5 data-only attack classes viable
      Kernel Data Protection (KDP) is not enabled on this
      system. Token swap, callback overwrite, object type
      abuse, and DKOM attacks can achieve privilege escalation
      under HVCI enforcement without code injection.

  [*] PTE manipulation mitigated by KVA Shadow (Meltdown fix).
```

### Secure Kernel Analysis (`VTLZero.exe securekernel`)

```
================== SECURE KERNEL ATTACK SURFACE ==================

  Secure Kernel Version ............ 10.0.26100.2314
  SSCN Table Entries ............... 73 secure syscalls
  Secure Service Table ............. 73 handlers mapped
  VTL0-Reachable Entry Points ...... 31

  SSCN Categories:
    Memory management .............. 12 calls
    Process/thread management ...... 8 calls
    Key management ................. 6 calls
    Enclave management ............. 5 calls
    Device management .............. 4 calls
    Other .......................... 38 calls

  SKCI Callback Surface:
    CI validation callbacks ........ 4 registered
    Image load callbacks ........... 2 registered

  Known Vulnerability Pattern Matches:
    [!] 2 SSCN handlers share code patterns with
        previously patched vulnerabilities (CVE-2020-*)
        Cross-ref: Radboud thesis Section 4.3

  [*] 42 SSCN handlers are restricted to VTL1-only callers.
  [*] 31 handlers accept calls from VTL0 and form the
      primary Secure Kernel attack surface.
```

## Modules

### `enum` - VBS Enumeration

The `enum` module performs a comprehensive audit of the target system's Virtualization-Based Security configuration. It queries the hypervisor presence, VBS enablement state, security properties (Secure Boot, DMA protection, UEFI lock), HVCI enforcement mode, Credential Guard status, TPM version and PCR configuration, and Secure Boot key enrollment.

Under the hood, it reads from `Win32_DeviceGuard` WMI class, the `SYSTEM\CurrentControlSet\Control\DeviceGuard` registry path, direct CPUID checks for hypervisor vendor and feature leaves, and NtQuerySystemInformation with `SystemSecureBootInformation` and `SystemCodeIntegrityInformation` classes. It also validates the Secure Boot policy by parsing the UEFI variable store for PK, KEK, DB, and DBX entries.

Red teamers use this module as the first step of any engagement against a VBS-protected target. It tells you exactly what you are up against: whether HVCI is in audit mode versus enforced, whether Credential Guard is hardware-backed or running in a degraded configuration, whether Secure Boot is actually preventing boot-level attacks, and whether the TPM attestation chain is intact.

### `probe` - VTL Boundary Probing

The `probe` module actively tests the isolation boundary between VTL0 and VTL1. It attempts controlled memory access across the VTL boundary, validates that SLAT (Second-Level Address Translation) enforcement is preventing VTL0 from reading VTL1 memory, tests Credential Guard process isolation by attempting to access the LsaIso.exe address space, and verifies that HVCI is blocking unsigned code execution in kernel mode.

The probing is designed to be non-destructive. It uses structured exception handling to catch expected access violations and page faults, measuring the enforcement response rather than attempting to bypass it. The module also tests the Remote Credential Guard protocol interface for the NTLMv1 exposure documented by SpecterOps, checking whether the ALPC port is accessible and whether NTLMv1 responses to static challenges can be obtained.

### `hypercall` - Hypercall Interface Exploration

The `hypercall` module enumerates the Hyper-V hypercall interface accessible from VTL0. It identifies which of the documented (and undocumented) hypercalls are available to the VTL0 kernel, maps the privilege bitmap, and determines what operations VTL0 can request from the hypervisor.

The module issues hypercalls through the `HvCallGetVpRegisters` interface and related entry points, using the documented Hyper-V TLFS (Top-Level Functional Specification) as a baseline. It catalogs accessible versus restricted calls, paying particular attention to calls related to VTL management (`HvCallModifyVtlProtectionMask`, `HvCallEnablePartitionVtl`), memory management, and virtual processor state.

For red teams, this module maps the precise set of operations that VTL0 can request from the hypervisor, an essential input for evaluating whether the hypervisor itself can be leveraged as an attack vector. The output feeds directly into understanding whether attacks like the "Download More RAM" memory aliasing technique are relevant to the target hardware.

### `blocklist` - HVCI Driver Blocklist Analysis

The `blocklist` module parses the system's HVCI driver blocklist policy (SiPolicy.p7b) and cross-references it against known vulnerable driver databases, including the LOLDrivers project, Microsoft's own recommended block rules, and VTLZero's curated database of drivers with kernel-level primitives.

It extracts all deny rules (file hashes and signer certificates), categorizes known vulnerable drivers by capability (physical memory read/write, MSR access, PCI configuration space, I/O port access, arbitrary kernel callback registration), and identifies which vulnerable drivers are absent from the current blocklist.

This is the BYOVD (Bring Your Own Vulnerable Driver) attack surface mapper. Red teams use it to identify signed, trusted drivers that can be loaded despite HVCI enforcement and then leveraged to disable HVCI itself, read/write physical memory across VTL boundaries, or escalate privileges through legitimate kernel interfaces.

### `credguard` - Credential Guard Analysis

The `credguard` module performs a focused analysis of the system's Credential Guard deployment, isolation effectiveness, and known weaknesses. It goes beyond the enumeration provided by `enum` to actively probe the Credential Guard isolation boundary.

Five-phase analysis covers state detection (LsaIso.exe presence, LsaCfgFlags, Group Policy, UEFI lock mode), attack surface analysis (communication channels between lsass.exe and lsaiso.exe, protected vs. unprotected credential types), VTL1 isolation boundary probing (NtOpenProcess escalation, VirtualQueryEx enumeration, NtReadVirtualMemory attempts), bypass indicator checks (SpecterOps RCG exposure, VBS configuration weaknesses, disable-without-reboot conditions), and security assessment with scored deployment strength.

This module directly answers whether Credential Guard actually prevents credential theft on the target, or whether the Remote Credential Guard protocol provides an alternative path to obtain NTLM hashes.

### `enclave` - VBS Enclave Enumeration

The `enclave` module enumerates VBS Enclaves on the target system and assesses the BYOVE (Bring Your Own Vulnerable Enclave) attack surface. VBS Enclaves are a Windows feature that allows user-mode code to run inside a hardware-isolated enclave backed by VBS, providing stronger isolation than standard process boundaries.

However, as demonstrated by Akamai's research at DEF CON 33, VBS Enclaves can be weaponized offensively. An attacker who loads their own enclave DLL gains code execution inside a VTL1-protected environment, making detection and analysis significantly harder for endpoint security products.

The module checks for enclave support (CPU and OS requirements), enumerates loaded enclave images and their signer policies, identifies third-party enclave DLLs that may be exploitable, and maps the WDAC (Windows Defender Application Control) policies governing enclave loading.

### `downgrade` - VBS Downgrade Detection

The `downgrade` module detects conditions that allow VBS to be downgraded, disabled, or placed into audit mode. VBS provides strong isolation only when it cannot be turned off; many real-world deployments lack the UEFI lock that makes VBS configuration immutable.

The module checks for UEFI lock absence (the most critical finding, as it allows VBS to be disabled via registry changes), BCD (Boot Configuration Data) manipulation vectors, registry persistence opportunities for disabling VBS across reboots, Group Policy override paths, Secure Boot policy gaps that allow unsigned boot code, and known VBS disablement techniques documented in public research.

Each finding includes a specific attack chain showing how the downgrade would be performed, the prerequisites (admin, SYSTEM, physical access), and the persistence mechanism. The output is a downgrade risk score that feeds into the overall `assess` scoring.

### `dataonly` - Data-Only Attack Assessment

The `dataonly` module catalogs data-only kernel attack techniques that bypass HVCI's W^X (write XOR execute) enforcement. HVCI prevents kernel code injection, but it cannot prevent modification of writable kernel data structures. Data-only attacks operate entirely within writable memory, making them invisible to HVCI's code integrity checks.

The module checks the viability of five attack classes:

- **Token swap** (EPROCESS.Token): Replace a process's token pointer with a privileged token for instant elevation. Mitigated by Kernel Data Protection (KDP).
- **Callback overwrite** (PsCallback): Overwrite kernel callback registration pointers to hijack execution flow through legitimate callback dispatch.
- **Object type abuse** (TYPE_INDEX): Manipulate kernel object type indices to confuse type-based access control.
- **PTE manipulation** (Self-referencing PML4): Modify page table entries to remap memory permissions, bypassing HVCI's SLAT enforcement. Mitigated by KVA Shadow.
- **DKOM** (ActiveProcessLinks): Direct Kernel Object Manipulation to hide processes, escalate privileges, or tamper with security subsystems.

For each attack class, the module checks whether the corresponding mitigation is active on the target system and reports whether the attack remains viable.

### `securekernel` - Secure Kernel Attack Surface

The `securekernel` module maps the attack surface of the Windows Secure Kernel (securekernel.exe), the VTL1 operating system kernel that enforces VBS security policies. While VTL1 is designed to be isolated from VTL0, the Secure Kernel must accept requests from VTL0 through defined interfaces, primarily through Secure System Call Numbers (SSCNs).

The module enumerates the SSCN table to catalog all secure syscalls available from VTL0, maps the secure service dispatch table, identifies SKCI (Secure Kernel Code Integrity) callback hooks, and determines which VTL1 entry points are reachable from VTL0 code.

The analysis cross-references the enumerated attack surface against known vulnerability patterns documented in published research, including Saar Amar's Black Hat USA 2020 presentation on breaking VSM and the Radboud University thesis on Secure Kernel security bugs. This tells red teams which Secure Kernel interfaces have historically been vulnerable and which exposed entry points share similar code patterns.

### `trustlet` - IUM Trustlet Enumeration

The `trustlet` module enumerates Isolated User Mode (IUM) trustlets running in VTL1. Trustlets are user-mode processes that run inside the Secure Kernel's isolated environment, protected from VTL0 by hardware-enforced memory isolation. The most important trustlet is LsaIso.exe (Credential Guard), but Windows runs several others.

The module identifies all running trustlets and their signer levels (Microsoft, Windows, third-party), maps the ALPC (Advanced Local Procedure Call) communication channels between VTL0 processes and VTL1 trustlets, enumerates the trustlet's declared entry points and exported interfaces, and assesses which trustlet communication channels are accessible from unprivileged VTL0 contexts.

Understanding the trustlet landscape is essential for red teams because each trustlet represents a potential target for cross-VTL communication attacks. The module's output feeds into understanding whether trustlet interfaces can be leveraged for information disclosure or privilege escalation, following the foundational architecture documented by Alex Ionescu at Black Hat USA 2015.

### `assess` - Full Security Posture Assessment

The `assess` module is the flagship command. It orchestrates all other modules, correlates findings across attack surfaces, and produces a scored security assessment with prioritized recommendations.

The scoring methodology evaluates the target's VBS deployment across ten dimensions:

| Dimension | Weight | What It Measures |
|-----------|--------|------------------|
| VBS Configuration | 15% | Is VBS enabled, running, and properly configured? |
| HVCI Enforcement | 15% | Is HVCI enforced (not audit mode) with valid policies? |
| Credential Guard Isolation | 12% | Is CG hardware-backed with RCG exposure mitigated? |
| Driver Blocklist Coverage | 12% | What percentage of known vuln drivers are blocked? |
| Secure Boot Chain | 10% | Is the boot chain intact from firmware to kernel? |
| Enclave Security | 8% | Are VBS Enclaves locked down against BYOVE? |
| Downgrade Resistance | 10% | Can VBS be disabled without physical access? |
| Data-Only Attack Surface | 8% | Are data-only kernel attacks mitigated by KDP/KCET? |
| Secure Kernel Exposure | 5% | How many VTL1 entry points show known vuln patterns? |
| Trustlet Isolation | 5% | Are trustlet communication channels properly restricted? |

Findings are classified using CVSSv3 base scores and cross-referenced across modules to identify compound attack chains. The output is a prioritized list of findings that tells a red team exactly where to focus: which protections are solid and should be avoided, which have known weaknesses worth testing, and which have gaps that provide immediate operational value.

Reports are generated in human-readable text and machine-parseable JSON for integration with engagement management tools.

## Architecture

```
 VTLZero CLI Architecture
 =========================

 VTLZero.exe <command> [--json] [--no-color]
      |
      v
 +------------------+
 | main.c           |  Command dispatch, argument parsing,
 | (CLI framework)  |  timing, JSON envelope, error handling
 +--------+---------+
          |
          | dispatch via s_commands[] table
          |
  +-------+--------+--------+--------+--------+--------+
  |       |        |        |        |        |        |
  v       v        v        v        v        v        v
+----+ +------+ +------+ +------+ +------+ +------+ +------+
|enum| |probe | |hyper | |block | |cred  | |encl  | |down  |
|    | |      | |call  | |list  | |guard | |ave   | |grade |
+----+ +------+ +------+ +------+ +------+ +------+ +------+
  |       |        |        |        |        |        |
  v       v        v        v        v        v        v
+----+ +------+ +------+ +------+ +------+ +------+ +------+
|data| |secure| |trust | |assess| |output| |sys   | |ntapi |
|only| |kernel| |let   | |(full)| |(.c)  | |info  | |(.h)  |
+----+ +------+ +------+ +------+ +------+ +------+ +------+
                                      |        |
                                      v        v
                              Console API   Win32 API
                              (colors,      NtQuery*
                               tables,      Registry
                               JSON)        CPUID

 Build Modes:
 +-----------+     +------------------+
 | Minimal   |     | Full             |
 | (3 files) |     | (13 files)       |
 |           |     |                  |
 | main.c    |     | main.c           |
 | output.c  |     | output.c         |
 | sysinfo.c |     | sysinfo.c        |
 |           |     | vbs_state.c      |
 | Stubs     |     | credguard.c      |
 | only      |     | blocklist.c      |
 |           |     | hypercall.c      |
 |           |     | enclave.c        |
 |           |     | downgrade.c      |
 |           |     | dataonly.c       |
 |           |     | securekernel.c   |
 |           |     | trustlet.c       |
 |           |     | assess.c         |
 +-----------+     +------------------+

 Libraries:
 +-------------+-------------------------------------------+
 | advapi32    | Registry, process tokens, privileges      |
 | bcrypt      | Authenticode SHA-256 hashing              |
 | crypt32     | PE signer extraction, cert parsing        |
 | ntdll       | NtQuerySystemInformation, native API      |
 | setupapi    | Device enumeration (enclave module)       |
 | wbemuuid    | WMI IWbem* interface GUIDs                |
 | ole32       | COM initialization for WMI                |
 | oleaut32    | VARIANT/BSTR handling for WMI results     |
 +-------------+-------------------------------------------+
```

## Technical Background

### What is VBS?

Virtualization-Based Security (VBS) is a Windows security architecture that uses the CPU's hardware virtualization extensions (Intel VT-x / AMD-V) to create an isolated execution environment alongside the normal operating system. The Windows hypervisor (Hyper-V) partitions the system into two Virtual Trust Levels:

- **VTL0** (Normal World): The standard Windows kernel, drivers, and user-mode processes. This is where the operating system you interact with runs.
- **VTL1** (Secure World): The Secure Kernel (`securekernel.exe`) and isolated processes. This environment is protected from VTL0 by hardware-enforced memory isolation through Second-Level Address Translation (SLAT/EPT).

Even if an attacker achieves kernel-level code execution in VTL0, VBS is designed to prevent them from accessing VTL1 memory or tampering with VTL1-protected resources.

### What does HVCI enforce?

Hypervisor-Enforced Code Integrity (HVCI), also called Memory Integrity, uses the VTL1 Secure Kernel to enforce code integrity policies on the VTL0 kernel. The hypervisor marks all kernel-mode memory pages as either executable or writable, but never both simultaneously (W^X enforcement). This means:

- Unsigned kernel drivers cannot be loaded
- Kernel memory cannot be allocated as both writable and executable
- Code pages cannot be modified after they are loaded
- Driver signing requirements are enforced by the hypervisor, not by the kernel itself

This is the primary defense against kernel-level rootkits, unsigned driver loading, and runtime kernel patching. However, HVCI's reliance on a driver blocklist means that signed-but-vulnerable drivers remain a viable attack vector (BYOVD attacks), and data-only attacks that modify kernel data structures rather than code are not affected by W^X enforcement.

### What does Credential Guard protect?

Credential Guard uses VTL1 to isolate the NTLM and Kerberos credential processing that was traditionally handled by LSASS in VTL0. The isolated LSA process (`LsaIso.exe`) runs as a trustlet in VTL1, handling credential operations in an environment that the VTL0 kernel cannot access, even with SYSTEM privileges.

This was designed to eliminate credential theft techniques like those in Mimikatz. However, research has shown that the isolation is not absolute: the Remote Credential Guard protocol can expose NTLMv1 responses, and architectural limitations mean that some credential operations still traverse the VTL boundary.

### What are VBS Enclaves?

VBS Enclaves are a Windows feature that extends the VTL1 isolation boundary to user-mode code. Applications can create enclaves (isolated memory regions backed by VBS) for sensitive operations, similar to Intel SGX but using the existing VBS infrastructure. While designed as a defensive feature, research has demonstrated that attackers can weaponize enclaves by loading their own code into the VTL1-protected environment, gaining a privileged execution context that is invisible to endpoint security products operating in VTL0.

### What are data-only attacks?

Data-only kernel attacks are techniques that achieve privilege escalation or security bypass by modifying kernel data structures in writable memory, without injecting or modifying any code. Because HVCI's W^X enforcement only protects code pages, these attacks are unaffected by HVCI. Examples include replacing a process token pointer (EPROCESS.Token) with a privileged token, overwriting kernel callback registration pointers, or manipulating page table entries. Mitigations like Kernel Data Protection (KDP) address some of these attacks, but KDP adoption across kernel data structures is still incomplete.

### Why red teams need systematic VBS assessment

VBS fundamentally changes the Windows threat model. Techniques that worked for a decade (kernel driver loading, LSASS memory dumping, runtime code patching) are blocked or degraded when VBS is properly deployed. Red teams that treat VBS as an impenetrable wall waste time on blocked paths. Red teams that understand its architecture find the gaps:

1. **BYOVD through blocklist limitations.** The blocklist covers fewer than half of known vulnerable drivers. Red teams need to know which signed drivers are available to bypass HVCI on a specific target.

2. **Credential exposure through protocol-level weaknesses.** Credential Guard prevents Mimikatz, but the Remote Credential Guard protocol may expose NTLMv1 responses crackable via rainbow tables.

3. **Data-only attacks against kernel structures.** HVCI blocks code injection, but token swaps, callback overwrites, and DKOM operate in writable memory. The viability depends on whether KDP is active.

4. **VBS downgrade through configuration gaps.** Many deployments lack the UEFI lock that makes VBS immutable. Admin access may be sufficient to disable VBS entirely.

5. **Enclave weaponization.** VBS Enclaves provide attacker code with VTL1-level isolation from endpoint security products.

6. **Hardware-level attacks against the VTL boundary.** The "Download More RAM" memory aliasing technique (CVE-2026-23670) achieves cross-VBS read/write on consumer DIMMs without physical access.

VTLZero provides the systematic assessment methodology that turns "VBS is enabled, now what?" into actionable intelligence. Each module maps directly to one of these attack surfaces, and the `assess` command correlates findings across all of them to produce a prioritized attack plan.

## Requirements

| Requirement | Detail |
|-------------|--------|
| **Operating System** | Windows 10 (1903+) or Windows 11 x64 |
| **Privileges** | Local administrator (some probes require SYSTEM) |
| **Build Tools** | Visual Studio 2022 or Build Tools for Visual Studio 2022 (MSVC v143) |
| **SDK** | Windows SDK 10.0.22621.0 or later |
| **Dependencies** | None external. VTLZero uses only the Windows API and NT native API. |

> **Runtime note**: VTLZero does not require VBS to be enabled on the system where it runs. When VBS is disabled, the tool reports the configuration state and identifies what protections *would* apply if VBS were enabled, which is useful for pre-deployment assessments.

## Building

### Option 1: Build Script (Recommended)

Open a **Developer Command Prompt for VS 2022** or **x64 Native Tools Command Prompt**:

```cmd
git clone https://github.com/hayman-eng/VTLZero.git
cd VTLZero
build.bat
```

Build targets:

```cmd
build.bat              # Full release (default), all 11 modules
build.bat release      # Same as above
build.bat debug        # Debug build with symbols and RTC
build.bat minimal      # CLI infrastructure only (stub commands)
build.bat all          # Build release, debug, and minimal
build.bat clean        # Remove build artifacts
```

The build script automatically detects the installed SDK version and configures the correct include/lib paths. Output binary: `build\VTLZero.exe`.

### Option 2: Manual MSVC Build

```cmd
cl.exe /nologo /W4 /O2 /DVTLZERO_FULL_BUILD /D_CRT_SECURE_NO_WARNINGS ^
    /Fe:"VTLZero.exe" ^
    src\main.c src\output.c src\sysinfo.c ^
    src\vbs_state.c src\credguard.c src\blocklist.c src\hypercall.c ^
    src\enclave.c src\downgrade.c src\dataonly.c ^
    src\securekernel.c src\trustlet.c src\assess.c ^
    /link advapi32.lib bcrypt.lib crypt32.lib ntdll.lib ^
          setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib
```

### Option 3: Visual Studio 2022

1. Open `VTLZero.sln`
2. Select **Release | x64** configuration
3. Build > Build Solution (`Ctrl+Shift+B`)

### Verifying the Build

```cmd
VTLZero.exe --version
VTLZero v2.0.0
```

## Usage

```
VTLZero.exe <command> [options]

Enumeration Commands:
  enum           Full VBS/HVCI/CG/SecureBoot enumeration
  credguard      Credential Guard isolation analysis
  enclave        VBS Enclave enumeration and BYOVE assessment
  trustlet       IUM trustlet enumeration and analysis

Analysis Commands:
  probe          Probe VTL boundaries and Credential Guard isolation
  hypercall      Explore Hyper-V hypercall interface (requires driver)
  blocklist      Analyze HVCI driver blocklist coverage and gaps
  downgrade      Detect VBS downgrade and disablement vectors
  dataonly       Assess data-only kernel attack feasibility
  securekernel   Analyze Secure Kernel SSCN attack surface

Assessment Commands:
  assess         Full security posture assessment with scoring
  all            Run every module sequentially

Options:
  --no-color     Disable colored output
  --json         Output results in JSON format
  --help, -h     Show this help message
  --version      Show version information
```

### Usage Examples

```cmd
:: Full assessment with JSON output
VTLZero.exe assess --json

:: Quick enumeration check
VTLZero.exe enum

:: Credential Guard analysis
VTLZero.exe credguard

:: Analyze a system's BYOVD attack surface
VTLZero.exe blocklist

:: Check for VBS downgrade vectors
VTLZero.exe downgrade

:: Map the Secure Kernel attack surface
VTLZero.exe securekernel

:: Run all modules, JSON output for automation
VTLZero.exe all --json

:: Enumerate VBS Enclaves and BYOVE candidates
VTLZero.exe enclave

:: Assess data-only attack viability
VTLZero.exe dataonly
```

## Research References

VTLZero is built on published security research. The following works inform its methodology and detection logic.

### VBS Architecture and Attacks

- **Collins, S., Chothia, T., Burgess, W., Muench, M., and Oswald, D.** "Download More RAM: Dismantling Windows Operating System Defences with Mischievous Memory." *35th USENIX Security Symposium (USENIX Security '26)*, pp. 3659-3676. **Distinguished Paper Award.** CVE-2026-23670. Software-only memory aliasing attack that achieves arbitrary read/write across the VBS boundary on common consumer DIMMs without physical access.
  - Paper: https://www.usenix.org/conference/usenixsecurity26/presentation/collins

- **Amar, S.** "Breaking VSM by Attacking SecureKernel." *Black Hat USA 2020.* First public offensive security research targeting the Windows Secure Kernel in VTL1, demonstrating vulnerability classes in the VTL1 attack surface.
  - Slides: https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf

- **Ionescu, A.** "Battle of the SKM and IUM: How Windows 10 Rewrites OS Architecture." *Black Hat USA 2015.* Foundational research on Virtual Secure Mode (VSM), the Secure Kernel Manager (SKM), and Isolated User Mode (IUM) architecture.

### VBS Enclaves

- **Akamai Security Research.** "Virtualization-Based (In)security: Weaponizing VBS Enclaves." *DEF CON 33 (2025).* Demonstrates offensive use of VBS Enclaves, turning a defensive feature into an attacker advantage for evasion.
  - Blog: https://www.akamai.com/blog/security-research/2025/aug/virtualized-insecurity-attackers-weaponize-vbs-enclaves

### Credential Guard

- **Caroe, V.** "Catching Credential Guard Off Guard." *SpecterOps Blog, October 2025.* Demonstrates NTLMv1 credential exposure through the Remote Credential Guard protocol, bypassing Credential Guard's isolation guarantees without attacking the hypervisor.
  - Blog: https://specterops.io/blog/2025/10/23/catching-credential-guard-off-guard/

### Secure Kernel Internals

- **Jagt, J.** "Analysis of Windows Secure Kernel Security Bugs." *Master's Thesis, Radboud University Nijmegen, June 2025.* Documents Secure Kernel debugging methodology, patch diffing for VTL1 bugs, and exploitability assessment, including a novel zero-day discovered through vulnerable code pattern reuse.
  - Thesis: https://www.cs.ru.nl/masters-theses/2025/J_Jagt___Analysis_of_Windows_Secure_Kernel_security_bugs.pdf

### HVCI and Driver Blocklist

- **Microsoft.** "Microsoft Recommended Driver Block Rules." Maintained blocklist of drivers denied by HVCI policy, including known vulnerable and malicious drivers.
  - Documentation: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules

- **LOLDrivers Project.** Community-maintained catalog of Living-Off-The-Land Drivers with known vulnerabilities exploitable for kernel-level access.
  - Project: https://www.loldrivers.io/

### Data-Only Kernel Attacks

- **Schenk, C.** "Bypassing HVCI with Data-Only Attacks." Data-only techniques that achieve privilege escalation under HVCI enforcement by modifying kernel data structures (tokens, callbacks, PTEs) without code injection.

- **Connor McGarr.** Various publications on Windows kernel exploitation and data-only techniques targeting HVCI-protected systems.

### Microsoft Documentation

- **Microsoft.** "Virtualization-Based Security (VBS)." Hardware design requirements and OEM guidance for VBS deployment.
  - https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs

- **Microsoft.** "Hyper-V Top-Level Functional Specification (TLFS)." Documents the hypervisor interface, including hypercall definitions and VTL management.
  - https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/

- **Microsoft.** "Credential Guard Overview." Architecture and deployment guidance for Credential Guard.
  - https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/

- **Microsoft.** "VBS Enclaves." Developer documentation for creating and using VBS Enclaves.
  - https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves

- **Microsoft.** "Kernel Data Protection (KDP)." Documentation on KDP, the mitigation for data-only kernel attacks.
  - https://www.microsoft.com/en-us/security/blog/2020/07/08/introducing-kernel-data-protection-a-new-platform-security-technology-for-preventing-data-corruption/

## Legal Disclaimer

```
VTLZero is provided for AUTHORIZED security testing and research purposes ONLY.

This tool is designed for:
  - Authorized red team engagements with explicit written permission
  - Security assessments of systems you own or have authorization to test
  - Academic and defensive security research
  - Validating the effectiveness of VBS deployments in your environment

This tool is NOT designed for:
  - Unauthorized access to computer systems
  - Circumventing security controls without authorization
  - Any activity that violates applicable laws or regulations

The authors assume no liability for misuse of this tool. Users are solely
responsible for ensuring they have proper authorization before running
VTLZero against any system and for compliance with all applicable laws,
regulations, and organizational policies.

By using VTLZero, you agree that you have obtained all necessary
authorizations and that you will use it in accordance with applicable laws.
```

## License

VTLZero is released under the [MIT License](LICENSE).

```
MIT License

Copyright (c) 2024-2026 VTLZero Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Contributing

Contributions are welcome. VTLZero follows strict engineering standards to maintain reliability and portability.

### Guidelines

- **Language**: C (C17). No C++ unless interfacing with a COM API that requires it.
- **Compiler**: MSVC only (cl.exe). No MinGW/GCC/Clang portability required.
- **Dependencies**: None external. Windows API (Win32 + NT native) only. No third-party libraries.
- **Code style**: 4-space indentation, `snake_case` for functions and variables, `UPPER_CASE` for constants and macros, Windows API naming conventions for type names.
- **Error handling**: All API calls must be checked. Use structured exception handling (SEH) for probing operations. Never crash on unexpected input.
- **Documentation**: Every public function requires a doc comment. Every new finding requires a reference to published research.

### Adding a New Module

1. Create `src/<module_name>.c` and `src/<module_name>.h`
2. Implement the module entry point following the naming convention: `vtlzero_<module>_<action>()`
3. Guard the include and dispatch in `main.c` with `#ifdef VTLZERO_FULL_BUILD`
4. Add the source file to `MODULE_SOURCES` in `build.bat`
5. Add any new library dependencies to `MODULE_LIBS` in `build.bat`
6. Write a skeleton stub in `main.c` for the minimal build
7. Add module documentation to this README
8. Submit a pull request with a clear description of what the module checks and why

### Adding a New Finding

1. Define the finding with a unique ID (e.g., H-04, M-06)
2. Provide a CVSSv3 base score with justification
3. Include a reference to published research or a reproducible proof of concept
4. Document the finding's relevance to red team operations

### Reporting Issues

- **Security vulnerabilities in VTLZero itself**: Open a GitHub issue or contact the maintainer directly.
- **New VBS research or attack techniques**: Open a feature request with a link to the published research.
- **Bug reports**: Include the full `VTLZero.exe --version` output and Windows version (`winver`).

## Acknowledgments

VTLZero builds on the work of researchers who have advanced public understanding of Windows virtualization security. Special thanks to the authors of the referenced research, the LOLDrivers project maintainers, and the broader offensive security community whose published work makes systematic VBS assessment possible.

## Author

**ring0-hossam** ([@hayman-eng](https://github.com/hayman-eng))

---

<p align="center">
  <i>VTLZero: Because "VBS is enabled" is a configuration, not a guarantee.</i>
</p>
