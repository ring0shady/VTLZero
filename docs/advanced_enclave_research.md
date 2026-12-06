# VBS Enclave Attack Surface: Advanced Research (2024-2026)

**VTLZero R&D Reference Document**
**Last Updated: December 2026**

---

## Table of Contents

1. [Doyensec SFAPE.dll Full Exploit Chain (CVE-2026-83498)](#1-doyensec-sfapedll-full-exploit-chain-cve-2026-83498)
2. [Akamai Mirage Deep Dive (CVE-2023-36880)](#2-akamai-mirage-deep-dive-cve-2023-36880)
3. [Outflank Enclave Research Parts I and II](#3-outflank-enclave-research-parts-i-and-ii)
4. [ExploitPack VTL1 Data-Only Execution](#4-exploitpack-vtl1-data-only-execution)
5. [SecureHack (SamuelTulach) Hyper-V Hyperjacking](#5-securehack-samueltulach-hyper-v-hyperjacking)
6. [VBS Enclave Signing Bypass Research](#6-vbs-enclave-signing-bypass-research)
7. [ACG (Arbitrary Code Guard) Enforcement in Enclaves](#7-acg-arbitrary-code-guard-enforcement-in-enclaves)
8. [VBS Enclave Memory Model](#8-vbs-enclave-memory-model)
9. [BYOVE (Bring Your Own Vulnerable Enclave) Comprehensive List](#9-byove-bring-your-own-vulnerable-enclave-comprehensive-list)
10. [Enclave-Based Anti-Forensics and Detection Evasion](#10-enclave-based-anti-forensics-and-detection-evasion)

---

## 1. Doyensec SFAPE.dll Full Exploit Chain (CVE-2026-83498)

**Source:** [Doyensec Blog - Playing It SFAPE: Code Execution in Isolated User Mode](https://blog.doyensec.com/2026/10/13/Sfape.html)
**CVE:** CVE-2026-83498 (CVSS 7.8 HIGH, Critical per Microsoft)
**Target:** SFAPE.dll 10.0.26100.8875 (Enhanced Phishing Protection enclave in Defender SmartScreen)
**Host:** SFAPM.dll (LSA package loaded by lsass.exe)
**Test Environment:** vertdll.dll 10.0.26100.8972, Windows 11 25H2 build 26200.8973

### 1.1 Step-by-Step Exploit Chain

#### Step 1: Constrained 4-Byte Write via Initialize

The exported `Initialize` function, on repeated calls, writes `STATUS_ALREADY_INITIALIZED` (0xC0000510) to `request+0x30` without validating the destination address. The host (VTL0 caller) controls the request address, so it controls the write target. This gives a constrained 4-byte write of a fixed value into arbitrary VTL1 memory.

#### Step 2: g_enclaveBase Corruption (RVA 0xE868/0xE86C)

By placing the request structure at RVA 0xE83C within the enclave, the 4-byte write targets the high DWORD of `g_enclaveBase` at RVA 0xE868 (high DWORD at 0xE86C). Corrupting the high DWORD of `g_enclaveBase` breaks the `IsInsideEnclave` range check, so VTL1 pointers erroneously pass validation as host memory, and vice versa.

#### Step 3: ClipboardInput TOCTOU Race

The `ClipboardInput` function has a time-of-check-time-of-use vulnerability:
- The wrapper validates `MaximumLength`
- The worker function uses `Length` and rereads both `Buffer` and `Length` after a telemetry callback
- By swapping `Buffer` and `Length` values during the telemetry callback window, the attacker gets a controlled `memset(ptr, 0, length)` in VTL1

#### Step 4: Credential-Context Map Pivot (RVA 0xE060/0xE064)

Using the TOCTOU-granted memset, zeroing the high DWORD of the credential-context map pointer at RVA 0xE060 (high DWORD at 0xE064) redirects the map into the low-4GB address space. The host process sprays this region with pointers to a fake map node. Handles returned by `UserCredentials` now resolve to attacker-controlled objects in host memory.

#### Step 5: Constrained Read/Write via GetCcAttributes and SetCcTimeStamps

With control of credential-context objects:
- **16-byte read:** `GetCcAttributes` reads from `object+0x2A8` and `object+0x2B0`
- **64-bit write:** `SetCcTimeStamps` writes to `object+0x2B0`
- **Lock bypass:** A `write32` to `object+0x14` causes the lock helper to skip lock acquisition, enabling concurrent exploitation

#### Step 6: Valid Target Table (VTT) Replacement

`LdrpIssueEnclaveCall` validates enclave call targets against `VertValidTargetTable`:
- **Table count location:** `vertdll+0x2CCB0`
- **Table pointer location:** `vertdll+0x2CCB8`
- Both are in writable memory

The researchers built a replacement target table in SFAPE's `.data` section padding, populated it with addresses of existing code (including ROP gadgets and utility functions), then used the write primitive to redirect the count and pointer to the new table.

#### Step 7: Arbitrary VTL1 Calls via RtlCaptureContext + NtContinue

With the VTT redirected:
1. `RtlCaptureContext` is added to the new target table to capture a real private stack pointer and return site
2. `NtContinue` runs with a controlled `CONTEXT` structure (first 0x2A0 bytes copied)
3. RSP is set to the captured RSP minus 8
4. This supports 0 to 16 arguments and returns control cleanly to the dispatcher
5. Any existing code within VTL1 can be called with arbitrary arguments

#### Step 8: Cleaner Primitives via SK Service 0x08000019

vertdll wrappers provide cleaner memory operations:
- **EnclaveCopyIntoEnclave:** vertdll RVA 0x4090
- **EnclaveCopyOutOfEnclave:** vertdll RVA 0x40B0
- Both invoke Secure Kernel service 0x08000019
- The SK service validates that source/destination ranges are within the enclave or external regions as appropriate

### 1.2 Patch Details

**KB5124008 (September 8, 2026):**
- Fixed SFAPE.dll build: 10.0.26100.9444
- Fixed OS builds: 26100.9445 (24H2) and 26200.9445 (25H2)
- `Initialize` now validates request address range before writing status
- `ClipboardInput` rejects empty inputs and mismatched lengths, caps `MaximumLength` at 512 bytes, copies input into private enclave memory before processing
- VbsSiPolicy.p7b updated to block older vulnerable SFAPE.dll builds from loading

**KB5127648 (October 13, 2026):**
- Includes CVE-2026-83498 fix plus regression fixes
- Addresses issues with Credential Guard, Machine Identity Isolation, RDS, Hyper-V Plan9/WSL, File History
- Builds: 26300.9711, 26200.9711, 26100.9711

### 1.3 Disclosure Timeline

| Date | Event |
|------|-------|
| 2026-08-07 | Initial report to MSRC |
| 2026-08-11 | Expanded VTL1 code execution report |
| 2026-09-08 | KB5124008 fix released |
| 2026-09-21 | MSRC confirmed duplicate of internal finding |
| 2026-09-25 | Doyensec credited |

### 1.4 VTLZero Implementation Feasibility

- **Required privileges:** Local code execution as a process that can call enclave APIs (runs under lsass.exe context)
- **Complexity:** High, multi-step chain requiring precise memory layout control
- **Status:** Patched, but BYOVE path remains open (older SFAPE.dll not universally blocked if VbsSiPolicy.p7b is not updated)
- **Implementation notes:** The VTT replacement technique is generalizable to any enclave with writable vertdll data sections; the RtlCaptureContext + NtContinue pattern is the most flexible code execution primitive discovered for VTL1

---

## 2. Akamai Mirage Deep Dive (CVE-2023-36880)

**Sources:**
- [Akamai - Abusing VBS Enclaves to Create Evasive Malware (Feb 2025)](https://www.akamai.com/blog/security-research/abusing-vbs-enclaves-evasive-malware)
- [Akamai - Virtualized (In)Security (Aug 2025, DEF CON 33)](https://www.akamai.com/blog/security-research/2025/aug/virtualized-insecurity-attackers-weaponize-vbs-enclaves)
- [Mirage PoC on GitHub](https://github.com/akamai/Mirage)
- [RustyMirage (Rust port)](https://github.com/JayGLXR/RustyMirage)

### 2.1 CVE-2023-36880: Original Vulnerability

**Vulnerable DLL:** `prefs_enclave_x64.dll` (Microsoft Edge enclave module)
**Discovery:** Alex Gough, Chrome Platform Security Team (Google)
**Reported:** 2023-08-29 | **Fixed:** 2023-11-27 | **Disclosed:** 2023-12-14

**Exports:**
- `Init()` - Returns a configuration value that leaks a valid address inside the enclave (address leak)
- `SealSettings(args)` - Encrypts a caller-supplied buffer and writes the result to a caller-given address
- `UnsealSettings(args)` - Decrypts and writes to a specified address

**Vulnerability:** Neither `SealSettings` nor `UnsealSettings` validates whether the destination/source buffer addresses are inside or outside the enclave. Both accept arbitrary pointers, enabling:
- **Arbitrary write into enclave:** `SealSettings` writes encrypted data to any address
- **Arbitrary read from enclave:** `UnsealSettings` reads encrypted data from any address

**Advisory:** [GHSA-wwr4-v5mr-3x9w](https://github.com/google/security-research/security/advisories/GHSA-wwr4-v5mr-3x9w)

### 2.2 CVE-2024-21423: TOCTOU Bypass of the Fix

**Advisory:** [GHSA-2phx-8mf9-fq24](https://github.com/google/security-research/security/advisories/GHSA-2phx-8mf9-fq24)
**Discovery:** quidity (Google Security Research)
**Reported:** 2023-12-14 | **Fixed:** 2024-02-28 | **Disclosed:** 2024-04-04
**Severity:** Low

**Bypass Mechanism:**
1. The `args` pointer is on the enclave stack, but the struct it points to resides in the host process region
2. The fix added an `in_host_process()` check on `args->data_to_seal`
3. After the check passes, the code re-reads `args->sz_data_to_seal` from host-controlled memory to compute the copy size
4. Host threads can modify the `sz_data_to_seal` value between the check and the `memcpy`
5. The race window exists between the validation call and the `memcpy` that copies `local_size` bytes from `args->data_to_seal` into a `malloc`'d buffer
6. The buffer is then passed to `EnclaveSealData`

**Key functions:** `SealSettings(args)`, `in_host_process(...)`, `EnclaveSealData(...)`, `malloc`, `memcpy`
**Affected version:** Edge 120.0.2210.61

### 2.3 Mirage Operation Sequence

The Mirage PoC implements a Gargoyle-inspired sleep-time evasion cycle:

```
1. Load vulnerable prefs_enclave_x64.dll via CreateEnclave/LoadEnclaveImageW
2. Call SealSettings to store shellcode buffer + zero-filled cleanup buffer in VTL1
3. Allocate empty RWX buffer in VTL0 (via VirtualAlloc)
4. Call UnsealSettings to copy shellcode from VTL1 -> VTL0 buffer
5. Jump to shellcode, execute
6. On return, call UnsealSettings again to overwrite buffer with cleanup (zeros)
7. Sleep 5 seconds
8. Goto step 4
```

**Key Properties:**
- Shellcode resides in VTL1 memory during sleep, invisible to VTL0 memory scanners
- VTL0 buffer is wiped clean between execution cycles
- 5-second sleep between execution cycles (configurable)
- The PoC is described as "not fully weaponized" by Akamai

### 2.4 DEF CON 33 Follow-Up (August 2025)

**Talk:** "Virtualized (In)Security: How Attackers Can Weaponize VBS Enclaves"
**Venue:** DEF CON 33 (August 2025)

Extended research beyond the February 2025 blog post:
- **Debuggable signed module search:** No debuggable production-signed enclave DLLs found on VirusTotal at time of research
- **ACG status:** No bypass found for Arbitrary Code Guard in enclaves (STATUS_DYNAMIC_CODE_BLOCKED, 0x677)
- **Anti-debugging:** PEB BeingDebugged flag readable from within enclaves; timing checks via rdtsc between enclave calls
- **Detection focus:** Monitor enclave API calls, vertdll.dll and ucrtbase_enclave.dll loads, baseline legitimate enclave usage

### 2.5 Detection Methods

| Indicator | Detail |
|-----------|--------|
| API monitoring | CreateEnclave, LoadEnclaveImageW, InitializeEnclave, CallEnclave, DeleteEnclave, TerminateEnclave |
| DLL loads | Vertdll.dll and ucrtbase_enclave.dll loading in unexpected processes |
| Process baseline | Processes like calc.exe, notepad.exe should never load enclaves |
| Enclave DLL source | prefs_enclave_x64.dll loaded outside of Edge is suspicious |

### 2.6 VTLZero Implementation Feasibility

- **Required privileges:** Standard user (any process can call enclave APIs)
- **Complexity:** Low to moderate, well-documented PoC exists
- **Status:** CVE-2023-36880 patched in Edge, but old DLL still loadable on fully patched systems (not in VbsSiPolicy.p7b blocklist as of Dec 2026)
- **Implementation priority:** HIGH, most practical technique for immediate implementation

---

## 3. Outflank Enclave Research Parts I and II

**Sources:**
- [Part I (Feb 2025)](https://www.outflank.nl/blog/2025/02/03/secure-enclaves-for-offensive-operations-part-i/)
- [Part II (Jun 2025)](https://www.outflank.nl/blog/2025/06/16/secure-enclaves-for-offensive-operations-part-ii/)
- [Insomni'hack Talk](https://insomnihack.ch/talks/you-cant-touch-this-secure-enclaves-for-offensive-operations/)
- [OC2 Secure Enclave Sleep Mask Release](https://www.outflank.nl/blog/timeline/oc2-secure-enclave-sleep-mask-new-bof-loader-guardrail-updates-new-amsi-bypass/)

### 3.1 Part I: Enclave Fundamentals for Offense

#### enclave_config.py PE Parsing

Outflank released `enclave_config.py` on [GitHub (outflanknl/Scripts)](https://github.com/outflanknl/Scripts):
- Parses PE file to find `EnclaveConfigurationPointer` in `IMAGE_LOAD_CONFIG_DIRECTORY`
- Extracts enclave configuration data: size, exported functions, policy flags
- Can toggle `IMAGE_ENCLAVE_POLICY_DEBUGGABLE` in PolicyFlags
- Useful for analyzing unknown enclave DLLs for exploitability

#### Enclave Lifecycle

```
CreateEnclave(ENCLAVE_TYPE_VBS) -> returns enclave base pointer
    |
LoadEnclaveImageW(enclave_base, "target.dll")
    |
InitializeEnclave(enclave_base) -> triggers DllMain
    |
CallEnclave(proc_addr, context, TRUE, &output)
    |
TerminateEnclave(enclave_base, TRUE)
    |
DeleteEnclave(enclave_base)
```

#### Secondary DLLs (Auto-loaded)

| DLL | Purpose |
|-----|---------|
| vertdll.dll | VTL1 counterpart to ntdll.dll (96 exported APIs) |
| bcrypt.dll | Cryptographic operations |
| bcryptprimitives.dll | Low-level crypto primitives |
| ucrtbase_enclave.dll | C runtime for enclaves |

#### Signing Requirements

- Production signing requires Azure Trusted Signing (formerly Azure Code Signing) with the "VBS enclave certificate profile"
- Organization must have been founded at least 3 years prior to access Azure Trusted Signing
- DLLs must be page-hash signed

#### Known Primary Enclave DLL: SFAPE.dll

Part I identifies SFAPE.dll (Enhanced Phishing Protection) as the first known primary enclave DLL, with a teaser toward exploitation in Part II.

### 3.2 Part II: Offensive Exploitation

Part II covers exploitation techniques (blog URL accessible but content restricted). Based on cross-references from other sources:

#### ROP Chains Inside Enclaves (ACG Bypass)

Since ACG blocks RWX memory allocation in enclaves, the approach shifts to:
- Building ROP chains from existing signed code in vertdll.dll, bcrypt.dll, and the primary enclave DLL
- VTT (VertValidTargetTable) manipulation to register additional code targets
- Using vertdll's RtlCaptureContext + NtContinue for controlled execution

#### Sleep-Time Beacon Payload Sealing

Concept: Use `EnclaveSealData` to encrypt beacon payloads during sleep, then `EnclaveUnsealData` to decrypt before execution:
- Payload is sealed (encrypted) using VTL1-bound keys
- Sealed data persists in host memory but is encrypted and bound to the enclave identity
- On wake, the payload is unsealed inside VTL1 and transferred for execution
- Memory scanners see only encrypted blobs during sleep

### 3.3 OC2 Secure Enclave Sleep Mask

Outflank commercially implemented this in their C2 framework (OC2):
- Release titled "New Enclave Sleep Mask added" alongside new BOF loader, guardrail updates, and AMSI bypass
- Implementation details are proprietary (behind demo request)
- Likely uses EnclaveSealData/EnclaveUnsealData for payload encryption during sleep
- Represents the first known commercial C2 integration of VBS enclave evasion

### 3.4 VTLZero Implementation Feasibility

- **enclave_config.py approach:** Directly usable for target enclave analysis
- **ROP/VTT technique:** Requires per-enclave gadget discovery, implementable with Doyensec's VTT replacement method
- **Sleep-mask sealing:** High priority for VTLZero, proven concept with commercial implementation

---

## 4. ExploitPack VTL1 Data-Only Execution

**Source:** [ExploitPack - Abusing VBS Enclaves: Data-Only Execution and VTL1-Backed Process Hollowing](https://www.exploitpack.com/blogs/research/abusing-vbs-enclaves-vtl1-data-only-execution-process-sleep-and-edr-blind-spots)

### 4.1 Technique Overview

The research leverages a sealing-interface vulnerability (credited to Google Project Zero) where the enclave accepted pointers without checking whether they referenced enclave or host memory, granting host-side read/write across the VTL0/VTL1 boundary.

### 4.2 Process Image Storage in VTL1

1. Main process image bytes are stored in VTL1 enclave memory using the vulnerable seal interface
2. The original process (source PID) is terminated
3. During the period between termination and resurrection, the process image exists only in VTL1 memory
4. No VTL0 memory scanner can access the stored image

### 4.3 Process Resurrection Under Different PID

1. A new suspended replacement process is created (different PID from original)
2. Process hollowing is used to inject the stored image from VTL1 into the new process
3. The new process resumes execution with the original payload
4. Result: payload appears to have migrated PIDs, breaking process-tracking forensics

### 4.4 Physical-Memory Gate for Wake Timing

The technique uses a VTL0 process left stranded after a VTL1 call that never returned as a timing mechanism:
- The stranded process monitors physical memory conditions
- When conditions are met (representing a "gate"), it triggers the resurrection sequence
- This avoids timer-based detection patterns

### 4.5 Detection Indicators

| Category | Indicator |
|----------|-----------|
| Lifecycle | Large seal/unseal operations (unusual data volumes through enclave) |
| Timing | Repeated short enclave waits (polling pattern) |
| Process | Source process termination followed by suspended process creation |
| Memory | Remote image writes to suspended processes |
| PEB | PEB modifications in target process |
| Threads | Thread-context changes in target process |
| Combined | The full chain: seal, terminate, create-suspended, write-image, resume |

### 4.6 VTLZero Implementation Feasibility

- **Required privileges:** Standard user with ability to create processes and load enclaves
- **Complexity:** Moderate, requires BYOVE for the vulnerable enclave DLL
- **Status:** No specific patch, relies on the same BYOVE vector as Mirage
- **Implementation notes:** The PID-switching aspect is valuable for C2 implant persistence; the timing gate concept is novel for anti-forensics

---

## 5. SecureHack (SamuelTulach) Hyper-V Hyperjacking

**Sources:**
- [Blog: From Firmware to VBS Enclave: Bootkitting Hyper-V](https://tulach.cc/from-firmware-to-vbs-enclave-bootkitting-hyper-v/)
- [GitHub: SamuelTulach/SecureHack](https://github.com/SamuelTulach/SecureHack)
- Tested on Windows 11 24H2 (26100.2314)

### 5.1 Architecture

SecureHack is a proof-of-concept that demonstrates reading and modifying VBS enclave memory from VTL0 by hyperjacking Hyper-V through an EFI bootkit.

**Components:**
- Custom EFI driver that hooks into the Windows boot chain
- Intercepts loading of the Hyper-V module
- Patches Hyper-V to hook VM exits
- Gathers information about securekernel.exe and the target enclave
- Provides a backdoor for copying memory between VTL0 processes and the enclave

### 5.2 Attack Flow

1. **EFI bootkit installs:** Hooks into UEFI boot sequence before Secure Boot validation of Hyper-V
2. **Hyper-V loader interception:** The bootkit modifies the Hyper-V loader as it loads, before integrity verification
3. **VM exit hooking:** Patches Hyper-V to intercept VM exits (VMCALL/hypercall handler)
4. **securekernel.exe discovery:** Locates securekernel.exe in memory and identifies the enclave's physical pages
5. **Memory access backdoor:** Provides a mechanism for VTL0 user-mode processes to request reads/writes to enclave memory through the hooked hypercall handler

### 5.3 Detection Considerations

- Modifying the Hyper-V image shifts later memory allocations by the patch size, which is detectable
- Measured Boot / TCG event log would show unexpected Hyper-V image hash
- Secure Boot (if properly configured) would block the bootkit
- TPM-based attestation would detect boot chain tampering

### 5.4 Feasibility Without Firmware Access

| Requirement | Feasibility |
|-------------|-------------|
| Secure Boot disabled | Required for unsigned bootkit; rare in enterprise |
| Physical access or admin + firmware flash | Required for persistent EFI implant |
| TPM attestation bypassed | Required to avoid detection |
| Measured Boot disabled | Required to hide boot chain modification |

**Assessment:** Not feasible without firmware-level access or Secure Boot bypass. Primarily a demonstration that VBS enclave isolation depends on boot chain integrity. Practical only for:
- Devices with Secure Boot disabled
- Scenarios where firmware access is already achieved
- Research/lab environments

### 5.5 VTLZero Implementation Feasibility

- **Required privileges:** Firmware-level access (EFI driver installation)
- **Complexity:** Very high
- **Status:** No patch needed (by-design limitation of VBS against firmware-level attacks)
- **Implementation:** LOW priority for VTLZero. The approach is too invasive for most red team scenarios. However, the concept validates that VBS isolation can be broken with pre-boot access.

**Credits:** References Voyager, DmaBackdoorHv, and VisualUefi projects.

---

## 6. VBS Enclave Signing Bypass Research

**Sources:**
- [Microsoft VBS Enclaves Development Guide](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide)
- [0xflux - Creating a Rust VBS Enclave DLL](https://fluxsec.red/creating-a-rust-application-running-in-vtl1)

### 6.1 Signing Requirements

Each enclave signing certificate requires at least 3 Extended Key Usage (EKU) OIDs:

| EKU | OID | Purpose |
|-----|-----|---------|
| Code Signing | 1.3.6.1.5.5.7.3.3 | Standard code signing |
| Enclave | 1.3.6.1.4.1.311.76.57.1.15 | VBS enclave authorization |
| Author | 1.3.6.1.4.1.311.97.X.Y.Z... | Author identity (X > 999) |

Example Author OID: `1.3.6.1.4.1.311.97.814040577.346743379.4783502.105532346`

### 6.2 Test Signing for Custom VTL1 Code Execution

With `bcdedit /set testsigning on`, custom-signed enclave DLLs can achieve VTL1 code execution:

```powershell
# Create test signing certificate
New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My `
  -DnsName "MyTestEnclaveCert" -KeyUsage DigitalSignature `
  -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA `
  -HashAlgorithm SHA256 `
  -TextExtension "2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.76.57.1.15,1.3.6.1.4.1.311.97.814040577.346743379.4783502.105532346"

# Sign enclave DLL with page hashes
signtool sign /ph /fd SHA256 /n "MyTestEnclaveCert" vbsenclave.dll
```

**Key insight:** Test signing enables arbitrary VTL1 code execution. This is by design for development, but if testsigning is already enabled on a target (some dev environments, CI/CD systems), it is a direct path to custom enclave loading.

### 6.3 Azure Trusted Signing Requirements and Abuse Potential

**Requirements for production signing:**
- Organization must have been founded at least 3 years prior
- Must use the "VBS enclave certificate profile" in Azure Trusted Signing
- Identity verification through Azure (linked to Azure AD tenant)

**Abuse potential:**
- Compromised Azure AD tenant of a qualifying organization could issue enclave signing certificates
- Supply-chain attack on a software vendor with Azure Trusted Signing access
- The 3-year requirement is a significant barrier to creating purpose-built signing organizations
- Once a certificate is obtained, it can sign any enclave DLL

### 6.4 Enclave EKU OID Forgery

The Enclave EKU (1.3.6.1.4.1.311.76.57.1.15) is checked by the Secure Kernel during enclave loading:
- Self-signed certificates with this EKU work only with testsigning enabled
- Production certificates must chain to a Microsoft-trusted root
- The Secure Kernel performs full certificate chain validation
- **Forgery assessment:** Not feasible without compromising a CA in the trust chain or obtaining Azure Trusted Signing access

### 6.5 VEIID (VBS Enclave Import ID) Binding

VEIID is a post-build utility that updates import tables with known IDs for platform DLLs:
- Prevents a signed DLL with a platform DLL's name from loading as a dependency
- Binds imports to specific platform DLL identities
- Runs as a post-build event: `veiid.exe <enclave.dll>`

**Bypass possibilities:**
- VEIID is a protection against import table hijacking, not against the primary image itself
- If VEIID is not applied (developer oversight), import hijacking may be possible
- The tool itself must be run; unsigned DLLs that skip VEIID have unprotected import tables
- VEIID does not protect against BYOVE (the primary image itself is the vulnerability)

### 6.6 VTLZero Implementation Feasibility

- **Test signing path:** Useful for lab environments and targets where testsigning is enabled
- **Production signing:** Requires compromised Azure Trusted Signing access (high barrier)
- **Implementation:** Include test-signing enclave creation for lab/demo purposes; focus on BYOVE for production targets

---

## 7. ACG (Arbitrary Code Guard) Enforcement in Enclaves

**Sources:**
- [Akamai - Abusing VBS Enclaves](https://www.akamai.com/blog/security-research/abusing-vbs-enclaves-evasive-malware)
- [Microsoft - VBS Enclaves Dev Guide](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide)
- [Doyensec - SFAPE.dll Research](https://blog.doyensec.com/2026/10/13/Sfape.html)

### 7.1 What ACG Blocks

Arbitrary Code Guard (ACG) is automatically enforced on all Isolated User Mode (IUM) processes, including VBS enclaves:

| Operation | Status |
|-----------|--------|
| VirtualAlloc with PAGE_EXECUTE_READWRITE | Blocked (STATUS_DYNAMIC_CODE_BLOCKED, 0x677) |
| VirtualProtect to add execute permission to writable memory | Blocked |
| VirtualAlloc with PAGE_EXECUTE | Allowed (but memory is read-only/execute) |
| Loading signed DLLs | Allowed |
| Executing existing signed code | Allowed |

**Enforcement points:**
- `NtAllocateVirtualMemoryEx` - blocks RWX allocation requests
- `SkmmProtectVirtualMemory` - blocks protection changes that would create RWX

### 7.2 Known Bypasses and Limitations

**No direct ACG bypass has been found as of December 2026.**

Akamai explicitly states they found no way around ACG in enclaves. However, several alternative code execution paths exist:

#### ROP/VTT Manipulation (Doyensec)

The VertValidTargetTable controls which code addresses can be called via `CallEnclave`. By replacing the table (count at vertdll+0x2CCB0, pointer at vertdll+0x2CCB8), attackers can:
- Register any existing code address as a valid call target
- Chain multiple calls via RtlCaptureContext + NtContinue
- Execute arbitrary sequences of existing functions with controlled arguments

#### Data-Only Attacks

- Manipulate enclave data structures without executing new code
- Redirect function pointers in enclave data to existing code
- Modify global variables to change enclave behavior

#### Debuggable Module Exploitation

If a debuggable signed enclave module could be found:
- VTL0 can modify VTL1 memory permissions via `SkmmDebugProtectVirtualMemory`
- VTL0 can read/write VTL1 memory via `SkmmDebugReadWriteMemory`
- Could potentially make existing code pages writable, modify them, then restore permissions
- **Status:** No debuggable production-signed modules found in VirusTotal searches (as of Aug 2025)

### 7.3 vertdll.dll API Surface (96 Functions)

The complete API surface available for ROP gadget and function-reuse attacks:

**Process/Thread (7):** IsProcessorFeaturePresent, NtTerminateProcess, TerminateProcess, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, SetThreadStackGuarantee

**Loader (5):** LdrDisableThreadCalloutsForDll, DisableThreadLibraryCalls, GetModuleHandleExW, GetProcAddress, LdrResolveDelayLoadedAPI

**Exceptions/Unwinding (14):** RtlCaptureContext, RtlGetLastNtStatus, RtlLookupFunctionEntry, RtlPcToFileHeader, RtlRaiseStatus, RtlUnhandledExceptionFilter, RtlUnwind, RtlUnwindEx, RtlVirtualUnwind, GetLastError, SetLastError, RaiseException, SetUnhandledExceptionFilter, OutputDebugStringW

**Time/System (2):** RtlTimeFieldsToTime, RtlGetSystemGlobalData

**Memory Utilities (4):** memcmp, memcpy, memmove, memset

**Virtual Memory (4):** VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery

**Heap (11):** GetProcessHeap, GetProcessHeaps, HeapAlloc, HeapCompact, HeapCreate, HeapDestroy, HeapFree, HeapLock, HeapReAlloc, HeapSize, HeapUnlock

**SList (7):** InitializeSListHead, InterlockedFlushSList, InterlockedPopEntrySList, InterlockedPushEntrySList, InterlockedPushListSList, InterlockedPushListSListEx, QueryDepthSList

**Synchronization (24):**
- SRW: InitializeSRWLock, AcquireSRWLockExclusive, AcquireSRWLockShared, ReleaseSRWLockExclusive, ReleaseSRWLockShared, TryAcquireSRWLockExclusive, TryAcquireSRWLockShared
- CritSec: InitializeCriticalSection, InitializeCriticalSectionAndSpinCount, InitializeCriticalSectionEx, EnterCriticalSection, TryEnterCriticalSection, LeaveCriticalSection, DeleteCriticalSection, SetCriticalSectionSpinCount
- Barrier: InitializeSynchronizationBarrier, EnterSynchronizationBarrier, DeleteSynchronizationBarrier
- CondVar: InitializeConditionVariable, SleepConditionVariableCS, SleepConditionVariableSRW, WakeConditionVariable, WakeAllConditionVariable
- Address: WaitOnAddress, WakeByAddressSingle, WakeByAddressAll

**TLS (4):** TlsAlloc, TlsFree, TlsGetValue, TlsSetValue

**Enclave (10):** CallEnclave, TerminateEnclave, EnclaveGetEnclaveInformation, EnclaveCopyIntoEnclave, EnclaveCopyOutOfEnclave, EnclaveGetAttestationReport, EnclaveRestrictContainingProcessAccess, EnclaveSealData, EnclaveUnsealData, EnclaveVerifyAttestationReport

**String (2):** WideCharToMultiByte (CP_UTF8 only), MultiByteToWideChar (CP_UTF8 only)

### 7.4 Key APIs for Exploitation

| API | Exploitation Use |
|-----|------------------|
| RtlCaptureContext | Capture VTL1 stack pointer and execution context for controlled calls |
| NtContinue (via VTT) | Execute controlled CONTEXT, enabling arbitrary function calls |
| memcpy/memmove/memset | Memory manipulation primitives |
| VirtualAlloc/VirtualProtect | Memory allocation (non-RWX only due to ACG) |
| EnclaveCopyIntoEnclave/Out | Cross-boundary data transfer backed by SK service |
| EnclaveSealData/UnsealData | Data encryption/decryption for payload sealing |
| GetProcAddress | Resolve function addresses at runtime |
| GetModuleHandleExW | Locate loaded module bases |

### 7.5 VTLZero Implementation Feasibility

- **ACG bypass:** Not needed if using VTT replacement + RtlCaptureContext/NtContinue
- **Implementation:** Build a ROP gadget scanner for vertdll.dll + bcrypt.dll + target enclave DLL
- **Priority:** HIGH, the VTT+RtlCaptureContext pattern is the proven code execution method

---

## 8. VBS Enclave Memory Model

**Sources:**
- [Microsoft - Everything Old Is New Again: Hardening the Trust Boundary of VBS Enclaves](https://techcommunity.microsoft.com/blog/microsoft-security-blog/everything-old-is-new-again-hardening-the-trust-boundary-of-vbs-enclaves/4386961)
- [Microsoft - VBS Enclaves Dev Guide](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide)
- [Microsoft SDK - IMAGE_ENCLAVE_CONFIG32](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_enclave_config32)
- [Secure Kernel Blog](https://paragmali.com/blog/the-windows-secure-kernel/)

### 8.1 EPT-Level Isolation

VBS enclave memory isolation is enforced at the hardware level through Second Level Address Translation (SLAT):

- **Intel:** Extended Page Tables (EPT)
- **AMD:** Nested Page Tables (NPT)

The hypervisor controls which physical pages each VTL can access:
- VTL1 memory pages are marked inaccessible to VTL0 in the EPT/NPT configuration
- VTL0 (ntoskrnl.exe, drivers, all user-mode) cannot access VTL1 memory at any privilege level
- VTL0 and VTL1 communicate only through Secure Service Calls (hypercalls with strict validation)
- Shared CPU resources (caches, branch predictors, TLBs) remain a side-channel vector

### 8.2 IMAGE_ENCLAVE_CONFIG Structure

```c
typedef struct _IMAGE_ENCLAVE_CONFIG {
    DWORD Size;                    // sizeof(IMAGE_ENCLAVE_CONFIG)
    DWORD MinimumRequiredConfigSize; // IMAGE_ENCLAVE_MINIMUM_CONFIG_SIZE
    DWORD PolicyFlags;             // See below
    DWORD NumberOfImports;
    DWORD ImportList;
    DWORD ImportEntrySize;
    BYTE  FamilyID[IMAGE_ENCLAVE_SHORT_ID_LENGTH];  // 16 bytes
    BYTE  ImageID[IMAGE_ENCLAVE_SHORT_ID_LENGTH];    // 16 bytes
    DWORD ImageVersion;
    DWORD SecurityVersion;         // SVN
    SIZE_T EnclaveSize;            // e.g., 0x10000000
    DWORD NumberOfThreads;         // e.g., 16
    DWORD EnclaveFlags;            // IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE
} IMAGE_ENCLAVE_CONFIG;
```

### 8.3 PolicyFlags

| Flag | Value | Effect |
|------|-------|--------|
| IMAGE_ENCLAVE_POLICY_DEBUGGABLE | 0x00000001 | Allows debugger attachment, enables SkmmDebugReadWriteMemory and SkmmDebugProtectVirtualMemory |
| IMAGE_ENCLAVE_POLICY_STRICT_MEMORY | (SDK 10.0.26100.3624+) | Enforces strict memory access policy |

### 8.4 Strict Memory Policy (IMAGE_ENCLAVE_POLICY_STRICT_MEMORY)

Introduced in Windows SDK 10.0.26100.3624:

**When STRICT_MEMORY is SET:**
- All memory access between VTL0 and VTL1 must go through `EnclaveCopyIntoEnclave` and `EnclaveCopyOutOfEnclave`
- Direct pointer dereference across the boundary is blocked
- SK service 0x08000019 validates that source/destination ranges are properly within or outside the enclave

**When STRICT_MEMORY is NOT SET (default):**
- Enclave code can directly dereference pointers to host (VTL0) memory
- Host-supplied pointers can be used without going through the copy APIs
- This is the default for existing enclaves (SFAPE.dll, prefs_enclave_x64.dll)
- The lack of strict memory is what enables many of the vulnerabilities documented here (CVE-2023-36880, CVE-2026-83498)

### 8.5 EnclaveCopyIntoEnclave / EnclaveCopyOutOfEnclave

```
EnclaveCopyIntoEnclave (vertdll RVA 0x4090):
  - Copies data FROM host memory INTO enclave memory
  - Backed by Secure Kernel service 0x08000019
  - SK validates: destination is within enclave, source is outside enclave

EnclaveCopyOutOfEnclave (vertdll RVA 0x40B0):
  - Copies data FROM enclave memory INTO host memory
  - Backed by Secure Kernel service 0x08000019
  - SK validates: source is within enclave, destination is outside enclave
```

These are the recommended safe alternatives to direct pointer access. The Microsoft development guide states: "Use EnclaveCopyOutOfEnclave and EnclaveCopyIntoEnclave for all normal (non-enclave) memory access."

### 8.6 Microsoft Hardening Guidance

From the "Everything Old Is New Again" blog and development guide:
- Treat all VTL0 host input as hostile
- Copy descriptors into VTL1 (private memory) before validating
- Validate buffer boundaries and lengths after copying
- Avoid TOCTOU by never re-reading host memory after validation
- Use VEIID to bind imports to known platform DLLs
- Never ship debuggable enclaves to production

### 8.7 VTLZero Implementation Feasibility

- **Strict memory bypass:** Most existing enclave DLLs do NOT use strict memory policy, making pointer-based attacks viable
- **SK service 0x08000019:** Understanding this service is essential for building clean read/write primitives
- **Implementation:** VTLZero should detect whether target enclaves use strict memory policy and adjust attack strategy accordingly

---

## 9. BYOVE (Bring Your Own Vulnerable Enclave) Comprehensive List

### 9.1 Known VBS Enclave DLLs

| DLL | Product | Vulnerability | CVE | Blocklisted | Status |
|-----|---------|--------------|-----|-------------|--------|
| **SFAPE.dll** | Defender SmartScreen Enhanced Phishing Protection | 4-byte write + TOCTOU | CVE-2026-83498 | YES (VbsSiPolicy.p7b) | Patched, old versions blocked |
| **prefs_enclave_x64.dll** | Microsoft Edge | No buffer validation in SealSettings/UnsealSettings | CVE-2023-36880, CVE-2024-21423 | **NO** (not in VbsSiPolicy.p7b as of Dec 2026) | Patched in Edge, but old DLLs still loadable |
| **Aetm-enclave.dll** | SQL Server Always Encrypted | Unknown/not publicly exploited | N/A | Unknown | Needs research |
| **sfsenclave.dll** | Windows Search | Unknown/not publicly exploited | N/A | Unknown | Needs research |
| **snapshot_support.dll** | Windows Recall | Unknown | N/A | Unknown | High-value target (handles screenshots) |
| **settings_support.dll** | Windows Recall | Unknown | N/A | Unknown | Handles Recall settings/config |
| **storage_support.dll** | Windows Recall | Unknown | N/A | Unknown | Handles encrypted snapshot storage |

### 9.2 Blocklist Status Analysis

**Key finding:** Windows has no general vulnerable-enclave blocklist comparable to the Microsoft Vulnerable Driver Blocklist (WDAC/HVCI driver blocklist).

For SFAPE.dll, Microsoft used a targeted VbsSiPolicy.p7b update. This approach:
- Is per-DLL and version-specific
- Requires policy file updates (not automatic for all users)
- Leaves a gap for other vulnerable enclaves (prefs_enclave_x64.dll)

The Doyensec blog and multiple secondary sources confirm: **prefs_enclave_x64.dll (Edge) with CVE-2023-36880 remains loadable on fully patched Windows 11 systems as of December 2026.**

### 9.3 BYOVE Attack Path

1. Package the vulnerable enclave DLL with the attack tooling
2. Any local process can call `CreateEnclave` with `ENCLAVE_TYPE_VBS`
3. Load the vulnerable DLL via `LoadEnclaveImageW`
4. Initialize and exploit the vulnerability
5. No special privileges required beyond local code execution

### 9.4 Discovery Methodology for New Enclave DLLs

To find additional enclave DLLs for BYOVE:
1. Use Outflank's `enclave_config.py` to scan PE files for `IMAGE_ENCLAVE_CONFIG`
2. Search for DLLs with the Enclave EKU in their signing certificate
3. VirusTotal search for files with enclave configuration
4. Monitor new Windows features that announce VBS enclave usage
5. Check Azure Trusted Signing certificate transparency logs

### 9.5 VTLZero Implementation Feasibility

- **Priority:** CRITICAL, prefs_enclave_x64.dll is the primary BYOVE vector
- **Implementation:** Ship vulnerable prefs_enclave_x64.dll version as part of the toolkit
- **Scanning:** Build PE scanner based on enclave_config.py for discovering new targets
- **Future:** Monitor Recall enclave DLLs as potential new BYOVE targets

---

## 10. Enclave-Based Anti-Forensics and Detection Evasion

### 10.1 Data Hiding from Memory Forensics

**Mechanism:** VTL1 enclave memory is not accessible to any VTL0 process, including:
- Memory forensics tools running as SYSTEM
- Kernel drivers performing physical memory reads
- Crash dump generators (unless specifically configured for VTL1)
- Hypervisor-level memory dump tools (blocked by EPT)

**Practical applications:**
- Store encryption keys in enclave memory (invisible to memory dumps)
- Hide shellcode/payloads during sleep time (Mirage pattern)
- Store sensitive C2 configuration data
- Hide credential material stolen from other sources

### 10.2 EnclaveSealData for Persistent Encrypted Storage

`EnclaveSealData` provides hardware-bound encryption:
- Data is encrypted using keys derived from the enclave identity and device TPM
- Sealed data can persist on disk (survives reboots)
- Only the same enclave on the same device can unseal the data
- Two sealing modes:
  - **ENCLAVE_IDENTITY_UNIQUE:** Bound to specific enclave image
  - **ENCLAVE_IDENTITY_AUTHOR:** Bound to enclave author identity

**Anti-forensics use:**
- Seal C2 configuration, implant keys, or exfiltrated data
- Sealed blobs appear as opaque encrypted data on disk
- Cannot be decrypted without loading the specific enclave on the same device
- No key material is exposed in VTL0 memory

### 10.3 Anti-Debugging from Within Enclaves

| Technique | Implementation |
|-----------|---------------|
| PEB BeingDebugged | Direct read of PEB->BeingDebugged flag from enclave code |
| rdtsc timing | Use `rdtsc` instruction to measure time between enclave calls; debugger stepping causes timing anomalies |
| No IsDebuggerPresent | The standard API is NOT available in enclaves, so PEB direct access is used |
| No NtQueryInformationProcess | Not available in enclaves |
| No date/time APIs | Cannot use standard timing; rdtsc is the only timing source |

**Key limitation:** These techniques detect VTL0 debuggers. VTL1-level debugging (via WinDbg with Secure Kernel debugging enabled) would not be detected by PEB checks but would be caught by rdtsc timing if the debugger introduces delays.

### 10.4 Enclave-Based Key Management for Implant Communication

**Architecture:**
1. Generate encryption keys inside the enclave (using bcrypt.dll APIs available in VTL1)
2. Use keys for C2 communication encryption
3. Keys never exist in VTL0 memory
4. Seal keys for persistence using EnclaveSealData
5. On implant restart, unseal keys inside the enclave

**Advantages over VTL0 key management:**
- Keys invisible to memory forensics
- Keys invisible to EDR kernel-mode hooks
- Keys bound to specific device (anti-cloning)
- Key derivation happens in isolated execution environment

### 10.5 EDR Visibility Matrix

| Activity | EDR Visibility |
|----------|---------------|
| CreateEnclave API call | **VISIBLE** (user-mode API hook or ETW) |
| LoadEnclaveImageW | **VISIBLE** (DLL load event) |
| InitializeEnclave | **VISIBLE** (API call) |
| CallEnclave | **VISIBLE** (API call) |
| Enclave internal operations | **INVISIBLE** (VTL1 execution) |
| Enclave memory contents | **INVISIBLE** (EPT-protected) |
| EnclaveSealData/UnsealData | **INVISIBLE** (VTL1 internal) |
| Network from host process | **VISIBLE** (standard network hooks) |
| File I/O from host process | **VISIBLE** (minifilter, ETW) |
| Registry from host process | **VISIBLE** (standard hooks) |
| vertdll.dll / ucrtbase_enclave.dll load | **VISIBLE** (DLL load event) |
| Enclave thread execution | **PARTIALLY VISIBLE** (thread exists but execution content hidden) |

**Key insight:** EDR can see THAT an enclave is being used, but not WHAT it is doing inside. The entry/exit points (API calls, DLL loads) are observable, but the VTL1 execution and memory are completely opaque.

### 10.6 Detection Strategies (Defensive Reference)

For inclusion in VTLZero as detection-awareness:

1. **Behavioral baseline:** Legitimate enclave usage is rare (SmartScreen, Edge, Recall, SQL Server). Any other process loading an enclave is suspicious.
2. **DLL origin monitoring:** prefs_enclave_x64.dll loaded outside of Edge is a strong indicator.
3. **Enclave API patterns:** Rapid seal/unseal cycles, repeated CallEnclave with timing patterns.
4. **Process context:** Enclaves in unexpected processes (PowerShell, cmd, custom executables).
5. **Certificate validation:** Monitor for enclave DLLs signed with test certificates.

### 10.7 VTLZero Implementation Feasibility

- **Data hiding:** Direct implementation using EnclaveSealData, highest priority
- **Anti-debugging:** Implement as standard anti-analysis checks
- **Key management:** Implement for C2 communication encryption
- **Detection evasion:** Use behavioral awareness to avoid detection patterns

---

## Appendix A: Cross-Reference of All Researchers and Sources

| Researcher/Group | Affiliation | Focus Area | Key URL |
|-------------------|-------------|------------|---------|
| Doyensec | Independent | SFAPE.dll exploit chain | [blog.doyensec.com](https://blog.doyensec.com/2026/10/13/Sfape.html) |
| Tomer Peled | Akamai | Mirage, BYOVE, anti-forensics | [akamai.com/blog](https://www.akamai.com/blog/security-research/abusing-vbs-enclaves-evasive-malware) |
| Alex Gough (quidity) | Google/Chrome | CVE-2023-36880, CVE-2024-21423 | [GHSA-wwr4-v5mr-3x9w](https://github.com/google/security-research/security/advisories/GHSA-wwr4-v5mr-3x9w) |
| Outflank | Outflank | Offensive enclave ops, sleep mask | [outflank.nl/blog](https://www.outflank.nl/blog/2025/02/03/secure-enclaves-for-offensive-operations-part-i/) |
| ExploitPack | ExploitPack | VTL1 data-only execution | [exploitpack.com](https://www.exploitpack.com/blogs/research/abusing-vbs-enclaves-vtl1-data-only-execution-process-sleep-and-edr-blind-spots) |
| Samuel Tulach | Independent | Hyper-V hyperjacking | [tulach.cc](https://tulach.cc/from-firmware-to-vbs-enclave-bootkitting-hyper-v/) |
| 0xflux | Independent | Rust VBS enclave development | [fluxsec.red](https://fluxsec.red/creating-a-rust-application-running-in-vtl1) |
| Microsoft MORSE | Microsoft | Enclave hardening | [techcommunity.microsoft.com](https://techcommunity.microsoft.com/blog/microsoft-security-blog/everything-old-is-new-again-hardening-the-trust-boundary-of-vbs-enclaves/4386961) |
| Saar Amar, Daniel King | (2020 research) | SK fuzzing (Hyperseed), 10 vulns | Black Hat USA 2020 |
| Rafal Wojtczuk | (2016 audit) | VBS attack surface analysis | Black Hat USA 2016 |

## Appendix B: VTLZero Implementation Priority Matrix

| Technique | Priority | Complexity | Requires | Status |
|-----------|----------|------------|----------|--------|
| BYOVE via prefs_enclave_x64.dll | CRITICAL | Low | Standard user | Unpatched vector |
| Mirage sleep-time evasion | HIGH | Low | BYOVE DLL | PoC available |
| EnclaveSealData key management | HIGH | Low | Any enclave | Standard API |
| VTT replacement + RtlCaptureContext | HIGH | High | Write primitive | Proven technique |
| Anti-debugging (PEB + rdtsc) | MEDIUM | Low | Any enclave | Standard technique |
| Process resurrection (ExploitPack) | MEDIUM | Moderate | BYOVE DLL | Conceptual PoC |
| enclave_config.py scanning | MEDIUM | Low | Python | Available tool |
| Test-signing custom enclave | LOW | Low | testsigning enabled | Dev environments only |
| SecureHack hyperjacking | LOW | Very High | Firmware access | Research only |
| Debuggable module search | LOW | Moderate | VirusTotal access | No modules found yet |

## Appendix C: Patch and Blocklist Status Summary (December 2026)

| Component | Vulnerability | Patch | Blocked |
|-----------|--------------|-------|---------|
| SFAPE.dll | CVE-2026-83498 | KB5124008 (Sep 2026) | Yes (VbsSiPolicy.p7b) |
| prefs_enclave_x64.dll | CVE-2023-36880 | Edge update (Nov 2023) | **NO** |
| prefs_enclave_x64.dll | CVE-2024-21423 (TOCTOU bypass) | Edge update (Feb 2024) | **NO** |
| Aetm-enclave.dll | Unknown | Unknown | Unknown |
| sfsenclave.dll | Unknown | Unknown | Unknown |
| Recall enclaves | Unknown | Unknown | Unknown |

**Critical gap:** No general vulnerable-enclave blocklist exists. VbsSiPolicy.p7b updates are ad-hoc and per-DLL. The BYOVE attack surface remains open for all unblocked enclave DLLs.
