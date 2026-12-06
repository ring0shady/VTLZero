# VTLZero: Advanced VBS Persistence, Evasion, and Manipulation Research (2022-2026)

> **Classification:** Internal R&D Reference
> **Last Updated:** 2026-12-06
> **Scope:** Comprehensive technical catalog of VBS bypass, persistence, and evasion techniques for the VTLZero framework

---

## Table of Contents

1. [BlackLotus Bootkit Complete Technical Analysis](#1-blacklotus-bootkit-complete-technical-analysis)
2. [Windows Downdate Advanced Exploitation](#2-windows-downdate-advanced-exploitation)
3. [Download More RAM (CVE-2026-23670)](#3-download-more-ram-cve-2026-23670)
4. [Firmware-Level VBS Persistence Techniques](#4-firmware-level-vbs-persistence-techniques)
5. [Hypervisor-Level Persistence](#5-hypervisor-level-persistence)
6. [EDR Evasion Under VBS](#6-edr-evasion-under-vbs)
7. [VBS-Aware Rootkit Techniques](#7-vbs-aware-rootkit-techniques)
8. [Windows Defender Bypass Under VBS](#8-windows-defender-bypass-under-vbs)
9. [Secure Boot Bypass Catalog (2022-2026)](#9-secure-boot-bypass-catalog-2022-2026)
10. [VBS Configuration Persistence and Manipulation](#10-vbs-configuration-persistence-and-manipulation)

---

## 1. BlackLotus Bootkit Complete Technical Analysis

**Original Research:** ESET (Martin Smolar), March 2023
**Source:** https://www.eset.com/blog/en/research/blacklotus-uefi-bootkit-myth-confirmed/

### CVE Exploited

- **CVE-2022-21894** ("Baton Drop"): Secure Boot bypass via bootmgr.efi BCD option abuse. Patched in Microsoft's January 2022 update, but vulnerable binaries remain unrevoked in the UEFI DBX revocation list as of late 2026.

### Full Boot Chain

**Stage 1: Installer (User-Mode, Requires Admin)**

1. Disables HVCI by setting `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` to 0
2. Disables BitLocker via WMI key-protector calls
3. Contains a UAC bypass fallback
4. Copies exploit files to the EFI System Partition (ESP)
5. Locale check: exits on `ro-MD`, `ru-MD`, `ru-RU`, `uk-UA`, `be-BY`, `hy-AM`, `kk-KZ`
6. Anti-analysis: encrypted strings, runtime API resolution by hash, anti-VM/anti-debug checks

**Stage 2: Secure Boot Exploitation (Pre-Boot)**

1. Replaces Windows Boot Manager with a vulnerable, Microsoft-signed `bootmgfw.efi`
2. Installs a modified BCD store with custom options:
   - `avoidlowmemory`: prevents memory allocation conflicts
   - `custom bcdfilepath`: redirects BCD loading
   - `truncatememory`: limits available memory to control layout
   - `nointegritychecks`: disables driver signature verification
   - `testsigning`: enables test-signed drivers
3. The vulnerable `bootmgr.efi` loads, applying these BCD options
4. The serialized Secure Boot policy is removed by the truncatememory technique

**Stage 3: hvloader.efi Exploitation**

1. The vulnerable `hvloader.efi` is abused to load a self-signed DLL from a custom ESP folder
2. Loads `mcupdate_GenuineIntel.dll` or `mcupdate_AuthenticAMD.dll` (depending on CPU)
3. The mcupdate DLL contains an embedded **MokInstaller**

**Stage 4: MokInstaller Persistence Setup**

1. Restores the original legitimate BCD
2. Replaces the boot loader with a legitimate Microsoft-signed **shim** (`bootload.efi`)
3. Writes a **MokList** NVRAM variable containing the attacker's self-signed certificate
4. Certificate: CN = "When They Cry CA", serial `570B5D22B723B4A442CC6EEEBC2580E8`, thumbprint `C8E6BF8B6FDA161BBFA5470BCC262B1BDC92A359`, valid 2022-08-13 to 2032-08-13
5. Deletes the exploit files from ESP
6. Reboots the system

**Stage 5: Persistent Boot (Every Subsequent Boot)**

1. Microsoft-signed shim loads, verifies `grubx64.efi` using the MokList certificate
2. `grubx64.efi` is the actual BlackLotus bootkit binary
3. No re-exploitation needed; persistence is achieved through the legitimate shim/MOK mechanism

**Stage 6: Bootkit Runtime (Boot Phase)**

1. Creates the **VbsPolicyDisable** NVRAM variable (boot-services-only), which prevents the OS loader from initializing VBS features (HVCI, Credential Guard)
2. Hooks three functions:
   - `ImgArchStartBootApplication`
   - `BlImgAllocateImageBuffer`
   - `OslArchTransferToKernel`
3. Patches entry points of `WdBoot.sys` and `WdFilter.sys` to return immediately (neutralizes Early Launch Anti-Malware and Defender's filesystem filter)
4. Hooks `disk.sys` entry point to start the kernel driver, then restores `disk.sys` for normal operation

**Stage 7: Kernel Driver**

1. Waits for `winlogon.exe` to start
2. Injects and re-injects the HTTP downloader into `winlogon.exe`
3. Skips deployment if kernel debugger is detected
4. **ESP File Protection:** Duplicates handles to ESP files (`grubx64.efi`, `bootmgfw.efi`, `winload.efi`) and sets `ProtectFromClose` via `ObSetHandleAttributes`. Closing a protected handle triggers `KeBugCheck` with `INVALID_KERNEL_HANDLE` (BSOD)
5. **MsMpEng.exe Token Stripping:** Sets `SE_PRIVILEGE_REMOVED` on MsMpEng.exe token privileges, weakening Defender. Restarting the process undoes this
6. Communication with downloader via named objects (`\BaseNamedObjects\`) derived from MAC address

### HTTP Downloader (winlogon.exe)

- HTTPS POST to paths: `/API/hpb_gate.php`, `/gate.php`, `/hpb_gate.php`
- Body encrypted with embedded RSA key, URL-safe base64 encoded
- Responses: AES-256-CBC encrypted with HWID as key, must start with magic bytes "HP"
- Three commands: download/execute, update (uninstall + re-execute), uninstall
- Payloads run from `ProgramData` or injected into `svchost.exe`
- Can run as SYSTEM via `WTSQueryUserToken` + `CreateProcessAsUserW`
- Checks public IP via `api.ipify.org`, connectivity via `msftncsi.com`

### Forensic Artifacts

| Category | Indicators |
|----------|-----------|
| ESP Files | `\EFI\Microsoft\Boot\grubx64.efi`, `bootload.efi`, `bootmgfw.efi`, `BCD`, `BCDR` |
| ESP System32 | `\system32\hvloader.efi`, `bootmgr.efi`, `bcd`, `mcupdate_GenuineIntel.dll`, `mcupdate_AuthenticAMD.dll` |
| Certificate | CN "When They Cry CA" (see above) |
| File Names | References to Higurashi: `higurashi_kernel.sys`, `higurashi_installer_uac_module.dll` |
| Named Objects | Section and event under `\BaseNamedObjects\` with MAC-derived names |
| Registry | `HypervisorEnforcedCodeIntegrity\Enabled` = 0 |
| NVRAM | `VbsPolicyDisable` variable, `MokList` with attacker certificate |
| Network | Six C&C domains (see ESET IoC tables), first seen August-October 2022 |

### VTLZero Implementation Notes

- The VbsPolicyDisable NVRAM variable mechanism is the key VBS bypass: it prevents the OS loader from even attempting to start VBS
- MokList certificate injection provides persistence without re-exploitation
- The shim/grubx64 chain is entirely legitimate-looking to Secure Boot
- The vulnerable binaries (bootmgr.efi, hvloader.efi) are still not in the DBX as of late 2026

---

## 2. Windows Downdate Advanced Exploitation

**Original Research:** SafeBreach Labs (Alon Leviev), August 2024 (Black Hat USA / DEF CON 32)
**Sources:**
- https://www.safebreach.com/blog/downgrade-attacks-using-windows-updates/
- https://www.safebreach.com/blog/update-on-windows-downdate-downgrade-attacks/
- **Tool:** https://github.com/SafeBreach-Labs/WindowsDowndate

### CVEs

- **CVE-2024-21302:** Privilege escalation in the virtualization stack via downgrade. Patched.
- **CVE-2024-38202:** Windows Update Stack Elevation of Privilege. Patched.
- **Windows Update takeover itself:** NOT PATCHED. Microsoft states it doesn't cross a security boundary (admin + kernel code execution is not a boundary).

### Core Mechanism: Windows Update Takeover

The Windows Update client-server flow has a design flaw that allows a low-privileged party to control the update process, bypassing:
- Integrity verification of update packages
- Trusted Installer enforcement
- Detection by scanning and repair tools (the system reports itself as fully patched)

### PoqexecCmdline Registry Key Manipulation

- The `PoqexecCmdline` registry key controls the POQ (Primitive Operations Queue) execution at boot
- By manipulating this key, the attacker can inject a custom **Pending.xml** action list
- The Pending.xml contains a list of file operations (replace, move, delete) that execute during the trusted installer phase of boot
- Detection: Sysmon Event IDs 12/13/14 on `*PoqexecCmdline` and `*COMPONENTS\PendingXmlIdentifier`
- Suspicious: Pending.xml activity from processes NOT under `C:\Windows\WinSxS\*`

### Specific File Downgrades

| Component | Downgrade Target | Effect |
|-----------|-----------------|--------|
| `ci.dll` | 10.0.22621.1376 (unpatched) | Vulnerable to DSE bypass |
| `SecureKernel.exe` | Invalidated (broken file) | VBS fails to load, even with UEFI lock |
| Credential Guard IUM | Older version | Exposes CVE-2022-34709 |
| Secure Kernel | Older version | Exposes CVE-2021-27090 |
| Hyper-V hypervisor | Older version | Exposes privilege escalation bugs |
| NT Kernel | Older version | Re-enables patched vulnerabilities |

### VBS Bypass Methods

**Method 1: No UEFI Lock (Default Configuration)**

1. Modify DeviceGuard and LSA registry keys to disable VBS
2. Downgrade `ci.dll` to 10.0.22621.1376
3. Restart
4. Exploit the now-vulnerable code integrity

**Method 2: With UEFI Lock**

1. The VBS configuration is stored in the `VbsPolicy` UEFI variable, so registry edits alone don't work
2. **Invalidate `SecureKernel.exe`** via downgrade to a broken/non-functional version
3. Downgrade `ci.dll` to 10.0.22621.1376
4. Restart: VBS attempts to load but fails due to invalid SecureKernel.exe; OS continues without VBS
5. Exploit the vulnerable ci.dll

**Method 3: UEFI Lock + Mandatory Flag**

- No bypass found
- The Mandatory flag is not set automatically; documented by Microsoft in September 2024
- With Mandatory flag, if VBS fails to load, the system **will not boot** (blue screen)

### ItsNotASecurityBoundary DSE Bypass

**Researcher:** Gabriel Landau (Elastic), extended by Alon Leviev (SafeBreach)
**Class:** "False File Immutability"

**Mechanism (TOCTOU Double-Read Attack):**

1. ci.dll performs a double-read on security catalogs during driver signature verification
2. The attacker **clears the working set** to force page faults on the catalog file
3. The page fault handler re-reads the file from disk, ignoring sharing access
4. Between the first and second read, the attacker **swaps the security catalog** on disk
5. The swapped catalog contains an Authenticode signature for an unsigned/malicious driver
6. ci.dll validates the second (malicious) catalog and allows the driver to load

**Key Detail:** When VBS is running, catalog parsing moves to `skci.dll` in the Secure Kernel (VTL1), which parses it securely and is NOT vulnerable to this attack. Hence the need to disable VBS first.

### KB5042562 / SkuSiPolicy.p7b Deployment

- Microsoft's response to prevent VBS-related downgrade attacks
- **SkuSiPolicy.p7b:** A signed code integrity revocation policy that blocks vulnerable, non-updated VBS files from loading
- Deployed to `%windir%\System32\SecureBootUpdates\SkuSiPolicy.p7b`, copied to `\EFI\Microsoft\Boot\` on the ESP
- **UEFI-locked:** Once applied, writes a UEFI variable binding the policy to the device. Removing or replacing with an older policy causes boot failure (boot manager won't start, no error message, potential boot loop)
- **Reversal requires:** Disabling Secure Boot in firmware, then deleting the policy file
- An attacker might bypass this by downgrading the policy itself before it's UEFI-locked

### Detection (Splunk)

- Sysmon EventIDs 12/13/14 monitoring `*PoqexecCmdline` and `*COMPONENTS\PendingXmlIdentifier`
- Alert on Pending.xml activity from non-WinSxS process paths
- Splunk detection: `windows_downdate_registry_activity_filter` (disabled by default, hourly schedule)
- Risk score: 50 (anomaly, intermediate finding)
- Associated threat actors: APT32, APT38, APT41, Dragonfly, Sandworm, Turla, Volt Typhoon

### VTLZero Implementation Notes

- The key insight is that VBS with UEFI lock can be bypassed by invalidating SecureKernel.exe
- Only the Mandatory flag prevents this, and it's not set by default
- The Windows Update takeover itself remains unpatched because Microsoft doesn't consider it a security boundary
- SkuSiPolicy.p7b is the main countermeasure but requires explicit deployment

---

## 3. Download More RAM (CVE-2026-23670)

**Original Research:** University of Birmingham (Sam Collins, Tom Chothia, William Burgess, Marius Muench) and Durham University (David Oswald)
**Venue:** USENIX Security 2026, Baltimore (August 13, 2026), Distinguished Paper Award
**Paper:** "Download More RAM: Dismantling Windows Operating System Defences with Mischievous Memory"
**Sources:**
- https://www.usenix.org/system/files/usenixsecurity26-collins.pdf
- https://www.birmingham.ac.uk/news/2026/attackers-can-bypass-microsofts-flagship-windows-security-defences-without-physical-access
- https://cybersecuritynews.com/download-more-ram-attack/

### Core Vulnerability

Consumer DDR4 and DDR5 DIMMs with unprotected SPD (Serial Presence Detect) EEPROM chips can have their reported memory capacity altered from software. This creates **memory aliasing** where two physical addresses map to the same DRAM cells, bypassing all OS and processor access controls including VBS/HVCI.

### Prerequisites

- Local administrator privileges
- A DIMM module with writable SPD EEPROM (no write protection)
- No physical access required (software-only attack)

### Affected Vendors

| Vendor | Status |
|--------|--------|
| **Corsair** | At least one product line without SPD write protection (contradicts JEDEC guidance) |
| **G.Skill** | At least one product line unprotected; some lines use partial write protection that blocks the attack |
| **ADATA** | At least one product line without SPD write protection |
| **Crucial** | Partial write protection; blocks the attack |
| **Kingston** | Partial write protection; blocks the attack |
| **HyperX** | Partial write protection; blocks the attack |

### Six-Stage Attack Chain

**Stage 1: Memory Aliasing via SPD Manipulation**

- Rewrite the SPD EEPROM data to report the DIMM as larger than it actually is (e.g., 8GB reported as 16GB)
- The extra reported memory creates aliased addresses: two different physical addresses now map to the same DRAM cells
- This bypasses hardware memory isolation because the CPU and hypervisor trust the reported topology

**Stage 2: System Stabilization**

- Use the **`removememory`** BCD boot option to prevent Windows from using the aliased memory range for normal operations
- This keeps the system stable while preserving the aliased memory window for exploitation
- The reserved range is accessible via physical address mapping but not used by the OS allocator

**Stage 3: Memory Reading**

- Use a signed forensic memory acquisition driver to read the aliased memory regions
- Because VTL1 memory is mapped to real DRAM cells that are also accessible through aliased addresses, VTL1 contents can be read from VTL0
- The modified forensic acquisition tool reads through the aliased physical addresses

**Stage 4: Constrained Memory Writing**

- A **RAM disk** utility is used to write limited data to selected regions through the aliased addresses
- This is unstable and can corrupt data, but sufficient for targeted patching
- Writes through the alias affect the same DRAM cells used by VTL1

**Stage 5: Code Integrity Bypass (skci.dll Patching)**

- Patch `skci.dll` (Secure Kernel Code Integrity) in VTL1 memory via the aliased physical addresses
- Specifically disable the **vulnerable-driver blocklist checks** in skci.dll
- This removes the HVCI protection that blocks known-vulnerable drivers

**Stage 6: Driver-Based Full Access**

- With the blocklist disabled, load previously blocked vulnerable drivers
- These drivers provide broad physical memory read/write access
- Full reliable read/write to all system memory, including VTL1

### Demonstrated Impacts

- Disabled Microsoft Defender's antivirus and threat protection
- Bypassed VBS and HVCI
- Defeated PPL-protected AV/EDR
- Bypassed anti-cheat systems: Sophos Intercept X, Riot Vanguard, Easy Anti-Cheat, BattlEye
- Breaking into VBS enclaves
- Defeating group-policy-managed device protections
- **Automation:** A one-click script chained aliasing, rebooting, and disabling antivirus with no user interaction

### Microsoft Patch (April 14, 2026)

- **CVE-2026-23670** assigned
- The `removememory` boot parameter is **no longer available** on systems running Secure Boot
- Systems with Secure Boot enabled are protected in the current form
- Systems without Secure Boot remain vulnerable
- Researchers warn that other stabilization methods could re-enable the attack even with Secure Boot

### Vendor Mitigations

- **Corsair:** Added an iCUE feature to retroactively enable SPD write protection
- **HWiNFO:** Added functionality to enable write protection for non-Corsair modules
- **BIOS vendors:** Some motherboards have BIOS settings that block SPD writes

### Detection Methods

- Monitor BCD for `removememory` option usage
- Check DIMM SPD write-protection status
- Monitor for unexpected memory topology changes
- Verify DIMM reported size matches physical specification

### VTLZero Implementation Notes

- This is a hardware-layer attack that bypasses VBS at the physical memory level
- The key insight: VTL1 memory isolation depends on correct physical memory topology, which the CPU derives from SPD data
- With aliased addresses, VTL1 "isolated" memory is accessible through VTL0
- Post-patch, Secure Boot blocks removememory, but alternative stabilization methods may exist
- For VTLZero: model the assumption that physical memory topology is trusted, and document how that trust can be violated

---

## 4. Firmware-Level VBS Persistence Techniques

### 4.1 LoJax (2018)

**Research:** ESET (2018), first publicly documented in-the-wild UEFI rootkit
**Attribution:** APT28 / Fancy Bear / Sofacy (Russian GRU)

**Mechanism:**
- Patched existing LoJack/Computrace anti-theft modules in SPI flash firmware
- Added DXE drivers to the firmware image that execute before the OS
- User-mode agent deployed via firmware persistence
- Survives OS reinstall, disk replacement
- Required SPI flash write (via vulnerable firmware or physical access)

**VBS Relevance:** Operates below VBS entirely; VBS cannot see or prevent firmware-level modifications

### 4.2 MosaicRegressor (2020)

**Research:** Kaspersky (2020)
**Source:** https://securelist.com/mosaicregressor/98562/
**Attribution:** Chinese-speaking actor, possibly Winnti-linked (low confidence)

**Modified Components (Based on Leaked Hacking Team VectorEDK Code):**
- **SmmInterfaceBase** (DXE driver, based on Hacking Team's `rkloader`): registers a callback on the ready-to-boot event, loads SmmAccessSub
- **Ntfs** (Hacking Team driver): provides NTFS parsing capability to the firmware implant
- **SmmReset** (UEFI app, based on `ReSetfTA`): sets `fTA` UEFI variable to mark firmware as infected
- **SmmAccessSub** (main implant, mostly custom code): finds the Windows drive, creates a marker file, writes `IntelUpdate.exe` to the Startup folder

**Key Detail:** Callback runs before control passes to the OS bootloader. The implant creates a dropper on disk at every boot.

**Victims:** Diplomats and NGOs in Africa, Asia, Europe, all with DPRK connections (2017-2019).

**Hardware:** Similar to AMI firmware; Hacking Team originally tested on ASUS X550C laptops.

**Detection:** Kaspersky Firmware Scanner (integrated into products since early 2019). Removal may require manual reflashing or motherboard replacement.

### 4.3 CosmicStrand (2022)

**Research:** Kaspersky (2022)
**Attribution:** Chinese-speaking actor (code patterns shared with MyKings cryptomining botnet)
**Source:** https://www.bleepingcomputer.com/news/security/cosmicstrand-uefi-malware-found-in-gigabyte-Asus-motherboards/

**Mechanism:**
- Modified **CSMCORE DXE driver** (Compatibility Support Module core) in firmware
- Intercepted the boot sequence to inject malicious logic
- Inline hooks on the OS loader lead to control of execution
- Shellcode fetches payload from C2 server at boot time
- Kernel-level implant deployed on Windows at every boot

**Key Differences from LoJax/MosaicRegressor:**
- Modifies an existing firmware component (CSMCORE) rather than adding new DXE drivers
- More subtle than adding new modules

**Affected Hardware:** Gigabyte and ASUS boards with H81 chipset designs (roughly 2013-2015 hardware)

**Persistence:** Survives OS reinstalls and drive replacement; lives in SPI flash firmware.

### 4.4 MoonBounce (2022)

**Research:** Kaspersky (January 2022)
**Source:** https://securelist.com/moonbounce-the-dark-side-of-uefi-firmware/105468/
**Attribution:** APT41 / Winnti (medium-high confidence)

**Key Innovation: Modifies CORE_DXE (DXE Foundation) Rather Than Adding Drivers**

**Modified Component:** The CORE_DXE image (DXE Foundation itself), not a separate driver. Shellcode appended to CORE_DXE.

**Boot Chain Hooking:**
1. Inline hooks on three EFI Boot Services functions:
   - `AllocatePool`
   - `CreateEventEx`
   - `ExitBootServices`
2. Each hook overwrites the function prologue to jump to attacker shellcode
3. Shellcode sets further hooks in the Windows loader
4. Hooks load a malicious driver into kernel memory early in kernel execution
5. Driver deploys user-mode malware by injecting into an `svchost.exe` process

**C2:** Hardcoded URL: `mb.glbaitech[.]com`

**Comparison to Predecessors:**
- LoJax and MosaicRegressor: added new DXE drivers to firmware
- MoonBounce: modifies an existing core component (more subtle, harder to detect)
- Described as the third publicly revealed SPI-based implant

**Detection:** Kaspersky Firmware Scanner. The affected system had neither BootGuard nor TPM enabled.

### 4.5 DXE Driver Persistence Below VBS

**Concept:** Any DXE driver executes before the hypervisor is loaded, so it can:
- Disable VBS configuration variables before the hypervisor reads them
- Hook boot services to inject code into the OS loader
- Modify ACPI tables to affect hardware topology

**Requirement:** SPI flash write access (via firmware vulnerability, physical access, or supply chain)

### 4.6 UEFI Variable Manipulation for Persistent VBS Disablement

- The `VbsPolicyDisable` UEFI variable (BlackLotus technique) prevents VBS initialization
- VBS configuration stored in `VbsPolicy` UEFI variable can be modified by firmware-level code
- Boot-services-only variables are only accessible during boot, making them harder to monitor from Windows

### 4.7 SMM (System Management Mode) Attacks vs. VBS

**Sinkclose (CVE-2023-31315):**
**Research:** Enrique Nissim and Krzysztof Okupski (IOActive), DEF CON 2024
**Source:** https://en.wikipedia.org/wiki/Sinkclose

- CVSS 7.1 (High): AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H
- Affects AMD microprocessors dating back to 2006
- **Bypasses SMM Lock** to achieve Ring -2 privilege escalation
- Requires kernel-level compromise first, then escalates to SMM
- Once in SMM: avoids antivirus detection, persists through OS reinstall
- **VBS Relevance:** SMM runs at a higher privilege level than VBS/hypervisor; SMM can observe and modify hypervisor state
- **Affected:** Zen-based Ryzen, EPYC, and Threadripper processors
- Patches released August 20, 2024

### 4.8 Secure Launch (DRTM) Bypass Research

- Intel TXT (Trusted Execution Technology) attacks: Invisible Things Lab (Joanna Rutkowska, Rafal Wojtczuk), Black Hat DC 2009
- AMD SKINIT: Research into bypassing DRTM by manipulating the secure launch measurement chain
- Key insight: DRTM protects the hypervisor launch, but firmware implants can compromise the measurement PCRs or the launch process itself
- Intel Boot Guard, when enabled, can prevent firmware modification but is not universally deployed

---

## 5. Hypervisor-Level Persistence

### 5.1 DmaBackdoorHv (Cr4sh)

**Research:** Dmytro Oleksiuk (Cr4sh)
**Source:** https://github.com/Cr4sh/s6_pcie_microblaze/blob/master/python/payloads/DmaBackdoorHv/README.MD

**Capabilities:**
- Inspect hypervisor state from guest or host: VMCS, IDT, EPT address lists, physical/virtual address translation
- Read physical memory from any partition
- **VM Escape:** Run console commands in the Hyper-V root partition from a guest
- Load kernel drivers into a chosen partition (bypasses HVCI)
- Inspect Secure Kernel (VTL1) state, load VTL1 drivers, list trustlet processes
- Load third-party trustlets, including **patching skci.dll code-integrity checks**
- Patch a trustlet's image policy to allow debugger attachment

**Deployment Methods:**
1. Pre-boot DMA over PCI Express (hardware attack)
2. Bootkit using a signed third-party bootloader
3. Platform firmware modification (SPI flash)
4. Windows boot manager modification (Secure Boot emulated by hooking UEFI runtime functions)
5. Runtime deployment from a running partition via SMM

**VTLZero Relevance:** Demonstrates that with hypervisor-level access, all VBS protections can be bypassed, including skci.dll patching and trustlet loading.

### 5.2 Hyper-V VM Escape (CVE-2024-21407)

**Source:** https://nvd.nist.gov/vuln/detail/CVE-2024-21407

- **Windows Hyper-V Remote Code Execution Vulnerability**
- CVSS 8.1 (Critical)
- Requires a "series of specific actions" by an authenticated attacker on a guest VM
- Sends specially crafted file operation requests to hardware resources
- Results in remote code execution on the host server
- Patched March 2024
- **Attack Surface:** The vmswitch.sys, storvsp.sys, and other VMBus-exposed drivers handle guest requests

### 5.3 Synthetic MSR and Hypercall Attack Surface

**Hyper-V Enlightenments and VMBus:**
- Hyper-V exposes synthetic MSRs (Model Specific Registers) to guest VMs
- Guest-accessible MSRs include: `HV_X64_MSR_GUEST_OS_ID`, `HV_X64_MSR_HYPERCALL`, `HV_X64_MSR_VP_INDEX`
- Hypercall page: a shared memory page for guest-to-hypervisor communication
- VMBus (Virtual Machine Bus): channel-based communication between guest and host
- Attack surface analysis of `hvix64.exe` (Intel) / `hvax64.exe` (AMD): the hypervisor binary
- Fuzzing hypercall interfaces has yielded multiple vulnerabilities

### 5.4 hvix64.exe Attack Surface Analysis

- The hypervisor binary handles all hypercalls, MSR accesses, and EPT management
- Key attack areas:
  - Hypercall dispatcher: input validation of guest-provided parameters
  - EPT (Extended Page Tables) management: incorrect mapping can leak host memory
  - Virtual APIC handling: interrupt injection logic
  - Synthetic interrupt handling: potential for race conditions
  - Timer management: resource exhaustion or logic bugs

---

## 6. EDR Evasion Under VBS

### 6.1 ETW Provider Manipulation (Data-Only, HVCI-Compatible)

**Sources:**
- https://kernullist.github.io/kernullist-blog/posts/etw-internals-deep-dive/
- Lazarus FudModule (Gen Digital / Avast research)

**Technique:** Modifying ETW (Event Tracing for Windows) provider registration data structures in kernel memory without patching code (data-only attack, works under HVCI).

**Specific Approaches:**
- Zeroing the `_ETW_REG_ENTRY` GuidEntry pointer to unregister a provider
- Modifying the `_TRACE_ENABLE_INFO` structure to disable specific event levels
- Manipulating the provider's `EnableFlags` and `EnableLevel` to suppress events
- Unlinking provider registration entries from the provider list

**Microsoft-Windows-Threat-Intelligence ETW Provider:**
- Protected provider that emits events for suspicious kernel operations
- Registered via kernel callback mechanisms
- Key events: process injection, memory allocation in remote processes, kernel callback registration
- Data-only manipulation of its registration structures can silence it

**Detection:**
- Cross-checking views: if expected activity shows in one trusted source but is missing from ETW
- Canary events: inject known events and verify delivery
- Loss-counter monitoring to separate provider-side from delivery-side failures
- Provider-inventory diffing: compare registered providers against known-good baseline

### 6.2 Kernel Callback Removal via DKOM (Data-Only)

**Source:** Lazarus FudModule v3.0 (Gen Digital)
**URL:** https://www.gendigital.com/blog/insights/research/lazarus-fudmodule-v3

**FudModule Data-Only Techniques (all HVCI-compatible, no code patching):**
- **Registry operation monitoring disabled:** Unlinking CmRegisterCallbackEx entries
- **Object callbacks disabled:** Manipulating ObRegisterCallbacks registration structures
- **Process/thread/image kernel callbacks disabled:** Unlinking PsSetCreateProcessNotifyRoutine, PsSetCreateThreadNotifyRoutine, PsSetLoadImageNotifyRoutine entries
- **Minifilters disabled:** Manipulating FltRegisterFilter registration structures
- **Network filtering disabled:** (Conditional, only when specific Kaspersky drivers present)
- **Crash dump suppression:** Zeroing `CrashdmpDumpBlock` pointer in ntoskrnl.exe data section

**Initial Access (CVE-2024-38193):**
- Use-after-free in `AFD.sys` (Ancillary Function Driver for Winsock)
- No administrator privileges required
- Modifies `PreviousMode` field of KTHREAD to bypass kernel-mode checks
- Enables `NtReadVirtualMemory` / `NtWriteVirtualMemory` to skip access validation

**PPL Bypass:**
- Clears `_EPROCESS.MitigationFlags`
- Uses `NtDuplicateObject` to create handle table entries reaching PPL-protected processes
- Enables injection into `services.exe` and `msiexec.exe`

### 6.3 EDRSandblast Techniques

**Source:** https://github.com/wavestone-cdt/EDRSandblast
**Research:** Wavestone (Thomas Music, Aurelie Music), DEF CON 30

**Capabilities (BYOVD-dependent, requires vulnerable driver for kernel R/W):**
- Kernel callback removal: process, thread, image notification callbacks
- Object callback removal
- ETW TI provider manipulation
- Minifilter unhooking and removal
- Firewall callback removal
- Registry callback removal

**GodFault Variant:** Uses the GodFault DKOM technique (Gabriel Landau, Elastic) instead of BYOVD for kernel R/W access.

### 6.4 Minifilter Unhooking Techniques

- Minifilters (like WdFilter.sys) register at specific altitudes in the filter manager stack
- **Data-only removal:** Unlink the minifilter's `_FLT_INSTANCE` structure from the filter manager's instance list
- **Altitude manipulation:** Change the minifilter's registered altitude to move it out of the interception path
- **Volume detach:** Detach the minifilter instance from specific volumes
- All these are data-only operations compatible with HVCI

### 6.5 Thread Pool Abuse for Stealthy Execution

**Research:** SafeBreach Labs (Alon Leviev), "Pool Party" (Black Hat Europe 2023)
**Source:** https://www.safebreach.com/blog/pool-party-process-injection-techniques/

**Eight Injection Variants:**
1. Worker factory start routine overwrite
2. Remote TP_WORK insertion into task queue
3. Remote TP_IO insertion via I/O completion
4. Remote TP_WAIT insertion via waited object completion
5. Remote TP_ALPC insertion via ALPC port connection
6. Remote TP_JOB insertion via job object assignment
7. Remote TP_DIRECT insertion via I/O completion queue
8. Remote TP_TIMER insertion via timer queue

**Key APIs:** `SubmitThreadpoolWork`, `TpPostTask`, `CreateThreadpoolIo`, `TpBindFileToDirect`, `SetThreadpoolTimer`, `SubmitThreadpoolTimer`, `TppEnqueueTimer`

**Detection Evasion:** 100% success rate against five tested EDRs (Palo Alto Cortex, SentinelOne, CrowdStrike Falcon, Microsoft Defender for Endpoint, Cybereason EDR)

### 6.6 Direct Syscalls and Hardware Breakpoint Abuse

**Source:** DarkRelay researchers (2025)
**URL:** https://www.darkrelay.com/post/stealth-syscall-execution-bypass-edr-detection

**Direct Syscall Techniques:**
- Dynamically resolve syscall numbers from ntdll.dll at runtime
- Build x64 syscall stubs in heap memory
- XOR-encrypt the stub, decrypt immediately before invocation
- Execute syscall instruction directly, bypassing user-mode hooks
- Call stack spoofing via Vectored Exception Handlers

**Hardware Breakpoint Abuse:**
- Clear debug registers (Dr0-Dr7) to evade hardware-breakpoint-based monitoring
- Use hardware breakpoints offensively to intercept specific function calls
- Set DR registers to redirect execution at specific points

**Detection:**
- Call stack tracing (flag syscalls from unknown memory or missing ntdll.dll frames)
- ETW logging of direct syscall invocations
- Sysmon Event ID 10 (raw syscall monitoring)
- AI-based anomaly detection in EDR products

---

## 7. VBS-Aware Rootkit Techniques

### 7.1 Can a Rootkit Survive VBS Enablement?

**Answer: Yes, with significant caveats.**

- **Data-only rootkits** (like FudModule) can operate under HVCI because they modify kernel data structures without patching executable code
- **Pre-boot rootkits** (like BlackLotus) can disable VBS before it loads, then operate in a VBS-less environment
- **Firmware-level rootkits** operate below VBS entirely and can prevent VBS from starting

### 7.2 Boot-Time VBS Disablement Before Rootkit Detection

**Techniques:**
1. **VbsPolicyDisable NVRAM variable** (BlackLotus): prevents OS loader from initializing VBS
2. **SecureKernel.exe invalidation** (Windows Downdate): VBS attempts to load but fails, OS continues without it
3. **Registry manipulation** (without UEFI lock): set DeviceGuard\EnableVirtualizationBasedSecurity to 0
4. **BCD manipulation:** Boot configuration options that prevent hypervisor from loading
5. **Firmware-level:** Modify firmware to strip hypervisor loading sequence

### 7.3 Combining BYOVD + Data-Only Attacks for Persistent Access

**Attack Pattern:**
1. Use BYOVD to gain kernel read/write primitive
2. Apply data-only modifications to disable kernel callbacks, ETW providers, and minifilters
3. The data-only modifications survive even if the vulnerable driver is later blocked
4. Persistence: the modifications need to be re-applied after each reboot
5. Combine with boot-time persistence (service, scheduled task, or firmware) for full persistence

**Notable Example: Lazarus FudModule v3.0**
- Uses CVE-2024-38193 (AFD.sys zero-day) for initial kernel access
- Applies data-only modifications to disable all monitoring
- Recent CVE-2026-68820 variant reported to hide for 5 weeks

### 7.4 Using VBS Features Offensively

#### VBS Enclave-Based C2 Communications

**Research:**
- Ori David (Akamai), DEF CON 33 (August 2025): https://www.akamai.com/blog/security-research/2025/aug/virtualized-insecurity-attackers-weaponize-vbs-enclaves
- Akamai (February 2025): https://www.akamai.com/blog/security-research/2025-february-abusing-vbs-enclaves-evasive-malware
- Matteo Malvica (OffSec) and Cedric Van Bockhaven (Outflank): https://www.outflank.nl/blog/2025/02/03/secure-enclaves-for-offensive-operations-part-i/

**Concept:** VBS enclaves run user-mode code in VTL1 (Isolated User Mode). Code and data inside an enclave are invisible to VTL0 kernel-mode code, including EDRs.

**Enclave Lifecycle APIs:**
- `CreateEnclave`: creates a VBS enclave in the calling process
- `LoadEnclaveImage`: loads a signed DLL into the enclave
- `InitializeEnclave`: prepares the enclave for execution
- `CallEnclave`: calls an exported function in the enclave

**Signing Requirements:**
- Enclave DLLs must carry a Microsoft-issued signature
- Production signing requires Azure Trusted Signing (organization must be 3+ years old)
- Test-signing available in development mode
- Primary image: `SFAPE.dll`; secondary: `bcrypt.dll`, `bcryptprimitives.dll`, `ucrtbase_enclave.dll`, `vertdll.dll`

**Attack Vectors:**
1. **BYOVE (Bring Your Own Vulnerable Enclave):** CVE-2023-36880 in Microsoft Edge enclave module allows arbitrary read/write inside enclave (discovered by Alex Gough, Chrome Security Team)
2. **Debuggable enclave modules:** Still load into VTL1 with relaxed protections; VTL0 can modify their memory permissions
3. **"Mirage" evasion:** Shuttle shellcode between VTL1 enclave memory and VTL0 for execution, evading memory scans

#### Sealed Data Storage

- Enclave `SealSettings` and `UnsealSettings` functions don't validate destination/source addresses
- Can be abused to write data into enclave memory or read it out
- Sealed data persists across process restarts if stored to disk
- Potential for storing C2 configuration, encryption keys, or exfiltrated data in sealed containers

**Anti-Debugging from Enclave:**
- Read PEB's `BeingDebugged` flag from within the enclave
- Use processor clock-cycle timing between enclave calls to detect debuggers
- Terminate the process if debugging detected

**Detection:**
- Monitor enclave-related API calls (`CreateEnclave`, `LoadEnclaveImage`, `CallEnclave`)
- Watch for loading of `Vertdll.dll` and `ucrtbase_enclave.dll` in processes that normally don't use enclaves
- Baseline legitimate enclave usage (most applications don't use enclaves)

---

## 8. Windows Defender Bypass Under VBS

### 8.1 BTR.sys Weaponization ("BTR Reforged")

**Research:** Jiri Vinopal (Check Point Research), Black Hat USA 2026 / DEF CON 34 (August 20, 2026)
**Source:** https://thehackernews.com/2026/08/microsoft-defenders-own-driver-can-be.html
**Tool:** https://github.com/Dump-GUY/BTR_CLI

**BTR.sys (Boot Time Removal Tool):** Microsoft Defender's signed remediation driver, embedded in `MpEngine.dll`. Ships with Windows 7 through Windows 11 25H2.

**Prerequisites:** Administrator account with `SeLoadDriverPrivilege`. No software vulnerability exploited. No external driver needed.

**Capabilities:**
- **Ring 0 file operations:** Delete locked files and directories, move files to any path (e.g., System32\drivers)
- **Registry operations:** Delete keys/values, write values of any type
- **Execution attribution:** Operations attributed to System process (PID 4)
- **Scheduling:** Operations can run immediately or at next reboot
- **Boot-time deletion ("golden window"):** Between filesystem becoming writable and Defender user-mode services starting. Can delete `WdFilter.sys` and `MsMpEng.exe` before they lock
- **Service installation:** Bypasses Service Control Manager, generates no Event ID 7045

**Live Demo:** Removed the entire Defender stack from Windows 11 25H2 with Tamper Protection enabled.

**Cannot be blocklisted:** Blocking BTR.sys would disrupt Defender's remediation functionality.

**CVE Status:** None assigned for BTR Reforged. MSRC: "doesn't meet criteria for immediate servicing" (requires admin privileges). No patch planned.

**Previous BTR CVE:** CVE-2021-24092 (SentinelLabs, Kasif Dekel), privilege escalation, patched February 2021.

**Detection:**
- Sysmon Event ID 15: `.sys:changelist` alternate data stream creation
- Sysmon 12/13: service key with `:changelist` in Args and Group "Boot Bus Extender" without Event 7045
- Sysmon 11/23: rapid creation/deletion of `\SystemRoot\Temp\BootClean.log` by PID 4
- Sysmon Event ID 6 (DriverLoad) followed by Sysmon 23 attributed to PID 4

### 8.2 WdBoot.sys/WdFilter.sys Entry Point Patching (BlackLotus)

**Technique:** Boot-time patching of driver entry points to return immediately.
- `WdBoot.sys`: ELAM driver, loads very early in boot
- `WdFilter.sys`: Filesystem minifilter, monitors all file operations
- Patching their entry points neutralizes both ELAM and filesystem monitoring
- **Requires boot-time code execution** (bootkit/firmware level)

### 8.3 MsMpEng.exe Token Stripping (BlackLotus Technique)

**Technique:** Set `SE_PRIVILEGE_REMOVED` on MsMpEng.exe token privileges
- Weakens Defender by removing its security privileges
- Restarting the MsMpEng.exe process reverses the effect
- Requires kernel-level access

### 8.4 ETW ThreatIntelligence Provider Disabling

**Techniques (see Section 6.1 for details):**
- Data-only manipulation of provider registration structures
- Zeroing GuidEntry pointers
- Modifying EnableFlags and EnableLevel
- Unlinking from provider lists
- All compatible with HVCI

### 8.5 AMSI Bypass from Kernel Mode

**Techniques:**
- Patch `AmsiScanBuffer` or `AmsiOpenSession` in `amsi.dll` (code patching, blocked by HVCI)
- Data-only: manipulate AMSI provider registration data structures
- From kernel: modify the AMSI COM interface registration in process memory
- NtTraceEvent patching to suppress AMSI ETW events

### 8.6 Early Launch Anti-Malware (ELAM) Driver Bypass

**ELAM Architecture:**
- ELAM drivers load before all other boot-start drivers
- They classify other boot drivers as Good, Bad, or Unknown
- Classification data comes from signed signature files
- `WdBoot.sys` is Defender's ELAM driver

**Bypass Techniques:**
1. **Boot-time patching** (BlackLotus): patch WdBoot.sys entry point before it runs
2. **Signature data manipulation:** Modify the signed classification data to whitelist malicious drivers
3. **Boot configuration manipulation:** BCD options like `nointegritychecks` can bypass ELAM enforcement
4. **Firmware-level:** Execute before ELAM loads entirely

---

## 9. Secure Boot Bypass Catalog (2022-2026)

### 9.1 CVE-2022-21894 ("Baton Drop")

**Disclosed:** January 2022 (patch), August 2022 (public PoC)
**Exploited by:** BlackLotus, BlackX

**Mechanism:**
- BCD options (`truncatememory`, `avoidlowmemory`) can remove Secure Boot policy from memory
- The serialized policy is loaded into memory and then deallocated via memory truncation
- After deallocation, `nointegritychecks` and `testsigning` options are honored

**Patch Status:** Fixed in January 2022 update, but vulnerable binaries NOT REVOKED in DBX.

**Why Still Exploitable:** Microsoft has not added the vulnerable bootmgr.efi hashes to the DBX revocation list because:
- Revoking them could make some systems unbootable
- The certificate used to sign them (Windows Production PCA 2011) signs many legitimate components
- Manual revocation steps are required but rarely performed

### 9.2 CVE-2023-24932 (BlackLotus Secure Boot Bypass)

**Mechanism:** Bypass of the CVE-2022-21894 mitigations via a downgrade attack that boots an older, Microsoft-signed Boot Manager.

**Microsoft's Mitigation Requires Manual Steps:**
1. Install the security update
2. Add "Windows Production PCA 2011" to the DBX
3. Verify boot configuration
4. This certificate expired October 19, 2026, but vulnerable binaries still load unless blocklisted

### 9.3 BootHole Family (CVE-2020-10713 and Related)

**Research:** Eclypsium (2020)
**Source:** https://ubuntu.com/security/vulnerabilities/boothole

**CVE-2020-10713:** Buffer overflow in GRUB2's config file parser
- Malformed grub.cfg can execute arbitrary code at boot
- Bypasses Secure Boot because GRUB is signed by the Microsoft UEFI CA
- Affects any system that uses shim + GRUB (virtually all Linux distributions)

**Multiple Generations:**
- Original BootHole (2020)
- GRUB2 Secure Boot Bypass 2021 (additional GRUB vulnerabilities)
- Fix: Updated signed GRUB builds and DBX expansion
- Some older devices lacked space for all required revocations

### 9.4 BlackX Bootkit (2026)

**Research:** Kaspersky (October 2026)
**Source:** https://thehackernews.com/2026/10/blackx-uefi-bootkit-bypasses-secure.html
**Attribution:** APT41 (suspected), linked to FishMonger/Aquatic Panda/Earth Lusca

**Attack Chain:**
1. Network breach and admin privilege escalation
2. Drop `inst.exe` and encrypted payload `PVMDIJGKAX2` to `C:\ProgramData\Intel\`
3. Run installer with RC4 key
4. Write files to system and UEFI partitions exploiting CVE-2022-21894
5. Install Machine Owner Keys (MOK) for arbitrary EFI file loading
6. UEFI payload injects kernel driver (signed with certificate from "Wenjiang District Mingyu Network Technology Service Studio", since revoked)
7. Driver tampers with endpoint security
8. User-mode payloads:
   - RAT using Google Drive, OneDrive, Yandex.Disk for C2
   - OxiDLLRunner (Rust payload) contacting `archivetj[.]com`

**Relationship to BlackLotus:** Kaspersky calls the exploitation "remarkably similar." BlackLotus's full source code has never been public; BlackX authors either reverse-engineered it or bought access.

**Targets:** Diplomatic entities in Tajikistan, Uzbekistan, and Turkmenistan (early 2026).

### 9.5 Signed-But-Vulnerable Boot Loaders Still Usable

**Key Issue (NSA CSI, December 2025):**
**Source:** https://media.defense.gov/2025/Dec/11/2003841096/-1/-1/0/CSI_UEFI_SECURE_BOOT.PDF

- Many devices have an empty or incomplete DBX
- The Microsoft "Windows Production PCA 2011" certificate signed many vulnerable bootloaders
- Enterprise guidance: acceptance-test new devices, verify DBX contents, plan for 2011-to-2023 certificate transition
- Key misconfiguration indicators: Secure Boot disabled, missing PK/KEK/DB, test/non-production certificates (PKFail), CSM enabled

**Checking Configuration:**
- Windows: `Confirm-SecureBootUEFI`, then `Get-SecureBootUEFI -Name PK/KEK/DB/DBX -OutputFilePath`
- Linux: `sudo mokutil -sb-state`, `sudo efi-readvar -v`
- NSA GitHub tools for splitting ESL files into certificates and hashes

---

## 10. VBS Configuration Persistence and Manipulation

### 10.1 Configuration Hierarchy and Precedence

| Priority | Method | Scope |
|----------|--------|-------|
| 1 (Highest) | **UEFI Variable** (`VbsPolicy`) | Survives OS reinstall |
| 2 | **Group Policy** | Domain-wide enforcement |
| 3 | **MDM/Intune** (Policy CSP DeviceGuard) | Device management |
| 4 | **Registry** (HKLM) | Local machine |
| 5 (Lowest) | **WMI** (read-only status reporting) | Query only |

### 10.2 Key Registry Values

```
HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard
  EnableVirtualizationBasedSecurity = 1 (DWORD)
  RequirePlatformSecurityFeatures = 1 or 3 (DWORD)
  Locked = 1 (DWORD, UEFI lock)
  MandatoryAvailableForConfigUpdate = 1 (DWORD, Mandatory flag)

HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity
  Enabled = 1 (DWORD)
  Locked = 1 (DWORD)
  
HKLM\SYSTEM\CurrentControlSet\Control\Lsa
  LsaCfgFlags = 1 or 2 (Credential Guard)
```

### 10.3 UEFI Lock Behavior

**Without UEFI Lock (Default):**
- VBS can be disabled by setting registry values to 0
- An attacker with admin can simply modify the registry and reboot

**With UEFI Lock (`Locked` = 1):**
- Configuration stored in `VbsPolicy` UEFI variable
- Registry edits alone don't take effect
- **Bypass (Windows Downdate):** Invalidate SecureKernel.exe to prevent VBS from loading
- **Removal requires:** `SecConfig.efi` from UEFI shell, which requires physical presence or firmware access

### 10.4 Mandatory Flag Behavior

**When Mandatory = 1:**
- If VBS fails to start (e.g., due to invalid SecureKernel.exe), the system **will not boot**
- Results in blue screen / boot failure
- **This is the only configuration that prevents the Windows Downdate VBS bypass**
- Not set automatically; must be explicitly configured
- Documented by Microsoft in September 2024

### 10.5 SecConfig.efi UEFI Lock Removal

- `SecConfig.efi` is a UEFI application for removing the VBS UEFI lock
- Requires physical presence or UEFI shell access
- Process:
  1. Boot from UEFI shell or recovery media
  2. Run SecConfig.efi
  3. Confirm VBS lock removal
  4. Reboot into Windows
  5. VBS can now be disabled via registry

### 10.6 WMI Provider for VBS Status

**Query:** `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard`

**Key Properties:**
- `VirtualizationBasedSecurityStatus`: 0 (not enabled), 1 (enabled but not running), 2 (running)
- `SecurityServicesConfigured`: Array of configured services
- `SecurityServicesRunning`: Array of running services

**Potential Manipulation:**
- WMI provider reads from kernel data structures populated during boot
- A rootkit with kernel access could modify the data structures that WMI reads
- Result: VBS status appears as "Running" to management tools while actually disabled
- Detection: compare WMI output with direct hypervisor queries (CPUID leaf 0x40000003)

### 10.7 Event Log Tampering to Hide VBS Disablement

**Relevant Event Logs:**
- `Microsoft-Windows-DeviceGuard/Operational`: VBS configuration events
- `System` (Event ID 7036): Service state changes
- `Microsoft-Windows-CodeIntegrity/Operational`: HVCI events
- `Security-Mitigations`: VBS security feature events

**Tampering Techniques (MITRE ATT&CK T1070.001, T1562.002, T1685/001):**
- Clear specific event logs: `wevtutil cl Microsoft-Windows-DeviceGuard/Operational`
- Disable event logging service or specific providers
- Modify individual log entries in the .evtx file
- ETW provider manipulation (see Section 6.1) to prevent events from being generated
- Phant0m technique: suspend/terminate event log service threads

**Detection:**
- Sysmon logging (independent of Windows event logs)
- Event log forwarding to SIEM before tampering
- Monitor for Event ID 1102 (audit log cleared)
- Monitor EventLog service thread state

### 10.8 SkuSiPolicy.p7b Rollback Protection

**Source:** https://support.microsoft.com/kb/5042562

- Signed revocation policy blocking vulnerable VBS files
- Path: `%windir%\System32\SecureBootUpdates\SkuSiPolicy.p7b`, copied to `\EFI\Microsoft\Boot\`
- Once applied, writes UEFI variable binding policy to device
- Removing/replacing with older version: boot manager won't start (no error, potential boot loop)
- **Reversal:** Must disable Secure Boot in firmware, delete policy file, re-enable Secure Boot
- **Policy GUID:** `{976d12c8-cb9f-4730-be52-54600843238e}`
- **Policy Hash:** `107E8FDD187C34CF8B8EA46A4EE99F0DB60F491650DC989DB71B4825DC73169D`

**DRTM Protection (Windows 11 24H2+):**
- VBS-protected keys bound to CI policy version
- Rolling back boot binaries: system won't start
- Rolling back both CI policy and binaries: VSM-protected data won't unseal
- One-version grace period for user-initiated rollback (unless SkuSiPolicy.p7b applied)

---

## Appendix A: Research Timeline

| Date | Technique | Researcher | Impact |
|------|-----------|------------|--------|
| 2018 | LoJax | ESET | First in-wild UEFI rootkit |
| 2020 | BootHole (CVE-2020-10713) | Eclypsium | GRUB2 Secure Boot bypass |
| 2020 | MosaicRegressor | Kaspersky | Second in-wild UEFI implant |
| 2022-01 | MoonBounce | Kaspersky | CORE_DXE modification (most subtle) |
| 2022-01 | CVE-2022-21894 (Baton Drop) | Microsoft | Secure Boot policy bypass |
| 2022-07 | CosmicStrand | Kaspersky | CSMCORE DXE modification |
| 2023-03 | BlackLotus | ESET (Smolar) | First VBS-disabling bootkit |
| 2023-05 | CVE-2023-24932 | Microsoft | Baton Drop mitigation bypass |
| 2023-12 | Pool Party | SafeBreach (Leviev) | 8 thread pool injection variants |
| 2024-03 | CVE-2024-21407 | Microsoft | Hyper-V VM escape |
| 2024-08 | Windows Downdate | SafeBreach (Leviev) | VBS UEFI lock bypass |
| 2024-08 | Sinkclose (CVE-2023-31315) | IOActive (Nissim, Okupski) | AMD SMM bypass |
| 2024-08 | FudModule v3.0 (CVE-2024-38193) | Lazarus / Gen Digital | Data-only rootkit, AFD.sys 0day |
| 2025-02 | VBS Enclave Abuse | Akamai (David) / Outflank | Offensive enclave research |
| 2025-06 | Stealth Syscalls | DarkRelay | Encrypted syscall stubs |
| 2026-04 | Download More RAM (CVE-2026-23670) | Birmingham (Collins et al.) | Physical memory aliasing vs VBS |
| 2026-08 | BTR Reforged | Check Point (Vinopal) | Defender driver weaponization |
| 2026-10 | BlackX | Kaspersky / APT41 | Updated BlackLotus variant |

## Appendix B: VTLZero Framework Mapping

| VTLZero Module | Relevant Techniques | Priority |
|----------------|---------------------|----------|
| VBS Status & Config | Sections 10.1-10.8 | High |
| Boot-Time Bypass | Sections 1, 2, 9 | High |
| Hypervisor Analysis | Sections 5.1-5.4 | High |
| Memory Aliasing | Section 3 | Medium |
| EDR Evasion | Sections 6, 8 | High |
| Enclave Abuse | Section 7.4 | Medium |
| Firmware Analysis | Section 4 | Low (reference) |
| Rootkit Survival | Sections 7.1-7.3 | Medium |
| Detection Evasion | Sections 6.1, 10.7 | High |

## Appendix C: Key Tools and Repositories

| Tool | Author | Purpose |
|------|--------|---------|
| WindowsDowndate | SafeBreach Labs | Windows component downgrade |
| DmaBackdoorHv | Cr4sh (Oleksiuk) | Hyper-V backdoor via DMA |
| EDRSandblast | Wavestone | EDR callback/ETW removal |
| EDRSandblast-GodFault | Gabriel Landau | DKOM-based variant |
| Pool Party | SafeBreach Labs | Thread pool injection |
| BTR_CLI | Check Point (Vinopal) | Defender BTR driver exploitation |
| FudModule | Lazarus Group | Data-only kernel rootkit |

---

*Document generated for VTLZero R&D. All techniques documented for defensive research and framework development purposes.*
