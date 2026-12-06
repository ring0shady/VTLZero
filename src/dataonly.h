/*
 * dataonly.h - Data-Only Kernel Attack Technique Catalog & Assessment
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "dataonly.h"
 *     vtlzero_dataonly_assess();
 */

#ifndef VTLZERO_DATAONLY_H
#define VTLZERO_DATAONLY_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_dataonly_assess
 *
 * Catalogs and assesses data-only kernel attack techniques that remain
 * viable even with HVCI, kCFG, and kCET fully enforced. These attacks
 * manipulate kernel data structures without injecting or modifying code,
 * making them invisible to code integrity enforcement.
 *
 * Five-phase assessment:
 *
 *   Phase 1 - Mitigation Detection
 *     - Queries CodeIntegrityOptions for HVCI state (enforce vs audit)
 *     - Checks for HVCI strict mode (KMCI_STRICTMODE_ENABLED, 0x1000)
 *     - Detects kernel Control Flow Guard (kCFG) via loaded module flags
 *     - Queries CPUID.7.0:ECX[7] for Intel CET shadow stack support
 *     - Probes for kernel CET (kCET) enforcement on the running kernel
 *     - Detects VT-rp / HLAT support (Intel 12th gen+, CPUID.7.1:EAX[26])
 *     - Reads Windows build number for version-gated mitigation awareness
 *
 *   Phase 2 - Data-Only Attack Technique Catalog
 *     For each technique, determines feasibility on THIS system:
 *
 *     1. Token Theft (Privilege Escalation)
 *        - Copy SYSTEM EPROCESS.Token to attacker process
 *        - Pure data manipulation, bypasses HVCI/kCFG/kCET
 *
 *     2. Callback DKOM (EDR Blinding)
 *        - Unlink PsProcessNotifyRoutine, PsThreadNotifyRoutine,
 *          PsImageNotifyRoutine, ObCallbackListHead
 *        - Disables EDR kernel callback monitoring
 *
 *     3. ETW Provider Blinding
 *        - Patch _ETW_GUID_ENTRY.ProviderEnableInfo fields
 *        - Targets Microsoft-Windows-Threat-Intelligence and
 *          Microsoft-Windows-Kernel-Audit-API-Calls providers
 *
 *     4. Minifilter DKOM (Filesystem Unhooking)
 *        - Manipulate FLT_FILTER and FLT_INSTANCE linked lists
 *        - Disables EDR filesystem monitoring via fltmgr.sys
 *
 *     5. SeCiCallbacks Pointer Swap (DSE Bypass)
 *        - Replace SeCiCallbacks function pointer in .data section
 *        - HVCI does not protect writable data sections
 *
 *     6. Object Type Callback Manipulation
 *        - Modify _OBJECT_TYPE.CallbackList for Process/Thread types
 *        - Removes ObRegisterCallbacks protections
 *
 *     7. PPL Flag Clearing (Protected Process Downgrade)
 *        - Clear EPROCESS.Protection.Level field
 *        - Enables access to LSASS and other protected processes
 *
 *     8. WDigest Credential Guard Bypass
 *        - Patch g_IsCredGuardEnabled and g_fParameter_UseLogonCredential
 *          within wdigest.dll in LSASS address space
 *
 *   Phase 3 - Required Primitives Assessment
 *     - Documents kernel primitive needed per technique
 *     - Checks for known BYOVD drivers providing those primitives
 *     - Cross-references with the blocklist module findings
 *
 *   Phase 4 - HVCI-Compatible Code Execution Techniques
 *     - KernelForge ROP (Cr4sh): ROP chains on dummy thread stacks
 *     - JOP via longjmp: Jump-Oriented Programming using longjmp
 *     - IAT/SSDT Manipulation: Per-process SSDT redirect (malk)
 *     - Signed Driver Code Reuse: Chain existing signed functionality
 *
 *   Phase 5 - Attack Decision Matrix
 *     - Comprehensive table: Attack vs. Mitigations vs. Primitives
 *     - Per-technique feasibility on the assessed system
 *     - EDR impact rating for each technique
 *
 * Output is written to stdout using VTLZero colored output macros.
 * Does NOT require a kernel driver (advisory/assessment only).
 * Requires elevation (admin) for full mitigation detection.
 *
 * NT APIs used (loaded dynamically from ntdll.dll):
 *     NtQuerySystemInformation (SystemCodeIntegrityInformation)
 *     RtlGetVersion
 */
void vtlzero_dataonly_assess(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_DATAONLY_H */
