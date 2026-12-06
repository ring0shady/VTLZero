/*
 * trustlet.h - IUM Trustlet Enumeration & Analysis Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "trustlet.h"
 *     vtlzero_trustlet_enumerate();
 */

#ifndef VTLZERO_TRUSTLET_H
#define VTLZERO_TRUSTLET_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_trustlet_enumerate
 *
 * Performs comprehensive enumeration and analysis of Isolated User Mode
 * (IUM) trustlet processes, their signing policies, and communication
 * channels within the Virtualization-Based Security architecture.
 *
 * Four-phase analysis:
 *
 *   Phase 1 - Trustlet Process Enumeration
 *     - Enumerates all running IUM processes via NtQuerySystemInformation
 *     - Checks for known trustlet processes: LsaIso.exe (Credential Guard),
 *       vmsp.exe (vTPM), BioIso.exe (Secure Biometrics), fslso.exe
 *       (Secure Frame Server), NgcIso.exe (Windows Hello)
 *     - For each found process: reports PID, image path, protection level,
 *       parent process, session ID, handle count, thread count
 *     - Probes VTL1 isolation by opening each trustlet with escalating
 *       access masks (PROCESS_QUERY_LIMITED_INFORMATION through
 *       PROCESS_ALL_ACCESS) and reports which succeed
 *
 *   Phase 2 - Known Trustlet ID Database
 *     - Embeds the known trustlet catalog with IDs, binaries, purposes,
 *       VTL0 agent counterparts, ALPC communication ports, and
 *       special capabilities
 *     - Maps running processes to their known trustlet identifiers
 *     - Reports which trustlets are active vs. absent on the system
 *
 *   Phase 3 - Trustlet Signing & Policy Analysis
 *     - Documents IUM signing requirements (Level 12+, specific EKUs)
 *     - Checks for Test Signing mode (potential attacker code-exec path)
 *     - Verifies .tpolicy section contents when accessible: version byte,
 *       Trustlet ID, policy entries (EtwAllowed, DebugEnabled)
 *     - Assesses third-party trustlet loading feasibility
 *
 *   Phase 4 - Trustlet Communication Analysis
 *     - Enumerates ALPC ports associated with trustlets
 *     - Documents five IUM communication channels: ALPC Server Ports,
 *       Mailboxes (8 slots, 4092 bytes each), Secure Storage (Instance
 *       GUID), Secure Calls, Normal Mode Calls (5 operations)
 *     - Reports the 48 allowed IUM system calls (vs. ~480 in full NT)
 *     - Documents SkCapabilities access control modes
 *     - Reports Credential Guard IUM interface catalog (BCryptIum,
 *       KerberosIum, NtlmIum, etc.)
 *
 * Output is written to stdout with ANSI color coding.
 * Requires elevation (admin) for full results.
 * Does NOT require a kernel driver.
 *
 * NT APIs used:
 *     NtQuerySystemInformation (SystemProcessInformation)
 *     NtOpenProcess
 *     NtQueryInformationProcess
 *     NtQuerySystemInformation (SystemCodeIntegrityInformation)
 */
void vtlzero_trustlet_enumerate(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_TRUSTLET_H */
