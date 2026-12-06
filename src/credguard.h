/*
 * credguard.h - Credential Guard Analysis & Probing Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "credguard.h"
 *     vtlzero_credguard_probe();
 */

#ifndef VTLZERO_CREDGUARD_H
#define VTLZERO_CREDGUARD_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_credguard_probe
 *
 * Performs comprehensive analysis of the system's Credential Guard
 * deployment, isolation boundaries, and known weakness indicators.
 *
 * Five-phase analysis:
 *
 *   Phase 1 - State Detection
 *     - Checks whether lsaiso.exe (the VTL1 LSA isolated process) is running
 *     - Reads HKLM\...\Lsa\LsaCfgFlags for Credential Guard configuration
 *     - Queries Group Policy DeviceGuard settings
 *     - Determines UEFI lock vs. non-UEFI-lock deployment mode
 *
 *   Phase 2 - Attack Surface Analysis
 *     - Enumerates communication surface between lsass.exe and lsaiso.exe
 *     - Lists credential types protected by Credential Guard
 *       (NTLM hashes, Kerberos TGTs, domain credentials)
 *     - Lists credential types NOT protected
 *       (cached domain creds, local accounts, Credential Manager)
 *     - Checks deployment weaknesses: lock mode, domain join, compatibility
 *
 *   Phase 3 - VTL1 Isolation Boundary Probing
 *     - Attempts NtOpenProcess on lsaiso.exe with escalating access masks
 *     - Enumerates memory regions via VirtualQueryEx
 *     - Attempts NtReadVirtualMemory on VTL1-protected pages
 *     - Reports which regions are VTL1-protected and the enforcement errors
 *
 *   Phase 4 - Bypass Indicator Checks
 *     - SpecterOps "Catching Credential Guard Off Guard" (Oct 2025) indicators
 *     - VBS configuration weaknesses (missing IOMMU, Secure Launch)
 *     - Credential Guard disable-without-reboot conditions
 *     - Downgrade attack surface (debug mode, test signing, no UEFI lock)
 *
 *   Phase 5 - Security Assessment
 *     - Scores deployment: Strong / Moderate / Weak / Not Present
 *     - Lists specific findings ranked by severity
 *     - Provides actionable recommendations
 *
 * Output is written to stdout with ANSI color coding.
 * Requires elevation (admin) for full results.
 * Does NOT require a kernel driver.
 *
 * NT APIs used:
 *     NtQuerySystemInformation (SystemProcessInformation)
 *     NtOpenProcess
 *     NtReadVirtualMemory
 *     NtQueryInformationProcess
 */
void vtlzero_credguard_probe(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_CREDGUARD_H */
