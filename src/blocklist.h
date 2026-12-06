/*
 * blocklist.h - HVCI Driver Blocklist Analyzer Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "blocklist.h"
 *     vtlzero_blocklist_analyze();
 */

#ifndef VTLZERO_BLOCKLIST_H
#define VTLZERO_BLOCKLIST_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_blocklist_analyze
 *
 * Performs comprehensive analysis of the Microsoft Vulnerable Driver
 * Blocklist and cross-references it against loaded kernel drivers to
 * identify enforcement gaps and BYOVD opportunities.
 *
 * Five-phase analysis:
 *
 *   Phase 1 - Blocklist Parsing
 *     - Reads driversipolicy.p7b from CodeIntegrity directory
 *     - Strips the PKCS#7 (CMS SignedData) envelope via CryptMsg APIs
 *     - Parses the inner CI Policy binary to extract file rules
 *     - Collects SHA-256 and SHA-1 Authenticode hashes of denied drivers
 *     - Reports blocklist format version, entry counts, policy metadata
 *
 *   Phase 2 - Driver Enumeration and Hashing
 *     - Enumerates all loaded kernel modules via
 *       NtQuerySystemInformation(SystemModuleInformation)
 *     - Resolves NT kernel paths to filesystem paths
 *     - Computes PE Authenticode SHA-256 hash per driver (BCrypt)
 *     - Extracts Authenticode signer name via CryptQueryObject
 *
 *   Phase 3 - Blocklist Enforcement Check
 *     - Compares each loaded driver hash against the parsed blocklist
 *     - Flags any match as an enforcement failure (driver should have
 *       been blocked if HVCI is active)
 *     - Cross-references against the LOLDrivers known-vulnerable
 *       driver database to identify coverage gaps
 *
 *   Phase 4 - BYOVD Opportunity Identification
 *     - Lists loaded signed drivers NOT on the blocklist
 *     - Flags those also present in the LOLDrivers database
 *     - Reports file name, signer, hash, and LOLDrivers status
 *       for each candidate BYOVD vector
 *
 *   Phase 5 - Enforcement Posture Summary
 *     - HVCI running state (hypervisor-level enforcement)
 *     - Blocklist file presence and validity
 *     - Custom WDAC policy discovery in CodeIntegrity folder
 *     - Total blocked hashes, loaded drivers, enforcement failures,
 *       LOLDrivers coverage gaps, and BYOVD candidates
 *
 * Output is written to stdout with ANSI color coding.
 * Requires elevation (admin) for full results; degrades gracefully
 * when running as a standard user.
 *
 * Libraries required (MSVC):
 *     bcrypt.lib crypt32.lib advapi32.lib kernel32.lib
 *
 * NT APIs used (loaded dynamically from ntdll.dll):
 *     NtQuerySystemInformation (SystemModuleInformation)
 */
void vtlzero_blocklist_analyze(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_BLOCKLIST_H */
