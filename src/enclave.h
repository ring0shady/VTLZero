/*
 * enclave.h - VBS Enclave Enumeration & Vulnerability Assessment Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "enclave.h"
 *     vtlzero_enclave_enumerate();
 */

#ifndef VTLZERO_ENCLAVE_H
#define VTLZERO_ENCLAVE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_enclave_enumerate
 *
 * Performs comprehensive analysis of the system's VBS enclave
 * support, discovers enclave-enabled DLLs, checks for known
 * vulnerabilities, and assesses BYOVE (Bring Your Own Vulnerable
 * Enclave) attack viability.
 *
 * Five-phase analysis:
 *
 *   Phase 1 - Enclave Support Detection
 *     - Checks IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)
 *     - Queries VBS status via Win32_DeviceGuard WMI
 *     - Validates OS version (minimum Windows 11 Build 26100.2314
 *       for full enclave API support)
 *     - Reports enclave runtime availability and prerequisites
 *
 *   Phase 2 - Enclave DLL Enumeration
 *     - Scans System32, Program Files, and Edge directories recursively
 *     - Parses PE IMAGE_LOAD_CONFIG_DIRECTORY for EnclaveConfigurationPointer
 *     - Extracts IMAGE_ENCLAVE_CONFIG64 structure fields:
 *       PolicyFlags, SecurityVersion (SVN), EnclaveSize, FamilyID, ImageID
 *     - Displays path, role (primary/secondary), flags, SVN, export count
 *     - Checks signing certificate for VBS enclave EKU
 *       (OID 1.3.6.1.4.1.311.76.57.1.15)
 *
 *   Phase 3 - Vulnerability Database Check
 *     - Matches found enclaves against embedded CVE database:
 *       CVE-2023-36880 (prefs_enclave_x64.dll, arbitrary R/W)
 *       CVE-2024-21423 (prefs_enclave_x64.dll, TOCTOU bypass)
 *       CVE-2026-83498 (SFAPE.dll, VTL1 code execution)
 *     - Compares file version against known vulnerable ranges
 *     - Cross-references with VbsSiPolicy.p7b blocklist
 *     - Reports vulnerability and exploitability per DLL
 *
 *   Phase 4 - BYOVE (Bring Your Own Vulnerable Enclave) Assessment
 *     - Evaluates whether vulnerable enclave DLLs not in the
 *       blocklist can be loaded on the target system
 *     - Parses VbsSiPolicy.p7b for enclave deny rules
 *     - Reports BYOVE viability and specific attack vectors
 *
 *   Phase 5 - Enclave Attack Surface Summary
 *     - Catalogs available attack techniques:
 *       Mirage pattern, anti-debugging, VTL1 memory hiding,
 *       TOCTOU host-pointer races, VTT replacement
 *     - Lists detection indicators: vertdll.dll loading in
 *       unexpected processes, ETW NtCreateEnclave monitoring,
 *       unusual enclave lifecycle patterns
 *
 * Output is written to stdout using the centralized output module
 * (output.h). Respects --no-color and --json modes via the
 * g_no_color and g_json_mode globals.
 *
 * Requires elevation (admin) for full results; degrades gracefully
 * when running as a standard user.
 *
 * Libraries required (MSVC):
 *     bcrypt.lib crypt32.lib advapi32.lib kernel32.lib
 *     ole32.lib oleaut32.lib wbemuuid.lib version.lib
 *
 * APIs used (loaded dynamically where noted):
 *     IsEnclaveTypeSupported (kernel32.dll, dynamic)
 *     NtQuerySystemInformation (ntdll.dll, dynamic via ntapi.h)
 *     RtlGetVersion (ntdll.dll, dynamic via ntapi.h)
 *     IWbemLocator / IWbemServices (WMI COM)
 *     GetFileVersionInfoW / VerQueryValueW (version.dll)
 *     CryptQueryObject / CertGetEnhancedKeyUsage (crypt32.dll)
 *     CryptMsgOpenToDecode / CryptMsgGetParam (crypt32.dll)
 */
void vtlzero_enclave_enumerate(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_ENCLAVE_H */
