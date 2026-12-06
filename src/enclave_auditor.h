/*
 * enclave_auditor.h - Deep VBS Enclave DLL Vulnerability Auditor
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "enclave_auditor.h"
 *     vtlzero_enclave_audit();
 *
 * Performs six-phase deep analysis of VBS enclave DLLs to identify
 * zero-day vulnerability patterns, unaudited attack surface, and
 * research priorities. Extends the basic enclave enumeration in
 * enclave.c with export-level analysis, pattern matching against
 * known bug classes, version-based BYOVE viability assessment,
 * automated interaction testing, and prioritized research output.
 *
 * This module is a research tool: it identifies where to look for
 * bugs and reports which patterns are likely to apply, but does not
 * perform exploitation.
 *
 * Six-phase analysis:
 *
 *   Phase 1 - Deep Enclave DLL Discovery
 *     Extended directory scanning (System32, Program Files, Edge,
 *     SQL Server, Windows.AI, WinSxS, Windows.old, SoftwareDistribution)
 *     with full IMAGE_ENCLAVE_CONFIG64 parsing, import table extraction,
 *     complete export enumeration with RVAs, signing verification,
 *     and policy flag analysis.
 *
 *   Phase 2 - Export Surface Analysis
 *     For each primary enclave DLL, enumerates all exports and
 *     applies heuristic risk scoring based on function name patterns:
 *     pointer-accepting functions, initialization routines, data
 *     handlers, credential-related exports, and functions lacking
 *     validation prefixes.
 *
 *   Phase 3 - Known Vulnerability Pattern Matching
 *     Checks each enclave DLL against six known bug patterns from
 *     published research: pointer validation gap (CVE-2023-36880),
 *     re-initialization write (CVE-2026-83498), TOCTOU on host
 *     pointer (CVE-2024-21423), host rejection failure, missing
 *     strict memory policy, and writable VTT.
 *
 *   Phase 4 - Version-Based BYOVE Analysis
 *     Extracts exact versions, compares against known vulnerable
 *     ranges, checks VbsSiPolicy.p7b blocklist, and searches for
 *     old vulnerable copies in Windows.old, WinSxS, Edge version
 *     directories, SQL Server paths, and SoftwareDistribution cache.
 *
 *   Phase 5 - Automated Enclave Interaction Testing
 *     Tests VBS enclave runtime: CreateEnclave with debug flag,
 *     LoadEnclaveImageW availability, ACG enforcement probing,
 *     and enclave memory boundary reporting.
 *
 *   Phase 6 - Research Priority Report
 *     Generates a scored, prioritized list of enclave DLLs for
 *     security audit with recommended bug patterns, fuzzing targets,
 *     and analysis tooling.
 *
 * Libraries required (MSVC):
 *     crypt32.lib version.lib advapi32.lib kernel32.lib
 *     ole32.lib oleaut32.lib wbemuuid.lib
 *
 * APIs used (loaded dynamically where noted):
 *     IsEnclaveTypeSupported, CreateEnclave, DeleteEnclave
 *       (kernel32.dll, dynamic)
 *     NtQuerySystemInformation, RtlGetVersion
 *       (ntdll.dll, dynamic via ntapi.h)
 *     GetFileVersionInfoW, VerQueryValueW (version.dll)
 *     CryptQueryObject, CertGetEnhancedKeyUsage (crypt32.dll)
 *     CryptMsgOpenToDecode, CryptMsgGetParam (crypt32.dll)
 */

#ifndef VTLZERO_ENCLAVE_AUDITOR_H
#define VTLZERO_ENCLAVE_AUDITOR_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_enclave_audit
 *
 * Public entry point for the deep enclave auditor module.
 * Runs all six phases sequentially:
 *   1. Deep DLL discovery
 *   2. Export surface analysis
 *   3. Vulnerability pattern matching
 *   4. Version-based BYOVE analysis
 *   5. Automated interaction testing
 *   6. Research priority report
 *
 * Output is written to stdout using the centralized output module
 * (output.h). Respects --no-color and --json modes.
 *
 * Requires elevation (admin) for full results; degrades gracefully
 * when running as a standard user.
 */
void vtlzero_enclave_audit(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_ENCLAVE_AUDITOR_H */
