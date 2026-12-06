/*
 * securekernel.h - Secure Kernel Attack Surface Enumeration Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Provides comprehensive enumeration of the Windows Secure Kernel
 * (securekernel.exe) attack surface, including SSCN (Secure Service
 * Call Number) cataloging, known vulnerability mapping, HyperGuard
 * (SKPG) assessment, and VTL0-to-VTL1 call interface analysis.
 *
 * Data sources:
 *   - AMOSSYS "A Dive Into VBS" research (2023-2024)
 *   - Radboud University (Jagt, "Into The Fog" 2025)
 *   - Microsoft MSRC advisories
 *   - Alex Ionescu / Andrea Allievi, "Windows Internals 7th Ed Part 2"
 *   - Saar Amar, Black Hat / Blue Hat presentations
 *   - LiveCloudKd & SkBridge reverse engineering
 *
 * Usage:
 *     #include "securekernel.h"
 *     vtlzero_securekernel_enumerate();
 */

#ifndef VTLZERO_SECUREKERNEL_H
#define VTLZERO_SECUREKERNEL_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * SSCN Entry Structure
 *
 * Describes a single Secure Service Call Number (SSCN) in the
 * Secure Kernel's SkiSecureServiceTable. The SSCN is an index
 * into the dispatch table used by VslpEnterIumSecureMode when
 * ntoskrnl invokes a secure service (operation type 2).
 *
 * IUM (Isolated User Mode) calls have the high bit set
 * (0x80000000+) and originate from Ring 3 within VTL1
 * (trustlets) rather than from VTL0.
 * ================================================================ */

typedef struct _SSCN_ENTRY {
    unsigned long number;       /* SSCN index (or 0x8000000x for IUM) */
    const char *handler;        /* Handler function name in SK         */
    const char *purpose;        /* Human-readable purpose              */
    const char *category;       /* "Memory", "Process", "Crypto", etc. */
    const char *cve;            /* Associated CVE or NULL              */
    int         known_buggy;    /* 1 if a known bug exists/existed     */
} SSCN_ENTRY;

/* ================================================================
 * Known Vulnerability Entry
 *
 * Documents a specific vulnerability in securekernel.exe or
 * related VTL1 components, with CVE, affected function, type,
 * and patch status.
 * ================================================================ */

typedef struct _SK_VULN_ENTRY {
    const char *cve;            /* CVE identifier or descriptive name */
    const char *function;       /* Affected function / SSCN           */
    const char *vuln_type;      /* "OOB Write", "TOCTOU", etc.        */
    const char *description;    /* Detailed description               */
    const char *status;         /* "Patched", "UNPATCHED", etc.       */
    const char *patch_date;     /* Patch date or NULL                  */
    const char *researcher;     /* Credited researcher                 */
} SK_VULN_ENTRY;

/* ================================================================
 * SKPG (HyperGuard) Extent Type Entry
 *
 * Documents a single extent type protected by HyperGuard
 * (Secure Kernel Patch Guard). Extents are memory regions
 * whose integrity is verified by periodic checks.
 * ================================================================ */

typedef struct _SKPG_EXTENT_ENTRY {
    unsigned long type_id;      /* Extent type code (0x1000+)          */
    const char *name;           /* Descriptive name                    */
    const char *description;    /* What it protects                    */
} SKPG_EXTENT_ENTRY;

/* ================================================================
 * Public Interface
 * ================================================================ */

/*
 * vtlzero_securekernel_enumerate
 *
 * Performs comprehensive Secure Kernel attack surface enumeration
 * across five phases:
 *
 *   Phase 1 - Secure Kernel Presence and State
 *     - Verifies VBS is active via NtQuerySystemInformation
 *     - Checks whether securekernel.exe is loaded
 *     - Detects VTL1 companion modules: skci.dll, symcryptk.dll, cng.sys
 *     - Reports overall Secure Kernel operational status
 *
 *   Phase 2 - Complete SSCN Catalog (134+ entries)
 *     - Enumerates all known Secure Service Call Numbers
 *     - Covers VTL0-to-VTL1 calls (SkiSecureServiceTable)
 *     - Covers IUM system calls (Ring 3 VTL1 to Secure Kernel)
 *     - Categories: System, Processor, Memory, Process, Thread,
 *       Image, Crypto, Enclave, LiveDump, Debug, HyperGuard, EFI
 *     - Cross-references SSCNs with known CVEs
 *
 *   Phase 3 - Known Vulnerabilities
 *     - CVE-2020-0917: OOB write in SkmmObtainHotPatchUndoTable
 *     - CVE-2020-0918: MDL design flaw in SkmmUnmapMdl
 *     - CVE-2024-21302: VBS downgrade via system file replacement
 *     - CVE-2024-38106: Race condition in VslGetSetSecureContext
 *     - CVE-2024-43528: Heap overflow in SkmmRegisterFailureLog
 *     - IumCrypto TOCTOU double-fetch in SkpMarshalCryptoParamsOut
 *     - SkpspTlsReplaceVector TOCTOU (UNPATCHED per Jagt 2025)
 *
 *   Phase 4 - HyperGuard (SKPG) Assessment
 *     - Documents all SKPG extent types (0x1000 through 0x1016)
 *     - Explains TABLERO section protections
 *     - Documents SkpgContext structure layout
 *     - Notes SKPG as the VTL1 equivalent of PatchGuard
 *
 *   Phase 5 - Secure Kernel Attack Surface Summary
 *     - VTL0-to-VTL1 call interface (VslpEnterIumSecureMode)
 *     - SECURE_CALL_ARGS structure (0x68 bytes)
 *     - Parameter passing via XMM10-XMM15 + RBX
 *     - Known information leaks (SEGMENT_HEAP, SkpgContext, no ASLR)
 *     - Secure Pool layout and characteristics
 *     - Research tooling reference (SkBridge, Vtl1Mon, LiveCloudKd)
 *
 * Output is written to stdout with ANSI color coding.
 * Does NOT require a kernel driver for static catalog display.
 * Requires elevation (admin) for live VBS state detection.
 */
void vtlzero_securekernel_enumerate(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_SECUREKERNEL_H */
