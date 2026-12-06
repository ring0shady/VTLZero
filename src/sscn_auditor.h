/*
 * sscn_auditor.h - SSCN Auditor and Vulnerability Pattern Detection Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Provides systematic auditing of Secure Service Call Numbers (SSCNs)
 * in securekernel.exe for vulnerability research prioritization.
 *
 * Six-phase analysis:
 *   Phase 1: SSCN Reachability Analysis
 *     - Verifies securekernel.exe presence via SystemModuleInformation
 *     - Enumerates VslpEnterIumSecureMode call sites in ntoskrnl
 *     - Maps SSCN reachability: user-mode, kernel, trustlet
 *
 *   Phase 2: Known Vulnerability Pattern Database
 *     - Embeds 10 historically proven bug patterns with CVE references
 *     - TOCTOU double-fetch, MDL ByteCount trust, integer overflow,
 *       uninitialized memory, type confusion, double-free, etc.
 *
 *   Phase 3: SSCN Coverage Analysis
 *     - Cross-references 272-entry SSCN table with published research
 *     - Tracks audit status: unexamined, partial, full, CVE, active vuln
 *     - Reports coverage percentage and priority targets
 *
 *   Phase 4: Fuzzing Harness Generator
 *     - Generates SECURE_CALL_ARGS templates per SSCN
 *     - Parameter mutation strategies: pointers, sizes, handles, MDLs
 *     - Expected return values and crash detection hints
 *
 *   Phase 5: Double-Fetch Scanner
 *     - Heuristic detection of potential TOCTOU double-fetch bugs
 *     - Flags pointer-parameter, MDL, and cross-VTL copy handlers
 *     - Priority-ordered output of likely double-fetch candidates
 *
 *   Phase 6: Research Priority Report
 *     - Composite scoring: audit status, complexity, parameter types,
 *       reachability, historical pattern match, exploitation impact
 *     - Top 20 SSCNs ranked by research priority with rationale
 *
 * Data sources:
 *   - AMOSSYS "A Dive Into VBS" (2023-2024)
 *   - Radboud University / Jagt "Into The Fog" (2025)
 *   - Microsoft MSRC advisories and Hyperseed fuzzer results
 *   - Saar Amar, Black Hat / Blue Hat presentations
 *   - Windows Internals 7th Ed Part 2
 *
 * This is a RESEARCH tool for vulnerability surface analysis.
 * It identifies where to look, not how to exploit.
 *
 * Usage:
 *     #include "sscn_auditor.h"
 *     vtlzero_sscn_audit();
 */

#ifndef VTLZERO_SSCN_AUDITOR_H
#define VTLZERO_SSCN_AUDITOR_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Audit Status Codes
 *
 * Tracks the publicly known audit depth for each SSCN.
 * ================================================================ */

typedef enum _AUDIT_STATUS {
    AUDIT_UNEXAMINED    = 0,    /* Never publicly audited              */
    AUDIT_PARTIALLY     = 1,    /* Mentioned but not deeply analyzed   */
    AUDIT_FULLY_AUDITED = 2,    /* Dedicated research published        */
    AUDIT_CVE_FOUND     = 3,    /* Bug found and patched               */
    AUDIT_VULN_ACTIVE   = 4,    /* Known unpatched vulnerability       */
} AUDIT_STATUS;

/* ================================================================
 * Vulnerability Pattern Entry
 *
 * Describes a historically proven vulnerability pattern that
 * has produced real bugs in the Secure Kernel.
 * ================================================================ */

typedef struct _VULN_PATTERN {
    const char *name;               /* Short pattern name              */
    const char *description;        /* Detailed description            */
    const char *example_cve;        /* Known CVE exhibiting pattern    */
    const char *detection_heuristic;/* How to detect this pattern      */
    int         severity;           /* 1-5 (5 = critical)              */
} VULN_PATTERN;

/* ================================================================
 * SSCN Audit Entry
 *
 * Extended SSCN record with audit metadata, reachability info,
 * vulnerability pattern matches, and research priority scoring.
 * ================================================================ */

typedef struct _SSCN_AUDIT_ENTRY {
    unsigned long  number;          /* SSCN index                      */
    const char    *handler;         /* Handler function name in SK     */
    const char    *purpose;         /* Human-readable purpose          */
    const char    *category;        /* Functional category             */
    AUDIT_STATUS   audit_status;    /* Current audit depth             */
    const char    *audit_notes;     /* Research notes / references     */
    int            reachability;    /* Bitmask: see REACH_* defines    */
    int            double_fetch_risk; /* 0-10 double-fetch likelihood  */
    int            priority_score;  /* Composite research priority     */
} SSCN_AUDIT_ENTRY;

/* Reachability bitmask flags */
#define REACH_USERMODE_ADMIN   0x01  /* Reachable from admin user-mode */
#define REACH_USERMODE_STD     0x02  /* Reachable from standard user   */
#define REACH_KERNEL_DRIVER    0x04  /* Requires kernel-mode driver    */
#define REACH_TRUSTLET_ONLY    0x08  /* Only from IUM trustlet (VTL1)  */
#define REACH_ENCLAVE          0x10  /* Reachable from VBS enclave     */
#define REACH_BOOT_ONLY        0x20  /* Only during boot/init          */

/* ================================================================
 * Fuzzing Template Entry
 *
 * Per-SSCN fuzzing configuration for the harness generator.
 * ================================================================ */

typedef enum _PARAM_TYPE {
    PARAM_NONE         = 0,
    PARAM_POINTER      = 1,     /* User/kernel address               */
    PARAM_SIZE         = 2,     /* Length/count value                 */
    PARAM_HANDLE       = 3,     /* Secure object handle               */
    PARAM_MDL          = 4,     /* MDL structure pointer              */
    PARAM_FLAGS        = 5,     /* Bitmask flags                      */
    PARAM_ENUM         = 6,     /* Enumeration / info class           */
    PARAM_PID_TID      = 7,     /* Process or thread ID               */
    PARAM_BUFFER       = 8,     /* Data buffer pointer                */
    PARAM_SECTION      = 9,     /* Section object handle              */
    PARAM_CRYPTO_KEY   = 10,    /* Crypto key handle                  */
} PARAM_TYPE;

typedef struct _FUZZ_PARAM {
    const char *name;            /* Parameter name                    */
    PARAM_TYPE  type;            /* Type classification               */
    const char *mutation_note;   /* Mutation strategy notes            */
} FUZZ_PARAM;

#define MAX_FUZZ_PARAMS 6

typedef struct _FUZZ_TEMPLATE {
    unsigned long  sscn;             /* SSCN number                   */
    const char    *handler;          /* Handler name                  */
    FUZZ_PARAM     params[MAX_FUZZ_PARAMS]; /* Parameter templates    */
    int            param_count;      /* Number of parameters          */
    const char    *expected_success;  /* Expected success NTSTATUS    */
    const char    *crash_hint;       /* Bugcheck codes to watch for   */
} FUZZ_TEMPLATE;

/* ================================================================
 * Public Interface
 * ================================================================ */

/*
 * vtlzero_sscn_audit
 *
 * Performs comprehensive SSCN auditing and vulnerability pattern
 * detection across six phases. Output is written to stdout using
 * the VTLZero output subsystem (output.h display functions).
 *
 * Does NOT require a kernel driver for static analysis phases.
 * Requires elevation (admin) for reachability probing (Phase 1).
 *
 * This is a RESEARCH tool. It identifies where to look for
 * vulnerabilities, not how to exploit them.
 */
void vtlzero_sscn_audit(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_SSCN_AUDITOR_H */
