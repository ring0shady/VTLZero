/*
 * patchdiff.h - Automated Patch Tuesday Binary Diffing Pipeline
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Provides structural binary diffing of Windows VBS/kernel binaries
 * between builds to identify security-relevant patches and variant
 * hunting opportunities. Operates entirely at the PE level using
 * only Windows APIs (no external tools like BinDiff or Ghidriff).
 *
 * Eleven-phase analysis:
 *
 *   Phase 1: Binary Inventory and Version Tracking
 *     - Enumerates critical VBS/kernel binaries on the current system
 *     - Collects file version (VS_FIXEDFILEINFO), PE timestamp, size,
 *       SHA-256 hash, .text section size, export count, PDB GUID
 *     - Saves versioned snapshot for future comparison
 *
 *   Phase 2: Change Detection Between Builds
 *     - Compares current state against a previous snapshot
 *     - Identifies binaries with changed hash, version, or size
 *     - Classifies changes by component category
 *     - Flags HIGH PRIORITY changes in VBS core, CLFS, Win32k
 *
 *   Phase 3: PE Section Analysis
 *     - Parses PE headers of changed binaries (DOS -> NT -> sections)
 *     - Compares .text, .data, .rdata section sizes
 *     - Detects import/export table size changes
 *     - Special handling for securekernel.exe TABLERO section
 *     - Computes section-level hash differences
 *
 *   Phase 4: Function-Level Change Identification
 *     - Enumerates PE export tables with RVAs
 *     - Compares export RVAs between old and new versions
 *     - Identifies new, removed, and modified exports
 *     - Extracts debug directory PDB GUID and age for symbol lookup
 *
 *   Phase 5: Security-Relevant Change Pattern Detection
 *     - Scans for new security function imports (ExAllocatePool2,
 *       ProbeForRead, __security_check_cookie, etc.)
 *     - Detects .text growth with stable export count (bug fix)
 *     - Identifies new validation exports in security DLLs
 *
 *   Phase 6: SSCN Dispatch Table Delta (securekernel.exe)
 *     - Parses TABLERO section for SkiSecureServiceTable
 *     - Compares entry count and RVAs with previous build
 *     - Flags new SSCNs (zero-audited attack surface)
 *     - Identifies modified handlers (potential security fixes)
 *
 *   Phase 7: CLFS Change Tracking (clfs.sys)
 *     - Reports .text section size changes
 *     - Checks import table for new validation functions
 *     - Flags as HIGH PRIORITY (most productive zero-day source)
 *
 *   Phase 8: Enclave DLL Change Tracking
 *     - Compares export tables for new callable functions
 *     - Detects IMAGE_ENCLAVE_CONFIG SVN changes
 *     - Flags SVN increase as potential security fix
 *
 *   Phase 9: Vulnerability Advisory Cross-Reference
 *     - Embedded database of Windows kernel CVEs (2024-2026)
 *     - Cross-references changed binaries with affected components
 *     - Flags when a changed binary matches a known CVE target
 *
 *   Phase 10: Research Priority Report
 *     - Scores each changed binary by research value
 *     - Outputs ranked list with recommended researcher actions
 *
 *   Phase 11: Snapshot Management
 *     - --snapshot: take a snapshot of current binary versions
 *     - --diff: compare current state against last snapshot
 *     - --history: show all snapshots taken
 *
 * Data sources:
 *   - Microsoft MSRC advisories (2024-2026)
 *   - CISA Known Exploited Vulnerabilities catalog
 *   - Windows Secure Kernel research (AMOSSYS, Radboud, Ionescu)
 *   - CLFS vulnerability research (Project Zero, Kaspersky)
 *   - Akamai VBS Enclave BYOVE research (DEF CON 33)
 *
 * This is a RESEARCH tool for patch analysis and variant hunting.
 * It identifies where security fixes landed, not how to exploit them.
 *
 * Usage:
 *     #include "patchdiff.h"
 *     vtlzero_patchdiff(argc, argv);
 *
 *     vtlzero patchdiff --snapshot     Take current snapshot
 *     vtlzero patchdiff --diff         Compare against last snapshot
 *     vtlzero patchdiff --history      Show snapshot history
 *     vtlzero patchdiff               (defaults to --snapshot + --diff)
 */

#ifndef VTLZERO_PATCHDIFF_H
#define VTLZERO_PATCHDIFF_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Constants
 * ================================================================ */

/* Maximum number of tracked binaries per snapshot */
#define PD_MAX_BINARIES         128

/* Maximum number of PE sections to track per binary */
#define PD_MAX_SECTIONS         32

/* Maximum number of PE exports to track per binary */
#define PD_MAX_EXPORTS          4096

/* Maximum number of PE imports to track per binary */
#define PD_MAX_IMPORTS          2048

/* Maximum number of change records per diff */
#define PD_MAX_CHANGES          128

/* Maximum number of snapshots to retain in history */
#define PD_MAX_SNAPSHOTS        64

/* SHA-256 hash length in bytes */
#define PD_SHA256_LEN           32

/* SHA-256 hex string length (64 hex chars + null) */
#define PD_SHA256_HEX_LEN      65

/* Path and string buffer sizes */
#define PD_MAX_PATH_LEN         520
#define PD_MAX_VERSION_LEN      64
#define PD_MAX_PDB_GUID_LEN     64
#define PD_MAX_PDB_PATH_LEN     260
#define PD_MAX_SECTION_NAME     16
#define PD_MAX_EXPORT_NAME      256
#define PD_MAX_IMPORT_NAME      256
#define PD_MAX_LABEL_LEN        128
#define PD_MAX_SNAP_NAME        64

/* Research priority scoring weights */
#define PD_WEIGHT_VBS_CORE          30
#define PD_WEIGHT_CLFS_WIN32K       25
#define PD_WEIGHT_ENCLAVE_EXPORTS   20
#define PD_WEIGHT_SECURITY_IMPORTS  15
#define PD_WEIGHT_TEXT_GROWTH       10

/* ================================================================
 * Component Classification
 *
 * Each tracked binary belongs to a component category used for
 * change severity classification and research prioritization.
 * ================================================================ */

typedef enum _PD_COMPONENT_CLASS {
    PD_COMP_VBS_CORE        = 0,    /* securekernel.exe               */
    PD_COMP_KERNEL          = 1,    /* ntoskrnl.exe, ntkrnlmp.exe     */
    PD_COMP_HVCI            = 2,    /* ci.dll, skci.dll               */
    PD_COMP_HYPERVISOR      = 3,    /* hvix64.exe, hvax64.exe, etc.   */
    PD_COMP_CLFS            = 4,    /* clfs.sys                       */
    PD_COMP_WIN32K          = 5,    /* win32kbase.sys, win32kfull.sys  */
    PD_COMP_NETWORK         = 6,    /* afd.sys, tcpip.sys, http.sys   */
    PD_COMP_AUTH            = 7,    /* wdigest.dll, lsasrv.dll, etc.  */
    PD_COMP_ENCLAVE         = 8,    /* Enclave DLLs                   */
    PD_COMP_DRIVER          = 9,    /* Other kernel drivers            */
    PD_COMP_OTHER           = 10    /* Unclassified                    */
} PD_COMPONENT_CLASS;

/* ================================================================
 * PE Section Information
 *
 * Stores layout data for a single PE section, populated during
 * Phase 3 section analysis.
 * ================================================================ */

typedef struct _PD_PE_SECTION_INFO {
    char    name[PD_MAX_SECTION_NAME];  /* Section name (.text, etc.)   */
    DWORD   virtual_size;               /* Virtual size in memory       */
    DWORD   virtual_address;            /* Section RVA                  */
    DWORD   raw_size;                   /* Size of raw data on disk     */
    DWORD   raw_offset;                 /* File offset to raw data      */
    DWORD   characteristics;            /* Section flags                */
    BYTE    sha256[PD_SHA256_LEN];      /* SHA-256 of section raw data  */
} PD_PE_SECTION_INFO;

/* ================================================================
 * Binary Information Structure
 *
 * Full metadata for a single tracked binary, populated during
 * Phase 1 inventory and enriched through subsequent phases.
 * ================================================================ */

typedef struct _PD_BINARY_INFO {
    /* Identification */
    WCHAR               path[PD_MAX_PATH_LEN];     /* Full file path       */
    char                filename[PD_MAX_LABEL_LEN]; /* Short filename       */
    PD_COMPONENT_CLASS  component;                  /* Component category   */

    /* Version and hash */
    char                version[PD_MAX_VERSION_LEN]; /* e.g. "10.0.26100.1" */
    DWORD               pe_timestamp;                /* PE TimeDateStamp     */
    ULONGLONG           file_size;                   /* File size in bytes   */
    BYTE                sha256[PD_SHA256_LEN];       /* Whole-file SHA-256   */
    char                sha256_hex[PD_SHA256_HEX_LEN]; /* Hex string         */

    /* PE structure summary */
    WORD                pe_machine;         /* IMAGE_FILE_HEADER.Machine    */
    DWORD               text_section_size;  /* .text virtual size           */
    DWORD               data_section_size;  /* .data virtual size           */
    DWORD               rdata_section_size; /* .rdata virtual size          */
    int                 section_count;      /* Number of PE sections        */
    int                 export_count;       /* Number of PE exports         */
    int                 import_dll_count;   /* Number of imported DLLs      */

    /* Debug directory */
    char                pdb_guid[PD_MAX_PDB_GUID_LEN]; /* PDB GUID string  */
    DWORD               pdb_age;                        /* PDB age value    */
    char                pdb_path[PD_MAX_PDB_PATH_LEN];  /* PDB file path   */

    /* Status */
    BOOL                found;              /* File exists on system        */
    BOOL                pe_parsed;          /* PE headers parsed OK         */
    BOOL                hash_valid;         /* SHA-256 computed OK          */
    BOOL                version_valid;      /* Version info retrieved OK    */
} PD_BINARY_INFO;

/* ================================================================
 * Snapshot Structure
 *
 * A complete point-in-time record of all tracked binary states.
 * Written to disk as a text file for diff comparison.
 * ================================================================ */

typedef struct _PD_SNAPSHOT {
    char            name[PD_MAX_SNAP_NAME];     /* Snapshot label          */
    char            timestamp[64];              /* ISO 8601 creation time  */
    DWORD           os_build;                   /* Windows build number    */
    int             binary_count;               /* Number of entries       */
    PD_BINARY_INFO  binaries[PD_MAX_BINARIES];  /* Binary metadata array  */
} PD_SNAPSHOT;

/* ================================================================
 * Change Record
 *
 * Documents a single binary change detected between two snapshots.
 * Populated during Phase 2 and enriched through subsequent phases.
 * ================================================================ */

typedef struct _PD_CHANGE_RECORD {
    /* Identification */
    char                filename[PD_MAX_LABEL_LEN];
    PD_COMPONENT_CLASS  component;

    /* What changed */
    BOOL                version_changed;
    BOOL                hash_changed;
    BOOL                size_changed;
    BOOL                is_new;             /* Binary appeared              */
    BOOL                is_removed;         /* Binary disappeared           */
    BOOL                high_priority;      /* VBS core / CLFS / Win32k    */

    /* Old and new values */
    char                old_version[PD_MAX_VERSION_LEN];
    char                new_version[PD_MAX_VERSION_LEN];
    ULONGLONG           old_size;
    ULONGLONG           new_size;
    DWORD               old_text_size;
    DWORD               new_text_size;
    int                 old_export_count;
    int                 new_export_count;
    int                 old_import_count;
    int                 new_import_count;

    /* Phase 5: security pattern flags */
    BOOL                has_new_security_imports;
    BOOL                text_grew_exports_stable;
    BOOL                new_validation_exports;

    /* Phase 9: CVE cross-reference */
    int                 matched_cve_count;
    int                 matched_cve_indices[16];    /* Indices into CVE db */

    /* Phase 10: research priority score */
    int                 priority_score;
} PD_CHANGE_RECORD;

/* ================================================================
 * CVE Reference Entry
 *
 * Documents a Windows kernel CVE for cross-referencing against
 * changed binaries. Covers 2024-2026 advisories.
 * ================================================================ */

typedef struct _PD_CVE_ENTRY {
    const char *cve_id;             /* CVE number                       */
    const char *affected_binary;    /* Primary affected binary filename  */
    const char *affected_function;  /* Affected function (if known)      */
    const char *patch_month;        /* Patch Tuesday month (YYYY-MM)     */
    const char *bug_class;          /* Bug class description             */
    double      cvss;               /* CVSS base score                   */
    BOOL        exploited_in_wild;  /* Known in-the-wild exploitation    */
    const char *notes;              /* Additional context                */
} PD_CVE_ENTRY;

/* ================================================================
 * Public Interface
 * ================================================================ */

/*
 * vtlzero_patchdiff
 *
 * Performs automated Patch Tuesday binary diffing analysis across
 * eleven phases. Accepts subcommands via argc/argv:
 *
 *   --snapshot  Take a snapshot of current binary versions
 *   --diff      Compare current state against last snapshot
 *   --history   Show all snapshots taken
 *   (default)   Take snapshot, then diff if previous exists
 *
 * Output is written to stdout using the VTLZero output subsystem.
 * Snapshots are stored in %LOCALAPPDATA%\VTLZero\snapshots\.
 *
 * Does NOT require a kernel driver. Uses CreateFileW/ReadFile for
 * PE parsing, BCrypt for SHA-256, and GetFileVersionInfoW for
 * version extraction.
 *
 * This is a RESEARCH tool for patch analysis. It identifies where
 * security fixes landed and where to look for variants.
 */
void vtlzero_patchdiff(int argc, char *argv[]);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_PATCHDIFF_H */
