/*
 * clfs_auditor.h - CLFS Zero-Day Hunting and Vulnerability Pattern Detection
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Provides systematic analysis of the Windows Common Log File System
 * (CLFS) for vulnerability research prioritization. CLFS has been the
 * single most productive Windows kernel zero-day source, with 7+
 * in-the-wild exploits between 2022 and 2026.
 *
 * Seven-phase analysis:
 *   Phase 1: CLFS Driver and Log File Enumeration
 *     - Verifies clfs.sys is loaded via EnumDeviceDrivers
 *     - Retrieves clfs.sys file version from system drivers directory
 *     - Scans system, ProgramData, and user profile directories for .blf files
 *     - Reports path, size, last modified time, and owner per .blf file
 *
 *   Phase 2: BLF File Format Parser
 *     - Parses CLFS_LOG_BLOCK_HEADER (magic 0x19930520, version, block size)
 *     - Parses base record: container count, client count, context arrays
 *     - Validates internal consistency: offset bounds, size overflow,
 *       context array alignment, overlapping structures
 *
 *   Phase 3: Known Vulnerability Pattern Detection
 *     - Pattern 1: CLIENT_CONTEXT / CONTAINER_CONTEXT overlap (CVE-2022-24521)
 *     - Pattern 2: Encode/decode mismatch (CVE-2023-28252)
 *     - Pattern 3: Offset validation failure (integer overflow / OOB)
 *     - Pattern 4: Container manipulation (path traversal, size mismatch)
 *     - Pattern 5: HMAC integrity bypass (SignDrop, November 2026)
 *     - Pattern 6: Record chain corruption (circular refs, dangling ptrs)
 *     - Pattern 7: Metadata block type confusion (Control/Base/Truncate)
 *
 *   Phase 4: CLFS Attack Surface Assessment
 *     - Total .blf file count on system
 *     - Driver version vs. known vulnerable version ranges
 *     - CVE applicability per system version
 *     - Non-admin writable .blf files (exploitation enabler)
 *     - CLFS ETW provider presence (detection surface)
 *     - CLFS HMAC hardening status
 *
 *   Phase 5: Fuzzing Target Identification
 *     - User-mode reachable CLFS API surface
 *     - High-priority kernel parse functions for coverage
 *     - BLF mutation strategy: header fields, offsets, container/client
 *       count manipulation, context corruption
 *
 *   Phase 6: CVE Reference Database
 *     - All known CLFS CVEs with date, severity, affected function,
 *       bug class, in-the-wild exploitation status, APT attribution,
 *       minimum affected version, and patch completeness
 *
 *   Phase 7: Research Priority Report
 *     - Per-file scoring: writability, location, complexity, driver age
 *     - Top research targets with recommended next steps
 *
 * Data sources:
 *   - Microsoft MSRC advisories (2018-2026)
 *   - CISA Known Exploited Vulnerabilities catalog
 *   - Kaspersky, Mandiant, ESET, Nozomi threat reports
 *   - Alex Ionescu, Mateusz Jurczyk (Google Project Zero)
 *   - CLFS format documentation (MSDN, libyal, forensic research)
 *
 * This is a RESEARCH tool for vulnerability surface analysis.
 * It identifies where to look, not how to exploit.
 *
 * Usage:
 *     #include "clfs_auditor.h"
 *     vtlzero_clfs_audit();
 */

#ifndef VTLZERO_CLFS_AUDITOR_H
#define VTLZERO_CLFS_AUDITOR_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * CLFS On-Disk Structure Definitions
 *
 * Raw structures for parsing .blf files without using the CLFS API.
 * Field names follow Microsoft debug symbols where known.
 * ================================================================ */

/* CLFS log block header magic */
#define CLFS_LOG_BLOCK_SIGNATURE    0x19930520

/* Metadata block types */
#define CLFS_METADATA_BLOCK_CONTROL     0
#define CLFS_METADATA_BLOCK_BASE        1
#define CLFS_METADATA_BLOCK_TRUNCATE    2

/* Maximum values for sanity checking (CA_ prefix to avoid clfs_parser.h collision) */
#ifndef CLFS_MAX_CONTAINERS
#define CLFS_MAX_CONTAINERS             1024
#endif
#ifndef CLFS_MAX_CLIENTS
#define CLFS_MAX_CLIENTS                128
#endif
#ifndef CLFS_MAX_BLOCK_SIZE
#define CLFS_MAX_BLOCK_SIZE             (64 * 1024 * 1024)  /* 64 MB */
#endif
#ifndef CLFS_MIN_BLOCK_SIZE
#define CLFS_MIN_BLOCK_SIZE             512
#endif

/*
 * CA_LOG_BLOCK_HEADER (auditor's simplified view)
 *
 * Header at the start of every metadata block in a .blf file.
 * The signature 0x19930520 identifies a valid CLFS block.
 *
 * NOTE: clfs_parser.h defines CLFS_LOG_BLOCK_HEADER with a detailed
 * packed layout for binary parsing. This is a separate simplified
 * struct used only by the auditor for quick field access.
 */
typedef struct _CA_LOG_BLOCK_HEADER {
    ULONG   MajorVersion;       /* Log format major version            */
    ULONG   MinorVersion;       /* Log format minor version            */
    ULONG   Signature;          /* Must be 0x19930520                  */
    ULONG   Padding;            /* Alignment padding                   */
    ULONG   TotalSectorCount;   /* Block size in sectors               */
    ULONG   ValidSectorCount;   /* Valid data sectors in this block    */
    ULONG   Usn;                /* Update sequence number              */
    ULONG   Checksum;           /* CRC32 checksum                      */
    ULONG   Flags;              /* Block flags                         */
    ULONG   UndoNext;           /* Undo-next LSN offset                */
    ULONG   RecordOffsets[16];  /* Offsets to records within the block  */
} CA_LOG_BLOCK_HEADER;

/*
 * CA_BASE_RECORD_HEADER (auditor's simplified view)
 *
 * Located after the block header in the base metadata block.
 * Contains counts and offsets for container and client context arrays.
 */
typedef struct _CA_BASE_RECORD_HEADER {
    ULONGLONG   HdrLsn;                /* Header LSN                   */
    ULONGLONG   HdrSize;               /* Size of this header          */
    ULONG       ContainerCount;        /* Number of containers         */
    ULONG       ClientCount;           /* Number of clients            */
    ULONG       ContainerArrayOffset;  /* Offset to container contexts */
    ULONG       ClientArrayOffset;     /* Offset to client contexts    */
    ULONG       ContainerContextSize;  /* Size of each container ctx   */
    ULONG       ClientContextSize;     /* Size of each client ctx      */
    ULONG       ContainerSymbolOffset; /* Container name table offset  */
    ULONG       ContainerSymbolSize;   /* Container name table size    */
    ULONG       Reserved[4];           /* Reserved / padding           */
} CA_BASE_RECORD_HEADER;

/* ================================================================
 * BLF File Information Structure
 *
 * Populated during Phase 1 enumeration and enriched through
 * subsequent analysis phases.
 * ================================================================ */

#define CA_MAX_BLF_FILES    512
#define CA_MAX_PATH_LEN     MAX_PATH

typedef struct _CA_BLF_FILE_INFO {
    WCHAR       path[CA_MAX_PATH_LEN];     /* Full file path           */
    ULONGLONG   file_size;                 /* File size in bytes       */
    FILETIME    last_modified;             /* Last write time          */
    WCHAR       owner[128];                /* File owner SID or name   */
    BOOL        writable_by_user;          /* Current user can write   */
    BOOL        parsed_ok;                 /* BLF header parsed OK     */
    int         vuln_pattern_flags;        /* Bitmask of matched pats  */
    int         research_priority;         /* Composite priority score */
} CA_BLF_FILE_INFO;

/* Vulnerability pattern bitmask flags (Phase 3) */
#define CA_PATTERN_CONTEXT_OVERLAP      0x0001  /* CVE-2022-24521 */
#define CA_PATTERN_ENCODE_MISMATCH      0x0002  /* CVE-2023-28252 */
#define CA_PATTERN_OFFSET_VALIDATION    0x0004  /* OOB / int overflow */
#define CA_PATTERN_CONTAINER_MANIP      0x0008  /* Path traversal */
#define CA_PATTERN_HMAC_BYPASS          0x0010  /* SignDrop */
#define CA_PATTERN_CHAIN_CORRUPTION     0x0020  /* Circular refs */
#define CA_PATTERN_TYPE_CONFUSION       0x0040  /* Block type mismatch */

/* ================================================================
 * Public Interface
 * ================================================================ */

/*
 * vtlzero_clfs_audit
 *
 * Performs comprehensive CLFS analysis and vulnerability pattern
 * detection across seven phases. Output is written to stdout using
 * the VTLZero output subsystem (output.h display functions).
 *
 * Does NOT require a kernel driver. Uses raw file I/O for .blf
 * parsing (CreateFile/ReadFile, not the CLFS API).
 *
 * This is a RESEARCH tool. It identifies where to look for
 * vulnerabilities in the CLFS attack surface, not how to exploit them.
 */
void vtlzero_clfs_audit(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_CLFS_AUDITOR_H */
