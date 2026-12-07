/*
 * clfs_parser.h - CLFS (Common Log File System) BLF Parser
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Standalone binary parser for CLFS .BLF (Base Log File) metadata files.
 * Performs structural validation, offset bounds checking, overlap detection,
 * integer overflow analysis, CRC32 verification, and known vulnerability
 * pattern matching (CVE-2022-24521 and related CLFS exploitation patterns).
 *
 * This module uses raw file I/O (CreateFileW/ReadFile) with no dependency
 * on the Windows CLFS API, enabling analysis of malformed and weaponized
 * .BLF files that the CLFS driver itself would reject or misparse.
 *
 * Usage:
 *     #include "clfs_parser.h"
 *
 *     CLFS_PARSED_LOG log;
 *     DWORD status = clfs_parse_file(L"C:\\path\\to\\file.blf", &log);
 *     if (status == CLFS_PARSE_OK) {
 *         // inspect log.hasOverlap, log.hasOffsetOOB, etc.
 *     }
 *     clfs_free_parsed(&log);
 */

#ifndef VTLZERO_CLFS_PARSER_H
#define VTLZERO_CLFS_PARSER_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Platform headers
 * ================================================================ */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* ================================================================
 * Constants
 * ================================================================ */

/* CLFS block magic signature: 0x19930520 */
#define CLFS_MAGIC                  0x19930520UL

/* Fixed size of CLFS_LOG_BLOCK_HEADER */
#define CLFS_BLOCK_HEADER_SIZE      0x70

/* Number of record offset slots in block header */
#define CLFS_RECORD_OFFSETS_COUNT   6

/* Record offset indices */
#define CLFS_RECORD_CONTROL         0   /* Control Record               */
#define CLFS_RECORD_BASE            1   /* Base Record                  */
#define CLFS_RECORD_TRUNCATE        2   /* Truncate Record              */
#define CLFS_RECORD_CONTROL_SHADOW  3   /* Shadow of Control Record     */
#define CLFS_RECORD_BASE_SHADOW     4   /* Shadow of Base Record        */
#define CLFS_RECORD_TRUNCATE_SHADOW 5   /* Shadow of Truncate Record    */

/* Container context entry size (packed) */
#define CLFS_CONTAINER_CONTEXT_SIZE 0x78

/* Client context entry size (packed) */
#define CLFS_CLIENT_CONTEXT_SIZE    0x98

/* Minimum BLF file size: at least the block header */
#define CLFS_MIN_FILE_SIZE          CLFS_BLOCK_HEADER_SIZE

/* Maximum BLF file size we will load into memory (256 MB) */
#define CLFS_MAX_FILE_SIZE          (256 * 1024 * 1024)

/* Maximum containers/clients we will parse */
#define CLFS_MAX_CONTAINERS         4096
#define CLFS_MAX_CLIENTS            256

/* Maximum symbol table size (1 MB) */
#define CLFS_MAX_SYMBOL_TABLE       (1024 * 1024)

/* CRC32 polynomial (Castagnoli / iSCSI, used by CLFS) */
#define CLFS_CRC32_POLY             0x82F63B78UL

/* Sector size used by CLFS */
#define CLFS_SECTOR_SIZE            512

/* ================================================================
 * Parse result codes
 * ================================================================ */

#define CLFS_PARSE_OK                0   /* Parsed successfully          */
#define CLFS_PARSE_ERR_OPEN          1   /* Cannot open file             */
#define CLFS_PARSE_ERR_SIZE          2   /* File too small or too large  */
#define CLFS_PARSE_ERR_READ          3   /* Read error                   */
#define CLFS_PARSE_ERR_ALLOC         4   /* Memory allocation failure    */
#define CLFS_PARSE_ERR_MAGIC         5   /* Bad magic signature          */
#define CLFS_PARSE_ERR_HEADER        6   /* Block header validation fail */
#define CLFS_PARSE_ERR_RECORDS       7   /* Record offset(s) invalid     */
#define CLFS_PARSE_ERR_CORRUPT       8   /* Structural corruption        */

/* ================================================================
 * Container state codes
 * ================================================================ */

typedef enum _CLFS_CONTAINER_STATE {
    CLFS_CONTAINER_INACTIVE         = 0x00,
    CLFS_CONTAINER_INITIALIZING     = 0x01,
    CLFS_CONTAINER_ACTIVE           = 0x02,
    CLFS_CONTAINER_ACTIVE_PENDING   = 0x03,
    CLFS_CONTAINER_PENDING_DELETE   = 0x04,
    CLFS_CONTAINER_RECYCLED         = 0x05,
    CLFS_CONTAINER_STATE_MAX        = 0x06,
} CLFS_CONTAINER_STATE;

/* ================================================================
 * Block flags
 * ================================================================ */

#define CLFS_BLOCK_FLAG_ENCODED     0x01    /* Block is encoded/packed  */

/* ================================================================
 * On-disk structure definitions
 *
 * Packed to match exact binary layout. All offsets are relative
 * to the start of their containing structure unless noted.
 * ================================================================ */

#pragma pack(push, 1)

/*
 * CLFS_LOG_BLOCK_HEADER (0x70 bytes)
 *
 * Header for every metadata block in a .BLF file. Contains version
 * info, sector counts, record offsets, and a CRC32 checksum.
 */
typedef struct _CLFS_LOG_BLOCK_HEADER {
    UCHAR       MajorVersion;           /* 0x00 */
    UCHAR       MinorVersion;           /* 0x01 */
    UCHAR       Padding1;               /* 0x02 */
    UCHAR       Padding2;               /* 0x03 */
    ULONG       SignaturesOffset;       /* 0x04: offset to sector sigs  */
    ULONG       FixedLength;            /* 0x08: should be 0x70         */
    ULONG       Padding3;               /* 0x0C */
    ULONG       Checksum;               /* 0x10: CRC32 of block         */
    ULONG       Flags;                  /* 0x14 */
    ULONG       TotalSectorCount;       /* 0x18 */
    ULONG       ValidSectorCount;       /* 0x1C */
    ULONG       Reserved1;              /* 0x20 */
    ULONG       Reserved2;              /* 0x24 */
    ULONG       DumpCount;              /* 0x28 */
    ULONG       Reserved3;              /* 0x2C */
    ULONG       RecordOffsets[CLFS_RECORD_OFFSETS_COUNT]; /* 0x30-0x47 */
    ULONG       Reserved4;              /* 0x48 */
    ULONG       Reserved5;              /* 0x4C */
    ULONG       Reserved6;              /* 0x50 */
    ULONG       Reserved7;              /* 0x54 */
    ULONG       Reserved8;              /* 0x58 */
    ULONG       Reserved9;              /* 0x5C */
    ULONG       Reserved10;             /* 0x60 */
    ULONG       Reserved11;             /* 0x64 */
    ULONG       Reserved12;             /* 0x68 */
    ULONG       Reserved13;             /* 0x6C */
} CLFS_LOG_BLOCK_HEADER;

/*
 * CLFS_METADATA_RECORD_HEADER
 *
 * Common prefix for all metadata records (control, base, truncate).
 */
typedef struct _CLFS_METADATA_RECORD_HEADER {
    ULONGLONG   DumpCount;              /* 0x00: flush sequence number   */
} CLFS_METADATA_RECORD_HEADER;

/*
 * CLFS_BASE_RECORD_HEADER
 *
 * Base record containing container and client metadata. Immediately
 * follows CLFS_METADATA_RECORD_HEADER at RecordOffsets[1].
 */
typedef struct _CLFS_BASE_RECORD_HEADER {
    CLFS_METADATA_RECORD_HEADER Hdr;    /* 0x00 */
    ULONG       NumberOfContainers;     /* 0x08 */
    ULONG       NumberOfClients;        /* 0x0C */
    ULONG       ContainerContextOffset; /* 0x10: from base record start */
    ULONG       ClientContextOffset;    /* 0x14: from base record start */
    ULONG       ContainerContextLength; /* 0x18 */
    ULONG       ClientContextLength;    /* 0x1C */
    ULONG       ContainerSymbolTableOffset;  /* 0x20 */
    ULONG       ContainerSymbolTableLength;  /* 0x24 */
    ULONG       ClientSymbolTableOffset;     /* 0x28 */
    ULONG       ClientSymbolTableLength;     /* 0x2C */
    ULONG       Reserved1;              /* 0x30 */
    ULONG       Reserved2;              /* 0x34 */
    ULONG       Reserved3;              /* 0x38 */
    ULONG       Reserved4;              /* 0x3C */
} CLFS_BASE_RECORD_HEADER;

/*
 * CLFS_CONTAINER_CONTEXT (0x78 bytes per entry)
 *
 * Describes one physical container file associated with the log.
 * The array starts at ContainerContextOffset from the base record.
 */
typedef struct _CLFS_CONTAINER_CONTEXT {
    ULONGLONG   ContainerSize;          /* 0x00: size in bytes           */
    ULONG       ContainerId;            /* 0x08                          */
    ULONG       State;                  /* 0x0C: CLFS_CONTAINER_STATE    */
    ULONG       PhysicalContainerNumber;/* 0x10                          */
    ULONG       VirtualContainerNumber; /* 0x14                          */
    ULONGLONG   LogicalContainerId_LSN; /* 0x18: CLFS_LSN value          */
    ULONGLONG   LogicalContainerId_Hi;  /* 0x20: upper 64 bits           */
    ULONG       ContainerNameOffset;    /* 0x28: offset in symbol table  */
    ULONG       ContainerNameLength;    /* 0x2C: name length in bytes    */
    BYTE        Reserved[0x48];         /* 0x30-0x77: pad to 0x78        */
} CLFS_CONTAINER_CONTEXT;

/*
 * CLFS_CLIENT_CONTEXT (0x98 bytes per entry)
 *
 * Describes one client (stream) of the log. The array starts at
 * ClientContextOffset from the base record.
 */
typedef struct _CLFS_CLIENT_CONTEXT {
    ULONG       ClientId;               /* 0x00                          */
    ULONG       Flags;                  /* 0x04                          */
    ULONGLONG   ClientNameOffset;       /* 0x08: may be offset or inline */
    ULONGLONG   ClientNameLength;       /* 0x10                          */
    ULONGLONG   BaseLSN;               /* 0x18                          */
    ULONGLONG   LastLSN;               /* 0x20                          */
    ULONGLONG   RestartLSN;            /* 0x28                          */
    BYTE        Reserved[0x68];         /* 0x30-0x97: pad to 0x98        */
} CLFS_CLIENT_CONTEXT;

/*
 * CLFS_CONTROL_RECORD
 *
 * Control record at RecordOffsets[0]. Contains log-wide policy and
 * the CLFS magic for secondary validation.
 */
typedef struct _CLFS_CONTROL_RECORD {
    CLFS_METADATA_RECORD_HEADER Hdr;    /* 0x00 */
    ULONG       Magic;                  /* 0x08: should be CLFS_MAGIC    */
    ULONG       Version;                /* 0x0C                          */
    ULONG       EncodingStyle;          /* 0x10                          */
    ULONG       Reserved1;              /* 0x14 */
    ULONGLONG   Reserved2;              /* 0x18 */
    ULONGLONG   Reserved3;              /* 0x20 */
} CLFS_CONTROL_RECORD;

#pragma pack(pop)

/* ================================================================
 * Parsed container entry (friendly output format)
 * ================================================================ */

typedef struct _CLFS_PARSED_CONTAINER {
    DWORD       index;                  /* Container array index         */
    ULONGLONG   size;                   /* Container file size           */
    ULONG       containerId;           /* Numeric ID                    */
    ULONG       state;                 /* CLFS_CONTAINER_STATE          */
    ULONG       physicalNum;           /* Physical container number     */
    ULONG       virtualNum;            /* Virtual container number      */
    ULONG       nameOffset;            /* Offset into symbol table      */
    ULONG       nameLength;            /* Name length in bytes          */
    WCHAR       name[MAX_PATH];        /* Resolved container name       */
    BOOL        nameValid;             /* Name resolved successfully    */
    BOOL        offsetInBounds;        /* Name offset within table      */
} CLFS_PARSED_CONTAINER;

/* ================================================================
 * Parsed client entry (friendly output format)
 * ================================================================ */

typedef struct _CLFS_PARSED_CLIENT {
    DWORD       index;                 /* Client array index            */
    ULONG       clientId;              /* Numeric ID                    */
    ULONG       flags;                 /* Client flags                  */
    ULONGLONG   baseLSN;               /* Base LSN                      */
    ULONGLONG   lastLSN;               /* Last LSN                      */
    ULONGLONG   restartLSN;            /* Restart LSN                   */
} CLFS_PARSED_CLIENT;

/* ================================================================
 * Validation check entry
 * ================================================================ */

#define CLFS_CHECK_PASS     0
#define CLFS_CHECK_FAIL     1
#define CLFS_CHECK_WARN     2

#define CLFS_MAX_CHECK_MSG  256
#define CLFS_MAX_CHECKS     128

typedef struct _CLFS_CHECK_RESULT {
    int         status;                 /* CLFS_CHECK_PASS/FAIL/WARN    */
    char        name[64];               /* Check name                   */
    char        message[CLFS_MAX_CHECK_MSG]; /* Detail message          */
} CLFS_CHECK_RESULT;

/* ================================================================
 * Parsed control record (friendly output format)
 * ================================================================ */

typedef struct _CLFS_PARSED_CONTROL {
    BOOL        present;               /* Control record was found       */
    ULONG       magic;                 /* Magic value read               */
    BOOL        magicValid;            /* Magic == CLFS_MAGIC            */
    ULONG       version;               /* Version field                  */
    ULONG       encodingStyle;         /* Encoding style                 */
    ULONGLONG   dumpCount;             /* Metadata dump count            */
} CLFS_PARSED_CONTROL;

/* ================================================================
 * Parsed base record (friendly output format)
 * ================================================================ */

typedef struct _CLFS_PARSED_BASE_RECORD {
    BOOL        present;                /* Base record was found         */
    ULONGLONG   dumpCount;              /* Metadata dump count           */
    DWORD       numContainers;          /* Declared container count      */
    DWORD       numClients;             /* Declared client count         */
    DWORD       containerContextOffset; /* Offset to container array     */
    DWORD       clientContextOffset;    /* Offset to client array        */
    DWORD       containerContextLength; /* Total length of ctx region    */
    DWORD       clientContextLength;    /* Total length of ctx region    */
    DWORD       symbolTableOffset;      /* Offset to symbol table        */
    DWORD       symbolTableLength;      /* Length of symbol table         */
} CLFS_PARSED_BASE_RECORD;

/* ================================================================
 * CLFS_PARSED_LOG - Full parsed BLF output
 *
 * Returned by clfs_parse_file(). Contains all extracted metadata
 * and all validation results. Caller must pass to clfs_free_parsed()
 * when finished.
 * ================================================================ */

typedef struct _CLFS_PARSED_LOG {
    /* File metadata */
    WCHAR       path[MAX_PATH];
    DWORD       fileSize;
    FILETIME    lastModified;

    /* Raw file data (for secondary analysis) */
    BYTE       *rawData;
    DWORD       rawDataSize;

    /* Block header fields */
    BYTE        majorVersion;
    BYTE        minorVersion;
    DWORD       signatureOffset;
    DWORD       fixedLength;
    DWORD       checksum;
    DWORD       computedChecksum;
    BOOL        checksumValid;
    DWORD       blockFlags;
    DWORD       totalSectorCount;
    DWORD       validSectorCount;
    DWORD       dumpCount;
    DWORD       recordOffsets[CLFS_RECORD_OFFSETS_COUNT];

    /* Control record */
    CLFS_PARSED_CONTROL controlRecord;

    /* Base record */
    CLFS_PARSED_BASE_RECORD baseRecord;

    /* Container details */
    DWORD                   containersParsed;
    CLFS_PARSED_CONTAINER  *containers;

    /* Client details */
    DWORD                   clientsParsed;
    CLFS_PARSED_CLIENT     *clients;

    /* Validation summary */
    int                     totalChecks;
    int                     passedChecks;
    int                     failedChecks;
    int                     warningChecks;

    /* Detailed check results */
    int                     checkCount;
    CLFS_CHECK_RESULT       checks[CLFS_MAX_CHECKS];

    /* Vulnerability indicators */
    BOOL        hasOverlap;             /* CVE-2022-24521 pattern        */
    BOOL        hasOffsetOOB;           /* Offset points outside file    */
    BOOL        hasIntegerOverflow;     /* size+offset wraps around      */
    BOOL        hasChecksumMismatch;    /* CRC32 does not match          */
    BOOL        hasInvalidCounts;       /* Container/client count issue  */
    BOOL        hasCircularChain;       /* Record chain forms a loop     */
    BOOL        hasHMAC;                /* Post-hardening HMAC present   */
    BOOL        hasEncodingAnomaly;     /* Encoding flags inconsistent   */
    BOOL        hasShadowMismatch;      /* Primary/shadow records differ */
    BOOL        hasSymbolTableCorrupt;  /* Symbol table bounds violation */

} CLFS_PARSED_LOG;

/* ================================================================
 * Public API
 * ================================================================ */

/*
 * clfs_parse_file - Parse a .BLF file from disk.
 *
 * Reads the entire file into memory, validates the block header,
 * parses control and base records, enumerates containers and clients,
 * and runs all validation checks.
 *
 * Parameters:
 *     path  - Full path to the .BLF file (wide string)
 *     out   - Receives parsed results. Caller must call
 *             clfs_free_parsed() when done, even on error.
 *
 * Returns:
 *     CLFS_PARSE_OK on success, or a CLFS_PARSE_ERR_* code.
 *     Partial results may be available on error.
 */
DWORD clfs_parse_file(const WCHAR *path, CLFS_PARSED_LOG *out);

/*
 * clfs_parse_block_header - Parse and validate a block header.
 *
 * Parameters:
 *     data  - Pointer to raw file data
 *     size  - Total data size in bytes
 *     hdr   - Receives the parsed block header
 *
 * Returns TRUE if the header was parsed, FALSE on structural error.
 */
BOOL clfs_parse_block_header(const BYTE *data, DWORD size,
                             CLFS_LOG_BLOCK_HEADER *hdr);

/*
 * clfs_parse_base_record - Parse the base record from a BLF.
 *
 * Parameters:
 *     data   - Pointer to raw file data
 *     offset - Byte offset to base record (from RecordOffsets[1])
 *     size   - Total data size in bytes
 *     out    - Receives parsed base record fields
 *
 * Returns TRUE if the record was parsed, FALSE on bounds violation.
 */
BOOL clfs_parse_base_record(const BYTE *data, DWORD offset,
                            DWORD size, CLFS_PARSED_BASE_RECORD *out);

/*
 * clfs_parse_control_record - Parse the control record from a BLF.
 *
 * Parameters:
 *     data   - Pointer to raw file data
 *     offset - Byte offset to control record (from RecordOffsets[0])
 *     size   - Total data size in bytes
 *     out    - Receives parsed control record fields
 *
 * Returns TRUE if the record was parsed, FALSE on bounds violation.
 */
BOOL clfs_parse_control_record(const BYTE *data, DWORD offset,
                               DWORD size, CLFS_PARSED_CONTROL *out);

/*
 * clfs_validate_offsets - Check all offset fields for bounds violations.
 *
 * Verifies that every offset in the parsed log points within the file.
 * Sets log->hasOffsetOOB and records individual check results.
 */
void clfs_validate_offsets(CLFS_PARSED_LOG *log);

/*
 * clfs_check_overlaps - Detect overlapping structures.
 *
 * Checks container_context vs client_context ranges, symbol table
 * overlaps, and record region intersections. This is the primary
 * detection for CVE-2022-24521 class vulnerabilities where
 * overlapping metadata causes type confusion in the CLFS driver.
 * Sets log->hasOverlap.
 */
void clfs_check_overlaps(CLFS_PARSED_LOG *log);

/*
 * clfs_check_integer_overflows - Detect integer overflow conditions.
 *
 * Tests all (offset + size) calculations for 32-bit wraparound.
 * CLFS historically used unchecked ULONG arithmetic for region
 * bounds, enabling exploitation via crafted size fields.
 * Sets log->hasIntegerOverflow.
 */
void clfs_check_integer_overflows(CLFS_PARSED_LOG *log);

/*
 * clfs_free_parsed - Release all resources from a parsed log.
 *
 * Frees internal allocations (rawData, containers, clients).
 * Safe to call on a zero-initialized or partially-parsed structure.
 */
void clfs_free_parsed(CLFS_PARSED_LOG *log);

/*
 * clfs_container_state_name - Get display name for container state.
 *
 * Returns a static string. Unknown states return "UNKNOWN(0xNN)".
 */
const char *clfs_container_state_name(ULONG state);

/*
 * clfs_parse_result_name - Get display name for parse result code.
 *
 * Returns a static string.
 */
const char *clfs_parse_result_name(DWORD code);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_CLFS_PARSER_H */
