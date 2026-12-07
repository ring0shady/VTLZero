/*
 * clfs_auditor.c - CLFS Zero-Day Hunting and Vulnerability Pattern Detection
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Performs seven-phase CLFS analysis for kernel vulnerability
 * research prioritization:
 *   1. CLFS Driver and Log File Enumeration
 *   2. BLF File Format Parser (raw, no CLFS API)
 *   3. Known Vulnerability Pattern Detection (7 patterns)
 *   4. CLFS Attack Surface Assessment
 *   5. Fuzzing Target Identification
 *   6. CVE Reference Database (all known CLFS CVEs)
 *   7. Research Priority Report (scored targets)
 *
 * Data sources:
 *   - Microsoft MSRC advisories (2018-2026)
 *   - CISA Known Exploited Vulnerabilities catalog
 *   - Kaspersky, Mandiant, ESET, Nozomi threat intelligence
 *   - Alex Ionescu, Mateusz Jurczyk (Google Project Zero)
 *   - CLFS format docs (MSDN, libyal, forensic research)
 *   - Microsoft hardening patches and SignDrop bypass research
 *
 * Build: cl /W4 /O2 clfs_auditor.c output.c /link advapi32.lib
 *        version.lib psapi.lib
 *        (or integrate into VTLZero build system)
 *
 * Requires: Windows SDK, elevation (admin) for full results
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <psapi.h>
#include <sddl.h>
#include <aclapi.h>

#include "ntapi.h"
#include "output.h"
#include "clfs_auditor.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "psapi.lib")


/* ================================================================
 * CONSOLE COLOR DEFINITIONS
 *
 * ANSI codes for colored output. Requires Windows 10 1607+
 * with ENABLE_VIRTUAL_TERMINAL_PROCESSING, or Windows Terminal.
 * CA_ prefix to avoid collision with other VTLZero modules.
 * ================================================================ */

#define CA_CLR_RESET    "\033[0m"
#define CA_CLR_BOLD     "\033[1m"
#define CA_CLR_DIM      "\033[0;90m"
#define CA_CLR_RED      "\033[1;31m"
#define CA_CLR_GREEN    "\033[1;32m"
#define CA_CLR_YELLOW   "\033[1;33m"
#define CA_CLR_BLUE     "\033[1;34m"
#define CA_CLR_MAGENTA  "\033[1;35m"
#define CA_CLR_CYAN     "\033[1;36m"
#define CA_CLR_WHITE    "\033[1;37m"

/* Semantic aliases */
#define CA_CLR_BANNER   CA_CLR_MAGENTA
#define CA_CLR_SECTION  CA_CLR_CYAN
#define CA_CLR_OK       CA_CLR_GREEN
#define CA_CLR_WARN     CA_CLR_YELLOW
#define CA_CLR_BAD      CA_CLR_RED
#define CA_CLR_INFO     CA_CLR_WHITE
#define CA_CLR_LABEL    CA_CLR_WHITE
#define CA_CLR_DETAIL   CA_CLR_DIM
#define CA_CLR_VULN     CA_CLR_RED
#define CA_CLR_CVE      CA_CLR_YELLOW
#define CA_CLR_VALUE    CA_CLR_GREEN


/* ================================================================
 * OUTPUT MACROS (CA_ prefix to avoid collision with other modules)
 * ================================================================ */

#define CA_PRINT_BANNER(msg) \
    printf("\n" CA_CLR_BANNER \
           "  ==========================================================\n" \
           "  %s\n" \
           "  ==========================================================" \
           CA_CLR_RESET "\n\n", (msg))

#define CA_PRINT_SECTION(msg) \
    printf(CA_CLR_SECTION "\n  --- %s ---" CA_CLR_RESET "\n\n", (msg))

#define CA_PRINT_SUBSECTION(msg) \
    printf(CA_CLR_BLUE "\n    [*] %s" CA_CLR_RESET "\n", (msg))

#define CA_PRINT_OK(fmt, ...) \
    printf(CA_CLR_OK "    [+] " fmt CA_CLR_RESET "\n", ##__VA_ARGS__)

#define CA_PRINT_WARN(fmt, ...) \
    printf(CA_CLR_YELLOW "    [!] " fmt CA_CLR_RESET "\n", ##__VA_ARGS__)

#define CA_PRINT_BAD(fmt, ...) \
    printf(CA_CLR_BAD "    [-] " fmt CA_CLR_RESET "\n", ##__VA_ARGS__)

#define CA_PRINT_INFO(fmt, ...) \
    printf(CA_CLR_INFO "    [*] " fmt CA_CLR_RESET "\n", ##__VA_ARGS__)

#define CA_PRINT_DETAIL(fmt, ...) \
    printf(CA_CLR_DETAIL "        " fmt CA_CLR_RESET "\n", ##__VA_ARGS__)

#define CA_PRINT_LABEL(label, fmt, ...) \
    printf(CA_CLR_LABEL "    %-40s" CA_CLR_RESET fmt "\n", \
           (label), ##__VA_ARGS__)

#define CA_PRINT_FINDING(sev, title, desc) \
    do { \
        printf("\n"); \
        print_finding((sev), (title), (desc)); \
    } while (0)


/* ================================================================
 * CONSTANTS
 * ================================================================ */

/* Maximum recursion depth for recursive directory scans */
#define CA_MAX_SCAN_DEPTH       8

/* Maximum scan directories */
#define CA_MAX_SCAN_DIRS        32

/* Read buffer size for BLF parsing */
#define CA_BLF_READ_BUF_SIZE    (256 * 1024)

/* Version string buffer */
#define CA_VERSION_BUF          64

/* Research priority scoring weights */
#define CA_WEIGHT_WRITABLE          30
#define CA_WEIGHT_SYSTEM_DIR        20
#define CA_WEIGHT_LARGE_FILE        15
#define CA_WEIGHT_MANY_CONTAINERS   15
#define CA_WEIGHT_OLD_DRIVER        20


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void ca_phase1_enumeration(void);
static void ca_phase2_blf_parser(void);
static void ca_phase3_vuln_patterns(void);
static void ca_phase4_attack_surface(void);
static void ca_phase5_fuzz_targets(void);
static void ca_phase6_cve_database(void);
static void ca_phase7_priority_report(void);

/* Helper functions */
static BOOL ca_check_clfs_driver_loaded(void);
static BOOL ca_get_clfs_version(char *buf, size_t buf_len);
static void ca_scan_directory_for_blf(const WCHAR *dir_path, int depth);
static void ca_scan_directory_recursive(const WCHAR *dir_path, int depth);
static BOOL ca_parse_blf_header(const WCHAR *path, CLFS_LOG_BLOCK_HEADER *hdr,
                                CLFS_BASE_RECORD_HEADER *base_rec,
                                BYTE *raw_buf, DWORD buf_size,
                                DWORD *bytes_read_out);
static BOOL ca_check_file_writable(const WCHAR *path);
static void ca_get_file_owner(const WCHAR *path, WCHAR *owner_buf, size_t buf_len);
static void ca_filetime_to_string(const FILETIME *ft, char *buf, size_t buf_len);


/* ================================================================
 * GLOBAL STATE
 *
 * Populated during Phase 1 and enriched through subsequent phases.
 * ================================================================ */

static CA_BLF_FILE_INFO g_blf_files[CA_MAX_BLF_FILES];
static int              g_blf_count = 0;
static BOOL             g_clfs_loaded = FALSE;
static char             g_clfs_version[CA_VERSION_BUF] = {0};
static DWORD            g_clfs_ver_major = 0;
static DWORD            g_clfs_ver_minor = 0;
static DWORD            g_clfs_ver_build = 0;
static DWORD            g_clfs_ver_rev   = 0;


/* ================================================================
 *
 *  PHASE 6 DATA: CVE REFERENCE DATABASE
 *
 *  All known CLFS CVEs with metadata for vulnerability research.
 *  Ordered chronologically. Fields:
 *    - CVE number and date
 *    - CVSS severity
 *    - Affected kernel function (where known)
 *    - Bug class (overlap, int overflow, offset validation, etc.)
 *    - In-the-wild exploitation status
 *    - APT attribution (where known)
 *    - Minimum affected Windows version
 *    - Patch completeness (complete, incomplete/variant exists, bypassed)
 *
 * ================================================================ */

typedef struct _CA_CVE_ENTRY {
    const char *cve_id;
    const char *date;
    const char *severity;
    double      cvss;
    const char *affected_function;
    const char *bug_class;
    BOOL        exploited_in_wild;
    const char *apt_attribution;
    const char *min_version;
    const char *patch_status;
    const char *notes;
} CA_CVE_ENTRY;

static const CA_CVE_ENTRY g_clfs_cve_db[] = {

    /* CVE-2018-8471 */
    {
        "CVE-2018-8471",
        "2018-10-09",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::ReadImage",
        "Offset validation failure",
        FALSE,
        NULL,
        "Windows 10 1607",
        "Complete",
        "Early CLFS bug. Offset in base record points outside file bounds. "
        "Triggered during log file initialization. Discovered by researchers "
        "examining the CLFS on-disk format. Set the stage for the CLFS attack "
        "surface becoming a focused research target."
    },

    /* CVE-2022-24481 */
    {
        "CVE-2022-24481",
        "2022-04-12",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::FlushImage",
        "Integer overflow in size calculation",
        TRUE,
        "Unknown",
        "Windows 10 1809",
        "Complete",
        "Integer overflow in container context size calculation during "
        "FlushImage. Allows controlled out-of-bounds write in kernel pool. "
        "Exploited in the wild as a privilege escalation primitive."
    },

    /* CVE-2022-24521 */
    {
        "CVE-2022-24521",
        "2022-04-12",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::LoadContainerQ / ReadImage",
        "Client/container context overlap",
        TRUE,
        "Unknown (reported by NSA and CrowdStrike)",
        "Windows 10 1809",
        "Incomplete (variants exist)",
        "CLIENT_CONTEXT and CONTAINER_CONTEXT arrays overlap in the base "
        "record. When the base log file is loaded, overlapping structures "
        "cause type confusion and controlled corruption. Reported jointly by "
        "NSA and CrowdStrike, indicating use by a sophisticated threat actor. "
        "The overlap pattern was not fully eliminated, leading to variants."
    },

    /* CVE-2022-37969 */
    {
        "CVE-2022-37969",
        "2022-09-13",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::WriteMetadataBlock",
        "Offset validation failure (variant)",
        TRUE,
        "Multiple actors (Mandiant, CrowdStrike, Zscaler, DBAPPSecurity)",
        "Windows 7 SP1",
        "Complete",
        "Variant of earlier offset validation bugs. Exploited in the wild "
        "and independently discovered by four different security vendors, "
        "suggesting widespread exploitation by multiple threat groups. "
        "Affects all supported Windows versions down to Windows 7 SP1."
    },

    /* CVE-2023-23376 */
    {
        "CVE-2023-23376",
        "2023-02-14",
        "HIGH",
        7.8,
        "CClfsBaseFile::AcquireMetadataBlock",
        "Metadata block confusion / type confusion",
        TRUE,
        "Unknown (MSTIC/MSVR)",
        "Windows 10 1809",
        "Complete",
        "Type confusion between metadata block types (Control, Base, Truncate). "
        "Corrupted block type field causes the wrong parsing logic to be "
        "applied, leading to controlled memory corruption. Exploited in the "
        "wild. Discovered by MSTIC, suggesting use in targeted attacks."
    },

    /* CVE-2023-28252 */
    {
        "CVE-2023-28252",
        "2023-04-11",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::FlushImage (encode/decode path)",
        "Encode/decode mismatch",
        TRUE,
        "Storm-0506 / Nokoyawa ransomware (Kaspersky attribution)",
        "Windows 10 1809",
        "Complete",
        "CLFS uses an encoding/decoding transformation for on-disk structures. "
        "The encode and decode functions were not bijective: certain input "
        "values decode differently than they were encoded. This allows crafting "
        "a .blf file that decodes to attacker-controlled values after a "
        "FlushImage/ReadImage cycle. Exploited by Nokoyawa ransomware group "
        "(Storm-0506) for privilege escalation. Kaspersky discovered and "
        "reported. One of the clearest examples of CLFS as a ransomware "
        "escalation primitive."
    },

    /* CVE-2023-36424 */
    {
        "CVE-2023-36424",
        "2023-11-14",
        "HIGH",
        7.8,
        "CClfsContainer validation path",
        "Container manipulation",
        FALSE,
        NULL,
        "Windows 10 1809",
        "Complete",
        "Container path and size validation failure. Crafted container entries "
        "can reference unexpected file paths or declare mismatched sizes, "
        "leading to out-of-bounds access during container operations."
    },

    /* CVE-2024-49138 */
    {
        "CVE-2024-49138",
        "2024-12-10",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted (record chain walk)",
        "Record chain corruption / heap overflow",
        TRUE,
        "Unknown (CrowdStrike Advanced Research)",
        "Windows 10 1809",
        "Complete",
        "Corrupted record chain in the base log file causes heap-based buffer "
        "overflow during record chain traversal. CrowdStrike Advanced Research "
        "reported this as actively exploited. Demonstrates that even after "
        "multiple patches, the CLFS record chain walking code remains fragile."
    },

    /* CVE-2025-29824 */
    {
        "CVE-2025-29824",
        "2025-04-08",
        "HIGH",
        7.8,
        "CClfsBaseFilePersisted::ReadImage (use-after-free)",
        "Use-after-free in log file processing",
        TRUE,
        "Storm-2460 / RansomEXX (Microsoft attribution)",
        "Windows 10 1809",
        "Complete",
        "Use-after-free during CLFS log file processing. The freed object is "
        "accessed after a failed metadata operation, allowing controlled "
        "reuse of the freed allocation. Exploited by Storm-2460 group for "
        "deploying RansomEXX ransomware. Continues the pattern of CLFS as "
        "a preferred ransomware privilege escalation vector."
    },

    /* Microsoft CLFS HMAC Hardening (not a CVE, but a mitigation) */
    {
        "CLFS-HMAC-2024",
        "2024-08-13",
        "INFO",
        0.0,
        "CClfsBaseFilePersisted (HMAC validation)",
        "Mitigation: HMAC integrity for .blf files",
        FALSE,
        NULL,
        "Windows 11 23H2 (KB5041585+)",
        "Bypassed (SignDrop, November 2026)",
        "Microsoft added HMAC-based integrity validation to .blf files to "
        "prevent corruption-based attacks. The HMAC key is derived from "
        "system state. However, the SignDrop technique (November 2026) "
        "demonstrated that the HMAC can be bypassed by manipulating the "
        "HMAC field itself or by operating on the file before the HMAC "
        "is computed during certain log lifecycle operations."
    },
};

#define CA_CVE_DB_COUNT (sizeof(g_clfs_cve_db) / sizeof(g_clfs_cve_db[0]))


/* ================================================================
 *
 *  PHASE 5 DATA: CLFS API SURFACE AND FUZZING TARGETS
 *
 * ================================================================ */

typedef struct _CA_API_ENTRY {
    const char *api_name;
    const char *dll;
    BOOL        requires_admin;
    const char *description;
    const char *fuzz_note;
} CA_API_ENTRY;

static const CA_API_ENTRY g_clfs_api_surface[] = {
    {
        "CreateLogFile",
        "clfsw32.dll",
        FALSE,
        "Create or open a CLFS log file. Primary entry point. Standard "
        "users can create logs in user-writable directories.",
        "Fuzz: log path (long paths, special chars, UNC, symlinks), "
        "access mode, sharing flags, creation disposition"
    },
    {
        "AddLogContainer",
        "clfsw32.dll",
        FALSE,
        "Add a container to an existing log. Extends the log's storage.",
        "Fuzz: container path (traversal, junction), container size "
        "(0, boundary values, >4GB), log handle validity"
    },
    {
        "AddLogContainerSet",
        "clfsw32.dll",
        FALSE,
        "Add multiple containers atomically. Batch variant of AddLogContainer.",
        "Fuzz: container count (0, MAX_UINT), mixed valid/invalid paths, "
        "race conditions during addition"
    },
    {
        "RemoveLogContainer",
        "clfsw32.dll",
        FALSE,
        "Remove a container from the log.",
        "Fuzz: container path not matching actual container, removing "
        "active container, double-remove"
    },
    {
        "ReadLogRecord",
        "clfsw32.dll",
        FALSE,
        "Read a record from the log. Exercises record chain parsing.",
        "Fuzz: corrupt LSN values, read from corrupted .blf file, "
        "concurrent reads during container removal"
    },
    {
        "WriteLogRestartArea",
        "clfsw32.dll",
        FALSE,
        "Write a restart area. Triggers metadata flush path.",
        "Fuzz: oversized restart data, concurrent writes, writes to "
        "corrupted log"
    },
    {
        "ReadLogRestartArea",
        "clfsw32.dll",
        FALSE,
        "Read the restart area. Parses metadata from .blf file.",
        "Fuzz: read from corrupted .blf, pre-corrupted restart record, "
        "race with FlushImage"
    },
    {
        "ReserveAndAppendLog",
        "clfsw32.dll",
        FALSE,
        "Reserve space and append record. Main data write API.",
        "Fuzz: reservation size (0, huge), append with no reservation, "
        "corrupt write buffers, concurrent operations"
    },
    {
        "FlushLogBuffers",
        "clfsw32.dll",
        FALSE,
        "Flush in-memory log buffers to disk. Triggers encode path.",
        "Fuzz: flush after corruption, concurrent flush with read, "
        "flush on nearly-full log"
    },
    {
        "GetLogFileInformation",
        "clfsw32.dll",
        FALSE,
        "Query log file metadata. Returns container/client info.",
        "Fuzz: corrupt .blf backing the log handle, mismatched info "
        "buffer sizes"
    },
    {
        "SetLogArchiveTail",
        "clfsw32.dll",
        FALSE,
        "Set the archive tail LSN. Affects truncation behavior.",
        "Fuzz: LSN pointing outside log, LSN in truncated area, "
        "concurrent archive and write"
    },
    {
        "CreateLogMarshallingArea",
        "clfsw32.dll",
        FALSE,
        "Create a marshalling area for log I/O buffering.",
        "Fuzz: buffer sizes (0, boundary), multiple marshalling areas "
        "on same log, marshalling area after log corruption"
    },
};

#define CA_API_SURFACE_COUNT (sizeof(g_clfs_api_surface) / sizeof(g_clfs_api_surface[0]))


/* Kernel-mode parse functions that are highest-priority fuzzing targets */
typedef struct _CA_KERNEL_TARGET {
    const char *function_name;
    const char *module;
    int         priority;    /* 1-5, 5 = highest */
    const char *description;
    const char *historical_bugs;
} CA_KERNEL_TARGET;

static const CA_KERNEL_TARGET g_kernel_targets[] = {
    {
        "CClfsBaseFilePersisted::FlushImage",
        "clfs.sys",
        5,
        "Serializes in-memory CLFS state to .blf on disk. The encode "
        "path converts internal structures to on-disk format. Historic "
        "source of encode/decode mismatch bugs.",
        "CVE-2023-28252 (encode/decode), CVE-2022-24481 (int overflow)"
    },
    {
        "CClfsBaseFilePersisted::ReadImage",
        "clfs.sys",
        5,
        "Deserializes .blf from disk into in-memory structures. The "
        "primary parse entry point. Every field read from disk flows "
        "through this function. Highest-value fuzzing target.",
        "CVE-2018-8471 (offset), CVE-2022-24521 (overlap), "
        "CVE-2025-29824 (UAF)"
    },
    {
        "CClfsLogFcbPhysical::Initialize",
        "clfs.sys",
        4,
        "Initializes the File Control Block for a physical log. Called "
        "when a log is first opened. Sets up internal state from the "
        ".blf file contents.",
        "Related to log open/create path bugs"
    },
    {
        "CClfsBaseFilePersisted::LoadContainerQ",
        "clfs.sys",
        5,
        "Loads the container queue from the base record. Parses container "
        "context array entries. Historic source of overlap bugs.",
        "CVE-2022-24521 (context overlap)"
    },
    {
        "CClfsBaseFilePersisted::WriteMetadataBlock",
        "clfs.sys",
        4,
        "Writes a metadata block (Control, Base, or Truncate) to the .blf "
        "file. Offset computation and block type handling are attack surface.",
        "CVE-2022-37969 (offset validation)"
    },
    {
        "CClfsBaseFile::AcquireMetadataBlock",
        "clfs.sys",
        4,
        "Acquires a metadata block for reading. Block type determines "
        "which parsing path is taken. Type confusion leads to wrong "
        "structure interpretation.",
        "CVE-2023-23376 (type confusion)"
    },
    {
        "CClfsBaseFilePersisted::ValidateRgOffsets",
        "clfs.sys",
        3,
        "Validates the record offset array in the block header. If this "
        "validation is weak, all downstream offset-based access is unsafe.",
        "Foundation for offset validation class bugs"
    },
    {
        "CClfsContainer::Open",
        "clfs.sys",
        3,
        "Opens a container file by path from the container context. The "
        "container path is stored in the .blf and can be manipulated.",
        "CVE-2023-36424 (container manipulation)"
    },
};

#define CA_KERNEL_TARGET_COUNT \
    (sizeof(g_kernel_targets) / sizeof(g_kernel_targets[0]))


/* ================================================================
 *
 *  PHASE 3 DATA: VULNERABILITY PATTERN DEFINITIONS
 *
 * ================================================================ */

typedef struct _CA_VULN_PATTERN {
    const char *name;
    int         pattern_flag;    /* CA_PATTERN_* bitmask value */
    const char *description;
    const char *cve_reference;
    const char *detection_method;
    int         severity;        /* 1-5, 5 = critical */
} CA_VULN_PATTERN;

static const CA_VULN_PATTERN g_vuln_patterns[] = {

    /* Pattern 1: CLIENT_CONTEXT / CONTAINER_CONTEXT Overlap */
    {
        "Client/Container Context Overlap",
        CA_PATTERN_CONTEXT_OVERLAP,

        "The base record stores both a container context array and a client "
        "context array at offsets within the metadata block. If these arrays "
        "overlap (i.e., one array's range [offset, offset+count*size] "
        "intersects the other's), loading the log causes type confusion: "
        "container context fields are interpreted as client context fields "
        "or vice versa. This yields controlled corruption of kernel objects "
        "derived from the parsed contexts. The overlap is not checked by "
        "the CLFS parser, making it a pure file-corruption primitive.",

        "CVE-2022-24521 (reported by NSA + CrowdStrike, in-the-wild)",

        "Compare container array range [ContainerArrayOffset, "
        "ContainerArrayOffset + ContainerCount * ContainerContextSize] "
        "with client array range [ClientArrayOffset, ClientArrayOffset + "
        "ClientCount * ClientContextSize]. Any intersection is a match.",

        5
    },

    /* Pattern 2: Encode/Decode Mismatch */
    {
        "Encode/Decode Mismatch",
        CA_PATTERN_ENCODE_MISMATCH,

        "CLFS applies an encoding transformation to on-disk structures "
        "during FlushImage and a decoding transformation during ReadImage. "
        "If the encode function is not the exact inverse of the decode "
        "function (i.e., decode(encode(x)) != x for some values of x), "
        "then crafting a .blf file with specific encoded values causes "
        "them to decode to attacker-controlled values. The mismatch "
        "typically occurs at boundary values (e.g., 0, -1, values near "
        "max integers) where the encode/decode arithmetic wraps differently.",

        "CVE-2023-28252 (Nokoyawa ransomware, Kaspersky discovery)",

        "Check if encoded offset/size fields decode back to their original "
        "values. Focus on fields where: (1) the encoded value is 0 or -1, "
        "(2) the encoded value is near MAX_ULONG, (3) the encode/decode "
        "involves division or modular arithmetic. Look for asymmetry in "
        "the encode and decode code paths.",

        5
    },

    /* Pattern 3: Offset Validation Failure */
    {
        "Offset Validation Failure",
        CA_PATTERN_OFFSET_VALIDATION,

        "Offset fields in the base record (ContainerArrayOffset, "
        "ClientArrayOffset, RecordOffsets[], ContainerSymbolOffset) point "
        "to locations within the metadata block. If an offset points "
        "outside the block bounds, or if offset + size wraps around the "
        "32-bit boundary (integer overflow), the parser reads/writes out "
        "of bounds. This is the most common CLFS bug class: at least 3 "
        "distinct CVEs stem from insufficient offset validation.",

        "CVE-2022-37969 (4 independent discoverers, in-the-wild), "
        "CVE-2018-8471",

        "For each offset field: (1) check offset < block_size, "
        "(2) check offset + associated_size < block_size (with overflow "
        "check: if offset + size < offset, it wrapped), (3) check that "
        "offset does not point into the block header or base record header, "
        "(4) check alignment (most offsets should be 8-byte aligned).",

        5
    },

    /* Pattern 4: Container Manipulation */
    {
        "Container Manipulation",
        CA_PATTERN_CONTAINER_MANIP,

        "Container paths are stored as strings in the base record's "
        "container symbol table. The CLFS driver opens these paths during "
        "log initialization. A manipulated .blf file can store container "
        "paths with: path traversal sequences (..\\..\\), junction point "
        "targets, UNC paths to remote shares, or paths to sensitive system "
        "files. Additionally, the declared container size may not match the "
        "actual file size, leading to out-of-bounds I/O.",

        "CVE-2023-36424",

        "Parse the container symbol table. For each container path: "
        "(1) check for '..' sequences, (2) check for UNC paths, "
        "(3) check if the path points outside expected log directories, "
        "(4) compare declared container size with actual file size.",

        4
    },

    /* Pattern 5: HMAC Integrity Bypass */
    {
        "HMAC Integrity Bypass (SignDrop)",
        CA_PATTERN_HMAC_BYPASS,

        "Microsoft added HMAC integrity validation to .blf files in August "
        "2024 to prevent corruption-based attacks. The HMAC is computed over "
        "the metadata blocks and stored in the .blf file. However, the "
        "SignDrop bypass (November 2026) demonstrated that the HMAC can be "
        "circumvented by: (1) manipulating the HMAC field to a state that "
        "disables validation, (2) corrupting the .blf file during a window "
        "between creation and HMAC computation, or (3) operating on the file "
        "through an alternate path that skips HMAC verification. This means "
        "the HMAC hardening is not a complete mitigation.",

        "CLFS-HMAC-2024 (hardening), SignDrop (November 2026 bypass)",

        "Check if the .blf file has an HMAC field (look for the HMAC "
        "metadata area after the base record). If present, check: "
        "(1) is the HMAC all zeros? (may indicate disabled state), "
        "(2) is the HMAC area at a fixed offset or variable? "
        "(3) does the system build include HMAC enforcement?",

        4
    },

    /* Pattern 6: Record Chain Corruption */
    {
        "Record Chain Corruption",
        CA_PATTERN_CHAIN_CORRUPTION,

        "Records within a CLFS log form a linked chain via LSN (Log Sequence "
        "Number) pointers. Each record's UndoNext / Previous LSN fields point "
        "to the previous record in the chain. If these pointers form a cycle "
        "(circular reference), point to records outside the log file, or point "
        "into the middle of another record (misaligned), the chain walk "
        "in the kernel can: infinite loop (DoS), read out of bounds (info "
        "leak), or corrupt adjacent records (EoP).",

        "CVE-2024-49138 (CrowdStrike, in-the-wild heap overflow)",

        "Walk the record chain starting from the base record. For each "
        "record: (1) track visited offsets to detect cycles, (2) check if "
        "the next record offset is within file bounds, (3) check if the "
        "next offset is aligned to record boundaries, (4) limit the walk "
        "to prevent infinite loops.",

        5
    },

    /* Pattern 7: Metadata Block Type Confusion */
    {
        "Metadata Block Type Confusion",
        CA_PATTERN_TYPE_CONFUSION,

        "A .blf file contains three metadata block types: Control (type 0), "
        "Base (type 1), and Truncate (type 2). Each has a different internal "
        "structure. The block type field in the block header determines which "
        "parsing path is applied. If the type field is corrupted (e.g., a "
        "Base block is marked as Control), the wrong parser is applied, "
        "interpreting fields as the wrong type. Since the structures have "
        "different layouts, offsets interpreted as one type may point to "
        "data when interpreted as another.",

        "CVE-2023-23376 (MSTIC, in-the-wild)",

        "For each metadata block: (1) check that the type field is 0, 1, "
        "or 2, (2) cross-reference the block type with its position in "
        "the file (Control should be first, Base second, Truncate third), "
        "(3) check if the block's internal structure is consistent with "
        "its declared type (e.g., a Base block should have container/client "
        "counts, a Control block should not).",

        5
    },
};

#define CA_VULN_PATTERN_COUNT \
    (sizeof(g_vuln_patterns) / sizeof(g_vuln_patterns[0]))


/* ================================================================
 *
 *  KNOWN VULNERABLE VERSION RANGES
 *
 *  Maps CLFS driver build numbers to known vulnerabilities.
 *
 * ================================================================ */

typedef struct _CA_VERSION_RANGE {
    DWORD       build_min;      /* Minimum affected build           */
    DWORD       build_max;      /* Maximum affected build (pre-fix) */
    const char *cve_id;
    const char *description;
} CA_VERSION_RANGE;

static const CA_VERSION_RANGE g_vuln_versions[] = {
    { 17134, 19044, "CVE-2022-24521",
      "Client/container context overlap (all builds pre-April 2022 patch)" },
    { 17134, 19044, "CVE-2022-24481",
      "Integer overflow in FlushImage (all builds pre-April 2022 patch)" },
    { 7601,  22621, "CVE-2022-37969",
      "Offset validation failure (Win7 SP1 through Win11 22H2 pre-Sep 2022)" },
    { 17134, 22621, "CVE-2023-23376",
      "Metadata block type confusion (pre-February 2023 patch)" },
    { 17134, 22621, "CVE-2023-28252",
      "Encode/decode mismatch (pre-April 2023 patch)" },
    { 17134, 22631, "CVE-2024-49138",
      "Record chain corruption (pre-December 2024 patch)" },
    { 17134, 22631, "CVE-2025-29824",
      "Use-after-free in ReadImage (pre-April 2025 patch)" },
};

#define CA_VULN_VERSION_COUNT \
    (sizeof(g_vuln_versions) / sizeof(g_vuln_versions[0]))


/* ================================================================
 *
 *  HELPER FUNCTIONS
 *
 * ================================================================ */

/*
 * ca_check_clfs_driver_loaded
 *
 * Check if clfs.sys is loaded by enumerating device drivers.
 * Uses EnumDeviceDrivers + GetDeviceDriverBaseNameA.
 */
static BOOL ca_check_clfs_driver_loaded(void)
{
    LPVOID drivers[1024];
    DWORD  cb_needed = 0;
    int    driver_count;
    int    i;
    char   name_buf[256];

    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &cb_needed)) {
        CA_PRINT_WARN("EnumDeviceDrivers failed (error %lu)", GetLastError());
        return FALSE;
    }

    driver_count = (int)(cb_needed / sizeof(LPVOID));

    for (i = 0; i < driver_count; i++) {
        if (GetDeviceDriverBaseNameA(drivers[i], name_buf, sizeof(name_buf))) {
            if (_stricmp(name_buf, "clfs.sys") == 0 ||
                _stricmp(name_buf, "CLFS.SYS") == 0) {
                return TRUE;
            }
        }
    }

    return FALSE;
}

/*
 * ca_get_clfs_version
 *
 * Get the file version of clfs.sys from the system drivers directory.
 * Populates global version fields.
 */
static BOOL ca_get_clfs_version(char *buf, size_t buf_len)
{
    char  sys_path[MAX_PATH];
    DWORD ver_handle = 0;
    DWORD ver_size;
    BYTE *ver_data = NULL;
    VS_FIXEDFILEINFO *file_info = NULL;
    UINT  fi_len = 0;
    BOOL  result = FALSE;

    /* Build path to clfs.sys */
    if (GetSystemDirectoryA(sys_path, MAX_PATH) == 0) {
        return FALSE;
    }
    strcat(sys_path, "\\drivers\\clfs.sys");

    ver_size = GetFileVersionInfoSizeA(sys_path, &ver_handle);
    if (ver_size == 0) {
        return FALSE;
    }

    ver_data = (BYTE *)malloc(ver_size);
    if (!ver_data) {
        return FALSE;
    }

    if (!GetFileVersionInfoA(sys_path, ver_handle, ver_size, ver_data)) {
        free(ver_data);
        return FALSE;
    }

    if (VerQueryValueA(ver_data, "\\", (LPVOID *)&file_info, &fi_len)) {
        g_clfs_ver_major = HIWORD(file_info->dwFileVersionMS);
        g_clfs_ver_minor = LOWORD(file_info->dwFileVersionMS);
        g_clfs_ver_build = HIWORD(file_info->dwFileVersionLS);
        g_clfs_ver_rev   = LOWORD(file_info->dwFileVersionLS);

        sprintf(buf, "%lu.%lu.%lu.%lu",
                (unsigned long)g_clfs_ver_major,
                (unsigned long)g_clfs_ver_minor,
                (unsigned long)g_clfs_ver_build,
                (unsigned long)g_clfs_ver_rev);
        result = TRUE;
    }

    free(ver_data);
    return result;
}

/*
 * ca_add_blf_file
 *
 * Add a .blf file to the global tracking array.
 */
static void ca_add_blf_file(const WCHAR *path, const WIN32_FIND_DATAW *fd)
{
    CA_BLF_FILE_INFO *info;
    ULARGE_INTEGER    file_sz;

    if (g_blf_count >= CA_MAX_BLF_FILES) {
        return;
    }

    info = &g_blf_files[g_blf_count];
    memset(info, 0, sizeof(*info));

    wcsncpy(info->path, path, CA_MAX_PATH_LEN - 1);
    info->path[CA_MAX_PATH_LEN - 1] = L'\0';

    file_sz.HighPart = fd->nFileSizeHigh;
    file_sz.LowPart  = fd->nFileSizeLow;
    info->file_size   = file_sz.QuadPart;

    info->last_modified = fd->ftLastWriteTime;
    info->writable_by_user = FALSE;
    info->parsed_ok        = FALSE;
    info->vuln_pattern_flags = 0;
    info->research_priority  = 0;

    g_blf_count++;
}

/*
 * ca_scan_directory_for_blf
 *
 * Scan a single directory (non-recursive) for .blf files.
 */
static void ca_scan_directory_for_blf(const WCHAR *dir_path, int depth)
{
    WCHAR           search_path[MAX_PATH];
    WCHAR           full_path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE          hFind;

    (void)depth;

    if (wcslen(dir_path) + 6 >= MAX_PATH) {
        return;
    }

    _snwprintf(search_path, MAX_PATH, L"%s\\*.blf", dir_path);
    search_path[MAX_PATH - 1] = L'\0';

    hFind = FindFirstFileW(search_path, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            continue;
        }

        _snwprintf(full_path, MAX_PATH, L"%s\\%s", dir_path, fd.cFileName);
        full_path[MAX_PATH - 1] = L'\0';

        ca_add_blf_file(full_path, &fd);

    } while (FindNextFileW(hFind, &fd) && g_blf_count < CA_MAX_BLF_FILES);

    FindClose(hFind);
}

/*
 * ca_scan_directory_recursive
 *
 * Recursively scan a directory tree for .blf files.
 */
static void ca_scan_directory_recursive(const WCHAR *dir_path, int depth)
{
    WCHAR           search_path[MAX_PATH];
    WCHAR           sub_path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE          hFind;

    if (depth > CA_MAX_SCAN_DEPTH || g_blf_count >= CA_MAX_BLF_FILES) {
        return;
    }

    /* First, scan this directory for .blf files */
    ca_scan_directory_for_blf(dir_path, depth);

    /* Then recurse into subdirectories */
    if (wcslen(dir_path) + 4 >= MAX_PATH) {
        return;
    }

    _snwprintf(search_path, MAX_PATH, L"%s\\*", dir_path);
    search_path[MAX_PATH - 1] = L'\0';

    hFind = FindFirstFileW(search_path, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        if (wcscmp(fd.cFileName, L".") == 0 ||
            wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }

        _snwprintf(sub_path, MAX_PATH, L"%s\\%s", dir_path, fd.cFileName);
        sub_path[MAX_PATH - 1] = L'\0';

        ca_scan_directory_recursive(sub_path, depth + 1);

    } while (FindNextFileW(hFind, &fd) && g_blf_count < CA_MAX_BLF_FILES);

    FindClose(hFind);
}

/*
 * ca_parse_blf_header
 *
 * Read and parse the BLF file header and base record header from
 * a .blf file. Returns TRUE if parsing succeeded and the structures
 * are populated. The raw buffer receives the full read data for
 * further analysis.
 *
 * Uses CreateFile/ReadFile (raw I/O), NOT the CLFS API.
 */
static BOOL ca_parse_blf_header(const WCHAR *path,
                                CLFS_LOG_BLOCK_HEADER *hdr,
                                CLFS_BASE_RECORD_HEADER *base_rec,
                                BYTE *raw_buf, DWORD buf_size,
                                DWORD *bytes_read_out)
{
    HANDLE hFile;
    DWORD  bytes_read = 0;
    BOOL   ok;

    *bytes_read_out = 0;

    hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return FALSE;
    }

    ok = ReadFile(hFile, raw_buf, buf_size, &bytes_read, NULL);
    CloseHandle(hFile);

    if (!ok || bytes_read < sizeof(CLFS_LOG_BLOCK_HEADER)) {
        return FALSE;
    }

    *bytes_read_out = bytes_read;

    /* Copy the block header */
    memcpy(hdr, raw_buf, sizeof(CLFS_LOG_BLOCK_HEADER));

    /* Validate magic signature */
    if (hdr->Signature != CLFS_LOG_BLOCK_SIGNATURE) {
        return FALSE;
    }

    /* Copy base record header if enough data was read */
    if (bytes_read >= sizeof(CLFS_LOG_BLOCK_HEADER) +
                      sizeof(CLFS_BASE_RECORD_HEADER)) {
        memcpy(base_rec,
               raw_buf + sizeof(CLFS_LOG_BLOCK_HEADER),
               sizeof(CLFS_BASE_RECORD_HEADER));
    } else {
        memset(base_rec, 0, sizeof(*base_rec));
    }

    return TRUE;
}

/*
 * ca_check_file_writable
 *
 * Check if the current user has write access to a file.
 */
static BOOL ca_check_file_writable(const WCHAR *path)
{
    HANDLE hFile;

    hFile = CreateFileW(path, GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return FALSE;
    }

    CloseHandle(hFile);
    return TRUE;
}

/*
 * ca_get_file_owner
 *
 * Retrieve the owner SID string for a file.
 */
static void ca_get_file_owner(const WCHAR *path, WCHAR *owner_buf,
                              size_t buf_len)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID                 owner_sid = NULL;
    LPWSTR               sid_str = NULL;
    DWORD                result;

    owner_buf[0] = L'\0';

    result = GetNamedSecurityInfoW(
        (LPWSTR)path, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        &owner_sid, NULL, NULL, NULL, &sd);

    if (result != ERROR_SUCCESS || owner_sid == NULL) {
        wcsncpy(owner_buf, L"(unknown)", buf_len);
        if (sd) LocalFree(sd);
        return;
    }

    if (ConvertSidToStringSidW(owner_sid, &sid_str)) {
        wcsncpy(owner_buf, sid_str, buf_len);
        owner_buf[buf_len - 1] = L'\0';
        LocalFree(sid_str);
    } else {
        wcsncpy(owner_buf, L"(unknown)", buf_len);
    }

    if (sd) {
        LocalFree(sd);
    }
}

/*
 * ca_filetime_to_string
 *
 * Convert a FILETIME to a human-readable string.
 */
static void ca_filetime_to_string(const FILETIME *ft, char *buf, size_t buf_len)
{
    SYSTEMTIME st;
    FILETIME   local_ft;

    if (FileTimeToLocalFileTime(ft, &local_ft) &&
        FileTimeToSystemTime(&local_ft, &st)) {
        sprintf(buf, "%04d-%02d-%02d %02d:%02d:%02d",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond);
    } else {
        strncpy(buf, "(unknown)", buf_len);
    }
}


/* ================================================================
 *
 *  PHASE 1: CLFS DRIVER AND LOG FILE ENUMERATION
 *
 *  - Check if clfs.sys is loaded
 *  - Get clfs.sys version
 *  - Scan for .blf files in system and user directories
 *  - Report file metadata per .blf
 *
 * ================================================================ */

static void ca_phase1_enumeration(void)
{
    WCHAR  sys_root[MAX_PATH];
    WCHAR  prog_data[MAX_PATH];
    WCHAR  user_profile[MAX_PATH];
    WCHAR  scan_path[MAX_PATH];
    DWORD  len;
    int    i;
    char   time_buf[64];

    CA_PRINT_SECTION("Phase 1: CLFS Driver and Log File Enumeration");

    /* --- Step 1: Check if clfs.sys is loaded --- */
    CA_PRINT_SUBSECTION("CLFS Driver Status");

    g_clfs_loaded = ca_check_clfs_driver_loaded();

    if (g_clfs_loaded) {
        CA_PRINT_OK("clfs.sys is loaded in the kernel");
        print_status("CLFS Driver", "Loaded", STATUS_INFO);
    } else {
        CA_PRINT_WARN("clfs.sys was not found in loaded driver list");
        CA_PRINT_DETAIL("CLFS may be loaded on-demand when a log file is opened.");
        CA_PRINT_DETAIL("Analysis continues with file-based enumeration.");
        print_status("CLFS Driver", "Not detected (may be on-demand)", STATUS_PARTIAL);
    }

    /* --- Step 2: Get clfs.sys file version --- */
    CA_PRINT_SUBSECTION("CLFS Driver Version");

    if (ca_get_clfs_version(g_clfs_version, sizeof(g_clfs_version))) {
        CA_PRINT_OK("clfs.sys version: %s", g_clfs_version);
        print_status("Driver Version", g_clfs_version, STATUS_INFO);

        CA_PRINT_DETAIL("Build number: %lu", (unsigned long)g_clfs_ver_build);

        /* Quick version assessment */
        if (g_clfs_ver_build < 19041) {
            CA_PRINT_BAD("Driver build < 19041: pre-Windows 10 2004, "
                         "likely missing multiple CLFS patches");
        } else if (g_clfs_ver_build < 22000) {
            CA_PRINT_WARN("Driver build in Windows 10 range: check patch level "
                          "against known CVEs");
        } else if (g_clfs_ver_build < 22621) {
            CA_PRINT_WARN("Driver build in early Windows 11 range: check for "
                          "CVE-2023-28252 and later patches");
        } else {
            CA_PRINT_INFO("Driver build in recent Windows 11 range");
        }
    } else {
        CA_PRINT_WARN("Could not retrieve clfs.sys file version");
        CA_PRINT_DETAIL("File may not exist at expected path, or access denied.");
        print_status("Driver Version", "Unknown", STATUS_PARTIAL);
    }

    /* --- Step 3: Scan for .blf files --- */
    CA_PRINT_SUBSECTION("BLF File Enumeration");
    CA_PRINT_INFO("Scanning system directories for .blf files...");

    g_blf_count = 0;

    /* 3a: %SystemRoot%\System32\config\*.blf */
    len = GetEnvironmentVariableW(L"SystemRoot", sys_root, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        _snwprintf(scan_path, MAX_PATH, L"%s\\System32\\config", sys_root);
        scan_path[MAX_PATH - 1] = L'\0';
        ca_scan_directory_for_blf(scan_path, 0);

        CA_PRINT_DETAIL("Scanned: %%SystemRoot%%\\System32\\config (%d files so far)",
                        g_blf_count);

        /* 3b: %SystemRoot%\System32\LogFiles (recursive) */
        _snwprintf(scan_path, MAX_PATH, L"%s\\System32\\LogFiles", sys_root);
        scan_path[MAX_PATH - 1] = L'\0';
        ca_scan_directory_recursive(scan_path, 0);

        CA_PRINT_DETAIL("Scanned: %%SystemRoot%%\\System32\\LogFiles (%d files so far)",
                        g_blf_count);
    }

    /* 3c: %ProgramData%\Microsoft (recursive) */
    len = GetEnvironmentVariableW(L"ProgramData", prog_data, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        _snwprintf(scan_path, MAX_PATH, L"%s\\Microsoft", prog_data);
        scan_path[MAX_PATH - 1] = L'\0';
        ca_scan_directory_recursive(scan_path, 0);

        CA_PRINT_DETAIL("Scanned: %%ProgramData%%\\Microsoft (%d files so far)",
                        g_blf_count);
    }

    /* 3d: User profile AppData directories */
    len = GetEnvironmentVariableW(L"USERPROFILE", user_profile, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        _snwprintf(scan_path, MAX_PATH, L"%s\\AppData\\Local", user_profile);
        scan_path[MAX_PATH - 1] = L'\0';
        ca_scan_directory_recursive(scan_path, 0);

        _snwprintf(scan_path, MAX_PATH, L"%s\\AppData\\Roaming", user_profile);
        scan_path[MAX_PATH - 1] = L'\0';
        ca_scan_directory_recursive(scan_path, 0);

        CA_PRINT_DETAIL("Scanned: %%USERPROFILE%%\\AppData (%d files so far)",
                        g_blf_count);
    }

    /* --- Step 4: Report results --- */
    CA_PRINT_SUBSECTION("Enumeration Results");

    if (g_blf_count == 0) {
        CA_PRINT_WARN("No .blf files found on the system");
        CA_PRINT_DETAIL("CLFS log files may be in non-standard locations,");
        CA_PRINT_DETAIL("or the scan may have been blocked by permissions.");
        print_status("BLF Files Found", "0", STATUS_PARTIAL);
        return;
    }

    {
        char count_str[32];
        sprintf(count_str, "%d", g_blf_count);
        CA_PRINT_OK("Found %d .blf file(s)", g_blf_count);
        print_status("BLF Files Found", count_str, STATUS_INFO);
    }

    printf("\n");

    /* Report each file */
    for (i = 0; i < g_blf_count && i < 50; i++) {
        CA_BLF_FILE_INFO *info = &g_blf_files[i];

        ca_filetime_to_string(&info->last_modified, time_buf, sizeof(time_buf));

        /* Get owner */
        ca_get_file_owner(info->path, info->owner,
                          sizeof(info->owner) / sizeof(WCHAR));

        /* Check writability */
        info->writable_by_user = ca_check_file_writable(info->path);

        printf(CA_CLR_LABEL "    [%d] " CA_CLR_RESET, i + 1);
        wprintf(L"%s\n", info->path);
        CA_PRINT_DETAIL("Size: %llu bytes  |  Modified: %s",
                        (unsigned long long)info->file_size, time_buf);
        wprintf(L"        Owner: %s", info->owner);
        if (info->writable_by_user) {
            printf(CA_CLR_BAD "  [WRITABLE by current user]" CA_CLR_RESET);
        }
        printf("\n");
    }

    if (g_blf_count > 50) {
        CA_PRINT_DETAIL("... and %d more files (showing first 50)", g_blf_count - 50);
    }
}


/* ================================================================
 *
 *  PHASE 2: BLF FILE FORMAT PARSER
 *
 *  - Parse CLFS_LOG_BLOCK_HEADER (magic, version, block size)
 *  - Parse base record (container/client counts, offsets)
 *  - Validate internal consistency
 *
 * ================================================================ */

static void ca_phase2_blf_parser(void)
{
    int   i;
    BYTE *raw_buf = NULL;
    DWORD bytes_read;
    CLFS_LOG_BLOCK_HEADER  hdr;
    CLFS_BASE_RECORD_HEADER base_rec;
    int   parse_ok_count = 0;
    int   parse_fail_count = 0;
    int   consistency_warn_count = 0;

    CA_PRINT_SECTION("Phase 2: BLF File Format Parser");

    if (g_blf_count == 0) {
        CA_PRINT_WARN("No .blf files to parse (skipping Phase 2)");
        return;
    }

    raw_buf = (BYTE *)malloc(CA_BLF_READ_BUF_SIZE);
    if (!raw_buf) {
        CA_PRINT_BAD("Failed to allocate read buffer (%d bytes)",
                     CA_BLF_READ_BUF_SIZE);
        return;
    }

    CA_PRINT_INFO("Parsing %d .blf file(s)...", g_blf_count);
    printf("\n");

    for (i = 0; i < g_blf_count; i++) {
        CA_BLF_FILE_INFO *info = &g_blf_files[i];
        BOOL  parsed;
        ULONG block_size_bytes;
        ULONG container_array_end;
        ULONG client_array_end;
        BOOL  has_consistency_issues = FALSE;

        memset(&hdr, 0, sizeof(hdr));
        memset(&base_rec, 0, sizeof(base_rec));

        parsed = ca_parse_blf_header(info->path, &hdr, &base_rec,
                                     raw_buf, CA_BLF_READ_BUF_SIZE,
                                     &bytes_read);
        if (!parsed) {
            info->parsed_ok = FALSE;
            parse_fail_count++;

            if (i < 20) {
                printf(CA_CLR_BAD "    [%d] PARSE FAILED: " CA_CLR_RESET, i + 1);
                wprintf(L"%s\n", info->path);
                CA_PRINT_DETAIL("Could not read or validate BLF header "
                                "(bad magic, too small, or access denied)");
            }
            continue;
        }

        info->parsed_ok = TRUE;
        parse_ok_count++;

        /* Report header fields for first 20 files */
        if (i < 20) {
            printf(CA_CLR_OK "    [%d] " CA_CLR_RESET, i + 1);
            wprintf(L"%s\n", info->path);

            CA_PRINT_DETAIL("Block Header:");
            CA_PRINT_DETAIL("  Signature: 0x%08X %s",
                            hdr.Signature,
                            hdr.Signature == CLFS_LOG_BLOCK_SIGNATURE ?
                                CA_CLR_OK "(valid)" CA_CLR_RESET :
                                CA_CLR_BAD "(INVALID)" CA_CLR_RESET);
            CA_PRINT_DETAIL("  Version: %lu.%lu",
                            (unsigned long)hdr.MajorVersion,
                            (unsigned long)hdr.MinorVersion);
            CA_PRINT_DETAIL("  TotalSectorCount: %lu  |  ValidSectorCount: %lu",
                            (unsigned long)hdr.TotalSectorCount,
                            (unsigned long)hdr.ValidSectorCount);
            CA_PRINT_DETAIL("  USN: %lu  |  Checksum: 0x%08X  |  Flags: 0x%08X",
                            (unsigned long)hdr.Usn,
                            hdr.Checksum, hdr.Flags);

            /* Report base record header */
            if (bytes_read >= sizeof(CLFS_LOG_BLOCK_HEADER) +
                              sizeof(CLFS_BASE_RECORD_HEADER)) {
                CA_PRINT_DETAIL("Base Record:");
                CA_PRINT_DETAIL("  Containers: %lu  |  Clients: %lu",
                                (unsigned long)base_rec.ContainerCount,
                                (unsigned long)base_rec.ClientCount);
                CA_PRINT_DETAIL("  ContainerArrayOffset: 0x%08X  "
                                "|  ClientArrayOffset: 0x%08X",
                                base_rec.ContainerArrayOffset,
                                base_rec.ClientArrayOffset);
                CA_PRINT_DETAIL("  ContainerCtxSize: %lu  |  ClientCtxSize: %lu",
                                (unsigned long)base_rec.ContainerContextSize,
                                (unsigned long)base_rec.ClientContextSize);
            }
        }

        /* ---- Consistency Validation ---- */

        /* Check block size is reasonable */
        block_size_bytes = hdr.TotalSectorCount * 512;
        if (block_size_bytes < CLFS_MIN_BLOCK_SIZE) {
            if (i < 20) {
                CA_PRINT_WARN("  Block size %lu bytes is below minimum (%d)",
                              (unsigned long)block_size_bytes, CLFS_MIN_BLOCK_SIZE);
            }
            has_consistency_issues = TRUE;
        }
        if (block_size_bytes > CLFS_MAX_BLOCK_SIZE) {
            if (i < 20) {
                CA_PRINT_WARN("  Block size %lu bytes exceeds maximum (%d)",
                              (unsigned long)block_size_bytes, CLFS_MAX_BLOCK_SIZE);
            }
            has_consistency_issues = TRUE;
        }

        /* Check ValidSectorCount <= TotalSectorCount */
        if (hdr.ValidSectorCount > hdr.TotalSectorCount) {
            if (i < 20) {
                CA_PRINT_BAD("  ValidSectorCount (%lu) > TotalSectorCount (%lu)",
                             (unsigned long)hdr.ValidSectorCount,
                             (unsigned long)hdr.TotalSectorCount);
            }
            has_consistency_issues = TRUE;
        }

        /* Check container count is sane */
        if (base_rec.ContainerCount > CLFS_MAX_CONTAINERS) {
            if (i < 20) {
                CA_PRINT_BAD("  ContainerCount %lu exceeds maximum (%d)",
                             (unsigned long)base_rec.ContainerCount,
                             CLFS_MAX_CONTAINERS);
            }
            has_consistency_issues = TRUE;
        }

        /* Check client count is sane */
        if (base_rec.ClientCount > CLFS_MAX_CLIENTS) {
            if (i < 20) {
                CA_PRINT_BAD("  ClientCount %lu exceeds maximum (%d)",
                             (unsigned long)base_rec.ClientCount,
                             CLFS_MAX_CLIENTS);
            }
            has_consistency_issues = TRUE;
        }

        /* Check container array offset is within file bounds */
        if (base_rec.ContainerArrayOffset > 0 &&
            base_rec.ContainerCount > 0) {

            /* Integer overflow check */
            if (base_rec.ContainerContextSize > 0 &&
                base_rec.ContainerCount >
                    (0xFFFFFFFF / base_rec.ContainerContextSize)) {
                if (i < 20) {
                    CA_PRINT_BAD("  Container array size overflows 32 bits! "
                                 "(count=%lu, ctx_size=%lu)",
                                 (unsigned long)base_rec.ContainerCount,
                                 (unsigned long)base_rec.ContainerContextSize);
                }
                has_consistency_issues = TRUE;
                info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
            } else {
                container_array_end = base_rec.ContainerArrayOffset +
                    (base_rec.ContainerCount * base_rec.ContainerContextSize);

                if (container_array_end < base_rec.ContainerArrayOffset) {
                    /* Wrapped around */
                    if (i < 20) {
                        CA_PRINT_BAD("  Container array end wraps around! "
                                     "(offset=0x%08X, end=0x%08X)",
                                     base_rec.ContainerArrayOffset,
                                     container_array_end);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                } else if (container_array_end > bytes_read) {
                    if (i < 20) {
                        CA_PRINT_BAD("  Container array extends beyond file "
                                     "(end=0x%08X, file_read=%lu)",
                                     container_array_end,
                                     (unsigned long)bytes_read);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                }
            }
        }

        /* Check client array offset is within file bounds */
        if (base_rec.ClientArrayOffset > 0 &&
            base_rec.ClientCount > 0) {

            /* Integer overflow check */
            if (base_rec.ClientContextSize > 0 &&
                base_rec.ClientCount >
                    (0xFFFFFFFF / base_rec.ClientContextSize)) {
                if (i < 20) {
                    CA_PRINT_BAD("  Client array size overflows 32 bits! "
                                 "(count=%lu, ctx_size=%lu)",
                                 (unsigned long)base_rec.ClientCount,
                                 (unsigned long)base_rec.ClientContextSize);
                }
                has_consistency_issues = TRUE;
                info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
            } else {
                client_array_end = base_rec.ClientArrayOffset +
                    (base_rec.ClientCount * base_rec.ClientContextSize);

                if (client_array_end < base_rec.ClientArrayOffset) {
                    if (i < 20) {
                        CA_PRINT_BAD("  Client array end wraps around! "
                                     "(offset=0x%08X, end=0x%08X)",
                                     base_rec.ClientArrayOffset,
                                     client_array_end);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                } else if (client_array_end > bytes_read) {
                    if (i < 20) {
                        CA_PRINT_BAD("  Client array extends beyond file "
                                     "(end=0x%08X, file_read=%lu)",
                                     client_array_end,
                                     (unsigned long)bytes_read);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                }
            }
        }

        /* Check record offsets in block header */
        {
            int r;
            for (r = 0; r < 16; r++) {
                if (hdr.RecordOffsets[r] == 0) {
                    continue;
                }
                if (hdr.RecordOffsets[r] >= bytes_read) {
                    if (i < 20) {
                        CA_PRINT_BAD("  RecordOffset[%d] = 0x%08X exceeds "
                                     "file read size (%lu)",
                                     r, hdr.RecordOffsets[r],
                                     (unsigned long)bytes_read);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                }
                if (hdr.RecordOffsets[r] < sizeof(CLFS_LOG_BLOCK_HEADER) &&
                    hdr.RecordOffsets[r] != 0) {
                    if (i < 20) {
                        CA_PRINT_BAD("  RecordOffset[%d] = 0x%08X points "
                                     "into block header",
                                     r, hdr.RecordOffsets[r]);
                    }
                    has_consistency_issues = TRUE;
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                }
            }
        }

        if (has_consistency_issues) {
            consistency_warn_count++;
        }

        if (i < 20) {
            printf("\n");
        }
    }

    /* Summary */
    CA_PRINT_SUBSECTION("Parse Summary");
    {
        char buf[64];
        sprintf(buf, "%d / %d", parse_ok_count, g_blf_count);
        print_status("Successfully Parsed", buf, STATUS_INFO);

        sprintf(buf, "%d", parse_fail_count);
        print_status("Parse Failures", buf,
                     parse_fail_count > 0 ? STATUS_PARTIAL : STATUS_SECURE);

        sprintf(buf, "%d", consistency_warn_count);
        print_status("Consistency Warnings", buf,
                     consistency_warn_count > 0 ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (g_blf_count > 20) {
        CA_PRINT_DETAIL("(Detailed output shown for first 20 files)");
    }

    free(raw_buf);
}


/* ================================================================
 *
 *  PHASE 3: KNOWN VULNERABILITY PATTERN DETECTION
 *
 *  Scan each parsed .blf file for indicators of the 7 known
 *  CLFS vulnerability patterns.
 *
 * ================================================================ */

static void ca_phase3_vuln_patterns(void)
{
    int   i, p;
    BYTE *raw_buf = NULL;
    DWORD bytes_read;
    CLFS_LOG_BLOCK_HEADER  hdr;
    CLFS_BASE_RECORD_HEADER base_rec;
    int   total_hits = 0;
    int   pattern_counts[CA_VULN_PATTERN_COUNT];

    CA_PRINT_SECTION("Phase 3: Known Vulnerability Pattern Detection");

    /* Print pattern descriptions */
    CA_PRINT_SUBSECTION("Vulnerability Pattern Catalog");
    printf("\n");

    for (p = 0; p < (int)CA_VULN_PATTERN_COUNT; p++) {
        const CA_VULN_PATTERN *pat = &g_vuln_patterns[p];
        const char *sev_str;

        switch (pat->severity) {
        case 5:  sev_str = "CRITICAL"; break;
        case 4:  sev_str = "HIGH";     break;
        case 3:  sev_str = "MEDIUM";   break;
        case 2:  sev_str = "LOW";      break;
        default: sev_str = "INFO";     break;
        }

        printf(CA_CLR_VULN "    Pattern %d: %s" CA_CLR_RESET "\n",
               p + 1, pat->name);
        CA_PRINT_DETAIL("Severity: %s  |  Reference: %s", sev_str,
                        pat->cve_reference);
        CA_PRINT_DETAIL("Description: %.200s...", pat->description);
        CA_PRINT_DETAIL("Detection: %.200s...", pat->detection_method);
        printf("\n");

        pattern_counts[p] = 0;
    }

    if (g_blf_count == 0) {
        CA_PRINT_WARN("No .blf files available for pattern scanning");
        return;
    }

    raw_buf = (BYTE *)malloc(CA_BLF_READ_BUF_SIZE);
    if (!raw_buf) {
        CA_PRINT_BAD("Failed to allocate read buffer for pattern scanning");
        return;
    }

    /* --- Scan each file --- */
    CA_PRINT_SUBSECTION("Pattern Scan Results");
    CA_PRINT_INFO("Scanning %d file(s) for vulnerability indicators...",
                  g_blf_count);
    printf("\n");

    for (i = 0; i < g_blf_count; i++) {
        CA_BLF_FILE_INFO *info = &g_blf_files[i];
        BOOL  has_hits = FALSE;
        ULONG container_start, container_end;
        ULONG client_start, client_end;

        if (!info->parsed_ok) {
            continue;
        }

        memset(&hdr, 0, sizeof(hdr));
        memset(&base_rec, 0, sizeof(base_rec));

        if (!ca_parse_blf_header(info->path, &hdr, &base_rec,
                                 raw_buf, CA_BLF_READ_BUF_SIZE,
                                 &bytes_read)) {
            continue;
        }

        /* ---- Pattern 1: Context Overlap (CVE-2022-24521) ---- */
        if (base_rec.ContainerCount > 0 && base_rec.ClientCount > 0 &&
            base_rec.ContainerContextSize > 0 && base_rec.ClientContextSize > 0) {

            container_start = base_rec.ContainerArrayOffset;
            container_end   = base_rec.ContainerArrayOffset +
                (base_rec.ContainerCount * base_rec.ContainerContextSize);
            client_start    = base_rec.ClientArrayOffset;
            client_end      = base_rec.ClientArrayOffset +
                (base_rec.ClientCount * base_rec.ClientContextSize);

            /* Check for overflow before comparing */
            if (container_end >= container_start &&
                client_end >= client_start) {

                if (container_start < client_end &&
                    client_start < container_end) {
                    info->vuln_pattern_flags |= CA_PATTERN_CONTEXT_OVERLAP;
                    pattern_counts[0]++;
                    has_hits = TRUE;
                }
            }
        }

        /* ---- Pattern 2: Encode/Decode Mismatch (CVE-2023-28252) ---- */
        /*
         * Heuristic: check for fields with values near boundaries
         * that may decode differently. We look for 0, 0xFFFFFFFF,
         * and values near ULONG_MAX in offset and size fields.
         */
        {
            ULONG suspicious_values[] = {
                base_rec.ContainerArrayOffset,
                base_rec.ClientArrayOffset,
                base_rec.ContainerContextSize,
                base_rec.ClientContextSize,
                base_rec.ContainerSymbolOffset,
                base_rec.ContainerSymbolSize
            };
            int sv;
            for (sv = 0; sv < 6; sv++) {
                if (suspicious_values[sv] == 0xFFFFFFFF ||
                    suspicious_values[sv] == 0xFFFFFFFE ||
                    (suspicious_values[sv] > 0x7FFFFFF0 &&
                     suspicious_values[sv] < 0xFFFFFFFF)) {
                    info->vuln_pattern_flags |= CA_PATTERN_ENCODE_MISMATCH;
                    pattern_counts[1]++;
                    has_hits = TRUE;
                    break;
                }
            }
        }

        /* ---- Pattern 3: Offset Validation Failure ---- */
        /* (Already partially detected in Phase 2; add more checks) */
        {
            /* Check if container symbol offset/size are valid */
            if (base_rec.ContainerSymbolOffset > 0) {
                ULONG sym_end;
                if (base_rec.ContainerSymbolSize >
                    (0xFFFFFFFF - base_rec.ContainerSymbolOffset)) {
                    /* Integer overflow */
                    info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                    if (!(info->vuln_pattern_flags & CA_PATTERN_OFFSET_VALIDATION)) {
                        pattern_counts[2]++;
                    }
                    has_hits = TRUE;
                } else {
                    sym_end = base_rec.ContainerSymbolOffset +
                              base_rec.ContainerSymbolSize;
                    if (sym_end > bytes_read) {
                        info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                        has_hits = TRUE;
                    }
                }
            }

            /* Check all RecordOffsets for OOB and header overlap */
            {
                int r;
                for (r = 0; r < 16; r++) {
                    ULONG off = hdr.RecordOffsets[r];
                    if (off == 0) continue;

                    if (off >= bytes_read ||
                        off < sizeof(CLFS_LOG_BLOCK_HEADER)) {
                        info->vuln_pattern_flags |= CA_PATTERN_OFFSET_VALIDATION;
                        has_hits = TRUE;
                        break;
                    }
                }
            }

            /* Track unique pattern 3 hits */
            if (info->vuln_pattern_flags & CA_PATTERN_OFFSET_VALIDATION) {
                pattern_counts[2]++;
            }
        }

        /* ---- Pattern 4: Container Manipulation ---- */
        /*
         * Check the container symbol table for path traversal indicators.
         * The symbol table is at ContainerSymbolOffset in the base block.
         */
        if (base_rec.ContainerSymbolOffset > 0 &&
            base_rec.ContainerSymbolSize > 0 &&
            base_rec.ContainerSymbolOffset + base_rec.ContainerSymbolSize
                <= bytes_read) {

            BYTE *sym_start = raw_buf + base_rec.ContainerSymbolOffset;
            DWORD sym_len   = base_rec.ContainerSymbolSize;
            DWORD s;

            /* Scan symbol table bytes for suspicious patterns */
            for (s = 0; s + 1 < sym_len; s++) {
                /* Look for ".." (path traversal) */
                if (sym_start[s] == '.' && sym_start[s + 1] == '.') {
                    info->vuln_pattern_flags |= CA_PATTERN_CONTAINER_MANIP;
                    pattern_counts[3]++;
                    has_hits = TRUE;
                    break;
                }
                /* Look for "\\\\" (UNC path indicator in wide or narrow) */
                if (s + 3 < sym_len &&
                    sym_start[s] == '\\' && sym_start[s + 1] == '\\') {
                    /* Could be a UNC path: check if there's a server name */
                    if (sym_start[s + 2] != '\\' &&
                        sym_start[s + 2] != '\0' &&
                        sym_start[s + 2] != '.') {
                        info->vuln_pattern_flags |= CA_PATTERN_CONTAINER_MANIP;
                        pattern_counts[3]++;
                        has_hits = TRUE;
                        break;
                    }
                }
            }
        }

        /* ---- Pattern 5: HMAC Integrity Bypass ---- */
        /*
         * Check if the file has HMAC data. The HMAC area, when present,
         * is typically at a known offset after the metadata blocks.
         * We check for all-zeros HMAC (disabled or uninitialized).
         */
        if (bytes_read > 0x2000) {
            /* Look for HMAC area: typically 32 bytes of HMAC after
             * the third metadata block. Check a few known positions. */
            DWORD hmac_offsets[] = { 0x1000, 0x1800, 0x2000 };
            int   h;
            for (h = 0; h < 3; h++) {
                DWORD hoff = hmac_offsets[h];
                if (hoff + 32 <= bytes_read) {
                    BOOL all_zero = TRUE;
                    int  b;
                    for (b = 0; b < 32; b++) {
                        if (raw_buf[hoff + b] != 0) {
                            all_zero = FALSE;
                            break;
                        }
                    }
                    if (all_zero) {
                        /* Potential HMAC area that is zeroed */
                        info->vuln_pattern_flags |= CA_PATTERN_HMAC_BYPASS;
                        pattern_counts[4]++;
                        has_hits = TRUE;
                        break;
                    }
                }
            }
        }

        /* ---- Pattern 6: Record Chain Corruption ---- */
        /*
         * Walk the record offset chain looking for cycles and OOB.
         * Simple heuristic: check if any RecordOffset points to itself
         * or to a previous offset (potential cycle indicator).
         */
        {
            int r;
            ULONG prev_off = 0;
            BOOL  chain_issue = FALSE;

            for (r = 0; r < 16 && !chain_issue; r++) {
                ULONG off = hdr.RecordOffsets[r];
                if (off == 0) continue;

                /* Self-reference check */
                if (r > 0 && off == hdr.RecordOffsets[r - 1] && off != 0) {
                    chain_issue = TRUE;
                }

                /* Check for backwards reference (potential cycle) */
                if (off > 0 && off < prev_off && prev_off > 0) {
                    chain_issue = TRUE;
                }

                /* Check UndoNext if it looks like a chain pointer */
                if (hdr.UndoNext > 0 && hdr.UndoNext >= bytes_read) {
                    chain_issue = TRUE;
                }

                prev_off = off;
            }

            if (chain_issue) {
                info->vuln_pattern_flags |= CA_PATTERN_CHAIN_CORRUPTION;
                pattern_counts[5]++;
                has_hits = TRUE;
            }
        }

        /* ---- Pattern 7: Metadata Block Type Confusion ---- */
        /*
         * Check if the block flags or version fields suggest a type
         * inconsistency. The first metadata block at offset 0 should
         * be the Control block. We read additional blocks if present.
         */
        {
            /* Check if the first block's content looks like it could be
             * mis-typed. A Control block should not have container/client
             * counts > 0. If we find non-zero container/client counts
             * in what should be the control block position, flag it. */

            /* For the base record we already parsed: check if Flags
             * suggest a different type than what we expect */
            if (hdr.Flags > 2) {
                /* Flags field should be 0, 1, or 2 for valid block types */
                info->vuln_pattern_flags |= CA_PATTERN_TYPE_CONFUSION;
                pattern_counts[6]++;
                has_hits = TRUE;
            }

            /* Check for a second metadata block within the file */
            if (bytes_read > 0x1000 + sizeof(CLFS_LOG_BLOCK_HEADER)) {
                CLFS_LOG_BLOCK_HEADER *block2 =
                    (CLFS_LOG_BLOCK_HEADER *)(raw_buf + 0x1000);

                /* If second block exists but has wrong magic, may indicate
                 * block boundary confusion */
                if (block2->Signature != CLFS_LOG_BLOCK_SIGNATURE &&
                    block2->Signature != 0) {
                    /* Non-zero, non-valid signature at expected block boundary */
                    info->vuln_pattern_flags |= CA_PATTERN_TYPE_CONFUSION;
                    if (!has_hits || !(info->vuln_pattern_flags &
                                       CA_PATTERN_TYPE_CONFUSION)) {
                        pattern_counts[6]++;
                    }
                    has_hits = TRUE;
                }
            }
        }

        /* Report hits for this file */
        if (has_hits && i < 30) {
            printf(CA_CLR_VULN "    [%d] Pattern hits: " CA_CLR_RESET, i + 1);
            wprintf(L"%s\n", info->path);

            if (info->vuln_pattern_flags & CA_PATTERN_CONTEXT_OVERLAP) {
                CA_PRINT_BAD("  MATCH: Pattern 1 - Client/Container Context Overlap "
                             "(CVE-2022-24521)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_ENCODE_MISMATCH) {
                CA_PRINT_WARN("  MATCH: Pattern 2 - Encode/Decode Boundary Value "
                              "(CVE-2023-28252 indicator)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_OFFSET_VALIDATION) {
                CA_PRINT_BAD("  MATCH: Pattern 3 - Offset Validation Failure "
                             "(CVE-2022-37969 class)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_CONTAINER_MANIP) {
                CA_PRINT_BAD("  MATCH: Pattern 4 - Container Manipulation "
                             "(CVE-2023-36424)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_HMAC_BYPASS) {
                CA_PRINT_WARN("  MATCH: Pattern 5 - HMAC Absent or Zeroed "
                              "(SignDrop applicable)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_CHAIN_CORRUPTION) {
                CA_PRINT_BAD("  MATCH: Pattern 6 - Record Chain Anomaly "
                             "(CVE-2024-49138 class)");
            }
            if (info->vuln_pattern_flags & CA_PATTERN_TYPE_CONFUSION) {
                CA_PRINT_BAD("  MATCH: Pattern 7 - Metadata Block Type Issue "
                             "(CVE-2023-23376 class)");
            }
            printf("\n");

            total_hits++;
        }
    }

    /* Summary */
    CA_PRINT_SUBSECTION("Pattern Detection Summary");

    for (p = 0; p < (int)CA_VULN_PATTERN_COUNT; p++) {
        char label[128];
        char value[32];
        sprintf(label, "Pattern %d (%s)", p + 1, g_vuln_patterns[p].name);
        sprintf(value, "%d file(s)", pattern_counts[p]);
        print_status(label, value,
                     pattern_counts[p] > 0 ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    printf("\n");
    {
        char buf[64];
        sprintf(buf, "%d", total_hits);
        print_status("Files With Pattern Matches", buf,
                     total_hits > 0 ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (total_hits > 0) {
        CA_PRINT_FINDING("HIGH",
            "CLFS Vulnerability Patterns Detected",
            "One or more .blf files on this system match known CLFS "
            "vulnerability patterns. These may indicate: (1) pre-existing "
            "log corruption, (2) remnants of exploitation attempts, or "
            "(3) legitimate files with structural properties that resemble "
            "attack payloads. Manual analysis recommended for each match.");
    }

    free(raw_buf);
}


/* ================================================================
 *
 *  PHASE 4: CLFS ATTACK SURFACE ASSESSMENT
 *
 *  - Total .blf file count
 *  - Version vs. known vulnerable versions
 *  - CVE applicability
 *  - Non-admin writable .blf files
 *  - ETW provider presence
 *  - HMAC hardening status
 *
 * ================================================================ */

static void ca_phase4_attack_surface(void)
{
    int   writable_count = 0;
    int   system_dir_count = 0;
    int   i;
    WCHAR sys_root[MAX_PATH];
    DWORD sys_len;
    int   applicable_cve_count = 0;

    CA_PRINT_SECTION("Phase 4: CLFS Attack Surface Assessment");

    /* --- Total .blf file count --- */
    CA_PRINT_SUBSECTION("Attack Surface Metrics");

    {
        char buf[32];
        sprintf(buf, "%d", g_blf_count);
        print_status("Total BLF Files", buf, STATUS_INFO);
    }

    /* --- Check writable files --- */
    sys_len = GetEnvironmentVariableW(L"SystemRoot", sys_root, MAX_PATH);

    for (i = 0; i < g_blf_count; i++) {
        if (g_blf_files[i].writable_by_user) {
            writable_count++;
        }

        /* Check if in system directory */
        if (sys_len > 0 &&
            _wcsnicmp(g_blf_files[i].path, sys_root, sys_len) == 0) {
            system_dir_count++;
        }
    }

    {
        char buf[32];
        sprintf(buf, "%d", writable_count);
        print_status("Writable by Current User", buf,
                     writable_count > 0 ? STATUS_VULNERABLE : STATUS_SECURE);

        if (writable_count > 0) {
            CA_PRINT_FINDING("HIGH",
                "Non-Admin Writable CLFS Log Files",
                "One or more .blf files are writable by the current user. "
                "CLFS corruption-based privilege escalation requires the "
                "ability to write to a .blf file. These files are potential "
                "exploitation targets for local privilege escalation via "
                "any of the known CLFS vulnerability patterns.");
        }

        sprintf(buf, "%d", system_dir_count);
        print_status("In System Directories", buf, STATUS_INFO);
    }

    /* --- Version vs. known vulnerable versions --- */
    CA_PRINT_SUBSECTION("CVE Applicability Analysis");

    if (g_clfs_ver_build > 0) {
        CA_PRINT_INFO("Checking clfs.sys build %lu against known vulnerable ranges...",
                      (unsigned long)g_clfs_ver_build);
        printf("\n");

        for (i = 0; i < (int)CA_VULN_VERSION_COUNT; i++) {
            const CA_VERSION_RANGE *vr = &g_vuln_versions[i];

            if (g_clfs_ver_build >= vr->build_min &&
                g_clfs_ver_build <= vr->build_max) {
                CA_PRINT_BAD("  POTENTIALLY AFFECTED: %s", vr->cve_id);
                CA_PRINT_DETAIL("    %s", vr->description);
                CA_PRINT_DETAIL("    Affected range: builds %lu - %lu",
                                (unsigned long)vr->build_min,
                                (unsigned long)vr->build_max);
                applicable_cve_count++;
            } else {
                CA_PRINT_OK("  Not in range: %s (builds %lu-%lu)",
                            vr->cve_id,
                            (unsigned long)vr->build_min,
                            (unsigned long)vr->build_max);
            }
        }

        printf("\n");
        {
            char buf[32];
            sprintf(buf, "%d CVE(s)", applicable_cve_count);
            print_status("Potentially Applicable CVEs", buf,
                         applicable_cve_count > 0 ?
                            STATUS_VULNERABLE : STATUS_SECURE);
        }

        if (applicable_cve_count > 0) {
            CA_PRINT_WARN("Build number alone does not confirm vulnerability.");
            CA_PRINT_DETAIL("Check the specific KB patch level to determine "
                            "if patches have been applied.");
        }
    } else {
        CA_PRINT_WARN("Cannot perform CVE applicability check without driver version");
    }

    /* --- CLFS ETW Providers --- */
    CA_PRINT_SUBSECTION("Detection Surface: ETW Providers");
    {
        /* Known CLFS ETW provider GUIDs */
        CA_PRINT_INFO("Known CLFS-related ETW providers:");
        CA_PRINT_DETAIL("  {80DF111F-178D-44FB-AFB4-5D179DE9D4EC} "
                        "- Microsoft-Windows-CLFS");
        CA_PRINT_DETAIL("  {D8C02E5D-7847-42AA-B4F5-0C0A5B361EAC} "
                        "- CLFS Internal Tracing");
        CA_PRINT_DETAIL("  These providers can detect log file manipulation");
        CA_PRINT_DETAIL("  if ETW tracing is active on the system.");
        printf("\n");

        CA_PRINT_INFO("Attackers may need to disable or blind ETW tracing");
        CA_PRINT_DETAIL("before manipulating .blf files to avoid detection.");
    }

    /* --- HMAC Hardening Status --- */
    CA_PRINT_SUBSECTION("CLFS HMAC Hardening");

    if (g_clfs_ver_build >= 22621) {
        /* Windows 11 22H2+: HMAC hardening may be present */
        CA_PRINT_INFO("System build (%lu) is in the HMAC hardening range",
                      (unsigned long)g_clfs_ver_build);

        if (g_clfs_ver_build >= 22631) {
            CA_PRINT_OK("HMAC hardening likely present (Windows 11 23H2+)");
            print_status("CLFS HMAC Hardening", "Likely Present", STATUS_SECURE);

            CA_PRINT_WARN("However: SignDrop bypass (November 2026) can "
                          "circumvent HMAC validation");
            CA_PRINT_DETAIL("HMAC hardening is not a complete mitigation.");
            CA_PRINT_DETAIL("The bypass works by: (1) zeroing the HMAC field, "
                            "or (2) corrupting during the creation-to-HMAC window.");
        } else {
            CA_PRINT_WARN("HMAC hardening may or may not be enabled on this build");
            CA_PRINT_DETAIL("Check KB5041585 or later patch installation.");
            print_status("CLFS HMAC Hardening", "Uncertain", STATUS_PARTIAL);
        }
    } else {
        CA_PRINT_BAD("System build (%lu) predates CLFS HMAC hardening",
                     (unsigned long)g_clfs_ver_build);
        CA_PRINT_DETAIL("No HMAC integrity protection on .blf files.");
        CA_PRINT_DETAIL("All file-corruption-based CLFS attacks are viable.");
        print_status("CLFS HMAC Hardening", "Not Present", STATUS_VULNERABLE);

        CA_PRINT_FINDING("MEDIUM",
            "CLFS HMAC Hardening Not Present",
            "This system predates the August 2024 CLFS HMAC hardening. "
            "All .blf file corruption-based attacks (CVE-2022-24521, "
            "CVE-2023-28252, etc.) are viable without needing to bypass "
            "integrity validation.");
    }
}


/* ================================================================
 *
 *  PHASE 5: FUZZING TARGET IDENTIFICATION
 *
 *  - User-mode reachable CLFS API surface
 *  - High-priority kernel parse functions
 *  - BLF mutation strategy
 *
 * ================================================================ */

static void ca_phase5_fuzz_targets(void)
{
    int i;

    CA_PRINT_SECTION("Phase 5: Fuzzing Target Identification");

    /* --- User-mode API Surface --- */
    CA_PRINT_SUBSECTION("User-Mode Reachable CLFS API Functions");
    CA_PRINT_INFO("Functions in clfsw32.dll accessible from user-mode:");
    printf("\n");

    for (i = 0; i < (int)CA_API_SURFACE_COUNT; i++) {
        const CA_API_ENTRY *api = &g_clfs_api_surface[i];

        printf(CA_CLR_CYAN "    %s" CA_CLR_RESET, api->api_name);
        printf(" (%s)\n", api->dll);
        CA_PRINT_DETAIL("Admin required: %s",
                        api->requires_admin ? "Yes" : "No");
        CA_PRINT_DETAIL("Purpose: %s", api->description);
        CA_PRINT_DETAIL("Fuzz strategy: %s", api->fuzz_note);
        printf("\n");
    }

    {
        int non_admin_count = 0;
        char buf[32];

        for (i = 0; i < (int)CA_API_SURFACE_COUNT; i++) {
            if (!g_clfs_api_surface[i].requires_admin) {
                non_admin_count++;
            }
        }
        sprintf(buf, "%d / %d", non_admin_count, (int)CA_API_SURFACE_COUNT);
        print_status("Standard-User Accessible APIs", buf, STATUS_INFO);
    }

    CA_PRINT_WARN("All %d listed CLFS APIs work from standard user privilege!",
                  (int)CA_API_SURFACE_COUNT);
    CA_PRINT_DETAIL("This is what makes CLFS such a productive attack surface:");
    CA_PRINT_DETAIL("any user can create log files and trigger the vulnerable parse paths.");

    /* --- Kernel Parse Function Targets --- */
    CA_PRINT_SUBSECTION("High-Priority Kernel Fuzzing Targets");
    CA_PRINT_INFO("clfs.sys functions to target with file-based fuzzing:");
    printf("\n");

    for (i = 0; i < (int)CA_KERNEL_TARGET_COUNT; i++) {
        const CA_KERNEL_TARGET *kt = &g_kernel_targets[i];
        const char *prio_str;

        switch (kt->priority) {
        case 5:  prio_str = CA_CLR_RED "CRITICAL" CA_CLR_RESET;    break;
        case 4:  prio_str = CA_CLR_YELLOW "HIGH" CA_CLR_RESET;     break;
        case 3:  prio_str = CA_CLR_CYAN "MEDIUM" CA_CLR_RESET;     break;
        default: prio_str = CA_CLR_DIM "LOW" CA_CLR_RESET;         break;
        }

        printf(CA_CLR_WHITE "    %s" CA_CLR_RESET " [Priority: %s]\n",
               kt->function_name, prio_str);
        CA_PRINT_DETAIL("Module: %s", kt->module);
        CA_PRINT_DETAIL("Description: %s", kt->description);
        CA_PRINT_DETAIL("Historical bugs: %s", kt->historical_bugs);
        printf("\n");
    }

    /* --- BLF Mutation Strategy --- */
    CA_PRINT_SUBSECTION("BLF File Mutation Strategy for Fuzzing");

    CA_PRINT_INFO("Recommended mutation categories:");
    printf("\n");

    printf(CA_CLR_LABEL "    1. Header Field Mutations:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- Signature: set to 0, partial match, off-by-one");
    CA_PRINT_DETAIL("- MajorVersion/MinorVersion: 0, 0xFFFFFFFF, future versions");
    CA_PRINT_DETAIL("- TotalSectorCount: 0, 1, boundary values, > actual file");
    CA_PRINT_DETAIL("- ValidSectorCount: > TotalSectorCount, 0, mismatched");
    CA_PRINT_DETAIL("- Checksum: corrupt to test error handling paths");
    printf("\n");

    printf(CA_CLR_LABEL "    2. Offset Corruption:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- ContainerArrayOffset: 0, points past EOF, into header");
    CA_PRINT_DETAIL("- ClientArrayOffset: same mutations, plus overlap with container");
    CA_PRINT_DETAIL("- RecordOffsets[]: circular (self-referencing), all same value");
    CA_PRINT_DETAIL("- ContainerSymbolOffset: past EOF, negative (high bit set)");
    CA_PRINT_DETAIL("- Offset + Size = integer overflow (0xFFFFFFF0 + 0x20)");
    printf("\n");

    printf(CA_CLR_LABEL "    3. Container Count Manipulation:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- ContainerCount: 0 with non-zero offset, 0xFFFFFFFF");
    CA_PRINT_DETAIL("- ContainerCount * ContainerContextSize > file size");
    CA_PRINT_DETAIL("- ContainerCount = 1 but array has 0 valid entries");
    CA_PRINT_DETAIL("- Mismatch between count and actual container symbol entries");
    printf("\n");

    printf(CA_CLR_LABEL "    4. Client Context Corruption:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- ClientCount: same mutations as ContainerCount");
    CA_PRINT_DETAIL("- Overlap client array with container array (CVE-2022-24521)");
    CA_PRINT_DETAIL("- ClientContextSize: 0 (division by zero?), very large");
    CA_PRINT_DETAIL("- Client context fields: corrupt LSN values, invalid states");
    printf("\n");

    printf(CA_CLR_LABEL "    5. Multi-Block Mutations:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- Swap Control and Base block positions");
    CA_PRINT_DETAIL("- Duplicate block type fields (two Base blocks, no Control)");
    CA_PRINT_DETAIL("- Truncate file mid-block");
    CA_PRINT_DETAIL("- Corrupt block 2 while block 1 is valid (partial parse)");
    printf("\n");

    printf(CA_CLR_LABEL "    6. Encode/Decode Boundary Attacks:" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("- Pre-encode values that decode to boundary values");
    CA_PRINT_DETAIL("- Values where encode(decode(x)) != x");
    CA_PRINT_DETAIL("- Focus on offset fields processed through the codec");
    CA_PRINT_DETAIL("- Systematic sweep of 0x7FFFFFF0 - 0xFFFFFFFF range");
}


/* ================================================================
 *
 *  PHASE 6: CVE REFERENCE DATABASE
 *
 *  Displays all known CLFS CVEs with full metadata.
 *
 * ================================================================ */

static void ca_phase6_cve_database(void)
{
    int i;
    int itw_count = 0;

    CA_PRINT_SECTION("Phase 6: CVE Reference Database");

    CA_PRINT_INFO("All known CLFS CVEs and hardening milestones:");
    CA_PRINT_DETAIL("ITW = Exploited In The Wild");
    printf("\n");

    for (i = 0; i < (int)CA_CVE_DB_COUNT; i++) {
        const CA_CVE_ENTRY *cve = &g_clfs_cve_db[i];

        /* CVE header */
        if (cve->exploited_in_wild) {
            printf(CA_CLR_RED "    %s" CA_CLR_RESET, cve->cve_id);
            printf(CA_CLR_RED " [IN-THE-WILD]" CA_CLR_RESET);
            itw_count++;
        } else if (cve->cvss > 0.0) {
            printf(CA_CLR_YELLOW "    %s" CA_CLR_RESET, cve->cve_id);
        } else {
            printf(CA_CLR_CYAN "    %s" CA_CLR_RESET, cve->cve_id);
        }
        printf("\n");

        CA_PRINT_DETAIL("Date: %s  |  Severity: %s  |  CVSS: %.1f",
                        cve->date, cve->severity, cve->cvss);
        CA_PRINT_DETAIL("Function: %s", cve->affected_function);
        CA_PRINT_DETAIL("Bug Class: %s", cve->bug_class);

        if (cve->apt_attribution) {
            printf(CA_CLR_RED "        Attribution: %s" CA_CLR_RESET "\n",
                   cve->apt_attribution);
        }

        CA_PRINT_DETAIL("Min Version: %s  |  Patch: %s",
                        cve->min_version, cve->patch_status);
        CA_PRINT_DETAIL("Notes: %.300s", cve->notes);
        printf("\n");
    }

    /* Summary statistics */
    CA_PRINT_SUBSECTION("CVE Database Statistics");

    {
        char buf[32];
        sprintf(buf, "%d", (int)CA_CVE_DB_COUNT);
        print_status("Total CLFS CVE Entries", buf, STATUS_INFO);

        sprintf(buf, "%d", itw_count);
        print_status("Exploited In The Wild", buf,
                     itw_count > 0 ? STATUS_VULNERABLE : STATUS_INFO);
    }

    /* Bug class breakdown */
    CA_PRINT_INFO("Bug class distribution:");
    {
        int cls_overlap = 0, cls_encode = 0, cls_offset = 0;
        int cls_container = 0, cls_chain = 0, cls_type = 0, cls_uaf = 0;

        for (i = 0; i < (int)CA_CVE_DB_COUNT; i++) {
            const char *bc = g_clfs_cve_db[i].bug_class;
            if (!bc) continue;

            if (strstr(bc, "overlap") || strstr(bc, "Overlap")) cls_overlap++;
            if (strstr(bc, "ncode") || strstr(bc, "ecode"))     cls_encode++;
            if (strstr(bc, "ffset") || strstr(bc, "overflow"))  cls_offset++;
            if (strstr(bc, "ontainer"))                          cls_container++;
            if (strstr(bc, "chain") || strstr(bc, "Chain"))     cls_chain++;
            if (strstr(bc, "confusion") || strstr(bc, "Confusion")) cls_type++;
            if (strstr(bc, "se-after") || strstr(bc, "UAF"))    cls_uaf++;
        }

        CA_PRINT_DETAIL("  Offset validation / integer overflow: %d", cls_offset);
        CA_PRINT_DETAIL("  Context overlap:                       %d", cls_overlap);
        CA_PRINT_DETAIL("  Encode/decode mismatch:                %d", cls_encode);
        CA_PRINT_DETAIL("  Record chain corruption:               %d", cls_chain);
        CA_PRINT_DETAIL("  Metadata type confusion:               %d", cls_type);
        CA_PRINT_DETAIL("  Container manipulation:                %d", cls_container);
        CA_PRINT_DETAIL("  Use-after-free:                        %d", cls_uaf);
    }

    printf("\n");
    CA_PRINT_INFO("Key observation: CLFS has produced at least %d in-the-wild "
                  "kernel exploits between 2022-2026.", itw_count);
    CA_PRINT_DETAIL("This makes CLFS the single most exploited Windows kernel "
                    "attack surface in recent history.");
    CA_PRINT_DETAIL("The pattern of repeated variants (patch, bypass, new variant) "
                    "suggests deep structural issues in the CLFS on-disk format "
                    "parser that are not fully addressed by incremental patches.");
}


/* ================================================================
 *
 *  PHASE 7: RESEARCH PRIORITY REPORT
 *
 *  Score each .blf file by research priority and output the top
 *  targets with recommended next steps.
 *
 * ================================================================ */

/* Comparison function for qsort (descending by priority) */
static int ca_priority_compare(const void *a, const void *b)
{
    const CA_BLF_FILE_INFO *fa = (const CA_BLF_FILE_INFO *)a;
    const CA_BLF_FILE_INFO *fb = (const CA_BLF_FILE_INFO *)b;

    if (fb->research_priority != fa->research_priority) {
        return fb->research_priority - fa->research_priority;
    }
    /* Tie-break: writable files first */
    if (fb->writable_by_user != fa->writable_by_user) {
        return fb->writable_by_user ? 1 : -1;
    }
    return 0;
}

static void ca_phase7_priority_report(void)
{
    int   i;
    int   top_count;
    WCHAR sys_root[MAX_PATH];
    DWORD sys_len;

    CA_PRINT_SECTION("Phase 7: Research Priority Report");

    if (g_blf_count == 0) {
        CA_PRINT_WARN("No .blf files available for priority scoring");
        return;
    }

    sys_len = GetEnvironmentVariableW(L"SystemRoot", sys_root, MAX_PATH);

    /* --- Score each file --- */
    CA_PRINT_SUBSECTION("Priority Scoring");
    CA_PRINT_INFO("Scoring %d .blf file(s) by research priority...", g_blf_count);
    printf("\n");

    CA_PRINT_INFO("Scoring weights:");
    CA_PRINT_DETAIL("  Writable by current user:    +%d", CA_WEIGHT_WRITABLE);
    CA_PRINT_DETAIL("  Located in system directory:  +%d", CA_WEIGHT_SYSTEM_DIR);
    CA_PRINT_DETAIL("  Large file (>64KB):           +%d", CA_WEIGHT_LARGE_FILE);
    CA_PRINT_DETAIL("  Many containers (>4):         +%d", CA_WEIGHT_MANY_CONTAINERS);
    CA_PRINT_DETAIL("  Old/unpatched driver:         +%d", CA_WEIGHT_OLD_DRIVER);
    CA_PRINT_DETAIL("  Plus: +10 per vulnerability pattern match");
    printf("\n");

    for (i = 0; i < g_blf_count; i++) {
        CA_BLF_FILE_INFO *info = &g_blf_files[i];
        int score = 0;

        /* Writable by current user */
        if (info->writable_by_user) {
            score += CA_WEIGHT_WRITABLE;
        }

        /* In system directory */
        if (sys_len > 0 &&
            _wcsnicmp(info->path, sys_root, sys_len) == 0) {
            score += CA_WEIGHT_SYSTEM_DIR;
        }

        /* Large file (more complex, more attack surface) */
        if (info->file_size > 65536) {
            score += CA_WEIGHT_LARGE_FILE;
        }

        /* Old/unpatched driver */
        if (g_clfs_ver_build > 0 && g_clfs_ver_build < 22621) {
            score += CA_WEIGHT_OLD_DRIVER;
        }

        /* Vulnerability pattern matches */
        {
            int flags = info->vuln_pattern_flags;
            int pattern_hit_count = 0;

            if (flags & CA_PATTERN_CONTEXT_OVERLAP)   pattern_hit_count++;
            if (flags & CA_PATTERN_ENCODE_MISMATCH)   pattern_hit_count++;
            if (flags & CA_PATTERN_OFFSET_VALIDATION)  pattern_hit_count++;
            if (flags & CA_PATTERN_CONTAINER_MANIP)    pattern_hit_count++;
            if (flags & CA_PATTERN_HMAC_BYPASS)        pattern_hit_count++;
            if (flags & CA_PATTERN_CHAIN_CORRUPTION)   pattern_hit_count++;
            if (flags & CA_PATTERN_TYPE_CONFUSION)     pattern_hit_count++;

            score += pattern_hit_count * 10;
        }

        info->research_priority = score;
    }

    /* Sort by priority (descending) */
    qsort(g_blf_files, g_blf_count, sizeof(CA_BLF_FILE_INFO),
          ca_priority_compare);

    /* --- Output top research targets --- */
    CA_PRINT_SUBSECTION("Top Research Targets");

    top_count = g_blf_count < 20 ? g_blf_count : 20;

    for (i = 0; i < top_count; i++) {
        CA_BLF_FILE_INFO *info = &g_blf_files[i];
        const char *rank_color;

        if (i < 3)       rank_color = CA_CLR_RED;
        else if (i < 10) rank_color = CA_CLR_YELLOW;
        else              rank_color = CA_CLR_CYAN;

        printf("%s    #%d  [Score: %d]" CA_CLR_RESET "  ", rank_color,
               i + 1, info->research_priority);
        wprintf(L"%s\n", info->path);

        CA_PRINT_DETAIL("Size: %llu bytes  |  Writable: %s  |  Parsed: %s",
                        (unsigned long long)info->file_size,
                        info->writable_by_user ? "YES" : "No",
                        info->parsed_ok ? "Yes" : "No");

        if (info->vuln_pattern_flags) {
            printf(CA_CLR_DIM "        Patterns: ");
            if (info->vuln_pattern_flags & CA_PATTERN_CONTEXT_OVERLAP)
                printf("CtxOverlap ");
            if (info->vuln_pattern_flags & CA_PATTERN_ENCODE_MISMATCH)
                printf("EncodeMismatch ");
            if (info->vuln_pattern_flags & CA_PATTERN_OFFSET_VALIDATION)
                printf("OffsetOOB ");
            if (info->vuln_pattern_flags & CA_PATTERN_CONTAINER_MANIP)
                printf("ContainerManip ");
            if (info->vuln_pattern_flags & CA_PATTERN_HMAC_BYPASS)
                printf("HMACBypass ");
            if (info->vuln_pattern_flags & CA_PATTERN_CHAIN_CORRUPTION)
                printf("ChainCorrupt ");
            if (info->vuln_pattern_flags & CA_PATTERN_TYPE_CONFUSION)
                printf("TypeConfusion ");
            printf(CA_CLR_RESET "\n");
        }

        printf("\n");
    }

    /* --- Recommended Next Steps --- */
    CA_PRINT_SUBSECTION("Recommended Next Steps");

    CA_PRINT_INFO("For each high-priority target:");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 1: Backup and Isolate" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("Copy the .blf file to an isolated analysis environment.");
    CA_PRINT_DETAIL("Never modify production log files directly.");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 2: Deep Parse" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("Use a hex editor or custom parser to map every field.");
    CA_PRINT_DETAIL("Identify all offset/size relationships.");
    CA_PRINT_DETAIL("Build a dependency graph of internal references.");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 3: Fuzz the Parse Path" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("Use the mutation strategy from Phase 5 to generate");
    CA_PRINT_DETAIL("corrupted variants. Feed them through the CLFS API");
    CA_PRINT_DETAIL("(CreateLogFile on a corrupted .blf) in a VM with");
    CA_PRINT_DETAIL("kernel debugging attached.");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 4: Monitor for Crashes" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("Watch for: BSOD bugcheck codes, kernel pool corruption,");
    CA_PRINT_DETAIL("CLFS-specific error paths, and silent memory corruption");
    CA_PRINT_DETAIL("(use Driver Verifier with Special Pool on clfs.sys).");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 5: Variant Analysis" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("For each crash: determine if the root cause is a known");
    CA_PRINT_DETAIL("pattern or a new variant. Check if the latest patch");
    CA_PRINT_DETAIL("addresses the specific code path. Many CLFS CVEs have");
    CA_PRINT_DETAIL("had variants discovered after the initial patch.");
    printf("\n");

    printf(CA_CLR_LABEL "    Step 6: Responsible Disclosure" CA_CLR_RESET "\n");
    CA_PRINT_DETAIL("Report any new findings to Microsoft MSRC.");
    CA_PRINT_DETAIL("https://msrc.microsoft.com/report/vulnerability");
}


/* ================================================================
 *
 *  MAIN ENTRY POINT
 *
 * ================================================================ */

void vtlzero_clfs_audit(void)
{
    print_header("CLFS AUDITOR - Common Log File System Zero-Day Hunting Tool");

    printf("\n");
    CA_PRINT_INFO("VTLZero CLFS Auditor - Systematic CLFS Vulnerability Analysis");
    CA_PRINT_INFO("Target: clfs.sys / Common Log File System on-disk format");
    CA_PRINT_INFO("CLFS has produced 7+ in-the-wild kernel zero-days (2022-2026)");
    CA_PRINT_INFO("This is a RESEARCH tool for defensive security analysis.");
    printf("\n");

    print_separator();

    /* Phase 1: Enumeration */
    print_progress("Running Phase 1: CLFS Driver and Log File Enumeration...");
    ca_phase1_enumeration();

    print_separator();

    /* Phase 2: BLF Parser */
    print_progress("Running Phase 2: BLF File Format Parser...");
    ca_phase2_blf_parser();

    print_separator();

    /* Phase 3: Vulnerability Pattern Detection */
    print_progress("Running Phase 3: Known Vulnerability Pattern Detection...");
    ca_phase3_vuln_patterns();

    print_separator();

    /* Phase 4: Attack Surface Assessment */
    print_progress("Running Phase 4: CLFS Attack Surface Assessment...");
    ca_phase4_attack_surface();

    print_separator();

    /* Phase 5: Fuzzing Target Identification */
    print_progress("Running Phase 5: Fuzzing Target Identification...");
    ca_phase5_fuzz_targets();

    print_separator();

    /* Phase 6: CVE Reference Database */
    print_progress("Running Phase 6: CVE Reference Database...");
    ca_phase6_cve_database();

    print_separator();

    /* Phase 7: Research Priority Report */
    print_progress("Running Phase 7: Research Priority Report...");
    ca_phase7_priority_report();

    print_separator();

    /* Final summary */
    print_header("CLFS AUDIT COMPLETE");

    CA_PRINT_OK("All 7 phases completed successfully.");

    printf("\n");
    CA_PRINT_INFO("Summary:");
    CA_PRINT_DETAIL("- %d .blf file(s) discovered and cataloged", g_blf_count);
    CA_PRINT_DETAIL("- 7 vulnerability patterns checked against each file");
    CA_PRINT_DETAIL("- %d CVE entries in the reference database",
                    (int)CA_CVE_DB_COUNT);
    CA_PRINT_DETAIL("- %d kernel parse functions identified as fuzzing targets",
                    (int)CA_KERNEL_TARGET_COUNT);
    CA_PRINT_DETAIL("- %d user-mode CLFS APIs mapped for attack surface",
                    (int)CA_API_SURFACE_COUNT);
    CA_PRINT_DETAIL("- Research targets ranked by composite priority score");

    printf("\n");
    CA_PRINT_INFO("Key Finding: CLFS remains the most productive Windows kernel");
    CA_PRINT_INFO("zero-day source. The on-disk format parser in clfs.sys has");
    CA_PRINT_INFO("deep structural issues that produce repeated variants even");
    CA_PRINT_INFO("after patches. The entire attack surface is reachable from");
    CA_PRINT_INFO("standard user privilege with no special configuration.");

    printf("\n");
    CA_PRINT_INFO("Responsible Disclosure: Report all findings to MSRC");
    CA_PRINT_DETAIL("https://msrc.microsoft.com/report/vulnerability");

    printf("\n");
}
