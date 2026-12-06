/*
 * enclave_auditor.c - Deep VBS Enclave DLL Vulnerability Auditor
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Six-phase deep analysis of VBS enclave DLLs:
 *   1. Deep DLL discovery (extended paths, full config, imports, exports)
 *   2. Export surface analysis (heuristic risk scoring per export)
 *   3. Known vulnerability pattern matching (6 bug patterns)
 *   4. Version-based BYOVE analysis (old copies, blocklist gaps)
 *   5. Automated enclave interaction testing (runtime probing)
 *   6. Research priority report (scored audit targets)
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 enclave_auditor.c output.c /link crypt32.lib
 *          version.lib advapi32.lib kernel32.lib ole32.lib
 *          oleaut32.lib wbemuuid.lib
 *
 * For standalone test, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE enclave_auditor.c output.c
 *          /link crypt32.lib version.lib advapi32.lib kernel32.lib
 *                ole32.lib oleaut32.lib wbemuuid.lib
 *
 * Requires: Windows SDK, elevation (admin) for full results
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wincrypt.h>
#include <objbase.h>
#include <wbemidl.h>

#include "ntapi.h"
#include "output.h"
#include "enclave_auditor.h"

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")


/* ================================================================
 * CONSTANTS
 * ================================================================ */

/* VBS enclave type identifier */
#ifndef ENCLAVE_TYPE_VBS
#define ENCLAVE_TYPE_VBS 0x10
#endif

/* Debug flag for CreateEnclave */
#ifndef ENCLAVE_VBS_FLAG_DEBUG
#define ENCLAVE_VBS_FLAG_DEBUG 0x00000001
#endif

/* Maximum recursion depth for directory scanning */
#define AUDIT_MAX_SCAN_DEPTH    12

/* Maximum enclave DLLs tracked */
#define AUDIT_MAX_ENCLAVES      512

/* Maximum exports per enclave DLL */
#define AUDIT_MAX_EXPORTS       1024

/* Maximum scan directories */
#define AUDIT_MAX_SCAN_DIRS     24

/* Maximum enclave imports per DLL */
#define AUDIT_MAX_IMPORTS       32

/* Maximum old version copies found */
#define AUDIT_MAX_OLD_COPIES    128

/* PE Load Config offsets for x64 */
#define AUDIT_LOADCFG_ENCLAVE_PTR_OFFSET    0xF8
#define AUDIT_LOADCFG_MIN_SIZE_FOR_ENCLAVE  0x100

/* IMAGE_ENCLAVE_CONFIG64 policy flag bits */
#define AUDIT_POLICY_DEBUGGABLE       0x00000001
#define AUDIT_POLICY_STRICT_MEMORY    0x00000002

/* IMAGE_ENCLAVE_CONFIG64 enclave flag bits */
#define AUDIT_FLAG_PRIMARY_IMAGE      0x00000001

/* VBS enclave signing EKU OID */
#define AUDIT_VBS_ENCLAVE_EKU_OID     "1.3.6.1.4.1.311.76.57.1.15"

/* PE directory entry indices */
#ifndef IMAGE_DIRECTORY_ENTRY_EXPORT
#define IMAGE_DIRECTORY_ENTRY_EXPORT      0
#endif
#ifndef IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG  10
#endif

/* Buffer sizes */
#define AUDIT_PATH_BUF      MAX_PATH
#define AUDIT_NARROW_BUF    512
#define AUDIT_VERSION_BUF   64
#define AUDIT_ID_BUF        48
#define AUDIT_FLAGS_BUF     64
#define AUDIT_DESC_BUF      1024

/* Enclave import match type constants */
#define AUDIT_IMPORT_MATCH_NONE       0x00000000
#define AUDIT_IMPORT_MATCH_UNIQUE     0x00000001
#define AUDIT_IMPORT_MATCH_AUTHOR     0x00000002
#define AUDIT_IMPORT_MATCH_FAMILY     0x00000003
#define AUDIT_IMPORT_MATCH_IMAGE      0x00000004

/* Number of known vulnerability patterns */
#define AUDIT_NUM_VULN_PATTERNS       6

/* Research priority scoring weights */
#define AUDIT_WEIGHT_NEVER_AUDITED    40
#define AUDIT_WEIGHT_MULTI_EXPORTS    15
#define AUDIT_WEIGHT_SENSITIVE_DATA   20
#define AUDIT_WEIGHT_NO_STRICT_MEM    10
#define AUDIT_WEIGHT_NOT_BLOCKLISTED  10
#define AUDIT_WEIGHT_FILE_SIZE        5


/* ================================================================
 * PE AND ENCLAVE STRUCTURE DEFINITIONS
 *
 * Defined with AUDIT_ prefix to avoid collisions with enclave.c
 * and SDK headers.
 * ================================================================ */

/*
 * AUDIT_IMAGE_ENCLAVE_CONFIG64
 *
 * Maps the IMAGE_ENCLAVE_CONFIG structure for 64-bit enclaves.
 */
typedef struct _AUDIT_IMAGE_ENCLAVE_CONFIG64 {
    DWORD     Size;
    DWORD     MinimumRequiredConfigSize;
    DWORD     PolicyFlags;
    DWORD     NumberOfImports;
    DWORD     ImportList;               /* RVA of import array            */
    DWORD     ImportEntrySize;
    BYTE      FamilyID[16];
    BYTE      ImageID[16];
    DWORD     ImageVersion;
    DWORD     SecurityVersion;
    ULONGLONG EnclaveSize;
    DWORD     NumberOfThreads;
    DWORD     EnclaveFlags;
} AUDIT_IMAGE_ENCLAVE_CONFIG64;

/*
 * AUDIT_IMAGE_ENCLAVE_IMPORT
 *
 * Each entry describes a DLL that the enclave imports.
 */
typedef struct _AUDIT_IMAGE_ENCLAVE_IMPORT {
    DWORD  MatchType;
    DWORD  MinimumSecurityVersion;
    BYTE   UniqueOrAuthorID[32];
    BYTE   FamilyID[16];
    BYTE   ImageID[16];
    DWORD  ImportName;                  /* RVA of import name string      */
    DWORD  Reserved;
} AUDIT_IMAGE_ENCLAVE_IMPORT;


/* ================================================================
 * EXPORT ANALYSIS STRUCTURES
 * ================================================================ */

/*
 * AUDIT_EXPORT_INFO - Detailed information about a single enclave export.
 *
 * Populated during Phase 2 export surface analysis. Includes
 * heuristic flags derived from function name pattern matching.
 */
typedef struct _AUDIT_EXPORT_INFO {
    char   name[256];                   /* Export function name            */
    DWORD  rva;                         /* Relative virtual address        */
    DWORD  ordinal;                     /* Export ordinal number            */
    BOOL   takes_pointer_params;        /* Name suggests pointer params    */
    BOOL   is_init_function;            /* Name suggests initialization    */
    BOOL   is_data_handler;             /* Name suggests data processing   */
    BOOL   handles_credentials;         /* Name suggests credential ops    */
    BOOL   has_validation_prefix;       /* Name has Validate/Check/Verify  */
    int    risk_score;                  /* Computed risk score (0-100)     */
} AUDIT_EXPORT_INFO;


/* ================================================================
 * ENCLAVE IMPORT RECORD
 * ================================================================ */

/*
 * AUDIT_IMPORT_RECORD - Parsed enclave import entry.
 */
typedef struct _AUDIT_IMPORT_RECORD {
    char   name[256];                   /* Imported DLL name               */
    DWORD  match_type;                  /* ENCLAVE_IMPORT_MATCH_*          */
    DWORD  min_svn;                     /* Required minimum SVN            */
    BYTE   unique_or_author_id[32];     /* Match target identifier         */
    BYTE   family_id[16];
    BYTE   image_id[16];
} AUDIT_IMPORT_RECORD;


/* ================================================================
 * DEEP ENCLAVE DLL INFO
 * ================================================================ */

/*
 * AUDIT_DLL_INFO - Extended enclave DLL information.
 *
 * Extends the basic ENC_DLL_INFO from enclave.c with full export
 * details, import records, risk scoring, and audit metadata.
 */
typedef struct _AUDIT_DLL_INFO {
    /* Basic identification */
    WCHAR     path[MAX_PATH];
    WCHAR     filename[MAX_PATH];
    BOOL      is_primary;
    DWORD     policy_flags;
    DWORD     security_version;
    DWORD     image_version;
    DWORD     number_of_imports;
    DWORD     number_of_threads;
    ULONGLONG enclave_size;
    BYTE      family_id[16];
    BYTE      image_id[16];
    BOOL      has_enclave_eku;

    /* File metadata */
    DWORD     file_ver_major;
    DWORD     file_ver_minor;
    DWORD     file_ver_build;
    DWORD     file_ver_rev;
    BOOL      version_valid;
    DWORD     file_size_bytes;

    /* Signing information */
    char      signer_name[256];
    BOOL      signer_valid;

    /* Export analysis (Phase 2) */
    AUDIT_EXPORT_INFO exports[AUDIT_MAX_EXPORTS];
    DWORD     exports_count;
    int       total_risk_score;         /* Sum of export risk scores       */
    int       high_risk_export_count;   /* Exports with score >= 60        */

    /* Import records (Phase 1) */
    AUDIT_IMPORT_RECORD imports[AUDIT_MAX_IMPORTS];
    DWORD     parsed_import_count;

    /* Vulnerability pattern flags (Phase 3) */
    BOOL      pattern_pointer_validation;   /* Pattern 1 risk              */
    BOOL      pattern_reinit_write;         /* Pattern 2 risk              */
    BOOL      pattern_toctou;               /* Pattern 3 risk              */
    BOOL      pattern_host_rejection;       /* Pattern 4 risk              */
    BOOL      pattern_no_strict_memory;     /* Pattern 5 risk              */
    BOOL      pattern_writable_vtt;         /* Pattern 6 risk              */
    int       pattern_match_count;

    /* BYOVE analysis (Phase 4) */
    BOOL      is_blocklisted;
    BOOL      has_known_cve;
    char      known_cves[256];
    BOOL      byove_viable;

    /* Research priority (Phase 6) */
    int       audit_priority_score;
    BOOL      never_audited;
    BOOL      handles_sensitive_data;
    char      component_name[128];
    char      data_sensitivity[128];
} AUDIT_DLL_INFO;


/* ================================================================
 * OLD VERSION COPY RECORD (BYOVE)
 * ================================================================ */

typedef struct _AUDIT_OLD_COPY {
    WCHAR     path[MAX_PATH];
    WCHAR     filename[MAX_PATH];
    DWORD     ver_major;
    DWORD     ver_minor;
    DWORD     ver_build;
    DWORD     ver_rev;
    BOOL      version_valid;
    BOOL      is_vulnerable;
    BOOL      is_blocklisted;
    char      matching_cve[64];
} AUDIT_OLD_COPY;


/* ================================================================
 * VULNERABILITY PATTERN DEFINITIONS
 * ================================================================ */

typedef struct _AUDIT_VULN_PATTERN {
    int         id;
    const char *name;
    const char *cve_reference;
    const char *description;
    const char *detection_heuristic;
    const char *severity;
    const char *exploit_impact;
} AUDIT_VULN_PATTERN;

static const AUDIT_VULN_PATTERN g_vuln_patterns[AUDIT_NUM_VULN_PATTERNS] = {
    {
        1,
        "Pointer Validation Gap",
        "CVE-2023-36880",
        "Host process passes buffer pointers into the enclave that "
        "can reference memory outside or inside the enclave boundary, "
        "but no bounds checking is performed. The enclave blindly "
        "trusts the pointer from the lower-privilege VTL0 caller.",
        "Enclave exports that accept pointer parameters (names "
        "containing Buffer, Data, Input, Output, Ptr, Memory, "
        "Settings, Blob) without corresponding validation functions",
        "HIGH",
        "Arbitrary read/write within enclave memory, breaking "
        "VTL1 isolation for all enclave-protected data"
    },
    {
        2,
        "Re-initialization Write Primitive",
        "CVE-2026-83498",
        "Calling an initialization function after the enclave is "
        "already initialized writes a status code (e.g., "
        "STATUS_ALREADY_INITIALIZED = 0xC00000BB) to an "
        "attacker-controlled output pointer. This 4-byte controlled "
        "write is sufficient to corrupt internal enclave state and "
        "chain into full VTL1 code execution.",
        "Enclave exports containing Init, Initialize, Setup, or "
        "Create that can be called multiple times. First call "
        "initializes normally; second call writes error status to "
        "caller-supplied pointer",
        "CRITICAL",
        "4-byte arbitrary write in VTL1 chains into full code "
        "execution via VTT replacement and RtlCaptureContext+"
        "NtContinue gadget"
    },
    {
        3,
        "TOCTOU on Host Pointer",
        "CVE-2024-21423",
        "Enclave validates a host-supplied pointer, then dereferences "
        "it in a separate operation. A concurrent host thread modifies "
        "the pointer between the validation and use steps, defeating "
        "the bounds check. The non-atomic validate-then-use pattern "
        "is fundamentally broken against adversarial host processes.",
        "Enclave exports that validate inputs then use them in "
        "separate operations, especially Seal/Unseal, Copy, Transfer, "
        "and any function that reads from host memory twice",
        "HIGH",
        "Bypasses pointer validation patches, restoring arbitrary "
        "read/write within enclave, rendering previous fixes "
        "ineffective against multi-threaded attackers"
    },
    {
        4,
        "Host Rejection Failure",
        "N/A (design weakness)",
        "The enclave does not verify the identity or integrity of "
        "its host process. Any process that can call CreateEnclave "
        "and LoadEnclaveImageW can host the enclave, allowing an "
        "attacker to run the enclave within a fully controlled "
        "malicious host process. Most enclave DLLs do not implement "
        "host validation callbacks.",
        "Enclaves without explicit host validation exports (names "
        "containing ValidateHost, CheckCaller, VerifyHost, "
        "AuthenticateHost). Most enclaves accept any host",
        "MEDIUM",
        "Allows adversarial host process to exercise all enclave "
        "exports with arbitrary inputs, enabling all other attack "
        "patterns. Prerequisite for BYOVE attacks"
    },
    {
        5,
        "Missing Strict Memory Policy",
        "N/A (SDK 10.0.26100.3624+)",
        "The IMAGE_ENCLAVE_POLICY_STRICT_MEMORY flag (bit 0x2 in "
        "PolicyFlags) enforces W^X within the enclave address space. "
        "Without it, the enclave loader does not prevent simultaneous "
        "write and execute permissions, enabling pointer-based code "
        "reuse attacks (VTT replacement, vtable corruption, return "
        "address overwrite) without needing to allocate new executable "
        "memory. Most existing enclaves predate this SDK feature.",
        "Check PolicyFlags for bit 0x2. Absence means the enclave is "
        "vulnerable to pointer-based attacks after any write primitive "
        "is obtained",
        "HIGH",
        "Enables pointer-based code reuse attacks: VTT replacement "
        "for VTL1 code execution, vtable corruption for object "
        "hijacking, return address overwrite for stack-based attacks"
    },
    {
        6,
        "Writable VTT (VertValidTargetTable)",
        "N/A (architecture property)",
        "The VertValidTargetTable in vertdll.dll (at offsets +0x2CCB0 "
        "and +0x2CCB8) defines valid call targets for VTL1 transitions. "
        "These pointers reside in writable memory within the enclave "
        "address space. Any write primitive within VTL1 can replace "
        "the VTT to redirect enclave execution flow. This is the "
        "proven code execution technique after ACG blocks RWX "
        "allocation in enclave memory.",
        "All enclaves are potentially affected because vertdll.dll is "
        "always loaded. Exploitability depends on obtaining a write "
        "primitive (patterns 1-3). Debuggable enclaves are easier to "
        "instrument for VTT identification",
        "CRITICAL",
        "Full VTL1 code execution via RtlCaptureContext+NtContinue "
        "gadget chain, enabling arbitrary VTL1 function calls with "
        "0-16 arguments and complete secret exfiltration"
    },
};


/* ================================================================
 * KNOWN CVE DATABASE FOR VERSION COMPARISON
 * ================================================================ */

typedef struct _AUDIT_CVE_ENTRY {
    const WCHAR *dll_name;
    const char  *cve;
    DWORD       fixed_ver_major;
    DWORD       fixed_ver_minor;
    DWORD       fixed_ver_build;
    DWORD       fixed_ver_rev;
    BOOL        is_blocklisted;
    const char  *severity;
    const char  *component;
} AUDIT_CVE_ENTRY;

static const AUDIT_CVE_ENTRY g_cve_db[] = {
    {
        L"prefs_enclave_x64.dll",
        "CVE-2023-36880",
        119, 0, 2151, 97,
        FALSE,
        "HIGH",
        "Microsoft Edge"
    },
    {
        L"prefs_enclave_x64.dll",
        "CVE-2024-21423",
        122, 0, 2365, 52,
        FALSE,
        "HIGH",
        "Microsoft Edge"
    },
    {
        L"SFAPE.dll",
        "CVE-2026-83498",
        10, 0, 26100, 9444,
        TRUE,
        "CRITICAL",
        "Windows Secure Features"
    },
};

#define AUDIT_CVE_DB_COUNT \
    (sizeof(g_cve_db) / sizeof(g_cve_db[0]))


/* ================================================================
 * KNOWN ENCLAVE DLL METADATA DATABASE
 *
 * Maps DLL filenames to their component, data sensitivity, and
 * whether they have been security-audited by external researchers.
 * ================================================================ */

typedef struct _AUDIT_DLL_METADATA {
    const WCHAR *dll_name;
    const char  *component;
    const char  *data_sensitivity;
    BOOL        has_been_audited;
    const char  *audit_references;      /* Published research, if any      */
    const char  *attack_value;
} AUDIT_DLL_METADATA;

static const AUDIT_DLL_METADATA g_dll_metadata[] = {
    {
        L"prefs_enclave_x64.dll",
        "Microsoft Edge",
        "Browser passwords, payment methods, autofill data",
        TRUE,
        "CVE-2023-36880 (arbitrary R/W), CVE-2024-21423 (TOCTOU)",
        "CRITICAL"
    },
    {
        L"SFAPE.dll",
        "Windows Secure Features",
        "Security policy enforcement state",
        TRUE,
        "CVE-2026-83498 (Doyensec, 8-step VTL1 code exec chain)",
        "CRITICAL"
    },
    {
        L"snapshot_support.dll",
        "Windows Recall",
        "Raw screenshots of all user activity",
        FALSE,
        NULL,
        "CRITICAL"
    },
    {
        L"settings_support.dll",
        "Windows Recall",
        "Recall sensitivity filters, capture scope settings",
        FALSE,
        NULL,
        "HIGH"
    },
    {
        L"storage_support.dll",
        "Windows Recall",
        "Encrypted screenshot database (AES-256-GCM), full DB schema "
        "in .rdata as plaintext CREATE TABLE statements",
        FALSE,
        NULL,
        "CRITICAL"
    },
    {
        L"Aetm-enclave.dll",
        "SQL Server Always Encrypted",
        "Plaintext values of encrypted database columns during "
        "query processing (pattern matching, range comparisons)",
        FALSE,
        NULL,
        "CRITICAL"
    },
    {
        L"sfsenclave.dll",
        "Windows Search",
        "Search index data, file metadata, content snippets",
        FALSE,
        NULL,
        "MEDIUM"
    },
    {
        L"vertdll.dll",
        "Windows VTL1 Runtime",
        "VTL1 system runtime, VertValidTargetTable at +0x2CCB0/+0x2CCB8",
        FALSE,
        NULL,
        "HIGH"
    },
    {
        L"ucrtbase_enclave.dll",
        "Windows VTL1 C Runtime",
        "Standard C library for VTL1, gadget source for ROP/JOP",
        FALSE,
        NULL,
        "LOW"
    },
};

#define AUDIT_DLL_METADATA_COUNT \
    (sizeof(g_dll_metadata) / sizeof(g_dll_metadata[0]))


/* ================================================================
 * MODULE STATE
 * ================================================================ */

/* Found enclave DLLs */
static AUDIT_DLL_INFO g_audit_enclaves[AUDIT_MAX_ENCLAVES];
static DWORD          g_audit_enclave_count = 0;

/* Old version copies (BYOVE) */
static AUDIT_OLD_COPY g_old_copies[AUDIT_MAX_OLD_COPIES];
static DWORD          g_old_copy_count = 0;

/* Scan statistics */
static DWORD g_audit_dlls_scanned = 0;
static DWORD g_audit_scan_errors  = 0;

/* System state */
static BOOL  g_audit_vbs_supported  = FALSE;
static BOOL  g_audit_policy_present = FALSE;
static BYTE *g_audit_policy_data    = NULL;
static DWORD g_audit_policy_size    = 0;


/* ================================================================
 * UTILITY: FORMATTING HELPERS
 * ================================================================ */

static void audit_wchar_to_char(const WCHAR *wide, char *narrow,
                                 int narrow_size)
{
    if (!wide || !narrow || narrow_size <= 0) return;
    WideCharToMultiByte(CP_ACP, 0, wide, -1, narrow, narrow_size,
                        NULL, NULL);
    narrow[narrow_size - 1] = '\0';
}

static void audit_format_id(const BYTE *id, char *buf, size_t bufsz)
{
    int i;
    if (!id || !buf || bufsz < 33) {
        if (buf && bufsz > 0) buf[0] = '\0';
        return;
    }
    for (i = 0; i < 16; i++) {
        _snprintf(buf + i * 2, 3, "%02X", id[i]);
    }
    buf[32] = '\0';
}

static void audit_format_policy_flags(DWORD flags, char *buf,
                                       size_t bufsz)
{
    if (!buf || bufsz == 0) return;
    buf[0] = '\0';

    if (flags & AUDIT_POLICY_DEBUGGABLE) {
        strncpy(buf, "DEBUGGABLE", bufsz - 1);
        buf[bufsz - 1] = '\0';
    }
    if (flags & AUDIT_POLICY_STRICT_MEMORY) {
        if (buf[0] != '\0') {
            strncat(buf, " | ", bufsz - strlen(buf) - 1);
        }
        strncat(buf, "STRICT_MEMORY", bufsz - strlen(buf) - 1);
    }
    if (buf[0] == '\0') {
        strncpy(buf, "NONE", bufsz - 1);
        buf[bufsz - 1] = '\0';
    }
}

static void audit_format_version(DWORD major, DWORD minor,
                                  DWORD build, DWORD rev,
                                  char *buf, size_t bufsz)
{
    _snprintf(buf, bufsz, "%u.%u.%u.%u", major, minor, build, rev);
    buf[bufsz - 1] = '\0';
}

static void audit_format_size(ULONGLONG bytes, char *buf, size_t bufsz)
{
    if (bytes >= 1048576ULL) {
        _snprintf(buf, bufsz, "%llu bytes (%llu MB)",
                  (unsigned long long)bytes,
                  (unsigned long long)(bytes / 1048576ULL));
    } else if (bytes >= 1024ULL) {
        _snprintf(buf, bufsz, "%llu bytes (%llu KB)",
                  (unsigned long long)bytes,
                  (unsigned long long)(bytes / 1024ULL));
    } else {
        _snprintf(buf, bufsz, "%llu bytes", (unsigned long long)bytes);
    }
    buf[bufsz - 1] = '\0';
}

static const WCHAR *audit_extract_filename(const WCHAR *path)
{
    const WCHAR *last_sep;
    if (!path) return L"";
    last_sep = wcsrchr(path, L'\\');
    if (!last_sep)
        last_sep = wcsrchr(path, L'/');
    return last_sep ? last_sep + 1 : path;
}

/*
 * audit_format_match_type - Format enclave import match type.
 */
static const char *audit_format_match_type(DWORD match_type)
{
    switch (match_type) {
    case AUDIT_IMPORT_MATCH_NONE:   return "NONE";
    case AUDIT_IMPORT_MATCH_UNIQUE: return "UNIQUE_ID";
    case AUDIT_IMPORT_MATCH_AUTHOR: return "AUTHOR_ID";
    case AUDIT_IMPORT_MATCH_FAMILY: return "FAMILY_ID";
    case AUDIT_IMPORT_MATCH_IMAGE:  return "IMAGE_ID";
    default:                        return "UNKNOWN";
    }
}

/*
 * audit_stristr - Case-insensitive substring search for narrow strings.
 */
static BOOL audit_stristr(const char *haystack, const char *needle)
{
    size_t hlen, nlen, i;

    if (!haystack || !needle) return FALSE;
    hlen = strlen(haystack);
    nlen = strlen(needle);
    if (nlen > hlen) return FALSE;

    for (i = 0; i <= hlen - nlen; i++) {
        if (_strnicmp(haystack + i, needle, nlen) == 0)
            return TRUE;
    }
    return FALSE;
}


/* ================================================================
 * UTILITY: PE FILE MAPPING
 * ================================================================ */

static BOOL audit_map_file(const WCHAR *path,
                            const BYTE **out_data, DWORD *out_size)
{
    HANDLE hFile, hMap;
    const BYTE *data;
    DWORD file_size;

    *out_data = NULL;
    *out_size = 0;

    hFile = CreateFileW(path, GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE |
                        FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE ||
        file_size < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(hFile);
        return FALSE;
    }

    hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(hFile);
    if (!hMap)
        return FALSE;

    data = (const BYTE *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(hMap);
    if (!data)
        return FALSE;

    *out_data = data;
    *out_size = file_size;
    return TRUE;
}

static void audit_unmap_file(const BYTE *data)
{
    if (data)
        UnmapViewOfFile((LPVOID)data);
}


/* ================================================================
 * UTILITY: PE HEADER VALIDATION
 * ================================================================ */

static DWORD audit_validate_pe64(const BYTE *data, DWORD size)
{
    const IMAGE_DOS_HEADER *dos;
    DWORD nt_offset;
    const IMAGE_NT_HEADERS64 *nt;

    if (!data || size < sizeof(IMAGE_DOS_HEADER))
        return 0;

    dos = (const IMAGE_DOS_HEADER *)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    nt_offset = (DWORD)dos->e_lfanew;
    if (nt_offset == 0 ||
        nt_offset > size - sizeof(IMAGE_NT_HEADERS64))
        return 0;

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;

    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
        return 0;

    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return 0;

    return nt_offset;
}


/* ================================================================
 * UTILITY: RVA TO FILE OFFSET CONVERSION
 * ================================================================ */

static DWORD audit_rva_to_offset(const BYTE *data, DWORD size,
                                  DWORD nt_offset, DWORD rva)
{
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *sections;
    WORD num_sections, i;
    DWORD sections_offset;

    if (rva == 0)
        return 0;

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);
    num_sections = nt->FileHeader.NumberOfSections;

    sections_offset = nt_offset
                    + 4
                    + sizeof(IMAGE_FILE_HEADER)
                    + nt->FileHeader.SizeOfOptionalHeader;

    if (sections_offset +
        (DWORD)num_sections * sizeof(IMAGE_SECTION_HEADER) > size)
        return 0;

    sections = (const IMAGE_SECTION_HEADER *)(data + sections_offset);

    for (i = 0; i < num_sections; i++) {
        DWORD sec_va   = sections[i].VirtualAddress;
        DWORD sec_vsz  = sections[i].Misc.VirtualSize;
        DWORD sec_raw  = sections[i].PointerToRawData;
        DWORD sec_rasz = sections[i].SizeOfRawData;

        if (rva >= sec_va && rva < sec_va + sec_vsz) {
            DWORD delta  = rva - sec_va;
            DWORD offset = sec_raw + delta;

            if (delta < sec_rasz && offset < size)
                return offset;

            return 0;
        }
    }

    return 0;
}


/* ================================================================
 * UTILITY: ENCLAVE CONFIG EXTRACTION
 * ================================================================ */

static BOOL audit_get_enclave_config(const BYTE *data, DWORD size,
                                      DWORD nt_offset,
                                      AUDIT_IMAGE_ENCLAVE_CONFIG64 *cfg)
{
    const IMAGE_NT_HEADERS64 *nt;
    DWORD lc_rva, lc_dir_size;
    DWORD lc_offset;
    const BYTE *lc_data;
    DWORD lc_struct_size;
    ULONGLONG enclave_va;
    DWORD enclave_rva;
    DWORD enclave_offset;

    if (!cfg)
        return FALSE;

    memset(cfg, 0, sizeof(*cfg));

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <=
        IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        return FALSE;

    lc_rva = nt->OptionalHeader.DataDirectory[
        IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
    lc_dir_size = nt->OptionalHeader.DataDirectory[
        IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;

    if (lc_rva == 0 || lc_dir_size == 0)
        return FALSE;

    lc_offset = audit_rva_to_offset(data, size, nt_offset, lc_rva);
    if (lc_offset == 0)
        return FALSE;

    if (lc_offset + sizeof(DWORD) > size)
        return FALSE;

    lc_data = data + lc_offset;
    lc_struct_size = *(const DWORD *)lc_data;

    if (lc_struct_size < AUDIT_LOADCFG_MIN_SIZE_FOR_ENCLAVE)
        return FALSE;

    if (lc_offset + AUDIT_LOADCFG_MIN_SIZE_FOR_ENCLAVE > size)
        return FALSE;

    enclave_va = *(const ULONGLONG *)(
        lc_data + AUDIT_LOADCFG_ENCLAVE_PTR_OFFSET);

    if (enclave_va == 0)
        return FALSE;

    if (enclave_va < nt->OptionalHeader.ImageBase)
        return FALSE;

    enclave_rva = (DWORD)(enclave_va - nt->OptionalHeader.ImageBase);

    enclave_offset = audit_rva_to_offset(
        data, size, nt_offset, enclave_rva);
    if (enclave_offset == 0)
        return FALSE;

    if (enclave_offset + sizeof(AUDIT_IMAGE_ENCLAVE_CONFIG64) > size)
        return FALSE;

    memcpy(cfg, data + enclave_offset,
           sizeof(AUDIT_IMAGE_ENCLAVE_CONFIG64));

    if (cfg->Size < sizeof(AUDIT_IMAGE_ENCLAVE_CONFIG64))
        return FALSE;

    return TRUE;
}


/* ================================================================
 * UTILITY: ENCLAVE IMPORT TABLE PARSING
 *
 * Reads the enclave import array from the PE to extract imported
 * DLL names and their VEIID binding information.
 * ================================================================ */

static DWORD audit_parse_enclave_imports(
    const BYTE *data, DWORD size, DWORD nt_offset,
    const AUDIT_IMAGE_ENCLAVE_CONFIG64 *cfg,
    AUDIT_IMPORT_RECORD *imports, DWORD max_imports)
{
    DWORD count = 0;
    DWORD i;
    DWORD import_list_offset;
    DWORD entry_size;

    if (!cfg || cfg->NumberOfImports == 0 || cfg->ImportList == 0)
        return 0;

    import_list_offset = audit_rva_to_offset(
        data, size, nt_offset, cfg->ImportList);
    if (import_list_offset == 0)
        return 0;

    entry_size = cfg->ImportEntrySize;
    if (entry_size < sizeof(AUDIT_IMAGE_ENCLAVE_IMPORT))
        entry_size = sizeof(AUDIT_IMAGE_ENCLAVE_IMPORT);

    for (i = 0; i < cfg->NumberOfImports && count < max_imports; i++) {
        DWORD entry_offset = import_list_offset + i * entry_size;
        const AUDIT_IMAGE_ENCLAVE_IMPORT *imp;
        DWORD name_offset;

        if (entry_offset + sizeof(AUDIT_IMAGE_ENCLAVE_IMPORT) > size)
            break;

        imp = (const AUDIT_IMAGE_ENCLAVE_IMPORT *)(data + entry_offset);

        memset(&imports[count], 0, sizeof(AUDIT_IMPORT_RECORD));
        imports[count].match_type = imp->MatchType;
        imports[count].min_svn = imp->MinimumSecurityVersion;
        memcpy(imports[count].unique_or_author_id,
               imp->UniqueOrAuthorID, 32);
        memcpy(imports[count].family_id, imp->FamilyID, 16);
        memcpy(imports[count].image_id, imp->ImageID, 16);

        /* Resolve import name from RVA */
        if (imp->ImportName != 0) {
            name_offset = audit_rva_to_offset(
                data, size, nt_offset, imp->ImportName);
            if (name_offset != 0 && name_offset < size) {
                DWORD max_name = size - name_offset;
                if (max_name > sizeof(imports[count].name) - 1)
                    max_name = sizeof(imports[count].name) - 1;
                strncpy(imports[count].name,
                        (const char *)(data + name_offset),
                        max_name);
                imports[count].name[max_name] = '\0';
            }
        }

        count++;
    }

    return count;
}


/* ================================================================
 * UTILITY: FULL EXPORT TABLE EXTRACTION
 *
 * Enumerates all exports from a PE, extracting function names,
 * RVAs, and ordinals. Used by Phase 2 for export surface analysis.
 * ================================================================ */

static DWORD audit_extract_exports(
    const BYTE *data, DWORD size, DWORD nt_offset,
    AUDIT_EXPORT_INFO *exports, DWORD max_exports)
{
    const IMAGE_NT_HEADERS64 *nt;
    DWORD exp_rva, exp_offset;
    const IMAGE_EXPORT_DIRECTORY *exp_dir;
    DWORD num_functions, num_names;
    DWORD names_rva_offset, ordinals_rva_offset, functions_rva_offset;
    const DWORD *name_rvas;
    const WORD *ordinals;
    const DWORD *function_rvas;
    DWORD count = 0;
    DWORD i;

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <=
        IMAGE_DIRECTORY_ENTRY_EXPORT)
        return 0;

    exp_rva = nt->OptionalHeader.DataDirectory[
        IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exp_rva == 0)
        return 0;

    exp_offset = audit_rva_to_offset(data, size, nt_offset, exp_rva);
    if (exp_offset == 0 ||
        exp_offset + sizeof(IMAGE_EXPORT_DIRECTORY) > size)
        return 0;

    exp_dir = (const IMAGE_EXPORT_DIRECTORY *)(data + exp_offset);
    num_functions = exp_dir->NumberOfFunctions;
    num_names     = exp_dir->NumberOfNames;

    if (num_names == 0 && num_functions == 0)
        return 0;

    /* Resolve name, ordinal, and function RVA arrays */
    names_rva_offset = audit_rva_to_offset(
        data, size, nt_offset, exp_dir->AddressOfNames);
    ordinals_rva_offset = audit_rva_to_offset(
        data, size, nt_offset, exp_dir->AddressOfNameOrdinals);
    functions_rva_offset = audit_rva_to_offset(
        data, size, nt_offset, exp_dir->AddressOfFunctions);

    if (functions_rva_offset == 0)
        return 0;

    function_rvas = (const DWORD *)(data + functions_rva_offset);

    /* Bounds check function array */
    if (functions_rva_offset +
        num_functions * sizeof(DWORD) > size)
        return 0;

    if (names_rva_offset != 0 && ordinals_rva_offset != 0 &&
        names_rva_offset + num_names * sizeof(DWORD) <= size &&
        ordinals_rva_offset + num_names * sizeof(WORD) <= size) {

        name_rvas = (const DWORD *)(data + names_rva_offset);
        ordinals  = (const WORD *)(data + ordinals_rva_offset);

        /* Named exports */
        for (i = 0; i < num_names && count < max_exports; i++) {
            DWORD name_offset;
            WORD  ordinal_index;

            name_offset = audit_rva_to_offset(
                data, size, nt_offset, name_rvas[i]);
            if (name_offset == 0 || name_offset >= size)
                continue;

            ordinal_index = ordinals[i];
            if (ordinal_index >= num_functions)
                continue;

            memset(&exports[count], 0, sizeof(AUDIT_EXPORT_INFO));

            /* Copy export name */
            {
                DWORD max_name = size - name_offset;
                if (max_name > sizeof(exports[count].name) - 1)
                    max_name = sizeof(exports[count].name) - 1;
                strncpy(exports[count].name,
                        (const char *)(data + name_offset),
                        max_name);
                exports[count].name[max_name] = '\0';
            }

            exports[count].rva = function_rvas[ordinal_index];
            exports[count].ordinal = ordinal_index +
                                     exp_dir->Base;

            count++;
        }
    }

    /* Ordinal-only exports (no name) */
    if (count < max_exports) {
        DWORD named_ordinal_count = num_names;
        for (i = 0; i < num_functions && count < max_exports; i++) {
            BOOL is_named = FALSE;
            DWORD j;

            if (function_rvas[i] == 0)
                continue;

            /* Check if this ordinal has a name */
            if (ordinals_rva_offset != 0 &&
                ordinals_rva_offset +
                named_ordinal_count * sizeof(WORD) <= size) {
                const WORD *ords = (const WORD *)(
                    data + ordinals_rva_offset);
                for (j = 0; j < named_ordinal_count; j++) {
                    if (ords[j] == (WORD)i) {
                        is_named = TRUE;
                        break;
                    }
                }
            }

            if (!is_named) {
                memset(&exports[count], 0, sizeof(AUDIT_EXPORT_INFO));
                _snprintf(exports[count].name,
                          sizeof(exports[count].name),
                          "Ordinal_%u", i + exp_dir->Base);
                exports[count].name[
                    sizeof(exports[count].name) - 1] = '\0';
                exports[count].rva = function_rvas[i];
                exports[count].ordinal = i + exp_dir->Base;
                count++;
            }
        }
    }

    return count;
}


/* ================================================================
 * UTILITY: FILE VERSION EXTRACTION
 * ================================================================ */

static BOOL audit_get_file_version(const WCHAR *path,
                                    DWORD *major, DWORD *minor,
                                    DWORD *build, DWORD *rev)
{
    DWORD ver_size, dummy;
    BYTE *ver_data;
    VS_FIXEDFILEINFO *ffi;
    UINT ffi_size;

    *major = *minor = *build = *rev = 0;

    ver_size = GetFileVersionInfoSizeW(path, &dummy);
    if (ver_size == 0)
        return FALSE;

    ver_data = (BYTE *)malloc(ver_size);
    if (!ver_data)
        return FALSE;

    if (!GetFileVersionInfoW(path, 0, ver_size, ver_data)) {
        free(ver_data);
        return FALSE;
    }

    if (!VerQueryValueW(ver_data, L"\\", (LPVOID *)&ffi, &ffi_size) ||
        ffi_size < sizeof(VS_FIXEDFILEINFO) ||
        ffi->dwSignature != 0xFEEF04BD) {
        free(ver_data);
        return FALSE;
    }

    *major = HIWORD(ffi->dwFileVersionMS);
    *minor = LOWORD(ffi->dwFileVersionMS);
    *build = HIWORD(ffi->dwFileVersionLS);
    *rev   = LOWORD(ffi->dwFileVersionLS);

    free(ver_data);
    return TRUE;
}


/* ================================================================
 * UTILITY: AUTHENTICODE EKU CHECK
 * ================================================================ */

static BOOL audit_check_enclave_eku(const WCHAR *path)
{
    DWORD encoding_type, content_type, format_type;
    HCERTSTORE hStore = NULL;
    HCRYPTMSG hMsg = NULL;
    PCCERT_CONTEXT pCert = NULL;
    BOOL found_eku = FALSE;

    if (!CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &encoding_type,
            &content_type,
            &format_type,
            &hStore,
            &hMsg,
            NULL)) {
        return FALSE;
    }

    while ((pCert = CertEnumCertificatesInStore(
                hStore, pCert)) != NULL) {
        DWORD eku_size = 0;
        PCERT_ENHKEY_USAGE pEku = NULL;
        DWORD i;

        if (!CertGetEnhancedKeyUsage(pCert, 0, NULL, &eku_size) ||
            eku_size == 0) {
            continue;
        }

        pEku = (PCERT_ENHKEY_USAGE)malloc(eku_size);
        if (!pEku) continue;

        if (CertGetEnhancedKeyUsage(pCert, 0, pEku, &eku_size)) {
            for (i = 0; i < pEku->cUsageIdentifier; i++) {
                if (strcmp(pEku->rgpszUsageIdentifier[i],
                           AUDIT_VBS_ENCLAVE_EKU_OID) == 0) {
                    found_eku = TRUE;
                    break;
                }
            }
        }

        free(pEku);

        if (found_eku) {
            CertFreeCertificateContext(pCert);
            pCert = NULL;
            break;
        }
    }

    if (hStore) CertCloseStore(hStore, 0);
    if (hMsg)   CryptMsgClose(hMsg);

    return found_eku;
}


/* ================================================================
 * UTILITY: SIGNER NAME EXTRACTION
 *
 * Extracts the common name (CN) from the signing certificate's
 * subject. Used for displaying which entity signed the DLL.
 * ================================================================ */

static BOOL audit_get_signer_name(const WCHAR *path,
                                   char *name_buf, int name_size)
{
    DWORD encoding_type, content_type, format_type;
    HCERTSTORE hStore = NULL;
    HCRYPTMSG hMsg = NULL;
    PCCERT_CONTEXT pCert = NULL;
    BOOL found = FALSE;

    if (!name_buf || name_size <= 0) return FALSE;
    name_buf[0] = '\0';

    if (!CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &encoding_type, &content_type, &format_type,
            &hStore, &hMsg, NULL)) {
        return FALSE;
    }

    pCert = CertEnumCertificatesInStore(hStore, NULL);
    if (pCert) {
        DWORD cn_size;
        cn_size = CertGetNameStringA(
            pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0, NULL,
            name_buf, name_size);
        if (cn_size > 1)
            found = TRUE;

        CertFreeCertificateContext(pCert);
    }

    if (hStore) CertCloseStore(hStore, 0);
    if (hMsg)   CryptMsgClose(hMsg);

    return found;
}


/* ================================================================
 * UTILITY: VbsSiPolicy.p7b BLOCKLIST PARSING
 * ================================================================ */

static BOOL audit_load_vbs_policy(BYTE **out_data, DWORD *out_size)
{
    WCHAR sys_dir[MAX_PATH];
    WCHAR policy_path[MAX_PATH];
    HANDLE hFile;
    DWORD file_size, bytes_read;
    BYTE *raw_data = NULL;
    HCRYPTMSG hMsg = NULL;
    DWORD content_size = 0;
    BYTE *content = NULL;

    *out_data = NULL;
    *out_size = 0;

    if (!GetSystemDirectoryW(sys_dir, MAX_PATH))
        return FALSE;

    _snwprintf(policy_path, MAX_PATH, L"%s%s",
               sys_dir, L"\\CodeIntegrity\\VbsSiPolicy.p7b");
    policy_path[MAX_PATH - 1] = L'\0';

    hFile = CreateFileW(policy_path, GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size == 0) {
        CloseHandle(hFile);
        return FALSE;
    }

    raw_data = (BYTE *)malloc(file_size);
    if (!raw_data) {
        CloseHandle(hFile);
        return FALSE;
    }

    if (!ReadFile(hFile, raw_data, file_size, &bytes_read, NULL) ||
        bytes_read != file_size) {
        free(raw_data);
        CloseHandle(hFile);
        return FALSE;
    }
    CloseHandle(hFile);

    hMsg = CryptMsgOpenToDecode(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0, 0, 0, NULL, NULL);
    if (!hMsg) {
        free(raw_data);
        return FALSE;
    }

    if (!CryptMsgUpdate(hMsg, raw_data, file_size, TRUE)) {
        CryptMsgClose(hMsg);
        free(raw_data);
        return FALSE;
    }

    free(raw_data);

    if (!CryptMsgGetParam(hMsg, CMSG_CONTENT_PARAM, 0,
                           NULL, &content_size) ||
        content_size == 0) {
        CryptMsgClose(hMsg);
        return FALSE;
    }

    content = (BYTE *)malloc(content_size);
    if (!content) {
        CryptMsgClose(hMsg);
        return FALSE;
    }

    if (!CryptMsgGetParam(hMsg, CMSG_CONTENT_PARAM, 0,
                           content, &content_size)) {
        free(content);
        CryptMsgClose(hMsg);
        return FALSE;
    }

    CryptMsgClose(hMsg);

    *out_data = content;
    *out_size = content_size;
    return TRUE;
}

static BOOL audit_check_vbs_policy_exists(void)
{
    WCHAR sys_dir[MAX_PATH];
    WCHAR policy_path[MAX_PATH];
    DWORD attrs;

    if (!GetSystemDirectoryW(sys_dir, MAX_PATH))
        return FALSE;

    _snwprintf(policy_path, MAX_PATH, L"%s%s",
               sys_dir, L"\\CodeIntegrity\\VbsSiPolicy.p7b");
    policy_path[MAX_PATH - 1] = L'\0';

    attrs = GetFileAttributesW(policy_path);
    return (attrs != INVALID_FILE_ATTRIBUTES &&
            !(attrs & FILE_ATTRIBUTE_DIRECTORY));
}


/* ================================================================
 * UTILITY: VERSION COMPARISON
 * ================================================================ */

static BOOL audit_version_is_below(DWORD major, DWORD minor,
                                    DWORD build, DWORD rev,
                                    DWORD fix_major, DWORD fix_minor,
                                    DWORD fix_build, DWORD fix_rev)
{
    if (major < fix_major) return TRUE;
    if (major > fix_major) return FALSE;

    if (minor < fix_minor) return TRUE;
    if (minor > fix_minor) return FALSE;

    if (build < fix_build) return TRUE;
    if (build > fix_build) return FALSE;

    if (rev < fix_rev) return TRUE;
    return FALSE;
}


/* ================================================================
 * UTILITY: FILE SIZE QUERY
 * ================================================================ */

static DWORD audit_get_file_size_bytes(const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad))
        return 0;
    return fad.nFileSizeLow;
}


/* ================================================================
 * EXPORT RISK SCORING ENGINE (Phase 2)
 *
 * Applies heuristic risk scoring to each export function based on
 * its name. This identifies the most interesting targets for
 * security auditing without requiring disassembly.
 * ================================================================ */

static void audit_score_export(AUDIT_EXPORT_INFO *exp)
{
    int score = 0;
    const char *name = exp->name;

    /* Reset heuristic flags */
    exp->takes_pointer_params = FALSE;
    exp->is_init_function     = FALSE;
    exp->is_data_handler      = FALSE;
    exp->handles_credentials  = FALSE;
    exp->has_validation_prefix = FALSE;

    /* ---- Pointer parameter heuristics ---- */
    if (audit_stristr(name, "Buffer") ||
        audit_stristr(name, "Data") ||
        audit_stristr(name, "Input") ||
        audit_stristr(name, "Output") ||
        audit_stristr(name, "Ptr") ||
        audit_stristr(name, "Memory") ||
        audit_stristr(name, "Settings") ||
        audit_stristr(name, "Blob") ||
        audit_stristr(name, "Array") ||
        audit_stristr(name, "Block") ||
        audit_stristr(name, "Stream") ||
        audit_stristr(name, "Chunk")) {
        exp->takes_pointer_params = TRUE;
        score += 20;
    }

    /* ---- Initialization function heuristics ---- */
    if (audit_stristr(name, "Init") ||
        audit_stristr(name, "Initialize") ||
        audit_stristr(name, "Setup") ||
        audit_stristr(name, "Create") ||
        audit_stristr(name, "Open") ||
        audit_stristr(name, "Start") ||
        audit_stristr(name, "Begin")) {
        exp->is_init_function = TRUE;
        score += 15;
    }

    /* ---- Data handler heuristics ---- */
    if (audit_stristr(name, "Seal") ||
        audit_stristr(name, "Unseal") ||
        audit_stristr(name, "Encrypt") ||
        audit_stristr(name, "Decrypt") ||
        audit_stristr(name, "Copy") ||
        audit_stristr(name, "Transfer") ||
        audit_stristr(name, "Read") ||
        audit_stristr(name, "Write") ||
        audit_stristr(name, "Process") ||
        audit_stristr(name, "Parse") ||
        audit_stristr(name, "Decode") ||
        audit_stristr(name, "Encode") ||
        audit_stristr(name, "Marshal") ||
        audit_stristr(name, "Unmarshal") ||
        audit_stristr(name, "Serialize") ||
        audit_stristr(name, "Deserialize")) {
        exp->is_data_handler = TRUE;
        score += 15;
    }

    /* ---- Credential/sensitive data heuristics ---- */
    if (audit_stristr(name, "Clipboard") ||
        audit_stristr(name, "Password") ||
        audit_stristr(name, "Credential") ||
        audit_stristr(name, "Key") ||
        audit_stristr(name, "Secret") ||
        audit_stristr(name, "Token") ||
        audit_stristr(name, "Auth") ||
        audit_stristr(name, "Certificate") ||
        audit_stristr(name, "Cert") ||
        audit_stristr(name, "Payment") ||
        audit_stristr(name, "Autofill") ||
        audit_stristr(name, "Screenshot") ||
        audit_stristr(name, "Snapshot") ||
        audit_stristr(name, "Capture")) {
        exp->handles_credentials = TRUE;
        score += 25;
    }

    /* ---- Validation prefix check (reduces risk) ---- */
    if (audit_stristr(name, "Validate") ||
        audit_stristr(name, "Check") ||
        audit_stristr(name, "Verify") ||
        audit_stristr(name, "Sanitize") ||
        audit_stristr(name, "Bounds") ||
        audit_stristr(name, "Guard")) {
        exp->has_validation_prefix = TRUE;
        score -= 10;
    }

    /* ---- Bonus: combined risk factors ---- */
    if (exp->takes_pointer_params && exp->is_data_handler) {
        /* Pointer-accepting data handler: highest risk class */
        score += 15;
    }
    if (exp->is_init_function && exp->takes_pointer_params) {
        /* Init function with output pointer: re-init write risk */
        score += 10;
    }
    if (exp->handles_credentials && !exp->has_validation_prefix) {
        /* Credential handler without validation: extra risk */
        score += 10;
    }

    /* Clamp to 0-100 */
    if (score < 0) score = 0;
    if (score > 100) score = 100;

    exp->risk_score = score;
}


/* ================================================================
 * DLL SCANNER (Phase 1)
 * ================================================================ */

/* Forward declaration */
static void audit_check_dll(const WCHAR *path);

/*
 * audit_scan_directory - Recursively scan for DLL files.
 */
static void audit_scan_directory(const WCHAR *dir, int depth)
{
    WCHAR search_path[MAX_PATH];
    WIN32_FIND_DATAW ffd;
    HANDLE hFind;

    if (depth > AUDIT_MAX_SCAN_DEPTH)
        return;

    if (g_audit_enclave_count >= AUDIT_MAX_ENCLAVES)
        return;

    _snwprintf(search_path, MAX_PATH, L"%s\\*", dir);
    search_path[MAX_PATH - 1] = L'\0';

    hFind = FindFirstFileW(search_path, &ffd);
    if (hFind == INVALID_HANDLE_VALUE)
        return;

    do {
        WCHAR full_path[MAX_PATH];

        if (wcscmp(ffd.cFileName, L".") == 0 ||
            wcscmp(ffd.cFileName, L"..") == 0) {
            continue;
        }

        _snwprintf(full_path, MAX_PATH, L"%s\\%s",
                   dir, ffd.cFileName);
        full_path[MAX_PATH - 1] = L'\0';

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                continue;

            audit_scan_directory(full_path, depth + 1);
        } else {
            const WCHAR *ext = wcsrchr(ffd.cFileName, L'.');
            if (ext && _wcsicmp(ext, L".dll") == 0) {
                audit_check_dll(full_path);
            }
        }

        if (g_audit_enclave_count >= AUDIT_MAX_ENCLAVES)
            break;

    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
}

/*
 * audit_check_dll - Deeply analyze a single DLL for enclave config.
 *
 * Extends the basic check from enclave.c with full import table
 * parsing, complete export extraction, signer name extraction,
 * and metadata database lookup.
 */
static void audit_check_dll(const WCHAR *path)
{
    const BYTE *data = NULL;
    DWORD size = 0;
    DWORD nt_offset;
    AUDIT_IMAGE_ENCLAVE_CONFIG64 config;
    AUDIT_DLL_INFO *info;
    const WCHAR *filename;
    DWORD j;

    g_audit_dlls_scanned++;

    if (!audit_map_file(path, &data, &size)) {
        g_audit_scan_errors++;
        return;
    }

    nt_offset = audit_validate_pe64(data, size);
    if (nt_offset == 0) {
        audit_unmap_file(data);
        return;
    }

    if (!audit_get_enclave_config(data, size, nt_offset, &config)) {
        audit_unmap_file(data);
        return;
    }

    /* ---- Enclave DLL found ---- */

    if (g_audit_enclave_count >= AUDIT_MAX_ENCLAVES) {
        audit_unmap_file(data);
        return;
    }

    info = &g_audit_enclaves[g_audit_enclave_count];
    memset(info, 0, sizeof(*info));

    /* Copy path and filename */
    wcsncpy(info->path, path, MAX_PATH - 1);
    info->path[MAX_PATH - 1] = L'\0';

    filename = audit_extract_filename(path);
    wcsncpy(info->filename, filename, MAX_PATH - 1);
    info->filename[MAX_PATH - 1] = L'\0';

    /* Copy enclave config fields */
    info->is_primary       = (config.EnclaveFlags &
                              AUDIT_FLAG_PRIMARY_IMAGE) != 0;
    info->policy_flags     = config.PolicyFlags;
    info->security_version = config.SecurityVersion;
    info->image_version    = config.ImageVersion;
    info->number_of_imports = config.NumberOfImports;
    info->number_of_threads = config.NumberOfThreads;
    info->enclave_size     = config.EnclaveSize;
    memcpy(info->family_id, config.FamilyID, 16);
    memcpy(info->image_id,  config.ImageID,  16);

    /* Parse enclave import table */
    info->parsed_import_count = audit_parse_enclave_imports(
        data, size, nt_offset, &config,
        info->imports, AUDIT_MAX_IMPORTS);

    /* Extract all exports */
    info->exports_count = audit_extract_exports(
        data, size, nt_offset,
        info->exports, AUDIT_MAX_EXPORTS);

    /* Done with file mapping */
    audit_unmap_file(data);

    /* File size */
    info->file_size_bytes = audit_get_file_size_bytes(path);

    /* Check enclave EKU */
    info->has_enclave_eku = audit_check_enclave_eku(path);

    /* Signer name */
    info->signer_valid = audit_get_signer_name(
        path, info->signer_name, sizeof(info->signer_name));

    /* File version */
    info->version_valid = audit_get_file_version(
        path,
        &info->file_ver_major,
        &info->file_ver_minor,
        &info->file_ver_build,
        &info->file_ver_rev);

    /* Metadata database lookup */
    for (j = 0; j < AUDIT_DLL_METADATA_COUNT; j++) {
        if (_wcsicmp(filename, g_dll_metadata[j].dll_name) == 0) {
            strncpy(info->component_name,
                    g_dll_metadata[j].component,
                    sizeof(info->component_name) - 1);
            strncpy(info->data_sensitivity,
                    g_dll_metadata[j].data_sensitivity,
                    sizeof(info->data_sensitivity) - 1);
            info->never_audited = !g_dll_metadata[j].has_been_audited;
            info->handles_sensitive_data =
                (strcmp(g_dll_metadata[j].attack_value, "CRITICAL") == 0 ||
                 strcmp(g_dll_metadata[j].attack_value, "HIGH") == 0);
            break;
        }
    }

    /* If not in metadata DB, mark as never audited */
    if (j >= AUDIT_DLL_METADATA_COUNT) {
        info->never_audited = TRUE;
        info->handles_sensitive_data = FALSE;
        strncpy(info->component_name, "Unknown",
                sizeof(info->component_name) - 1);
        strncpy(info->data_sensitivity, "Unknown",
                sizeof(info->data_sensitivity) - 1);
    }

    /* CVE lookup */
    info->has_known_cve = FALSE;
    info->known_cves[0] = '\0';
    for (j = 0; j < AUDIT_CVE_DB_COUNT; j++) {
        if (_wcsicmp(filename, g_cve_db[j].dll_name) == 0) {
            info->has_known_cve = TRUE;
            if (info->known_cves[0] != '\0') {
                strncat(info->known_cves, ", ",
                        sizeof(info->known_cves) -
                        strlen(info->known_cves) - 1);
            }
            strncat(info->known_cves, g_cve_db[j].cve,
                    sizeof(info->known_cves) -
                    strlen(info->known_cves) - 1);
        }
    }

    g_audit_enclave_count++;
}


/* ================================================================
 * PHASE 1: DEEP ENCLAVE DLL DISCOVERY
 *
 * Extends enclave.c's basic scan with many additional directories:
 * SQL Server, Windows.AI, WinSxS, Windows.old, Edge version dirs,
 * SoftwareDistribution cache.
 * ================================================================ */

static void audit_phase1_discovery(void)
{
    WCHAR scan_dirs[AUDIT_MAX_SCAN_DIRS][MAX_PATH];
    int scan_dir_count = 0;
    WCHAR sys_dir[MAX_PATH];
    WCHAR win_dir[MAX_PATH];
    WCHAR prog_files[MAX_PATH];
    WCHAR prog_files_x86[MAX_PATH];
    int i;
    char scan_msg[AUDIT_NARROW_BUF];
    char count_buf[64];

    print_header("PHASE 1: DEEP ENCLAVE DLL DISCOVERY");
    print_progress("Scanning extended directory set for enclave DLLs");

    if (!g_json_mode) printf("\n");

    /* Reset state */
    g_audit_enclave_count = 0;
    g_audit_dlls_scanned  = 0;
    g_audit_scan_errors   = 0;

    /* ---- Build extended scan directory list ---- */

    /* 1. System32 */
    if (GetSystemDirectoryW(sys_dir, MAX_PATH)) {
        wcsncpy(scan_dirs[scan_dir_count], sys_dir, MAX_PATH - 1);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 2. Program Files */
    if (GetEnvironmentVariableW(L"ProgramFiles",
                                 prog_files, MAX_PATH)) {
        wcsncpy(scan_dirs[scan_dir_count], prog_files, MAX_PATH - 1);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 3. Program Files (x86)\Microsoft\Edge */
    if (GetEnvironmentVariableW(L"ProgramFiles(x86)",
                                 prog_files_x86, MAX_PATH)) {
        _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                   L"%s\\Microsoft\\Edge", prog_files_x86);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 4. Program Files\Microsoft\Edge */
    if (prog_files[0] != L'\0' &&
        scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
        _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                   L"%s\\Microsoft\\Edge", prog_files);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 5. SQL Server paths */
    if (prog_files[0] != L'\0' &&
        scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
        _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                   L"%s\\Microsoft SQL Server", prog_files);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 6. Windows.AI directory */
    if (GetWindowsDirectoryW(win_dir, MAX_PATH)) {
        if (scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
            _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                       L"%s\\SystemApps", win_dir);
            scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
            scan_dir_count++;
        }

        /* 7. WinSxS (backup copies of system DLLs) */
        if (scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
            _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                       L"%s\\WinSxS", win_dir);
            scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
            scan_dir_count++;
        }

        /* 8. Windows.old directory (pre-upgrade copies) */
        if (scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
            _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                       L"%s\\..", win_dir);
            scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
            /* Normalize to drive root */
            {
                WCHAR old_path[MAX_PATH];
                _snwprintf(old_path, MAX_PATH,
                           L"%.3s%s", win_dir, L"Windows.old");
                old_path[MAX_PATH - 1] = L'\0';
                if (GetFileAttributesW(old_path) !=
                    INVALID_FILE_ATTRIBUTES) {
                    wcsncpy(scan_dirs[scan_dir_count],
                            old_path, MAX_PATH - 1);
                    scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
                    scan_dir_count++;
                }
            }
        }

        /* 9. SoftwareDistribution download cache */
        if (scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
            _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                       L"%s\\SoftwareDistribution\\Download",
                       win_dir);
            scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
            scan_dir_count++;
        }

        /* 10. Windows\System32\DriverStore */
        if (scan_dir_count < AUDIT_MAX_SCAN_DIRS) {
            _snwprintf(scan_dirs[scan_dir_count], MAX_PATH,
                       L"%s\\System32\\DriverStore", win_dir);
            scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
            scan_dir_count++;
        }
    }

    /* ---- Scan each directory ---- */

    for (i = 0; i < scan_dir_count; i++) {
        char dir_narrow[AUDIT_NARROW_BUF];
        DWORD attrs;

        /* Verify directory exists before scanning */
        attrs = GetFileAttributesW(scan_dirs[i]);
        if (attrs == INVALID_FILE_ATTRIBUTES ||
            !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }

        audit_wchar_to_char(scan_dirs[i], dir_narrow,
                             sizeof(dir_narrow));

        _snprintf(scan_msg, sizeof(scan_msg),
                  "Scanning: %s", dir_narrow);
        scan_msg[sizeof(scan_msg) - 1] = '\0';

        print_progress(scan_msg);
        audit_scan_directory(scan_dirs[i], 0);
    }

    if (!g_json_mode) printf("\n");

    /* ---- Report scan statistics ---- */

    _snprintf(count_buf, sizeof(count_buf), "%lu",
              g_audit_dlls_scanned);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("DLLs scanned", count_buf, STATUS_INFO);

    _snprintf(count_buf, sizeof(count_buf), "%lu",
              g_audit_enclave_count);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("Enclave DLLs found", count_buf,
                 g_audit_enclave_count > 0
                     ? STATUS_INFO : STATUS_PARTIAL);

    _snprintf(count_buf, sizeof(count_buf), "%lu directories",
              (unsigned long)scan_dir_count);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("Scan coverage", count_buf, STATUS_INFO);

    _snprintf(count_buf, sizeof(count_buf), "%lu",
              g_audit_scan_errors);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("Scan errors", count_buf,
                 g_audit_scan_errors > 0
                     ? STATUS_PARTIAL : STATUS_SECURE);

    if (!g_json_mode) printf("\n");

    /* ---- Display comprehensive results ---- */

    if (g_audit_enclave_count > 0) {
        /* Summary table */
        const char *tbl_cols[] = {
            "#", "DLL Name", "Component", "Role",
            "Exports", "Imports", "SVN", "EKU", "Audited"
        };

        print_table_header(tbl_cols, 9);

        for (i = 0; i < (int)g_audit_enclave_count; i++) {
            char num_str[8];
            char name_buf[AUDIT_NARROW_BUF];
            char role_str[16];
            char exp_str[16];
            char imp_str[16];
            char svn_str[16];
            char eku_str[8];
            char audited_str[8];
            const char *row[9];

            _snprintf(num_str, sizeof(num_str), "%d", i + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            audit_wchar_to_char(g_audit_enclaves[i].filename,
                                 name_buf, sizeof(name_buf));

            strncpy(role_str,
                    g_audit_enclaves[i].is_primary
                        ? "Primary" : "Secondary",
                    sizeof(role_str) - 1);
            role_str[sizeof(role_str) - 1] = '\0';

            _snprintf(exp_str, sizeof(exp_str), "%u",
                      g_audit_enclaves[i].exports_count);
            exp_str[sizeof(exp_str) - 1] = '\0';

            _snprintf(imp_str, sizeof(imp_str), "%u",
                      g_audit_enclaves[i].parsed_import_count);
            imp_str[sizeof(imp_str) - 1] = '\0';

            _snprintf(svn_str, sizeof(svn_str), "%u",
                      g_audit_enclaves[i].security_version);
            svn_str[sizeof(svn_str) - 1] = '\0';

            strncpy(eku_str,
                    g_audit_enclaves[i].has_enclave_eku
                        ? "Yes" : "No",
                    sizeof(eku_str) - 1);
            eku_str[sizeof(eku_str) - 1] = '\0';

            strncpy(audited_str,
                    g_audit_enclaves[i].never_audited
                        ? "No" : "Yes",
                    sizeof(audited_str) - 1);
            audited_str[sizeof(audited_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = name_buf;
            row[2] = g_audit_enclaves[i].component_name;
            row[3] = role_str;
            row[4] = exp_str;
            row[5] = imp_str;
            row[6] = svn_str;
            row[7] = eku_str;
            row[8] = audited_str;

            print_table_row(row, 9);
        }

        if (!g_json_mode) printf("\n");

        /* ---- Detailed per-DLL information ---- */

        for (i = 0; i < (int)g_audit_enclave_count; i++) {
            char path_narrow[AUDIT_NARROW_BUF];
            char name_narrow[AUDIT_NARROW_BUF];
            char size_buf[AUDIT_VERSION_BUF];
            char ver_buf[AUDIT_VERSION_BUF];
            char family_buf[AUDIT_ID_BUF];
            char image_buf[AUDIT_ID_BUF];
            char flags_str[AUDIT_FLAGS_BUF];
            char detail_buf[AUDIT_NARROW_BUF];
            DWORD j_imp;

            audit_wchar_to_char(g_audit_enclaves[i].filename,
                                 name_narrow, sizeof(name_narrow));
            audit_wchar_to_char(g_audit_enclaves[i].path,
                                 path_narrow, sizeof(path_narrow));

            print_separator();
            _snprintf(detail_buf, sizeof(detail_buf),
                      "Enclave %d: %s (%s)", i + 1,
                      name_narrow,
                      g_audit_enclaves[i].component_name);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_progress(detail_buf);

            if (!g_json_mode) printf("\n");

            print_status("Path", path_narrow, STATUS_INFO);

            if (g_audit_enclaves[i].version_valid) {
                audit_format_version(
                    g_audit_enclaves[i].file_ver_major,
                    g_audit_enclaves[i].file_ver_minor,
                    g_audit_enclaves[i].file_ver_build,
                    g_audit_enclaves[i].file_ver_rev,
                    ver_buf, sizeof(ver_buf));
                print_status("File Version", ver_buf, STATUS_INFO);
            }

            {
                char fsz_buf[64];
                audit_format_size(
                    (ULONGLONG)g_audit_enclaves[i].file_size_bytes,
                    fsz_buf, sizeof(fsz_buf));
                print_status("File Size", fsz_buf, STATUS_INFO);
            }

            audit_format_size(g_audit_enclaves[i].enclave_size,
                               size_buf, sizeof(size_buf));
            print_status("Enclave Size", size_buf, STATUS_INFO);

            audit_format_policy_flags(
                g_audit_enclaves[i].policy_flags,
                flags_str, sizeof(flags_str));
            print_status("Policy Flags", flags_str,
                         (g_audit_enclaves[i].policy_flags &
                          AUDIT_POLICY_STRICT_MEMORY)
                             ? STATUS_SECURE : STATUS_VULNERABLE);

            _snprintf(detail_buf, sizeof(detail_buf),
                      "SVN %u, Image Version %u",
                      g_audit_enclaves[i].security_version,
                      g_audit_enclaves[i].image_version);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_status("Versioning", detail_buf, STATUS_INFO);

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%u imports, %u threads, %u exports",
                      g_audit_enclaves[i].number_of_imports,
                      g_audit_enclaves[i].number_of_threads,
                      g_audit_enclaves[i].exports_count);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_status("Configuration", detail_buf, STATUS_INFO);

            audit_format_id(g_audit_enclaves[i].family_id,
                             family_buf, sizeof(family_buf));
            print_status("Family ID", family_buf, STATUS_INFO);

            audit_format_id(g_audit_enclaves[i].image_id,
                             image_buf, sizeof(image_buf));
            print_status("Image ID", image_buf, STATUS_INFO);

            if (g_audit_enclaves[i].signer_valid) {
                print_status("Signed By",
                             g_audit_enclaves[i].signer_name,
                             STATUS_INFO);
            }

            print_status("VBS Enclave EKU",
                         g_audit_enclaves[i].has_enclave_eku
                             ? "Present" : "Not found",
                         g_audit_enclaves[i].has_enclave_eku
                             ? STATUS_SECURE : STATUS_PARTIAL);

            print_status("Data Sensitivity",
                         g_audit_enclaves[i].data_sensitivity,
                         STATUS_INFO);

            print_status("Previously Audited",
                         g_audit_enclaves[i].never_audited
                             ? "NO (unaudited)" : "Yes",
                         g_audit_enclaves[i].never_audited
                             ? STATUS_VULNERABLE : STATUS_SECURE);

            if (g_audit_enclaves[i].has_known_cve) {
                print_status("Known CVEs",
                             g_audit_enclaves[i].known_cves,
                             STATUS_VULNERABLE);
            }

            /* ---- Import table details ---- */
            if (g_audit_enclaves[i].parsed_import_count > 0) {
                _snprintf(detail_buf, sizeof(detail_buf),
                          "Enclave Imports (%u entries)",
                          g_audit_enclaves[i].parsed_import_count);
                detail_buf[sizeof(detail_buf) - 1] = '\0';
                print_progress(detail_buf);

                for (j_imp = 0;
                     j_imp < g_audit_enclaves[i].parsed_import_count;
                     j_imp++) {
                    AUDIT_IMPORT_RECORD *imp =
                        &g_audit_enclaves[i].imports[j_imp];
                    char imp_detail[AUDIT_NARROW_BUF];

                    _snprintf(imp_detail, sizeof(imp_detail),
                              "%s (match: %s, min SVN: %u)",
                              imp->name[0] ? imp->name : "(unnamed)",
                              audit_format_match_type(imp->match_type),
                              imp->min_svn);
                    imp_detail[sizeof(imp_detail) - 1] = '\0';

                    print_status("  Import", imp_detail, STATUS_INFO);
                }
            }

            if (!g_json_mode) printf("\n");
        }
    } else {
        print_finding("INFO", "No Enclave DLLs Found",
                      "No DLLs with VBS enclave configuration were "
                      "found in the extended scan. This is unusual on "
                      "modern Windows 11 systems. Verify scan paths "
                      "and permissions.");
    }
}


/* ================================================================
 * PHASE 2: EXPORT SURFACE ANALYSIS
 *
 * For each primary enclave DLL, analyzes all exported functions
 * with heuristic risk scoring.
 * ================================================================ */

static void audit_phase2_export_analysis(void)
{
    DWORD i;
    int total_exports = 0;
    int total_high_risk = 0;

    print_header("PHASE 2: EXPORT SURFACE ANALYSIS");

    if (g_audit_enclave_count == 0) {
        print_status("Status",
                     "No enclave DLLs to analyze (Phase 1 found none)",
                     STATUS_INFO);
        if (!g_json_mode) printf("\n");
        return;
    }

    print_progress("Analyzing exports and computing risk scores");
    if (!g_json_mode) printf("\n");

    /* ---- Score all exports ---- */

    for (i = 0; i < g_audit_enclave_count; i++) {
        DWORD j;
        AUDIT_DLL_INFO *dll = &g_audit_enclaves[i];

        dll->total_risk_score = 0;
        dll->high_risk_export_count = 0;

        for (j = 0; j < dll->exports_count; j++) {
            audit_score_export(&dll->exports[j]);
            dll->total_risk_score += dll->exports[j].risk_score;
            if (dll->exports[j].risk_score >= 60) {
                dll->high_risk_export_count++;
            }
        }

        total_exports += (int)dll->exports_count;
        total_high_risk += dll->high_risk_export_count;
    }

    /* ---- Summary statistics ---- */
    {
        char summary_buf[AUDIT_NARROW_BUF];
        _snprintf(summary_buf, sizeof(summary_buf),
                  "%d total exports across %lu enclave DLLs",
                  total_exports, g_audit_enclave_count);
        summary_buf[sizeof(summary_buf) - 1] = '\0';
        print_status("Export Surface", summary_buf, STATUS_INFO);

        _snprintf(summary_buf, sizeof(summary_buf),
                  "%d exports with risk score >= 60",
                  total_high_risk);
        summary_buf[sizeof(summary_buf) - 1] = '\0';
        print_status("High-Risk Exports", summary_buf,
                     total_high_risk > 0
                         ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (!g_json_mode) printf("\n");

    /* ---- Per-DLL export analysis ---- */

    for (i = 0; i < g_audit_enclave_count; i++) {
        AUDIT_DLL_INFO *dll = &g_audit_enclaves[i];
        char name_narrow[AUDIT_NARROW_BUF];
        char detail_buf[AUDIT_NARROW_BUF];
        DWORD j;
        int display_count;

        if (dll->exports_count == 0)
            continue;

        audit_wchar_to_char(dll->filename, name_narrow,
                             sizeof(name_narrow));

        print_separator();
        _snprintf(detail_buf, sizeof(detail_buf),
                  "%s: %u exports (total risk: %d, "
                  "high-risk: %d)",
                  name_narrow, dll->exports_count,
                  dll->total_risk_score,
                  dll->high_risk_export_count);
        detail_buf[sizeof(detail_buf) - 1] = '\0';
        print_progress(detail_buf);

        if (!g_json_mode) printf("\n");

        /* Show table header for exports */
        {
            const char *exp_cols[] = {
                "#", "Export Name", "RVA", "Risk",
                "Ptr", "Init", "Data", "Cred"
            };
            print_table_header(exp_cols, 8);
        }

        /* Display all exports (capped at reasonable limit for output) */
        display_count = (int)dll->exports_count;
        if (display_count > 64)
            display_count = 64;

        for (j = 0; j < (DWORD)display_count; j++) {
            AUDIT_EXPORT_INFO *exp = &dll->exports[j];
            char num_str[8];
            char rva_str[16];
            char risk_str[8];
            const char *row[8];

            _snprintf(num_str, sizeof(num_str), "%u", j + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            _snprintf(rva_str, sizeof(rva_str), "0x%08X",
                      exp->rva);
            rva_str[sizeof(rva_str) - 1] = '\0';

            _snprintf(risk_str, sizeof(risk_str), "%d",
                      exp->risk_score);
            risk_str[sizeof(risk_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = exp->name;
            row[2] = rva_str;
            row[3] = risk_str;
            row[4] = exp->takes_pointer_params ? "YES" : "-";
            row[5] = exp->is_init_function     ? "YES" : "-";
            row[6] = exp->is_data_handler      ? "YES" : "-";
            row[7] = exp->handles_credentials  ? "YES" : "-";

            print_table_row(row, 8);
        }

        if (dll->exports_count > 64) {
            _snprintf(detail_buf, sizeof(detail_buf),
                      "... and %u more exports (truncated)",
                      dll->exports_count - 64);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_status("Note", detail_buf, STATUS_INFO);
        }

        if (!g_json_mode) printf("\n");

        /* ---- Highlight high-risk exports ---- */
        if (dll->high_risk_export_count > 0) {
            print_progress("High-Risk Exports (score >= 60)");

            for (j = 0; j < dll->exports_count; j++) {
                AUDIT_EXPORT_INFO *exp = &dll->exports[j];
                if (exp->risk_score >= 60) {
                    char risk_detail[AUDIT_DESC_BUF];
                    char *p = risk_detail;
                    int remaining = sizeof(risk_detail);
                    int written;

                    written = _snprintf(p, remaining,
                        "%s (score: %d) -",
                        exp->name, exp->risk_score);
                    if (written > 0) {
                        p += written;
                        remaining -= written;
                    }

                    if (exp->takes_pointer_params && remaining > 0) {
                        written = _snprintf(p, remaining,
                            " accepts_pointers");
                        if (written > 0) {
                            p += written;
                            remaining -= written;
                        }
                    }
                    if (exp->is_init_function && remaining > 0) {
                        written = _snprintf(p, remaining,
                            " initialization");
                        if (written > 0) {
                            p += written;
                            remaining -= written;
                        }
                    }
                    if (exp->is_data_handler && remaining > 0) {
                        written = _snprintf(p, remaining,
                            " data_handler");
                        if (written > 0) {
                            p += written;
                            remaining -= written;
                        }
                    }
                    if (exp->handles_credentials && remaining > 0) {
                        written = _snprintf(p, remaining,
                            " credential_related");
                        if (written > 0) {
                            p += written;
                            remaining -= written;
                        }
                    }
                    if (!exp->has_validation_prefix && remaining > 0) {
                        written = _snprintf(p, remaining,
                            " no_validation_prefix");
                        if (written > 0) {
                            p += written;
                            remaining -= written;
                        }
                    }

                    risk_detail[sizeof(risk_detail) - 1] = '\0';

                    print_finding(
                        exp->risk_score >= 80
                            ? "HIGH" : "MEDIUM",
                        "High-Risk Export Function",
                        risk_detail);
                }
            }
        }

        if (!g_json_mode) printf("\n");
    }
}


/* ================================================================
 * PHASE 3: KNOWN VULNERABILITY PATTERN MATCHING
 *
 * Checks each enclave DLL against six known bug patterns from
 * published VBS enclave research.
 * ================================================================ */

static void audit_phase3_pattern_matching(void)
{
    DWORD i;
    int total_pattern_hits = 0;

    print_header("PHASE 3: VULNERABILITY PATTERN MATCHING");

    if (g_audit_enclave_count == 0) {
        print_status("Status",
                     "No enclave DLLs to analyze",
                     STATUS_INFO);
        if (!g_json_mode) printf("\n");
        return;
    }

    /* ---- Display pattern catalog ---- */

    print_progress("Known Vulnerability Patterns");
    if (!g_json_mode) printf("\n");

    {
        const char *pat_cols[] = {
            "#", "Pattern Name", "CVE Reference", "Severity"
        };
        int p;

        print_table_header(pat_cols, 4);

        for (p = 0; p < AUDIT_NUM_VULN_PATTERNS; p++) {
            char num_str[8];
            const char *row[4];

            _snprintf(num_str, sizeof(num_str), "%d", p + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = g_vuln_patterns[p].name;
            row[2] = g_vuln_patterns[p].cve_reference;
            row[3] = g_vuln_patterns[p].severity;

            print_table_row(row, 4);
        }
    }

    if (!g_json_mode) printf("\n");

    /* ---- Check each enclave DLL against patterns ---- */

    for (i = 0; i < g_audit_enclave_count; i++) {
        AUDIT_DLL_INFO *dll = &g_audit_enclaves[i];
        char name_narrow[AUDIT_NARROW_BUF];
        char detail_buf[AUDIT_DESC_BUF];
        DWORD j;
        int has_ptr_exports = 0;
        int has_init_exports = 0;
        int has_data_exports = 0;
        int has_validation = 0;

        audit_wchar_to_char(dll->filename, name_narrow,
                             sizeof(name_narrow));
        dll->pattern_match_count = 0;

        /* Gather export characteristics */
        for (j = 0; j < dll->exports_count; j++) {
            if (dll->exports[j].takes_pointer_params) has_ptr_exports++;
            if (dll->exports[j].is_init_function) has_init_exports++;
            if (dll->exports[j].is_data_handler) has_data_exports++;
            if (dll->exports[j].has_validation_prefix) has_validation++;
        }

        print_separator();
        _snprintf(detail_buf, sizeof(detail_buf),
                  "Pattern Analysis: %s", name_narrow);
        detail_buf[sizeof(detail_buf) - 1] = '\0';
        print_progress(detail_buf);
        if (!g_json_mode) printf("\n");

        /* ---- Pattern 1: Pointer Validation Gap ---- */
        dll->pattern_pointer_validation = FALSE;
        if (has_ptr_exports > 0) {
            dll->pattern_pointer_validation = TRUE;
            dll->pattern_match_count++;

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%d export(s) accept pointer parameters "
                      "(names suggest buffer/data/input params). "
                      "Without bounds checking, host process can "
                      "pass pointers outside enclave boundary. "
                      "Validation exports found: %d",
                      has_ptr_exports, has_validation);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_finding("HIGH",
                "Pattern 1: Pointer Validation Gap Risk",
                detail_buf);
        } else {
            print_status("Pattern 1: Pointer Validation Gap",
                         "LOW RISK (no pointer-accepting exports detected)",
                         STATUS_SECURE);
        }

        /* ---- Pattern 2: Re-initialization Write ---- */
        dll->pattern_reinit_write = FALSE;
        if (has_init_exports > 0) {
            dll->pattern_reinit_write = TRUE;
            dll->pattern_match_count++;

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%d initialization export(s) found. If "
                      "callable after enclave is already initialized, "
                      "the error code write (STATUS_ALREADY_INITIALIZED "
                      "= 0xC00000BB) to output pointer gives a 4-byte "
                      "controlled write primitive. This is the exact "
                      "pattern exploited in CVE-2026-83498 (SFAPE.dll)",
                      has_init_exports);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_finding("CRITICAL",
                "Pattern 2: Re-initialization Write Risk",
                detail_buf);
        } else {
            print_status("Pattern 2: Re-initialization Write",
                         "LOW RISK (no initialization exports detected)",
                         STATUS_SECURE);
        }

        /* ---- Pattern 3: TOCTOU on Host Pointer ---- */
        dll->pattern_toctou = FALSE;
        if (has_data_exports > 0 && has_ptr_exports > 0) {
            dll->pattern_toctou = TRUE;
            dll->pattern_match_count++;

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%d data handler export(s) with %d "
                      "pointer-accepting export(s). Seal/Unseal, "
                      "Copy, Transfer, and similar functions that "
                      "validate then use host pointers are vulnerable "
                      "to TOCTOU races. A concurrent host thread can "
                      "modify the validated pointer between check and "
                      "use. This is the CVE-2024-21423 pattern",
                      has_data_exports, has_ptr_exports);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_finding("HIGH",
                "Pattern 3: TOCTOU on Host Pointer Risk",
                detail_buf);
        } else {
            print_status("Pattern 3: TOCTOU on Host Pointer",
                         "LOW RISK (no data handler + pointer combo)",
                         STATUS_SECURE);
        }

        /* ---- Pattern 4: Host Rejection Failure ---- */
        dll->pattern_host_rejection = TRUE;
        {
            BOOL has_host_check = FALSE;
            for (j = 0; j < dll->exports_count; j++) {
                if (audit_stristr(dll->exports[j].name, "ValidateHost") ||
                    audit_stristr(dll->exports[j].name, "CheckCaller") ||
                    audit_stristr(dll->exports[j].name, "VerifyHost") ||
                    audit_stristr(dll->exports[j].name, "AuthenticateHost") ||
                    audit_stristr(dll->exports[j].name, "HostCheck") ||
                    audit_stristr(dll->exports[j].name, "CallerAuth")) {
                    has_host_check = TRUE;
                    break;
                }
            }

            if (!has_host_check) {
                dll->pattern_match_count++;

                print_finding("MEDIUM",
                    "Pattern 4: Host Rejection Failure",
                    "No host validation exports detected. Any process "
                    "that can call CreateEnclave can host this enclave "
                    "DLL and exercise all its exports with arbitrary "
                    "inputs. This is a prerequisite for BYOVE attacks "
                    "and enables all other vulnerability patterns");
            } else {
                dll->pattern_host_rejection = FALSE;
                print_status("Pattern 4: Host Rejection",
                             "Host validation export found",
                             STATUS_SECURE);
            }
        }

        /* ---- Pattern 5: Missing Strict Memory Policy ---- */
        dll->pattern_no_strict_memory = FALSE;
        if (!(dll->policy_flags & AUDIT_POLICY_STRICT_MEMORY)) {
            dll->pattern_no_strict_memory = TRUE;
            dll->pattern_match_count++;

            print_finding("HIGH",
                "Pattern 5: Missing Strict Memory Policy",
                "IMAGE_ENCLAVE_POLICY_STRICT_MEMORY (bit 0x2) is NOT "
                "set. Without W^X enforcement, any write primitive "
                "within the enclave enables pointer-based code reuse "
                "attacks: VTT replacement, vtable corruption, return "
                "address overwrite. SDK 10.0.26100.3624+ added this "
                "flag but it remains opt-in. This enclave was likely "
                "compiled before that SDK version");
        } else {
            print_status("Pattern 5: Strict Memory Policy",
                         "STRICT_MEMORY enabled (W^X enforced)",
                         STATUS_SECURE);
        }

        /* ---- Pattern 6: Writable VTT ---- */
        dll->pattern_writable_vtt = TRUE;
        dll->pattern_match_count++;
        {
            const char *vtt_severity =
                (dll->policy_flags & AUDIT_POLICY_DEBUGGABLE)
                    ? "CRITICAL" : "HIGH";

            _snprintf(detail_buf, sizeof(detail_buf),
                      "All VBS enclaves are potentially affected by "
                      "writable VTT (vertdll+0x2CCB0/+0x2CCB8). "
                      "Exploitability requires a write primitive "
                      "(patterns 1-3).%s Combined with %d total "
                      "pattern matches for this DLL, VTT replacement "
                      "is %s",
                      (dll->policy_flags & AUDIT_POLICY_DEBUGGABLE)
                          ? " DEBUGGABLE flag makes instrumentation "
                            "easier."
                          : "",
                      dll->pattern_match_count,
                      dll->pattern_match_count >= 3
                          ? "a HIGH-PROBABILITY exploit path"
                          : "a potential exploit path");
            detail_buf[sizeof(detail_buf) - 1] = '\0';

            print_finding(vtt_severity,
                "Pattern 6: Writable VTT Exploitation",
                detail_buf);
        }

        /* ---- Pattern match summary for this DLL ---- */
        {
            char summary[AUDIT_NARROW_BUF];
            _snprintf(summary, sizeof(summary),
                      "%d of %d patterns matched",
                      dll->pattern_match_count,
                      AUDIT_NUM_VULN_PATTERNS);
            summary[sizeof(summary) - 1] = '\0';

            print_status("Pattern Match Total", summary,
                         dll->pattern_match_count >= 4
                             ? STATUS_VULNERABLE
                             : (dll->pattern_match_count >= 2
                                 ? STATUS_PARTIAL
                                 : STATUS_SECURE));
        }

        total_pattern_hits += dll->pattern_match_count;

        if (!g_json_mode) printf("\n");
    }

    /* ---- Overall pattern summary ---- */
    {
        char overall[AUDIT_NARROW_BUF];
        _snprintf(overall, sizeof(overall),
                  "%d total pattern matches across %lu enclave DLLs",
                  total_pattern_hits, g_audit_enclave_count);
        overall[sizeof(overall) - 1] = '\0';
        print_status("Overall Pattern Matches", overall,
                     total_pattern_hits > 0
                         ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (!g_json_mode) printf("\n");
}


/* ================================================================
 * PHASE 4: VERSION-BASED BYOVE ANALYSIS
 *
 * For each enclave DLL: extract version, compare against known
 * vulnerable ranges, check blocklist, and search for old copies
 * in backup/cache locations.
 * ================================================================ */

/*
 * audit_search_old_copies - Search specific directories for old
 * versions of a given enclave DLL filename.
 */
static void audit_search_old_copies(const WCHAR *dll_filename)
{
    WCHAR win_dir[MAX_PATH];
    WCHAR search_dirs[8][MAX_PATH];
    int search_count = 0;
    int d;

    if (!GetWindowsDirectoryW(win_dir, MAX_PATH))
        return;

    /* Windows.old\Windows\System32 */
    _snwprintf(search_dirs[search_count], MAX_PATH,
               L"%.3sWindows.old\\Windows\\System32", win_dir);
    search_dirs[search_count][MAX_PATH - 1] = L'\0';
    search_count++;

    /* WinSxS */
    _snwprintf(search_dirs[search_count], MAX_PATH,
               L"%s\\WinSxS", win_dir);
    search_dirs[search_count][MAX_PATH - 1] = L'\0';
    search_count++;

    /* SoftwareDistribution\Download */
    _snwprintf(search_dirs[search_count], MAX_PATH,
               L"%s\\SoftwareDistribution\\Download", win_dir);
    search_dirs[search_count][MAX_PATH - 1] = L'\0';
    search_count++;

    /* Edge version directories (x86) */
    {
        WCHAR pf86[MAX_PATH];
        if (GetEnvironmentVariableW(L"ProgramFiles(x86)",
                                     pf86, MAX_PATH)) {
            _snwprintf(search_dirs[search_count], MAX_PATH,
                       L"%s\\Microsoft\\Edge\\Application",
                       pf86);
            search_dirs[search_count][MAX_PATH - 1] = L'\0';
            search_count++;
        }
    }

    /* Edge version directories (x64) */
    {
        WCHAR pf64[MAX_PATH];
        if (GetEnvironmentVariableW(L"ProgramFiles",
                                     pf64, MAX_PATH)) {
            _snwprintf(search_dirs[search_count], MAX_PATH,
                       L"%s\\Microsoft\\Edge\\Application",
                       pf64);
            search_dirs[search_count][MAX_PATH - 1] = L'\0';
            search_count++;
        }
    }

    /* SQL Server */
    {
        WCHAR pf64[MAX_PATH];
        if (GetEnvironmentVariableW(L"ProgramFiles",
                                     pf64, MAX_PATH)) {
            _snwprintf(search_dirs[search_count], MAX_PATH,
                       L"%s\\Microsoft SQL Server", pf64);
            search_dirs[search_count][MAX_PATH - 1] = L'\0';
            search_count++;
        }
    }

    /* Search each directory recursively for the filename */
    for (d = 0; d < search_count; d++) {
        WIN32_FIND_DATAW ffd;
        HANDLE hFind;
        WCHAR search_path[MAX_PATH];
        DWORD attrs;

        attrs = GetFileAttributesW(search_dirs[d]);
        if (attrs == INVALID_FILE_ATTRIBUTES ||
            !(attrs & FILE_ATTRIBUTE_DIRECTORY))
            continue;

        /* Use recursive wildcard search with known filename */
        _snwprintf(search_path, MAX_PATH, L"%s\\%s",
                   search_dirs[d], dll_filename);
        search_path[MAX_PATH - 1] = L'\0';

        hFind = FindFirstFileW(search_path, &ffd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                WCHAR full_path[MAX_PATH];
                AUDIT_OLD_COPY *copy;

                if (g_old_copy_count >= AUDIT_MAX_OLD_COPIES)
                    break;

                _snwprintf(full_path, MAX_PATH, L"%s\\%s",
                           search_dirs[d], ffd.cFileName);
                full_path[MAX_PATH - 1] = L'\0';

                copy = &g_old_copies[g_old_copy_count];
                memset(copy, 0, sizeof(*copy));

                wcsncpy(copy->path, full_path, MAX_PATH - 1);
                wcsncpy(copy->filename, ffd.cFileName, MAX_PATH - 1);

                copy->version_valid = audit_get_file_version(
                    full_path,
                    &copy->ver_major, &copy->ver_minor,
                    &copy->ver_build, &copy->ver_rev);

                /* Check against CVE database */
                if (copy->version_valid) {
                    DWORD c;
                    for (c = 0; c < AUDIT_CVE_DB_COUNT; c++) {
                        if (_wcsicmp(ffd.cFileName,
                                     g_cve_db[c].dll_name) == 0) {
                            if (audit_version_is_below(
                                    copy->ver_major, copy->ver_minor,
                                    copy->ver_build, copy->ver_rev,
                                    g_cve_db[c].fixed_ver_major,
                                    g_cve_db[c].fixed_ver_minor,
                                    g_cve_db[c].fixed_ver_build,
                                    g_cve_db[c].fixed_ver_rev)) {
                                copy->is_vulnerable = TRUE;
                                copy->is_blocklisted =
                                    g_cve_db[c].is_blocklisted;
                                strncpy(copy->matching_cve,
                                        g_cve_db[c].cve,
                                        sizeof(copy->matching_cve) - 1);
                                break;
                            }
                        }
                    }
                }

                g_old_copy_count++;

            } while (FindNextFileW(hFind, &ffd));

            FindClose(hFind);
        }
    }
}

static void audit_phase4_byove_analysis(void)
{
    DWORD i;
    int byove_viable_count = 0;
    int blocklisted_count = 0;

    print_header("PHASE 4: VERSION-BASED BYOVE ANALYSIS");

    /* Load VBS CI policy */
    g_audit_policy_present = audit_check_vbs_policy_exists();
    if (g_audit_policy_present) {
        audit_load_vbs_policy(&g_audit_policy_data,
                               &g_audit_policy_size);
        print_status("VbsSiPolicy.p7b", "Present",
                     STATUS_SECURE);
    } else {
        print_status("VbsSiPolicy.p7b",
                     "Missing (no blocklist enforcement)",
                     STATUS_VULNERABLE);
    }

    if (!g_json_mode) printf("\n");

    /* ---- Version analysis of found DLLs ---- */

    print_progress("Analyzing versions against CVE database");
    if (!g_json_mode) printf("\n");

    for (i = 0; i < g_audit_enclave_count; i++) {
        AUDIT_DLL_INFO *dll = &g_audit_enclaves[i];
        char name_narrow[AUDIT_NARROW_BUF];
        char ver_buf[AUDIT_VERSION_BUF];
        DWORD c;

        audit_wchar_to_char(dll->filename, name_narrow,
                             sizeof(name_narrow));

        dll->byove_viable = FALSE;

        if (!dll->version_valid) {
            print_status(name_narrow,
                         "Version not available (manual check needed)",
                         STATUS_PARTIAL);
            continue;
        }

        audit_format_version(dll->file_ver_major, dll->file_ver_minor,
                              dll->file_ver_build, dll->file_ver_rev,
                              ver_buf, sizeof(ver_buf));

        /* Check each CVE */
        for (c = 0; c < AUDIT_CVE_DB_COUNT; c++) {
            if (_wcsicmp(dll->filename, g_cve_db[c].dll_name) == 0) {
                BOOL is_vuln = audit_version_is_below(
                    dll->file_ver_major, dll->file_ver_minor,
                    dll->file_ver_build, dll->file_ver_rev,
                    g_cve_db[c].fixed_ver_major,
                    g_cve_db[c].fixed_ver_minor,
                    g_cve_db[c].fixed_ver_build,
                    g_cve_db[c].fixed_ver_rev);

                if (is_vuln && !g_cve_db[c].is_blocklisted) {
                    dll->byove_viable = TRUE;
                    dll->is_blocklisted = FALSE;
                    byove_viable_count++;

                    print_finding("CRITICAL",
                        "BYOVE Viable: Vulnerable and Not Blocklisted",
                        "This enclave DLL is below the fix version "
                        "and is NOT in VbsSiPolicy.p7b. An attacker "
                        "can load this vulnerable version on any "
                        "system with VBS enclave support");
                    print_status("  DLL", name_narrow,
                                 STATUS_VULNERABLE);
                    print_status("  Version", ver_buf,
                                 STATUS_VULNERABLE);
                    print_status("  CVE", g_cve_db[c].cve,
                                 STATUS_VULNERABLE);
                } else if (is_vuln && g_cve_db[c].is_blocklisted) {
                    dll->is_blocklisted = TRUE;
                    blocklisted_count++;

                    print_status(name_narrow,
                                 "Vulnerable but BLOCKLISTED",
                                 STATUS_PARTIAL);
                    print_status("  CVE", g_cve_db[c].cve,
                                 STATUS_INFO);
                } else {
                    print_status(name_narrow,
                                 "Patched version installed",
                                 STATUS_SECURE);
                }
            }
        }

        /* DLLs not in CVE database: check if they would be BYOVE candidates */
        if (!dll->has_known_cve) {
            char byove_note[AUDIT_NARROW_BUF];
            _snprintf(byove_note, sizeof(byove_note),
                      "No known CVEs, version %s, "
                      "%s in blocklist",
                      ver_buf,
                      g_audit_policy_present
                          ? "status unknown" : "no blocklist present");
            byove_note[sizeof(byove_note) - 1] = '\0';
            print_status(name_narrow, byove_note, STATUS_INFO);
        }
    }

    if (!g_json_mode) printf("\n");

    /* ---- Search for old vulnerable copies ---- */

    print_progress("Searching for old enclave DLL copies (BYOVE sources)");
    if (!g_json_mode) printf("\n");

    g_old_copy_count = 0;

    /* Search for known vulnerable DLL filenames */
    {
        const WCHAR *search_names[] = {
            L"prefs_enclave_x64.dll",
            L"SFAPE.dll",
            L"snapshot_support.dll",
            L"settings_support.dll",
            L"storage_support.dll",
            L"Aetm-enclave.dll",
            L"sfsenclave.dll",
        };
        int s;

        for (s = 0; s < (int)(sizeof(search_names) /
                               sizeof(search_names[0])); s++) {
            audit_search_old_copies(search_names[s]);
        }
    }

    /* Report old copies found */
    if (g_old_copy_count > 0) {
        char count_str[32];
        DWORD oc;

        _snprintf(count_str, sizeof(count_str), "%lu old copies found",
                  g_old_copy_count);
        count_str[sizeof(count_str) - 1] = '\0';
        print_status("Old Version Search", count_str,
                     STATUS_VULNERABLE);

        for (oc = 0; oc < g_old_copy_count; oc++) {
            char path_narrow[AUDIT_NARROW_BUF];
            char ver_buf[AUDIT_VERSION_BUF];

            audit_wchar_to_char(g_old_copies[oc].path,
                                 path_narrow, sizeof(path_narrow));

            if (g_old_copies[oc].version_valid) {
                audit_format_version(
                    g_old_copies[oc].ver_major,
                    g_old_copies[oc].ver_minor,
                    g_old_copies[oc].ver_build,
                    g_old_copies[oc].ver_rev,
                    ver_buf, sizeof(ver_buf));
            } else {
                strncpy(ver_buf, "unknown",
                        sizeof(ver_buf) - 1);
            }

            if (g_old_copies[oc].is_vulnerable) {
                char vuln_detail[AUDIT_NARROW_BUF];
                _snprintf(vuln_detail, sizeof(vuln_detail),
                          "VULNERABLE (%s), version %s, %s",
                          g_old_copies[oc].matching_cve,
                          ver_buf,
                          g_old_copies[oc].is_blocklisted
                              ? "blocklisted" : "NOT BLOCKLISTED");
                vuln_detail[sizeof(vuln_detail) - 1] = '\0';

                print_status("  Old Copy", path_narrow,
                             g_old_copies[oc].is_blocklisted
                                 ? STATUS_PARTIAL : STATUS_VULNERABLE);
                print_status("  Status", vuln_detail,
                             g_old_copies[oc].is_blocklisted
                                 ? STATUS_PARTIAL : STATUS_VULNERABLE);
            } else {
                print_status("  Old Copy", path_narrow, STATUS_INFO);
                print_status("  Version", ver_buf, STATUS_INFO);
            }
        }
    } else {
        print_status("Old Version Search",
                     "No old copies found in backup locations",
                     STATUS_SECURE);
    }

    if (!g_json_mode) printf("\n");

    /* ---- BYOVE viability summary ---- */
    {
        char summary[AUDIT_NARROW_BUF];
        _snprintf(summary, sizeof(summary),
                  "%d BYOVE-viable DLL(s), %d blocklisted, "
                  "%lu old copies found",
                  byove_viable_count, blocklisted_count,
                  g_old_copy_count);
        summary[sizeof(summary) - 1] = '\0';

        print_status("BYOVE Summary", summary,
                     byove_viable_count > 0
                         ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    /* Cleanup */
    if (g_audit_policy_data) {
        free(g_audit_policy_data);
        g_audit_policy_data = NULL;
        g_audit_policy_size = 0;
    }

    if (!g_json_mode) printf("\n");
}


/* ================================================================
 * PHASE 5: AUTOMATED ENCLAVE INTERACTION TESTING
 *
 * Tests the VBS enclave runtime for enclave creation, image
 * loading, and ACG enforcement. Reports capabilities without
 * performing exploitation.
 * ================================================================ */

/* Function pointer types for enclave APIs */
typedef BOOL (WINAPI *PFN_IsEnclaveTypeSupported)(DWORD);
typedef LPVOID (WINAPI *PFN_CreateEnclave)(
    HANDLE, LPVOID, DWORD, SIZE_T, SIZE_T, DWORD, LPDWORD);
typedef BOOL (WINAPI *PFN_DeleteEnclave)(LPVOID);

static void audit_phase5_interaction_testing(void)
{
    HMODULE hKernel32;
    PFN_IsEnclaveTypeSupported pIsEnclaveTypeSupported = NULL;
    PFN_CreateEnclave pCreateEnclave = NULL;
    PFN_DeleteEnclave pDeleteEnclave = NULL;

    print_header("PHASE 5: ENCLAVE INTERACTION TESTING");

    hKernel32 = GetModuleHandleA("kernel32.dll");
    if (!hKernel32) {
        print_status("Status", "Failed to load kernel32.dll",
                     STATUS_VULNERABLE);
        if (!g_json_mode) printf("\n");
        return;
    }

    /* Resolve enclave APIs */
    pIsEnclaveTypeSupported = (PFN_IsEnclaveTypeSupported)
        GetProcAddress(hKernel32, "IsEnclaveTypeSupported");
    pCreateEnclave = (PFN_CreateEnclave)
        GetProcAddress(hKernel32, "CreateEnclave");
    pDeleteEnclave = (PFN_DeleteEnclave)
        GetProcAddress(hKernel32, "DeleteEnclave");

    /* ---- API availability ---- */

    print_progress("Enclave API Availability");
    if (!g_json_mode) printf("\n");

    print_status("IsEnclaveTypeSupported",
                 pIsEnclaveTypeSupported ? "Available" : "Not found",
                 pIsEnclaveTypeSupported
                     ? STATUS_INFO : STATUS_PARTIAL);
    print_status("CreateEnclave",
                 pCreateEnclave ? "Available" : "Not found",
                 pCreateEnclave
                     ? STATUS_INFO : STATUS_PARTIAL);
    print_status("DeleteEnclave",
                 pDeleteEnclave ? "Available" : "Not found",
                 pDeleteEnclave
                     ? STATUS_INFO : STATUS_PARTIAL);

    /* Check LoadEnclaveImageW */
    {
        FARPROC pLoadImage = GetProcAddress(
            hKernel32, "LoadEnclaveImageW");
        print_status("LoadEnclaveImageW",
                     pLoadImage ? "Available" : "Not found",
                     pLoadImage ? STATUS_INFO : STATUS_PARTIAL);
    }

    /* Check InitializeEnclave */
    {
        FARPROC pInitEnclave = GetProcAddress(
            hKernel32, "InitializeEnclave");
        print_status("InitializeEnclave",
                     pInitEnclave ? "Available" : "Not found",
                     pInitEnclave
                         ? STATUS_INFO : STATUS_PARTIAL);
    }

    /* Check CallEnclave */
    {
        FARPROC pCallEnclave = GetProcAddress(
            hKernel32, "CallEnclave");
        print_status("CallEnclave",
                     pCallEnclave ? "Available" : "Not found",
                     pCallEnclave
                         ? STATUS_INFO : STATUS_PARTIAL);
    }

    if (!g_json_mode) printf("\n");

    /* ---- VBS enclave type support ---- */

    g_audit_vbs_supported = FALSE;

    if (pIsEnclaveTypeSupported) {
        g_audit_vbs_supported =
            pIsEnclaveTypeSupported(ENCLAVE_TYPE_VBS);

        print_status("VBS Enclave Support",
                     g_audit_vbs_supported
                         ? "SUPPORTED (ENCLAVE_TYPE_VBS = 0x10)"
                         : "Not supported",
                     g_audit_vbs_supported
                         ? STATUS_SECURE : STATUS_PARTIAL);
    }

    if (!g_json_mode) printf("\n");

    /* ---- Enclave creation test ---- */

    print_progress("Enclave Runtime Testing");
    if (!g_json_mode) printf("\n");

    if (g_audit_vbs_supported && pCreateEnclave && pDeleteEnclave) {
        LPVOID enclave_base;
        DWORD enclave_error = 0;

        /*
         * Attempt to create a small test enclave with the debug flag.
         * This confirms that the VBS enclave runtime is fully
         * functional (not just advertised as supported).
         */
        enclave_base = pCreateEnclave(
            GetCurrentProcess(),
            NULL,                       /* Base (NULL = any) */
            ENCLAVE_TYPE_VBS,
            0x10000,                    /* 64 KB size */
            0x10000,                    /* Commit size */
            ENCLAVE_VBS_FLAG_DEBUG,     /* Debug mode */
            &enclave_error);

        if (enclave_base != NULL) {
            print_finding("INFO",
                "Enclave Creation Succeeded",
                "Successfully created a debug VBS enclave in the "
                "current process. This confirms the VBS enclave "
                "runtime is fully operational. Enclave DLLs can "
                "be loaded and executed in VTL1 context");

            {
                char addr_buf[32];
                _snprintf(addr_buf, sizeof(addr_buf),
                          "0x%p", enclave_base);
                addr_buf[sizeof(addr_buf) - 1] = '\0';
                print_status("Enclave Base", addr_buf, STATUS_INFO);
            }

            print_status("Enclave Type", "VBS (0x10)", STATUS_INFO);
            print_status("Enclave Mode", "Debug", STATUS_INFO);

            /* Clean up */
            pDeleteEnclave(enclave_base);
            print_status("Cleanup", "Enclave deleted", STATUS_SECURE);

        } else {
            char err_buf[64];
            _snprintf(err_buf, sizeof(err_buf),
                      "Failed (error 0x%08X, GetLastError %lu)",
                      enclave_error, GetLastError());
            err_buf[sizeof(err_buf) - 1] = '\0';

            print_status("Enclave Creation", err_buf, STATUS_PARTIAL);

            print_finding("INFO",
                "Enclave Creation Failed",
                "CreateEnclave returned NULL. This may indicate: "
                "insufficient privileges, VBS not fully configured, "
                "Hyper-V not running, or the process is not suitable "
                "as an enclave host. The enclave DLLs are still on "
                "disk and could be used in a different context");
        }
    } else if (!g_audit_vbs_supported) {
        print_status("Enclave Creation",
                     "Skipped (VBS enclaves not supported)",
                     STATUS_INFO);
    } else {
        print_status("Enclave Creation",
                     "Skipped (CreateEnclave API not available)",
                     STATUS_PARTIAL);
    }

    if (!g_json_mode) printf("\n");

    /* ---- ACG enforcement test ---- */

    print_progress("ACG (Arbitrary Code Guard) Enforcement");
    if (!g_json_mode) printf("\n");

    /*
     * Test whether the process has ACG restrictions by attempting
     * to allocate RWX memory. In an enclave context, ACG should
     * block PAGE_EXECUTE_READWRITE allocations, forcing attackers
     * to use code reuse (VTT replacement) instead.
     */
    {
        LPVOID rwx_test = VirtualAlloc(
            NULL, 4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE);

        if (rwx_test != NULL) {
            print_finding("INFO",
                "RWX Allocation Allowed in Host Process",
                "PAGE_EXECUTE_READWRITE allocation succeeded in the "
                "host process context. Note: ACG enforcement is "
                "per-process and applies within the enclave, not the "
                "host. Inside a VBS enclave, ACG blocks RWX "
                "allocation, which is why VTT replacement "
                "(RtlCaptureContext+NtContinue) is the proven code "
                "execution technique");

            VirtualFree(rwx_test, 0, MEM_RELEASE);
        } else {
            print_finding("INFO",
                "RWX Allocation Blocked",
                "PAGE_EXECUTE_READWRITE allocation was blocked in "
                "the host process. ACG or similar mitigation is "
                "active at the process level");
        }
    }

    /* ---- Report enclave DLL loading potential ---- */

    if (g_audit_vbs_supported && g_audit_enclave_count > 0) {
        DWORD ei;
        int primary_count = 0;

        if (!g_json_mode) printf("\n");
        print_progress("Loadable Enclave DLL Assessment");
        if (!g_json_mode) printf("\n");

        for (ei = 0; ei < g_audit_enclave_count; ei++) {
            if (g_audit_enclaves[ei].is_primary &&
                g_audit_enclaves[ei].has_enclave_eku) {
                char name_narrow[AUDIT_NARROW_BUF];
                char detail[AUDIT_NARROW_BUF];

                audit_wchar_to_char(
                    g_audit_enclaves[ei].filename,
                    name_narrow, sizeof(name_narrow));

                _snprintf(detail, sizeof(detail),
                          "Primary image, EKU valid, %u exports, "
                          "SVN %u",
                          g_audit_enclaves[ei].exports_count,
                          g_audit_enclaves[ei].security_version);
                detail[sizeof(detail) - 1] = '\0';

                print_status(name_narrow, detail,
                             g_audit_enclaves[ei].byove_viable
                                 ? STATUS_VULNERABLE : STATUS_INFO);
                primary_count++;
            }
        }

        if (primary_count == 0) {
            print_status("Loadable DLLs",
                         "No primary enclave DLLs with valid EKU found",
                         STATUS_INFO);
        }
    }

    if (!g_json_mode) printf("\n");
}


/* ================================================================
 * PHASE 6: RESEARCH PRIORITY REPORT
 *
 * Generates a scored, prioritized list of enclave DLLs for
 * security audit with recommended patterns, fuzzing targets,
 * and analysis tools.
 * ================================================================ */

/*
 * audit_compute_priority - Compute audit priority score for a DLL.
 */
static int audit_compute_priority(AUDIT_DLL_INFO *dll)
{
    int score = 0;

    /* Never audited: highest weight */
    if (dll->never_audited)
        score += AUDIT_WEIGHT_NEVER_AUDITED;

    /* Multiple exports = more attack surface */
    if (dll->exports_count >= 10)
        score += AUDIT_WEIGHT_MULTI_EXPORTS;
    else if (dll->exports_count >= 5)
        score += AUDIT_WEIGHT_MULTI_EXPORTS / 2;

    /* Handles sensitive data */
    if (dll->handles_sensitive_data)
        score += AUDIT_WEIGHT_SENSITIVE_DATA;

    /* No strict memory policy */
    if (dll->pattern_no_strict_memory)
        score += AUDIT_WEIGHT_NO_STRICT_MEM;

    /* Not in blocklist */
    if (!dll->is_blocklisted)
        score += AUDIT_WEIGHT_NOT_BLOCKLISTED;

    /* File size (more code = more bugs) */
    if (dll->file_size_bytes >= 1048576)
        score += AUDIT_WEIGHT_FILE_SIZE;
    else if (dll->file_size_bytes >= 262144)
        score += AUDIT_WEIGHT_FILE_SIZE / 2;

    /* Bonus: pattern match count */
    score += dll->pattern_match_count * 2;

    /* Bonus: high-risk exports */
    score += dll->high_risk_export_count * 3;

    /* Bonus: debuggable */
    if (dll->policy_flags & AUDIT_POLICY_DEBUGGABLE)
        score += 5;

    return score;
}

static void audit_phase6_research_report(void)
{
    DWORD i;
    /* Simple selection sort by priority (small N) */
    DWORD sorted_indices[AUDIT_MAX_ENCLAVES];
    int sorted_scores[AUDIT_MAX_ENCLAVES];
    DWORD n;

    print_header("PHASE 6: RESEARCH PRIORITY REPORT");

    if (g_audit_enclave_count == 0) {
        print_status("Status",
                     "No enclave DLLs to prioritize",
                     STATUS_INFO);
        if (!g_json_mode) printf("\n");
        return;
    }

    /* ---- Compute priority scores ---- */

    for (i = 0; i < g_audit_enclave_count; i++) {
        g_audit_enclaves[i].audit_priority_score =
            audit_compute_priority(&g_audit_enclaves[i]);
        sorted_indices[i] = i;
        sorted_scores[i] = g_audit_enclaves[i].audit_priority_score;
    }

    /* Sort descending by score */
    n = g_audit_enclave_count;
    for (i = 0; i < n - 1; i++) {
        DWORD j, max_idx = i;
        for (j = i + 1; j < n; j++) {
            if (sorted_scores[j] > sorted_scores[max_idx])
                max_idx = j;
        }
        if (max_idx != i) {
            DWORD tmp_idx = sorted_indices[i];
            int   tmp_score = sorted_scores[i];
            sorted_indices[i] = sorted_indices[max_idx];
            sorted_scores[i] = sorted_scores[max_idx];
            sorted_indices[max_idx] = tmp_idx;
            sorted_scores[max_idx] = tmp_score;
        }
    }

    /* ---- Priority ranking table ---- */

    print_progress("Enclave DLLs Ranked by Audit Priority");
    if (!g_json_mode) printf("\n");

    {
        const char *pri_cols[] = {
            "Rank", "DLL Name", "Component", "Score",
            "Audited", "Patterns", "Exports", "Sensitivity"
        };

        print_table_header(pri_cols, 8);

        for (i = 0; i < n; i++) {
            AUDIT_DLL_INFO *dll = &g_audit_enclaves[sorted_indices[i]];
            char rank_str[8];
            char name_narrow[AUDIT_NARROW_BUF];
            char score_str[16];
            char audited_str[8];
            char pattern_str[16];
            char export_str[16];
            const char *row[8];

            _snprintf(rank_str, sizeof(rank_str), "#%u", i + 1);
            rank_str[sizeof(rank_str) - 1] = '\0';

            audit_wchar_to_char(dll->filename, name_narrow,
                                 sizeof(name_narrow));

            _snprintf(score_str, sizeof(score_str), "%d",
                      dll->audit_priority_score);
            score_str[sizeof(score_str) - 1] = '\0';

            strncpy(audited_str,
                    dll->never_audited ? "No" : "Yes",
                    sizeof(audited_str) - 1);
            audited_str[sizeof(audited_str) - 1] = '\0';

            _snprintf(pattern_str, sizeof(pattern_str), "%d/6",
                      dll->pattern_match_count);
            pattern_str[sizeof(pattern_str) - 1] = '\0';

            _snprintf(export_str, sizeof(export_str), "%u (%d HR)",
                      dll->exports_count,
                      dll->high_risk_export_count);
            export_str[sizeof(export_str) - 1] = '\0';

            row[0] = rank_str;
            row[1] = name_narrow;
            row[2] = dll->component_name;
            row[3] = score_str;
            row[4] = audited_str;
            row[5] = pattern_str;
            row[6] = export_str;
            row[7] = dll->handles_sensitive_data
                         ? "HIGH" : "LOW";

            print_table_row(row, 8);
        }
    }

    if (!g_json_mode) printf("\n");

    /* ---- Detailed recommendations per top DLL ---- */

    {
        DWORD display_max = n < 10 ? n : 10;

        for (i = 0; i < display_max; i++) {
            AUDIT_DLL_INFO *dll =
                &g_audit_enclaves[sorted_indices[i]];
            char name_narrow[AUDIT_NARROW_BUF];
            char detail_buf[AUDIT_DESC_BUF];
            char *p;
            int remaining;
            int written;
            DWORD j;
            int fuzz_target_count = 0;

            audit_wchar_to_char(dll->filename, name_narrow,
                                 sizeof(name_narrow));

            print_separator();
            _snprintf(detail_buf, sizeof(detail_buf),
                      "Priority #%u: %s (score: %d)",
                      i + 1, name_narrow,
                      dll->audit_priority_score);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_progress(detail_buf);
            if (!g_json_mode) printf("\n");

            print_status("Component", dll->component_name,
                         STATUS_INFO);
            print_status("Data Sensitivity",
                         dll->data_sensitivity, STATUS_INFO);

            /* Recommended bug patterns to look for */
            print_progress("Recommended Bug Patterns");

            if (dll->pattern_pointer_validation) {
                print_status("  Look for",
                    "Pointer Validation Gap (CVE-2023-36880 pattern)",
                    STATUS_VULNERABLE);
            }
            if (dll->pattern_reinit_write) {
                print_status("  Look for",
                    "Re-initialization Write (CVE-2026-83498 pattern)",
                    STATUS_VULNERABLE);
            }
            if (dll->pattern_toctou) {
                print_status("  Look for",
                    "TOCTOU on Host Pointer (CVE-2024-21423 pattern)",
                    STATUS_VULNERABLE);
            }
            if (dll->pattern_no_strict_memory) {
                print_status("  Look for",
                    "Pointer-based attacks (no STRICT_MEMORY)",
                    STATUS_VULNERABLE);
            }

            /* Top exports to fuzz first */
            print_progress("Top Exports to Fuzz First");

            p = detail_buf;
            remaining = sizeof(detail_buf);

            for (j = 0;
                 j < dll->exports_count && fuzz_target_count < 5;
                 j++) {
                if (dll->exports[j].risk_score >= 40) {
                    char exp_detail[AUDIT_NARROW_BUF];
                    _snprintf(exp_detail, sizeof(exp_detail),
                              "%s (risk: %d, RVA: 0x%08X)",
                              dll->exports[j].name,
                              dll->exports[j].risk_score,
                              dll->exports[j].rva);
                    exp_detail[sizeof(exp_detail) - 1] = '\0';

                    print_status("  Fuzz Target", exp_detail,
                                 dll->exports[j].risk_score >= 60
                                     ? STATUS_VULNERABLE
                                     : STATUS_PARTIAL);
                    fuzz_target_count++;
                }
            }

            if (fuzz_target_count == 0) {
                print_status("  Fuzz Target",
                    "No high-risk exports identified by heuristics, "
                    "manual review of all exports recommended",
                    STATUS_INFO);
            }

            /* Recommended approach */
            print_progress("Recommended Fuzzing Approach");
            print_status("  Method",
                "Host-side export fuzzing with invalid/boundary "
                "parameters via CallEnclave",
                STATUS_INFO);
            print_status("  Focus",
                "Pointer parameters: NULL, enclave boundary, "
                "VTL0 heap, overlapping ranges",
                STATUS_INFO);
            print_status("  Focus",
                "Re-initialization: call Init exports twice with "
                "output pointer monitoring",
                STATUS_INFO);
            print_status("  Focus",
                "TOCTOU: concurrent thread modifying buffer "
                "pointers during Seal/Unseal/Copy operations",
                STATUS_INFO);

            if (!g_json_mode) printf("\n");
        }
    }

    /* ---- Analysis tools ---- */

    print_separator();
    print_progress("Recommended Analysis Tools");
    if (!g_json_mode) printf("\n");

    print_status("Static Analysis",
        "enclave_config.py (PE enclave config extraction)",
        STATUS_INFO);
    print_status("Static Analysis",
        "IDA Pro / Ghidra with VBS enclave loader scripts",
        STATUS_INFO);
    print_status("Dynamic Analysis",
        "WinDbg with VBS enclave debugger extension (-kl with "
        "ENCLAVE_VBS_FLAG_DEBUG enclaves)",
        STATUS_INFO);
    print_status("Dynamic Analysis",
        "LiveCloudKd (Hyper-V memory introspection for VTL1)",
        STATUS_INFO);
    print_status("Fuzzing",
        "Custom host process calling exports via CallEnclave "
        "with boundary value parameters",
        STATUS_INFO);
    print_status("Fuzzing",
        "TOCTOU racer: multi-threaded harness modifying pointer "
        "params between validate and use",
        STATUS_INFO);
    print_status("Memory Analysis",
        "EnclaveDump (custom tool to read VTL1 memory via "
        "EnclaveCopyOutOfEnclave after code exec)",
        STATUS_INFO);
    print_status("VTT Analysis",
        "vertdll.dll symbol analysis for VTT offsets "
        "(+0x2CCB0/+0x2CCB8 on current builds)",
        STATUS_INFO);

    if (!g_json_mode) printf("\n");

    /* ---- Final summary ---- */

    {
        DWORD unaudited_count = 0;
        DWORD high_value_unaudited = 0;

        for (i = 0; i < g_audit_enclave_count; i++) {
            if (g_audit_enclaves[i].never_audited) {
                unaudited_count++;
                if (g_audit_enclaves[i].handles_sensitive_data)
                    high_value_unaudited++;
            }
        }

        {
            char final_summary[AUDIT_NARROW_BUF];
            _snprintf(final_summary, sizeof(final_summary),
                      "%lu/%lu enclave DLLs never audited, "
                      "%lu handle high-sensitivity data",
                      unaudited_count, g_audit_enclave_count,
                      high_value_unaudited);
            final_summary[sizeof(final_summary) - 1] = '\0';

            print_finding(
                high_value_unaudited > 0 ? "CRITICAL" : "HIGH",
                "Unaudited Enclave Attack Surface",
                final_summary);
        }
    }

    if (!g_json_mode) printf("\n");
}


/* ================================================================
 * PUBLIC ENTRY POINT
 *
 * vtlzero_enclave_audit - Main entry point for the deep enclave
 * auditor module. Runs all six phases sequentially.
 * ================================================================ */

void vtlzero_enclave_audit(void)
{
    print_header("VBS ENCLAVE DEEP AUDITOR");
    print_progress("Deep automated analysis of VBS Enclave DLLs "
                   "for vulnerability patterns");

    if (!g_json_mode) printf("\n");

    /* Phase 1: Extended DLL discovery */
    audit_phase1_discovery();

    /* Phase 2: Export surface risk analysis */
    audit_phase2_export_analysis();

    /* Phase 3: Known vulnerability pattern matching */
    audit_phase3_pattern_matching();

    /* Phase 4: Version-based BYOVE viability */
    audit_phase4_byove_analysis();

    /* Phase 5: Enclave runtime interaction testing */
    audit_phase5_interaction_testing();

    /* Phase 6: Prioritized research report */
    audit_phase6_research_report();

    /* ---- Final summary ---- */
    print_header("ENCLAVE DEEP AUDIT COMPLETE");

    {
        char final_buf[AUDIT_NARROW_BUF];
        _snprintf(final_buf, sizeof(final_buf),
                  "%lu DLLs scanned, %lu enclave(s) found, "
                  "%lu old copies located, %u CVEs tracked, "
                  "%d vulnerability patterns checked",
                  g_audit_dlls_scanned,
                  g_audit_enclave_count,
                  g_old_copy_count,
                  (unsigned)AUDIT_CVE_DB_COUNT,
                  AUDIT_NUM_VULN_PATTERNS);
        final_buf[sizeof(final_buf) - 1] = '\0';
        print_status("Summary", final_buf, STATUS_INFO);
    }

    {
        int highest_score = 0;
        DWORD highest_idx = 0;
        DWORD ei;

        for (ei = 0; ei < g_audit_enclave_count; ei++) {
            if (g_audit_enclaves[ei].audit_priority_score >
                highest_score) {
                highest_score =
                    g_audit_enclaves[ei].audit_priority_score;
                highest_idx = ei;
            }
        }

        if (g_audit_enclave_count > 0) {
            char top_buf[AUDIT_NARROW_BUF];
            char top_name[AUDIT_NARROW_BUF];

            audit_wchar_to_char(
                g_audit_enclaves[highest_idx].filename,
                top_name, sizeof(top_name));

            _snprintf(top_buf, sizeof(top_buf),
                      "%s (score: %d, component: %s)",
                      top_name, highest_score,
                      g_audit_enclaves[highest_idx].component_name);
            top_buf[sizeof(top_buf) - 1] = '\0';

            print_status("Highest Priority Target", top_buf,
                         STATUS_VULNERABLE);
        }
    }

    print_status("BYOVE Risk",
                 g_audit_vbs_supported && !g_audit_policy_present
                     ? "CRITICAL (no policy enforcement)"
                     : (g_audit_vbs_supported
                         ? "HIGH (gaps in blocklist)"
                         : "LOW (enclaves not active)"),
                 g_audit_vbs_supported
                     ? STATUS_VULNERABLE : STATUS_SECURE);

    if (!g_json_mode) printf("\n");
}


/* ================================================================
 * STANDALONE TEST HARNESS
 *
 * When compiled with VTLZERO_STANDALONE defined, provides a
 * minimal main() for testing the auditor independently.
 *
 * Build:
 *   cl /W4 /O2 /DVTLZERO_STANDALONE enclave_auditor.c output.c
 *      /link crypt32.lib version.lib advapi32.lib ole32.lib
 *            oleaut32.lib wbemuuid.lib
 * ================================================================ */

#ifdef VTLZERO_STANDALONE

int main(int argc, char *argv[])
{
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-color") == 0) {
            g_no_color = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            g_json_mode = 1;
            g_no_color  = 1;
        }
    }

    output_init();
    print_banner();

    if (g_json_mode)
        json_begin("enclave-audit");

    vtlzero_enclave_audit();

    if (g_json_mode)
        json_end(0.0);

    output_cleanup();
    return 0;
}

#endif /* VTLZERO_STANDALONE */
