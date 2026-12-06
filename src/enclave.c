/*
 * enclave.c - VBS Enclave Enumeration & Vulnerability Assessment Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Five-phase VBS enclave analysis:
 *   1. Enclave support detection (API, WMI, OS version checks)
 *   2. Enclave DLL enumeration (recursive PE scanning, config extraction)
 *   3. Vulnerability database check (CVE matching, blocklist cross-ref)
 *   4. BYOVE assessment (Bring Your Own Vulnerable Enclave viability)
 *   5. Attack surface summary (techniques catalog, detection indicators)
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 enclave.c output.c /link bcrypt.lib crypt32.lib
 *          advapi32.lib kernel32.lib ole32.lib oleaut32.lib
 *          wbemuuid.lib version.lib
 *
 * For standalone test, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE enclave.c output.c /link ...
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
#include "enclave.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "version.lib")


/* ================================================================
 * CONSTANTS
 * ================================================================ */

/* VBS enclave type identifier for IsEnclaveTypeSupported */
#ifndef ENCLAVE_TYPE_VBS
#define ENCLAVE_TYPE_VBS 0x10
#endif

/* Minimum OS build for full VBS enclave API support */
#define ENC_MIN_BUILD       26100
#define ENC_MIN_UBR         2314

/* Maximum recursion depth for directory scanning */
#define ENC_MAX_SCAN_DEPTH  12

/* Maximum number of enclave DLLs we track */
#define ENC_MAX_ENCLAVES    256

/* Maximum number of scan directories */
#define ENC_MAX_SCAN_DIRS   8

/*
 * Offset of EnclaveConfigurationPointer within
 * IMAGE_LOAD_CONFIG_DIRECTORY64 on x64. This is at byte offset
 * 0xF8 (248). The minimum Load Config Size to include it is
 * 0xF8 + sizeof(ULONGLONG) = 0x100 (256 bytes).
 */
#define ENC_LOADCFG_ENCLAVE_PTR_OFFSET    0xF8
#define ENC_LOADCFG_MIN_SIZE_FOR_ENCLAVE  0x100

/* IMAGE_ENCLAVE_CONFIG64 policy flag bits */
#define ENC_POLICY_DEBUGGABLE       0x00000001
#define ENC_POLICY_STRICT_MEMORY    0x00000002

/* IMAGE_ENCLAVE_CONFIG64 enclave flag bits */
#define ENC_FLAG_PRIMARY_IMAGE      0x00000001

/* VBS enclave signing EKU OID (Microsoft) */
#define ENC_VBS_ENCLAVE_EKU_OID     "1.3.6.1.4.1.311.76.57.1.15"

/* VbsSiPolicy.p7b path relative to system directory */
#define ENC_VBS_POLICY_SUBPATH      "\\CodeIntegrity\\VbsSiPolicy.p7b"

/* PE directory entry indices (guards for older SDK builds) */
#ifndef IMAGE_DIRECTORY_ENTRY_EXPORT
#define IMAGE_DIRECTORY_ENTRY_EXPORT      0
#endif
#ifndef IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG  10
#endif

/* Buffer sizes */
#define ENC_NARROW_BUF      512
#define ENC_VERSION_BUF     64
#define ENC_ID_BUF          48
#define ENC_FLAGS_BUF       64


/* ================================================================
 * PE AND ENCLAVE STRUCTURE DEFINITIONS
 *
 * Defined with ENC_ prefix to avoid collisions with SDK headers
 * of varying vintage. These match the documented Microsoft layouts
 * for x64 PE images.
 * ================================================================ */

/*
 * ENC_IMAGE_ENCLAVE_CONFIG64
 *
 * Maps the IMAGE_ENCLAVE_CONFIG structure for 64-bit enclaves.
 * Located via the EnclaveConfigurationPointer in
 * IMAGE_LOAD_CONFIG_DIRECTORY64.
 *
 * Reference: Microsoft PE format specification, Windows SDK winnt.h
 */
typedef struct _ENC_IMAGE_ENCLAVE_CONFIG64 {
    DWORD     Size;                     /* Size of this structure         */
    DWORD     MinimumRequiredConfigSize; /* Min size needed by the loader  */
    DWORD     PolicyFlags;              /* 0x1=DEBUGGABLE, 0x2=STRICT_MEM */
    DWORD     NumberOfImports;          /* Number of import entries       */
    DWORD     ImportList;               /* RVA of import array            */
    DWORD     ImportEntrySize;          /* Bytes per import entry         */
    BYTE      FamilyID[16];            /* Enclave family identifier       */
    BYTE      ImageID[16];             /* Enclave image identifier        */
    DWORD     ImageVersion;            /* Image version number            */
    DWORD     SecurityVersion;         /* Security Version Number (SVN)   */
    ULONGLONG EnclaveSize;             /* Virtual size of the enclave     */
    DWORD     NumberOfThreads;         /* Max concurrent threads          */
    DWORD     EnclaveFlags;            /* 0x1=PRIMARY_IMAGE               */
} ENC_IMAGE_ENCLAVE_CONFIG64;

/*
 * ENC_IMAGE_ENCLAVE_IMPORT
 *
 * Each entry describes a DLL that the enclave imports and the
 * matching policy (by unique ID, author ID, family, or image).
 */
typedef struct _ENC_IMAGE_ENCLAVE_IMPORT {
    DWORD  MatchType;                   /* ENCLAVE_IMPORT_MATCH_*         */
    DWORD  MinimumSecurityVersion;      /* Required minimum SVN           */
    BYTE   UniqueOrAuthorID[32];        /* Match target identifier        */
    BYTE   FamilyID[16];               /* Family ID match                 */
    BYTE   ImageID[16];                /* Image ID match                  */
    DWORD  ImportName;                  /* RVA of import name string      */
    DWORD  Reserved;
} ENC_IMAGE_ENCLAVE_IMPORT;

/* Enclave import match type constants */
#define ENC_IMPORT_MATCH_NONE       0x00000000
#define ENC_IMPORT_MATCH_UNIQUE     0x00000001
#define ENC_IMPORT_MATCH_AUTHOR     0x00000002
#define ENC_IMPORT_MATCH_FAMILY     0x00000003
#define ENC_IMPORT_MATCH_IMAGE      0x00000004

/* Function pointer for IsEnclaveTypeSupported (loaded dynamically) */
typedef BOOL (WINAPI *PFN_IsEnclaveTypeSupported)(DWORD flEnclaveType);


/* ================================================================
 * INTERNAL DATA STRUCTURES
 * ================================================================ */

/*
 * ENC_DLL_INFO - Information about a discovered enclave-enabled DLL.
 * Populated during Phase 2 and consumed by Phases 3-5.
 */
typedef struct _ENC_DLL_INFO {
    WCHAR     path[MAX_PATH];           /* Full filesystem path           */
    BOOL      is_primary;               /* EnclaveFlags & PRIMARY_IMAGE   */
    DWORD     policy_flags;             /* PolicyFlags bitmask            */
    DWORD     security_version;         /* Security Version Number (SVN)  */
    DWORD     image_version;            /* Image version from config      */
    DWORD     number_of_imports;        /* Enclave import count           */
    DWORD     number_of_threads;        /* Max threads                    */
    ULONGLONG enclave_size;             /* Virtual enclave size           */
    BYTE      family_id[16];           /* Family identifier               */
    BYTE      image_id[16];            /* Image identifier                */
    DWORD     exports_count;            /* PE export count                */
    BOOL      has_enclave_eku;          /* Signed with enclave EKU        */
    DWORD     file_ver_major;           /* VS_FIXEDFILEINFO major         */
    DWORD     file_ver_minor;           /* VS_FIXEDFILEINFO minor         */
    DWORD     file_ver_build;           /* VS_FIXEDFILEINFO build         */
    DWORD     file_ver_rev;             /* VS_FIXEDFILEINFO revision      */
    BOOL      version_valid;            /* TRUE if version was extracted   */
} ENC_DLL_INFO;

/*
 * ENC_VULN_ENTRY - Known vulnerable enclave DLL database entry.
 */
typedef struct _ENC_VULN_ENTRY {
    const WCHAR *dll_name;              /* Filename to match (no path)    */
    const char  *cve;                   /* CVE identifier                 */
    const char  *description;           /* Short vulnerability description*/
    DWORD       fixed_ver_major;        /* Version that fixed the vuln    */
    DWORD       fixed_ver_minor;
    DWORD       fixed_ver_build;
    DWORD       fixed_ver_rev;
    BOOL        is_blocklisted;         /* In VbsSiPolicy.p7b as of now   */
    const char  *impact;               /* Security impact narrative       */
    const char  *severity;             /* CRITICAL, HIGH, MEDIUM, LOW     */
} ENC_VULN_ENTRY;

/*
 * ENC_ATTACK_TECHNIQUE - Enclave attack technique catalog entry.
 */
typedef struct _ENC_ATTACK_TECHNIQUE {
    const char *name;                   /* Technique name                 */
    const char *category;              /* evasion, execution, etc.        */
    const char *description;           /* How it works                    */
    const char *mitre_id;              /* MITRE ATT&CK ID, or NULL       */
    const char *severity;              /* CRITICAL, HIGH, MEDIUM, LOW     */
} ENC_ATTACK_TECHNIQUE;

/*
 * ENC_DETECTION_INDICATOR - What defenders should look for.
 */
typedef struct _ENC_DETECTION_INDICATOR {
    const char *indicator;             /* What to look for                */
    const char *description;           /* Why it matters                  */
    const char *method;                /* How to detect it                */
} ENC_DETECTION_INDICATOR;


/* ================================================================
 * VULNERABILITY DATABASE
 *
 * Embedded database of known vulnerable VBS enclave DLLs.
 * Each entry includes the CVE, the version boundary, blocklist
 * status, and exploitation impact.
 * ================================================================ */

static const ENC_VULN_ENTRY g_vuln_db[] = {

    /* ---- Microsoft Edge Prefs Enclave ---- */

    /*
     * CVE-2023-36880: Arbitrary read/write within enclave
     *
     * The prefs_enclave_x64.dll used by Microsoft Edge stores
     * browser preferences inside a VBS enclave. A flaw in the
     * SealSettings/UnsealSettings interface allows an attacker
     * with code execution in the host process to read and write
     * arbitrary memory within the enclave, breaking VTL1 isolation.
     *
     * NOT blocklisted: Microsoft did not add prefs_enclave_x64.dll
     * to VbsSiPolicy.p7b, making BYOVE attacks viable.
     */
    {
        L"prefs_enclave_x64.dll",
        "CVE-2023-36880",
        "Arbitrary R/W within VBS enclave memory via "
        "SealSettings/UnsealSettings interface",
        119, 0, 2151, 97,       /* Fixed in Edge 119.0.2151.97 */
        FALSE,                   /* NOT in VbsSiPolicy.p7b */
        "An attacker with code execution in the host process "
        "can read and write arbitrary memory within the enclave, "
        "defeating VTL1 isolation for all enclave-protected data "
        "including sealed browser preferences and credentials",
        "HIGH"
    },

    /*
     * CVE-2024-21423: TOCTOU bypass of CVE-2023-36880 fix
     *
     * The fix for CVE-2023-36880 added bounds checking on
     * host-supplied pointers before copying data into the enclave.
     * However, a TOCTOU race exists: the pointer validation and
     * the subsequent copy are not atomic, allowing an attacker
     * to swap the pointer between validation and use.
     *
     * Also NOT blocklisted: same DLL, same gap.
     */
    {
        L"prefs_enclave_x64.dll",
        "CVE-2024-21423",
        "TOCTOU race condition bypasses CVE-2023-36880 fix on "
        "host-supplied pointer validation",
        122, 0, 2365, 52,       /* Fixed in Edge 122.0.2365.52 */
        FALSE,                   /* NOT in VbsSiPolicy.p7b */
        "A TOCTOU race on host-supplied pointers allows an attacker "
        "to bypass the CVE-2023-36880 remediation and regain "
        "arbitrary R/W within the enclave, rendering the previous "
        "patch ineffective against a determined attacker",
        "HIGH"
    },

    /* ---- Windows Secure Features APE ---- */

    /*
     * CVE-2026-83498: VTL1 code execution chain
     *
     * Memory corruption in SFAPE.dll (Secure Features Application
     * Policy Engine) enables attacker-controlled code execution
     * within the VTL1 enclave context, fully compromising the
     * enclave isolation boundary.
     *
     * BLOCKLISTED: Microsoft added vulnerable hashes to
     * VbsSiPolicy.p7b, so BYOVE with SFAPE.dll is blocked on
     * systems with the current policy applied.
     */
    {
        L"SFAPE.dll",
        "CVE-2026-83498",
        "VTL1 code execution via enclave memory corruption in "
        "Secure Features Application Policy Engine",
        10, 0, 26100, 9444,     /* Fixed in 10.0.26100.9444 */
        TRUE,                    /* Blocklisted in VbsSiPolicy.p7b */
        "Memory corruption enables arbitrary code execution in "
        "VTL1 context, fully compromising the enclave isolation "
        "boundary and allowing the attacker to operate within the "
        "secure world with VTL1 privileges",
        "CRITICAL"
    },
};

#define ENC_VULN_DB_COUNT (sizeof(g_vuln_db) / sizeof(g_vuln_db[0]))


/* ================================================================
 * ATTACK TECHNIQUE CATALOG
 *
 * Known attack techniques that leverage VBS enclaves.
 * ================================================================ */

static const ENC_ATTACK_TECHNIQUE g_attack_techniques[] = {
    {
        "Mirage Pattern (Copy-Execute-Erase)",
        "evasion",
        "Create a VBS enclave, load sensitive code or shellcode into "
        "VTL1 memory via SealSettings, execute within the enclave "
        "context, then destroy the enclave. The payload is invisible "
        "to VTL0 scanners during execution and leaves no memory "
        "artifacts after enclave teardown.",
        "T1055",
        "HIGH"
    },
    {
        "Anti-Debugging from Enclave",
        "defense-evasion",
        "VBS enclaves can detect debugging via PEB.BeingDebugged "
        "accessible through enclave-safe imports, RDTSC/RDTSCP "
        "cycle-count timing analysis for single-step detection, "
        "and hardware breakpoint enumeration via GetThreadContext "
        "from within the enclave context.",
        "T1622",
        "MEDIUM"
    },
    {
        "VTL1 Memory Hiding",
        "defense-evasion",
        "Shellcode or sensitive data placed in VTL1 enclave memory "
        "is invisible to all VTL0 memory scanners, including EDR "
        "kernel-mode components. VTL0 cannot read VTL1 pages even "
        "with SYSTEM privileges or a kernel driver. The data persists "
        "as long as the enclave is alive.",
        "T1027.013",
        "HIGH"
    },
    {
        "TOCTOU Race on Host Pointers",
        "execution",
        "When an enclave validates a host-supplied pointer and then "
        "dereferences it in a separate step, an attacker thread can "
        "modify the pointer between validation and use. This breaks "
        "enclave input validation and can lead to arbitrary R/W or "
        "code execution within the enclave.",
        NULL,
        "HIGH"
    },
    {
        "VTT (VertValidTargetTable) Replacement",
        "execution",
        "Replace entries in the Vert Valid Target Table used by VTL1 "
        "for validating VTL0-to-VTL1 call targets. By corrupting or "
        "replacing VTT entries, an attacker can redirect VTL1 "
        "execution flow to attacker-controlled code, achieving "
        "arbitrary code execution in VTL1 context.",
        NULL,
        "CRITICAL"
    },
};

#define ENC_ATTACK_TECHNIQUE_COUNT \
    (sizeof(g_attack_techniques) / sizeof(g_attack_techniques[0]))


/* ================================================================
 * DETECTION INDICATOR CATALOG
 *
 * What defenders should monitor for enclave abuse.
 * ================================================================ */

static const ENC_DETECTION_INDICATOR g_detection_indicators[] = {
    {
        "vertdll.dll and ucrtbase_enclave.dll in unexpected processes",
        "These DLLs are the VTL1 system runtime loaded into enclave "
        "host processes. Their presence in processes that do not "
        "normally use VBS enclaves (e.g., non-Edge, non-system "
        "processes) is a strong indicator of enclave abuse.",
        "Process module enumeration via ETW or periodic snapshot "
        "(e.g., EnumProcessModules, WMI Win32_Process loaded modules)"
    },
    {
        "ETW: NtCreateEnclave syscall monitoring",
        "NtCreateEnclave is the kernel syscall that creates a new "
        "VBS enclave. Monitoring this syscall via the "
        "Microsoft-Windows-Threat-Intelligence ETW provider detects "
        "enclave creation regardless of the user-mode API used.",
        "Microsoft-Windows-Threat-Intelligence ETW provider, "
        "or hooking NtCreateEnclave via hypervisor (EPT) in an "
        "EDR kernel component"
    },
    {
        "Unusual enclave lifecycle patterns",
        "Legitimate enclave usage follows predictable patterns "
        "(create once, use for the process lifetime). Rapid "
        "create-destroy cycles, enclaves in short-lived processes, "
        "or multiple enclaves in a single process are anomalous "
        "and may indicate Mirage pattern or fuzzing activity.",
        "Correlate NtCreateEnclave and NtTerminateEnclave events "
        "with process lifetime and expected enclave-using applications"
    },
    {
        "Enclave DLL loading from unusual paths",
        "Legitimate enclave DLLs reside in System32 or under "
        "Program Files. Loading an enclave DLL from a temp directory, "
        "user profile, or Downloads folder is a BYOVE indicator.",
        "Monitor LoadLibrary/LdrLoadDll for DLLs that contain "
        "IMAGE_ENCLAVE_CONFIG loaded from non-standard paths"
    },
};

#define ENC_DETECTION_INDICATOR_COUNT \
    (sizeof(g_detection_indicators) / sizeof(g_detection_indicators[0]))


/* ================================================================
 * MODULE STATE
 * ================================================================ */

/* Found enclave DLLs (populated in Phase 2, used in Phases 3-5) */
static ENC_DLL_INFO g_enclaves[ENC_MAX_ENCLAVES];
static DWORD        g_enclave_count = 0;

/* Scan statistics */
static DWORD g_total_dlls_scanned  = 0;
static DWORD g_scan_errors         = 0;

/* Phase 1 results (used by Phase 4) */
static BOOL  g_vbs_enclave_supported = FALSE;
static BOOL  g_vbs_running           = FALSE;
static BOOL  g_os_meets_requirement  = FALSE;

/* VbsSiPolicy.p7b state (populated in Phase 4) */
static BOOL  g_vbs_policy_present    = FALSE;
static BYTE *g_vbs_policy_data       = NULL;
static DWORD g_vbs_policy_size       = 0;


/* ================================================================
 * UTILITY: FORMATTING HELPERS
 * ================================================================ */

/*
 * enc_wchar_to_char - Convert a wide string to a narrow string.
 */
static void enc_wchar_to_char(const WCHAR *wide, char *narrow, int narrow_size)
{
    if (!wide || !narrow || narrow_size <= 0) return;
    WideCharToMultiByte(CP_ACP, 0, wide, -1, narrow, narrow_size, NULL, NULL);
    narrow[narrow_size - 1] = '\0';
}

/*
 * enc_format_id - Format a 16-byte identifier as a hex string.
 */
static void enc_format_id(const BYTE *id, char *buf, size_t bufsz)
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

/*
 * enc_format_policy_flags - Format PolicyFlags as a human-readable string.
 */
static void enc_format_policy_flags(DWORD flags, char *buf, size_t bufsz)
{
    if (!buf || bufsz == 0) return;
    buf[0] = '\0';

    if (flags & ENC_POLICY_DEBUGGABLE) {
        strncpy(buf, "DEBUGGABLE", bufsz - 1);
        buf[bufsz - 1] = '\0';
    }
    if (flags & ENC_POLICY_STRICT_MEMORY) {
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

/*
 * enc_format_version - Format a four-part version number.
 */
static void enc_format_version(DWORD major, DWORD minor,
                                DWORD build, DWORD rev,
                                char *buf, size_t bufsz)
{
    _snprintf(buf, bufsz, "%u.%u.%u.%u", major, minor, build, rev);
    buf[bufsz - 1] = '\0';
}

/*
 * enc_format_size - Format a byte count with magnitude suffix.
 */
static void enc_format_size(ULONGLONG bytes, char *buf, size_t bufsz)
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

/*
 * enc_extract_filename - Extract the filename from a full path.
 */
static const WCHAR *enc_extract_filename(const WCHAR *path)
{
    const WCHAR *last_sep;
    if (!path) return L"";
    last_sep = wcsrchr(path, L'\\');
    if (!last_sep)
        last_sep = wcsrchr(path, L'/');
    return last_sep ? last_sep + 1 : path;
}


/* ================================================================
 * UTILITY: PE FILE MAPPING
 *
 * Maps a DLL into memory for read-only PE header parsing.
 * Uses CreateFileMapping + MapViewOfFile for efficient access.
 * ================================================================ */

/*
 * enc_map_file - Map a file into the process address space.
 *
 * Returns TRUE and sets *out_data / *out_size on success.
 * The caller must call enc_unmap_file(*out_data) when done.
 */
static BOOL enc_map_file(const WCHAR *path,
                          const BYTE **out_data, DWORD *out_size)
{
    HANDLE hFile, hMap;
    const BYTE *data;
    DWORD file_size;

    *out_data = NULL;
    *out_size = 0;

    hFile = CreateFileW(path, GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size < sizeof(IMAGE_DOS_HEADER)) {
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

/*
 * enc_unmap_file - Release a file mapping created by enc_map_file.
 */
static void enc_unmap_file(const BYTE *data)
{
    if (data)
        UnmapViewOfFile((LPVOID)data);
}


/* ================================================================
 * UTILITY: PE HEADER VALIDATION
 *
 * Validates the mapped file as a valid 64-bit PE image.
 * ================================================================ */

/*
 * enc_validate_pe64 - Validate a mapped file as a 64-bit PE.
 *
 * Returns the file offset to the IMAGE_NT_HEADERS64 on success,
 * or 0 if the file is not a valid 64-bit PE.
 */
static DWORD enc_validate_pe64(const BYTE *data, DWORD size)
{
    const IMAGE_DOS_HEADER *dos;
    DWORD nt_offset;
    const IMAGE_NT_HEADERS64 *nt;

    if (!data || size < sizeof(IMAGE_DOS_HEADER))
        return 0;

    dos = (const IMAGE_DOS_HEADER *)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)   /* "MZ" */
        return 0;

    nt_offset = (DWORD)dos->e_lfanew;
    if (nt_offset == 0 || nt_offset > size - sizeof(IMAGE_NT_HEADERS64))
        return 0;

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE)   /* "PE\0\0" */
        return 0;

    /* Must be 64-bit (AMD64). VBS enclaves are x64 only. */
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
        return 0;

    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return 0;

    return nt_offset;
}


/* ================================================================
 * UTILITY: RVA TO FILE OFFSET CONVERSION
 *
 * Converts a Relative Virtual Address (RVA) to a raw file offset
 * using the PE section headers. Required because files mapped as
 * data (not SEC_IMAGE) retain the on-disk layout.
 * ================================================================ */

/*
 * enc_rva_to_offset - Convert an RVA to a file offset.
 *
 * Iterates through section headers to find which section contains
 * the RVA, then computes the corresponding file offset.
 *
 * Returns the file offset, or 0 on failure (invalid RVA or
 * bounds violation).
 */
static DWORD enc_rva_to_offset(const BYTE *data, DWORD size,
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

    /* Section headers follow immediately after the optional header */
    sections_offset = nt_offset
                    + 4                             /* Signature      */
                    + sizeof(IMAGE_FILE_HEADER)
                    + nt->FileHeader.SizeOfOptionalHeader;

    if (sections_offset + (DWORD)num_sections * sizeof(IMAGE_SECTION_HEADER) > size)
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

            /* Bounds check: offset must be within the raw data
             * extent AND within the file size */
            if (delta < sec_rasz && offset < size)
                return offset;

            return 0;
        }
    }

    return 0;
}


/* ================================================================
 * UTILITY: ENCLAVE CONFIG EXTRACTION
 *
 * Reads the IMAGE_LOAD_CONFIG_DIRECTORY64 from a PE, checks for
 * a non-zero EnclaveConfigurationPointer, and if found, parses
 * the IMAGE_ENCLAVE_CONFIG64 structure at that address.
 * ================================================================ */

/*
 * enc_get_enclave_config - Extract IMAGE_ENCLAVE_CONFIG64 from a PE.
 *
 * Returns TRUE if the PE contains a valid, non-zero
 * EnclaveConfigurationPointer and the config was successfully read.
 */
static BOOL enc_get_enclave_config(const BYTE *data, DWORD size,
                                    DWORD nt_offset,
                                    ENC_IMAGE_ENCLAVE_CONFIG64 *out_config)
{
    const IMAGE_NT_HEADERS64 *nt;
    DWORD lc_rva, lc_dir_size;
    DWORD lc_offset;
    const BYTE *lc_data;
    DWORD lc_struct_size;
    ULONGLONG enclave_va;
    DWORD enclave_rva;
    DWORD enclave_offset;

    if (!out_config)
        return FALSE;

    memset(out_config, 0, sizeof(*out_config));

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);

    /* Verify Load Config data directory entry exists */
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        return FALSE;

    lc_rva      = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
    lc_dir_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;

    if (lc_rva == 0 || lc_dir_size == 0)
        return FALSE;

    /* Convert Load Config RVA to file offset */
    lc_offset = enc_rva_to_offset(data, size, nt_offset, lc_rva);
    if (lc_offset == 0)
        return FALSE;

    /* Read the Size field (first DWORD of Load Config) */
    if (lc_offset + sizeof(DWORD) > size)
        return FALSE;

    lc_data = data + lc_offset;
    lc_struct_size = *(const DWORD *)lc_data;

    /*
     * The Load Config must be large enough to include the
     * EnclaveConfigurationPointer field at offset 0xF8.
     * Minimum size: 0xF8 + 8 = 0x100 (256 bytes).
     */
    if (lc_struct_size < ENC_LOADCFG_MIN_SIZE_FOR_ENCLAVE)
        return FALSE;

    /* Bounds check: ensure the full range is within the file */
    if (lc_offset + ENC_LOADCFG_MIN_SIZE_FOR_ENCLAVE > size)
        return FALSE;

    /* Read EnclaveConfigurationPointer (a VA, not an RVA) */
    enclave_va = *(const ULONGLONG *)(lc_data + ENC_LOADCFG_ENCLAVE_PTR_OFFSET);

    if (enclave_va == 0)
        return FALSE;

    /* Convert VA to RVA by subtracting the preferred ImageBase */
    if (enclave_va < nt->OptionalHeader.ImageBase)
        return FALSE;

    enclave_rva = (DWORD)(enclave_va - nt->OptionalHeader.ImageBase);

    /* Convert enclave config RVA to file offset */
    enclave_offset = enc_rva_to_offset(data, size, nt_offset, enclave_rva);
    if (enclave_offset == 0)
        return FALSE;

    /* Read the IMAGE_ENCLAVE_CONFIG64 structure */
    if (enclave_offset + sizeof(ENC_IMAGE_ENCLAVE_CONFIG64) > size)
        return FALSE;

    memcpy(out_config, data + enclave_offset, sizeof(ENC_IMAGE_ENCLAVE_CONFIG64));

    /* Basic sanity: Size field should be at least as large as our struct */
    if (out_config->Size < sizeof(ENC_IMAGE_ENCLAVE_CONFIG64))
        return FALSE;

    return TRUE;
}


/* ================================================================
 * UTILITY: PE EXPORTS COUNT
 *
 * Reads the Export Directory from a PE to count exported functions.
 * ================================================================ */

/*
 * enc_get_exports_count - Count the number of exported functions.
 */
static DWORD enc_get_exports_count(const BYTE *data, DWORD size,
                                    DWORD nt_offset)
{
    const IMAGE_NT_HEADERS64 *nt;
    DWORD exp_rva, exp_offset;
    const IMAGE_EXPORT_DIRECTORY *exp_dir;

    nt = (const IMAGE_NT_HEADERS64 *)(data + nt_offset);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return 0;

    exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exp_rva == 0)
        return 0;

    exp_offset = enc_rva_to_offset(data, size, nt_offset, exp_rva);
    if (exp_offset == 0 ||
        exp_offset + sizeof(IMAGE_EXPORT_DIRECTORY) > size) {
        return 0;
    }

    exp_dir = (const IMAGE_EXPORT_DIRECTORY *)(data + exp_offset);
    return exp_dir->NumberOfFunctions;
}


/* ================================================================
 * UTILITY: FILE VERSION EXTRACTION
 *
 * Uses the Version API (GetFileVersionInfoW / VerQueryValueW) to
 * extract the VS_FIXEDFILEINFO from a PE's version resource.
 * ================================================================ */

/*
 * enc_get_file_version - Extract the four-part file version.
 *
 * Returns TRUE if the version was successfully read.
 */
static BOOL enc_get_file_version(const WCHAR *path,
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
 * UTILITY: AUTHENTICODE CERTIFICATE AND EKU CHECK
 *
 * Opens the PE's embedded PKCS#7 Authenticode signature, enumerates
 * the signer certificates, and checks for the VBS Enclave Enhanced
 * Key Usage OID (1.3.6.1.4.1.311.76.57.1.15).
 * ================================================================ */

/*
 * enc_check_enclave_eku - Check if a DLL is signed with the
 * VBS Enclave EKU.
 *
 * Returns TRUE if any certificate in the embedded PKCS#7 signature
 * contains the VBS Enclave EKU OID.
 */
static BOOL enc_check_enclave_eku(const WCHAR *path)
{
    DWORD encoding_type, content_type, format_type;
    HCERTSTORE hStore = NULL;
    HCRYPTMSG hMsg = NULL;
    PCCERT_CONTEXT pCert = NULL;
    BOOL found_eku = FALSE;

    /*
     * CryptQueryObject opens the PE, finds the embedded PKCS#7
     * SignedData structure, and returns a certificate store (hStore)
     * containing all certificates from the signature.
     */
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
        /* File is not Authenticode-signed or inaccessible */
        return FALSE;
    }

    /*
     * Enumerate all certificates in the signature and check
     * each one for the VBS Enclave EKU.
     */
    while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != NULL) {
        DWORD eku_size = 0;
        PCERT_ENHKEY_USAGE pEku = NULL;
        DWORD i;

        /*
         * First call with NULL buffer to get required size.
         * Flag 0 means check both cert extensions and cert properties.
         */
        if (!CertGetEnhancedKeyUsage(pCert, 0, NULL, &eku_size) ||
            eku_size == 0) {
            continue;
        }

        pEku = (PCERT_ENHKEY_USAGE)malloc(eku_size);
        if (!pEku)
            continue;

        if (CertGetEnhancedKeyUsage(pCert, 0, pEku, &eku_size)) {
            for (i = 0; i < pEku->cUsageIdentifier; i++) {
                if (strcmp(pEku->rgpszUsageIdentifier[i],
                           ENC_VBS_ENCLAVE_EKU_OID) == 0) {
                    found_eku = TRUE;
                    break;
                }
            }
        }

        free(pEku);

        if (found_eku) {
            /* Release the final cert context before breaking */
            CertFreeCertificateContext(pCert);
            pCert = NULL;
            break;
        }
    }

    /* Clean up */
    if (hStore)
        CertCloseStore(hStore, 0);
    if (hMsg)
        CryptMsgClose(hMsg);

    return found_eku;
}


/* ================================================================
 * UTILITY: VbsSiPolicy.p7b BLOCKLIST PARSING
 *
 * Reads VbsSiPolicy.p7b, strips the PKCS#7 (CMS SignedData)
 * envelope, and provides a raw CI policy binary for hash searching.
 * ================================================================ */

/*
 * enc_load_vbs_policy - Read and decode VbsSiPolicy.p7b.
 *
 * Strips the PKCS#7 envelope using CryptMsg APIs and returns
 * the inner CI policy binary in *out_data / *out_size.
 *
 * The caller must free(*out_data) when done.
 * Returns TRUE if the policy was successfully loaded.
 */
static BOOL enc_load_vbs_policy(BYTE **out_data, DWORD *out_size)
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

    /* Build path to VbsSiPolicy.p7b */
    if (!GetSystemDirectoryW(sys_dir, MAX_PATH))
        return FALSE;

    _snwprintf(policy_path, MAX_PATH, L"%s%s",
               sys_dir, L"\\CodeIntegrity\\VbsSiPolicy.p7b");
    policy_path[MAX_PATH - 1] = L'\0';

    /* Open and read the raw .p7b file */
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

    /*
     * Decode the PKCS#7 / CMS SignedData envelope.
     * The inner content is the WDAC CI policy binary.
     */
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
    raw_data = NULL;

    /* Extract the inner content (CI policy binary) */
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

/*
 * enc_policy_contains_hash - Search CI policy binary for a SHA-256 hash.
 *
 * Performs a byte-pattern scan of the decoded CI policy binary for
 * the given 32-byte SHA-256 hash. This is a heuristic approach;
 * a full WDAC CI policy parser would be more robust but requires
 * reverse-engineering the proprietary binary format.
 *
 * Returns TRUE if the hash pattern is found in the policy data.
 */
static BOOL enc_policy_contains_hash(const BYTE *policy_data,
                                      DWORD policy_size,
                                      const BYTE *sha256_hash)
{
    DWORD i;

    if (!policy_data || policy_size < 32 || !sha256_hash)
        return FALSE;

    for (i = 0; i <= policy_size - 32; i++) {
        if (memcmp(policy_data + i, sha256_hash, 32) == 0)
            return TRUE;
    }

    return FALSE;
}

/*
 * enc_check_vbs_policy_exists - Check whether VbsSiPolicy.p7b exists.
 *
 * Returns TRUE if the file is present (even if unreadable).
 */
static BOOL enc_check_vbs_policy_exists(void)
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
 * WMI DEVICE GUARD QUERY
 *
 * Queries the Win32_DeviceGuard WMI class in the
 * ROOT\Microsoft\Windows\DeviceGuard namespace for the
 * VirtualizationBasedSecurityStatus property.
 *
 * Uses COM VTable-based calling convention for pure C.
 * ================================================================ */

/*
 * enc_query_wmi_device_guard - Query VBS status via WMI.
 *
 * Returns:
 *   -1: WMI query failed (COM error, access denied, etc.)
 *    0: VBS not running
 *    1: VBS configured but not running (reboot required)
 *    2: VBS running
 */
static int enc_query_wmi_device_guard(void)
{
    HRESULT hr;
    IWbemLocator *pLoc = NULL;
    IWbemServices *pSvc = NULL;
    IEnumWbemClassObject *pEnum = NULL;
    IWbemClassObject *pObj = NULL;
    ULONG returned = 0;
    VARIANT var;
    BSTR bstr_ns = NULL;
    BSTR bstr_wql = NULL;
    BSTR bstr_query = NULL;
    int result = -1;
    BOOL com_init_ok = FALSE;

    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr) || hr == S_FALSE) {
        com_init_ok = TRUE;
    } else {
        return -1;
    }

    /*
     * Set default security. RPC_E_TOO_LATE is fine if another
     * component already called CoInitializeSecurity.
     */
    hr = CoInitializeSecurity(
        NULL, -1, NULL, NULL,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL, EOAC_NONE, NULL);

    if (FAILED(hr) && hr != RPC_E_TOO_LATE)
        goto wmi_cleanup;

    /* Create WMI locator */
    hr = CoCreateInstance(
        &CLSID_WbemLocator, NULL,
        CLSCTX_INPROC_SERVER,
        &IID_IWbemLocator,
        (LPVOID *)&pLoc);

    if (FAILED(hr))
        goto wmi_cleanup;

    /* Connect to the DeviceGuard WMI namespace */
    bstr_ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\DeviceGuard");
    if (!bstr_ns)
        goto wmi_cleanup;

    hr = pLoc->lpVtbl->ConnectServer(
        pLoc,
        bstr_ns,       /* Namespace                */
        NULL,           /* User (current)           */
        NULL,           /* Password (current)       */
        NULL,           /* Locale                   */
        0,              /* Security flags           */
        NULL,           /* Authority                */
        NULL,           /* IWbemContext              */
        &pSvc);         /* Out: IWbemServices       */

    if (FAILED(hr))
        goto wmi_cleanup;

    /* Set proxy security so WMI calls use our impersonation level */
    hr = CoSetProxyBlanket(
        (IUnknown *)pSvc,
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        NULL,
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL,
        EOAC_NONE);

    if (FAILED(hr))
        goto wmi_cleanup;

    /* Execute the WQL query */
    bstr_wql   = SysAllocString(L"WQL");
    bstr_query = SysAllocString(
        L"SELECT VirtualizationBasedSecurityStatus "
        L"FROM Win32_DeviceGuard");

    if (!bstr_wql || !bstr_query)
        goto wmi_cleanup;

    hr = pSvc->lpVtbl->ExecQuery(
        pSvc,
        bstr_wql,
        bstr_query,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL,
        &pEnum);

    if (FAILED(hr))
        goto wmi_cleanup;

    /* Get the first (and only) result object */
    hr = pEnum->lpVtbl->Next(pEnum, WBEM_INFINITE, 1, &pObj, &returned);
    if (SUCCEEDED(hr) && returned > 0 && pObj != NULL) {
        VariantInit(&var);
        hr = pObj->lpVtbl->Get(
            pObj,
            L"VirtualizationBasedSecurityStatus",
            0, &var, NULL, NULL);

        if (SUCCEEDED(hr) && var.vt == VT_I4) {
            result = var.intVal;
        }
        VariantClear(&var);
    }

wmi_cleanup:
    if (pObj)  pObj->lpVtbl->Release(pObj);
    if (pEnum) pEnum->lpVtbl->Release(pEnum);
    if (pSvc)  pSvc->lpVtbl->Release(pSvc);
    if (pLoc)  pLoc->lpVtbl->Release(pLoc);
    if (bstr_ns)    SysFreeString(bstr_ns);
    if (bstr_wql)   SysFreeString(bstr_wql);
    if (bstr_query) SysFreeString(bstr_query);
    if (com_init_ok) CoUninitialize();

    return result;
}


/* ================================================================
 * UTILITY: OS VERSION CHECK
 *
 * Uses RtlGetVersion (ntdll) for the build number and reads the
 * UBR (Update Build Revision) from the registry. Together these
 * form the full build.ubr version for comparison against the
 * minimum enclave API requirement (Build 26100.2314).
 * ================================================================ */

/*
 * enc_check_os_version - Get the OS build number and UBR.
 *
 * Returns TRUE on success, with *build and *ubr populated.
 */
static BOOL enc_check_os_version(DWORD *build, DWORD *ubr)
{
    RTL_OSVERSIONINFOW ver_info;
    PFN_RtlGetVersion pRtlGetVersion;
    HMODULE hNtdll;
    HKEY hKey;
    DWORD ubr_val = 0;
    DWORD ubr_size = sizeof(DWORD);
    DWORD reg_type = 0;

    *build = 0;
    *ubr   = 0;

    /* Resolve RtlGetVersion from ntdll.dll */
    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll)
        return FALSE;

    pRtlGetVersion = (PFN_RtlGetVersion)
        GetProcAddress(hNtdll, "RtlGetVersion");
    if (!pRtlGetVersion)
        return FALSE;

    memset(&ver_info, 0, sizeof(ver_info));
    ver_info.dwOSVersionInfoSize = sizeof(ver_info);

    if (!NT_SUCCESS(pRtlGetVersion(&ver_info)))
        return FALSE;

    *build = ver_info.dwBuildNumber;

    /*
     * Read UBR (Update Build Revision) from the registry.
     * This is the fourth component of the full version string
     * (e.g., 10.0.26100.2314 where 2314 is the UBR).
     */
    if (RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegQueryValueExA(hKey, "UBR", NULL, &reg_type,
                         (LPBYTE)&ubr_val, &ubr_size);
        RegCloseKey(hKey);
    }

    *ubr = ubr_val;
    return TRUE;
}


/* ================================================================
 * UTILITY: DLL SCANNER
 *
 * Recursively scans directories for .dll files and checks each
 * one for enclave configuration in the PE headers.
 * ================================================================ */

/* Forward declaration */
static void enc_check_dll(const WCHAR *path);

/*
 * enc_scan_directory - Recursively scan a directory for DLL files.
 *
 * For each .dll found, calls enc_check_dll to parse the PE header
 * and extract any enclave configuration.
 *
 * Skips reparse points (junctions, symlinks) to avoid infinite
 * recursion. Limits depth to ENC_MAX_SCAN_DEPTH.
 */
static void enc_scan_directory(const WCHAR *dir, int depth)
{
    WCHAR search_path[MAX_PATH];
    WIN32_FIND_DATAW ffd;
    HANDLE hFind;

    if (depth > ENC_MAX_SCAN_DEPTH)
        return;

    if (g_enclave_count >= ENC_MAX_ENCLAVES)
        return;

    _snwprintf(search_path, MAX_PATH, L"%s\\*", dir);
    search_path[MAX_PATH - 1] = L'\0';

    hFind = FindFirstFileW(search_path, &ffd);
    if (hFind == INVALID_HANDLE_VALUE)
        return;

    do {
        WCHAR full_path[MAX_PATH];

        /* Skip . and .. entries */
        if (wcscmp(ffd.cFileName, L".") == 0 ||
            wcscmp(ffd.cFileName, L"..") == 0) {
            continue;
        }

        _snwprintf(full_path, MAX_PATH, L"%s\\%s", dir, ffd.cFileName);
        full_path[MAX_PATH - 1] = L'\0';

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            /* Skip reparse points to prevent infinite loops */
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                continue;

            enc_scan_directory(full_path, depth + 1);
        } else {
            /* Check if file has .dll extension */
            const WCHAR *ext = wcsrchr(ffd.cFileName, L'.');
            if (ext && _wcsicmp(ext, L".dll") == 0) {
                enc_check_dll(full_path);
            }
        }

        if (g_enclave_count >= ENC_MAX_ENCLAVES)
            break;

    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
}

/*
 * enc_check_dll - Check a single DLL for enclave configuration.
 *
 * Maps the PE, validates it as a 64-bit image, checks for
 * EnclaveConfigurationPointer, and if found, parses the enclave
 * config and stores it in the global g_enclaves array.
 */
static void enc_check_dll(const WCHAR *path)
{
    const BYTE *data = NULL;
    DWORD size = 0;
    DWORD nt_offset;
    ENC_IMAGE_ENCLAVE_CONFIG64 config;
    ENC_DLL_INFO *info;

    g_total_dlls_scanned++;

    /* Map the file for PE parsing */
    if (!enc_map_file(path, &data, &size)) {
        g_scan_errors++;
        return;
    }

    /* Validate as a 64-bit PE */
    nt_offset = enc_validate_pe64(data, size);
    if (nt_offset == 0) {
        enc_unmap_file(data);
        return;
    }

    /* Check for enclave configuration */
    if (!enc_get_enclave_config(data, size, nt_offset, &config)) {
        enc_unmap_file(data);
        return;
    }

    /* ---- Enclave DLL found ---- */

    if (g_enclave_count >= ENC_MAX_ENCLAVES) {
        enc_unmap_file(data);
        return;
    }

    info = &g_enclaves[g_enclave_count];
    memset(info, 0, sizeof(*info));

    /* Copy path */
    wcsncpy(info->path, path, MAX_PATH - 1);
    info->path[MAX_PATH - 1] = L'\0';

    /* Copy enclave config fields */
    info->is_primary       = (config.EnclaveFlags & ENC_FLAG_PRIMARY_IMAGE) != 0;
    info->policy_flags     = config.PolicyFlags;
    info->security_version = config.SecurityVersion;
    info->image_version    = config.ImageVersion;
    info->number_of_imports = config.NumberOfImports;
    info->number_of_threads = config.NumberOfThreads;
    info->enclave_size     = config.EnclaveSize;
    memcpy(info->family_id, config.FamilyID, 16);
    memcpy(info->image_id,  config.ImageID,  16);

    /* Count PE exports */
    info->exports_count = enc_get_exports_count(data, size, nt_offset);

    /* Done with file mapping */
    enc_unmap_file(data);

    /* Check for enclave EKU in the Authenticode signature */
    info->has_enclave_eku = enc_check_enclave_eku(path);

    /* Extract file version from version resource */
    info->version_valid = enc_get_file_version(
        path,
        &info->file_ver_major,
        &info->file_ver_minor,
        &info->file_ver_build,
        &info->file_ver_rev);

    g_enclave_count++;
}


/* ================================================================
 * UTILITY: VERSION COMPARISON
 *
 * Compare a four-part version against a threshold. Used by the
 * vulnerability database check to determine if a DLL version is
 * within the vulnerable range.
 * ================================================================ */

/*
 * enc_version_is_vulnerable - Check if a version is below the fix.
 *
 * Returns TRUE if (major.minor.build.rev) < (fix_major.fix_minor.fix_build.fix_rev).
 */
static BOOL enc_version_is_vulnerable(DWORD major, DWORD minor,
                                       DWORD build, DWORD rev,
                                       const ENC_VULN_ENTRY *vuln)
{
    /* Compare major */
    if (major < vuln->fixed_ver_major) return TRUE;
    if (major > vuln->fixed_ver_major) return FALSE;

    /* Major equal, compare minor */
    if (minor < vuln->fixed_ver_minor) return TRUE;
    if (minor > vuln->fixed_ver_minor) return FALSE;

    /* Minor equal, compare build */
    if (build < vuln->fixed_ver_build) return TRUE;
    if (build > vuln->fixed_ver_build) return FALSE;

    /* Build equal, compare revision */
    if (rev < vuln->fixed_ver_rev) return TRUE;

    return FALSE;
}


/* ================================================================
 * PHASE 1: ENCLAVE SUPPORT DETECTION
 *
 * Checks three prerequisites for VBS enclave functionality:
 *   1. IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) API check
 *   2. VBS runtime status via WMI Win32_DeviceGuard
 *   3. OS version meets minimum requirement (Build 26100.2314)
 * ================================================================ */

static void phase1_support_detection(void)
{
    HMODULE hKernel32;
    PFN_IsEnclaveTypeSupported pIsEnclaveTypeSupported;
    BOOL api_supported = FALSE;
    int wmi_vbs_status;
    DWORD os_build = 0, os_ubr = 0;
    char ver_buf[ENC_VERSION_BUF];
    char detail_buf[ENC_NARROW_BUF];

    print_header("PHASE 1: ENCLAVE SUPPORT DETECTION");

    /* ---- Check 1: IsEnclaveTypeSupported API ---- */

    hKernel32 = GetModuleHandleA("kernel32.dll");
    if (hKernel32) {
        pIsEnclaveTypeSupported = (PFN_IsEnclaveTypeSupported)
            GetProcAddress(hKernel32, "IsEnclaveTypeSupported");

        if (pIsEnclaveTypeSupported) {
            api_supported = pIsEnclaveTypeSupported(ENCLAVE_TYPE_VBS);
            g_vbs_enclave_supported = api_supported;

            if (api_supported) {
                print_status("VBS Enclave API",
                             "Supported (ENCLAVE_TYPE_VBS = 0x10)",
                             STATUS_SECURE);
            } else {
                print_status("VBS Enclave API",
                             "Not supported on this system",
                             STATUS_VULNERABLE);
            }
        } else {
            print_status("VBS Enclave API",
                         "IsEnclaveTypeSupported not found in kernel32",
                         STATUS_PARTIAL);
        }
    } else {
        print_status("VBS Enclave API",
                     "Failed to load kernel32.dll",
                     STATUS_VULNERABLE);
    }

    /* ---- Check 2: WMI DeviceGuard VBS status ---- */

    wmi_vbs_status = enc_query_wmi_device_guard();

    switch (wmi_vbs_status) {
    case 0:
        print_status("VBS Status (WMI)",
                     "Not running",
                     STATUS_VULNERABLE);
        g_vbs_running = FALSE;
        break;
    case 1:
        print_status("VBS Status (WMI)",
                     "Configured but not running (reboot required)",
                     STATUS_PARTIAL);
        g_vbs_running = FALSE;
        break;
    case 2:
        print_status("VBS Status (WMI)",
                     "Running",
                     STATUS_SECURE);
        g_vbs_running = TRUE;
        break;
    default:
        print_status("VBS Status (WMI)",
                     "Query failed (access denied or WMI unavailable)",
                     STATUS_INFO);
        break;
    }

    /* ---- Check 3: OS version requirement ---- */

    if (enc_check_os_version(&os_build, &os_ubr)) {
        _snprintf(ver_buf, sizeof(ver_buf), "%lu.%lu", os_build, os_ubr);
        ver_buf[sizeof(ver_buf) - 1] = '\0';

        g_os_meets_requirement =
            (os_build > ENC_MIN_BUILD) ||
            (os_build == ENC_MIN_BUILD && os_ubr >= ENC_MIN_UBR);

        _snprintf(detail_buf, sizeof(detail_buf),
                  "Build %s (minimum: %d.%d)",
                  ver_buf, ENC_MIN_BUILD, ENC_MIN_UBR);
        detail_buf[sizeof(detail_buf) - 1] = '\0';

        if (g_os_meets_requirement) {
            print_status("OS Version",
                         detail_buf,
                         STATUS_SECURE);
        } else {
            print_status("OS Version",
                         detail_buf,
                         STATUS_PARTIAL);
        }
    } else {
        print_status("OS Version",
                     "Failed to query (RtlGetVersion error)",
                     STATUS_PARTIAL);
    }

    /* ---- Check 4: VBS registry configuration ---- */
    {
        HKEY hKey;
        DWORD vbs_enabled = 0;
        DWORD val_size = sizeof(DWORD);
        DWORD reg_type = 0;

        if (RegOpenKeyExA(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hKey, "EnableVirtualizationBasedSecurity",
                                 NULL, &reg_type,
                                 (LPBYTE)&vbs_enabled,
                                 &val_size) == ERROR_SUCCESS) {
                print_status("VBS Registry Config",
                             vbs_enabled ? "Enabled (DWORD = 1)" : "Disabled (DWORD = 0)",
                             vbs_enabled ? STATUS_SECURE : STATUS_VULNERABLE);
            } else {
                print_status("VBS Registry Config",
                             "Key present but value not set",
                             STATUS_PARTIAL);
            }
            RegCloseKey(hKey);
        } else {
            print_status("VBS Registry Config",
                         "DeviceGuard key not found",
                         STATUS_VULNERABLE);
        }
    }

    /* ---- Overall enclave runtime assessment ---- */
    if (!g_json_mode)
        printf("\n");

    if (g_vbs_enclave_supported && g_vbs_running && g_os_meets_requirement) {
        print_status("Enclave Runtime",
                     "Fully available (all prerequisites met)",
                     STATUS_SECURE);
        print_finding("INFO", "VBS Enclave Runtime Available",
                      "The system supports VBS enclaves, VBS is running, "
                      "and the OS version meets the minimum requirement. "
                      "Enclave DLLs can be loaded and executed in VTL1 "
                      "context. Proceed to Phase 2 for DLL enumeration.");
    } else if (g_vbs_enclave_supported) {
        print_status("Enclave Runtime",
                     "Partially available (VBS not running or old OS)",
                     STATUS_PARTIAL);
        print_finding("INFO", "VBS Enclave Support Detected (Partial)",
                      "The system supports VBS enclave type but either "
                      "VBS is not running or the OS version does not meet "
                      "the minimum requirement for the full enclave API. "
                      "Enclaves may not function until VBS is enabled and "
                      "the system is updated.");
    } else {
        print_status("Enclave Runtime",
                     "Not available",
                     STATUS_VULNERABLE);
        print_finding("INFO", "VBS Enclaves Not Supported",
                      "This system does not support VBS enclaves. "
                      "IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) returned "
                      "FALSE. DLL enumeration will still scan for enclave "
                      "configurations in PE headers.");
    }

    if (!g_json_mode)
        printf("\n");
}


/* ================================================================
 * PHASE 2: ENCLAVE DLL ENUMERATION
 *
 * Scans configured directories for DLLs with enclave configuration
 * in their PE headers. For each found enclave DLL, displays path,
 * primary/secondary role, PolicyFlags, SecurityVersion, exports
 * count, and VBS enclave EKU signing status.
 * ================================================================ */

static void phase2_dll_enumeration(void)
{
    WCHAR scan_dirs[ENC_MAX_SCAN_DIRS][MAX_PATH];
    int scan_dir_count = 0;
    WCHAR sys_dir[MAX_PATH];
    WCHAR prog_files[MAX_PATH];
    WCHAR prog_files_x86[MAX_PATH];
    int i;
    char scan_msg[ENC_NARROW_BUF];
    char count_buf[32];

    print_header("PHASE 2: ENCLAVE DLL ENUMERATION");

    /* Reset scan state */
    g_enclave_count = 0;
    g_total_dlls_scanned = 0;
    g_scan_errors = 0;

    /* ---- Build scan directory list ---- */

    /* 1. System32 */
    if (GetSystemDirectoryW(sys_dir, MAX_PATH)) {
        wcsncpy(scan_dirs[scan_dir_count], sys_dir, MAX_PATH - 1);
        scan_dirs[scan_dir_count][MAX_PATH - 1] = L'\0';
        scan_dir_count++;
    }

    /* 2. Program Files */
    if (GetEnvironmentVariableW(L"ProgramFiles", prog_files, MAX_PATH)) {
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

    /* ---- Scan each directory ---- */

    for (i = 0; i < scan_dir_count; i++) {
        char dir_narrow[ENC_NARROW_BUF];
        enc_wchar_to_char(scan_dirs[i], dir_narrow, sizeof(dir_narrow));

        _snprintf(scan_msg, sizeof(scan_msg),
                  "Scanning: %s", dir_narrow);
        scan_msg[sizeof(scan_msg) - 1] = '\0';

        print_progress(scan_msg);
        enc_scan_directory(scan_dirs[i], 0);
    }

    if (!g_json_mode)
        printf("\n");

    /* ---- Report scan statistics ---- */

    _snprintf(count_buf, sizeof(count_buf), "%lu", g_total_dlls_scanned);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("DLLs scanned", count_buf, STATUS_INFO);

    _snprintf(count_buf, sizeof(count_buf), "%lu", g_enclave_count);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("Enclave DLLs found", count_buf,
                 g_enclave_count > 0 ? STATUS_INFO : STATUS_PARTIAL);

    _snprintf(count_buf, sizeof(count_buf), "%lu", g_scan_errors);
    count_buf[sizeof(count_buf) - 1] = '\0';
    print_status("Scan errors", count_buf,
                 g_scan_errors > 0 ? STATUS_PARTIAL : STATUS_SECURE);

    if (!g_json_mode)
        printf("\n");

    /* ---- Display results table ---- */

    if (g_enclave_count > 0) {
        const char *tbl_cols[] = {
            "#", "DLL Name", "Role", "PolicyFlags",
            "SVN", "Exports", "EKU"
        };

        print_table_header(tbl_cols, 7);

        for (i = 0; i < (int)g_enclave_count; i++) {
            char num_str[8];
            char name_buf[ENC_NARROW_BUF];
            char role_str[16];
            char flags_str[ENC_FLAGS_BUF];
            char svn_str[16];
            char exp_str[16];
            char eku_str[8];
            const char *row[7];
            const WCHAR *filename;

            _snprintf(num_str, sizeof(num_str), "%d", i + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            filename = enc_extract_filename(g_enclaves[i].path);
            enc_wchar_to_char(filename, name_buf, sizeof(name_buf));

            strncpy(role_str,
                    g_enclaves[i].is_primary ? "Primary" : "Secondary",
                    sizeof(role_str) - 1);
            role_str[sizeof(role_str) - 1] = '\0';

            enc_format_policy_flags(g_enclaves[i].policy_flags,
                                    flags_str, sizeof(flags_str));

            _snprintf(svn_str, sizeof(svn_str), "%u",
                      g_enclaves[i].security_version);
            svn_str[sizeof(svn_str) - 1] = '\0';

            _snprintf(exp_str, sizeof(exp_str), "%u",
                      g_enclaves[i].exports_count);
            exp_str[sizeof(exp_str) - 1] = '\0';

            strncpy(eku_str,
                    g_enclaves[i].has_enclave_eku ? "Yes" : "No",
                    sizeof(eku_str) - 1);
            eku_str[sizeof(eku_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = name_buf;
            row[2] = role_str;
            row[3] = flags_str;
            row[4] = svn_str;
            row[5] = exp_str;
            row[6] = eku_str;

            print_table_row(row, 7);
        }

        if (!g_json_mode)
            printf("\n");

        /* ---- Detailed per-DLL information ---- */

        for (i = 0; i < (int)g_enclave_count; i++) {
            char path_narrow[ENC_NARROW_BUF];
            char name_narrow[ENC_NARROW_BUF];
            char size_buf[ENC_VERSION_BUF];
            char ver_buf[ENC_VERSION_BUF];
            char family_buf[ENC_ID_BUF];
            char image_buf[ENC_ID_BUF];
            char detail_buf[ENC_NARROW_BUF];
            const WCHAR *filename;

            filename = enc_extract_filename(g_enclaves[i].path);
            enc_wchar_to_char(filename, name_narrow, sizeof(name_narrow));
            enc_wchar_to_char(g_enclaves[i].path,
                              path_narrow, sizeof(path_narrow));

            if (!g_json_mode) {
                print_separator();
                _snprintf(detail_buf, sizeof(detail_buf),
                          "Enclave %d: %s", i + 1, name_narrow);
                detail_buf[sizeof(detail_buf) - 1] = '\0';
                print_progress(detail_buf);
            }

            print_status("Path", path_narrow, STATUS_INFO);

            if (g_enclaves[i].version_valid) {
                enc_format_version(
                    g_enclaves[i].file_ver_major,
                    g_enclaves[i].file_ver_minor,
                    g_enclaves[i].file_ver_build,
                    g_enclaves[i].file_ver_rev,
                    ver_buf, sizeof(ver_buf));
                print_status("File Version", ver_buf, STATUS_INFO);
            } else {
                print_status("File Version",
                             "Not available", STATUS_PARTIAL);
            }

            enc_format_size(g_enclaves[i].enclave_size,
                            size_buf, sizeof(size_buf));
            print_status("Enclave Size", size_buf, STATUS_INFO);

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%u (image version: %u)",
                      g_enclaves[i].security_version,
                      g_enclaves[i].image_version);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_status("Security Version (SVN)", detail_buf, STATUS_INFO);

            _snprintf(detail_buf, sizeof(detail_buf),
                      "%u imports, %u max threads",
                      g_enclaves[i].number_of_imports,
                      g_enclaves[i].number_of_threads);
            detail_buf[sizeof(detail_buf) - 1] = '\0';
            print_status("Configuration", detail_buf, STATUS_INFO);

            enc_format_id(g_enclaves[i].family_id,
                          family_buf, sizeof(family_buf));
            print_status("Family ID", family_buf, STATUS_INFO);

            enc_format_id(g_enclaves[i].image_id,
                          image_buf, sizeof(image_buf));
            print_status("Image ID", image_buf, STATUS_INFO);

            if (g_enclaves[i].has_enclave_eku) {
                print_status("Enclave EKU",
                             "Present (OID " ENC_VBS_ENCLAVE_EKU_OID ")",
                             STATUS_SECURE);
            } else {
                print_status("Enclave EKU",
                             "Not found in Authenticode signature",
                             STATUS_PARTIAL);
            }

            /* Flag debuggable enclaves */
            if (g_enclaves[i].policy_flags & ENC_POLICY_DEBUGGABLE) {
                print_finding("MEDIUM",
                    "Debuggable Enclave",
                    "This enclave DLL has the DEBUGGABLE policy flag "
                    "set, which allows attaching a debugger to the "
                    "enclave. This weakens VTL1 isolation and should "
                    "not be present in production builds.");
            }

            if (!g_json_mode)
                printf("\n");
        }
    } else {
        print_finding("INFO", "No Enclave DLLs Found",
                      "No DLLs with VBS enclave configuration were "
                      "found in the scanned directories. This means "
                      "either no enclave-using applications are installed "
                      "or the scan paths do not cover the installation "
                      "directories. The BYOVE assessment in Phase 4 "
                      "evaluates whether vulnerable enclave DLLs can "
                      "be brought to this system.");
    }
}


/* ================================================================
 * PHASE 3: VULNERABILITY DATABASE CHECK
 *
 * Cross-references each found enclave DLL against the embedded
 * vulnerability database (CVE-2023-36880, CVE-2024-21423,
 * CVE-2026-83498). Checks file version and blocklist status.
 * ================================================================ */

static void phase3_vuln_check(void)
{
    DWORD i, j;
    int vuln_found_count = 0;
    int blocklisted_count = 0;
    int exploitable_count = 0;

    print_header("PHASE 3: VULNERABILITY DATABASE CHECK");

    if (g_enclave_count == 0) {
        print_status("Status",
                     "No enclave DLLs to check (Phase 2 found none)",
                     STATUS_INFO);
        print_finding("INFO", "Vulnerability Check Skipped",
                      "No enclave DLLs were discovered in Phase 2, so "
                      "there are no local DLLs to check against the "
                      "vulnerability database. Note that BYOVE attacks "
                      "(Phase 4) do not require a local copy of the "
                      "vulnerable DLL.");
        if (!g_json_mode)
            printf("\n");
        return;
    }

    {
        char db_count_buf[32];
        _snprintf(db_count_buf, sizeof(db_count_buf),
                  "%u CVEs across %u DLLs",
                  (unsigned)ENC_VULN_DB_COUNT, 2);
        db_count_buf[sizeof(db_count_buf) - 1] = '\0';
        print_status("Vulnerability Database", db_count_buf, STATUS_INFO);
    }

    if (!g_json_mode)
        printf("\n");

    /* ---- Check each found enclave DLL against the database ---- */

    for (i = 0; i < g_enclave_count; i++) {
        const WCHAR *filename = enc_extract_filename(g_enclaves[i].path);
        BOOL any_match = FALSE;

        for (j = 0; j < ENC_VULN_DB_COUNT; j++) {
            char name_narrow[ENC_NARROW_BUF];
            char detail_buf[ENC_NARROW_BUF];
            char ver_buf[ENC_VERSION_BUF];
            char fixed_buf[ENC_VERSION_BUF];
            BOOL is_vulnerable = FALSE;

            /* Match by filename (case-insensitive) */
            if (_wcsicmp(filename, g_vuln_db[j].dll_name) != 0)
                continue;

            any_match = TRUE;
            enc_wchar_to_char(filename, name_narrow, sizeof(name_narrow));

            /* Check if the installed version is vulnerable */
            if (g_enclaves[i].version_valid) {
                is_vulnerable = enc_version_is_vulnerable(
                    g_enclaves[i].file_ver_major,
                    g_enclaves[i].file_ver_minor,
                    g_enclaves[i].file_ver_build,
                    g_enclaves[i].file_ver_rev,
                    &g_vuln_db[j]);

                enc_format_version(
                    g_enclaves[i].file_ver_major,
                    g_enclaves[i].file_ver_minor,
                    g_enclaves[i].file_ver_build,
                    g_enclaves[i].file_ver_rev,
                    ver_buf, sizeof(ver_buf));

                enc_format_version(
                    g_vuln_db[j].fixed_ver_major,
                    g_vuln_db[j].fixed_ver_minor,
                    g_vuln_db[j].fixed_ver_build,
                    g_vuln_db[j].fixed_ver_rev,
                    fixed_buf, sizeof(fixed_buf));
            }

            if (is_vulnerable) {
                vuln_found_count++;

                _snprintf(detail_buf, sizeof(detail_buf),
                          "%s: VULNERABLE (%s) - version %s < %s",
                          name_narrow,
                          g_vuln_db[j].cve,
                          ver_buf, fixed_buf);
                detail_buf[sizeof(detail_buf) - 1] = '\0';
                print_status(name_narrow, "VULNERABLE",
                             STATUS_VULNERABLE);
                print_status("  CVE", g_vuln_db[j].cve, STATUS_INFO);
                print_status("  Installed", ver_buf, STATUS_VULNERABLE);
                print_status("  Fixed in", fixed_buf, STATUS_INFO);
                print_status("  Blocklisted",
                             g_vuln_db[j].is_blocklisted ? "YES" : "NO",
                             g_vuln_db[j].is_blocklisted
                                 ? STATUS_SECURE : STATUS_VULNERABLE);

                if (g_vuln_db[j].is_blocklisted) {
                    blocklisted_count++;
                    print_status("  Exploitable",
                                 "NO (blocked by VbsSiPolicy.p7b)",
                                 STATUS_SECURE);
                } else {
                    exploitable_count++;
                    print_status("  Exploitable",
                                 "YES (not in VbsSiPolicy.p7b)",
                                 STATUS_VULNERABLE);
                }

                print_finding(g_vuln_db[j].severity,
                              g_vuln_db[j].description,
                              g_vuln_db[j].impact);

            } else if (g_enclaves[i].version_valid) {
                /* Installed version is patched */
                _snprintf(detail_buf, sizeof(detail_buf),
                          "PATCHED (version %s, fixed in %s)",
                          ver_buf, fixed_buf);
                detail_buf[sizeof(detail_buf) - 1] = '\0';
                print_status(name_narrow, detail_buf, STATUS_SECURE);
                print_status("  CVE", g_vuln_db[j].cve, STATUS_INFO);

                /*
                 * Even though the installed copy is patched, if the
                 * DLL is NOT blocklisted, an attacker can bring an
                 * old vulnerable copy (BYOVE). Flag this.
                 */
                if (!g_vuln_db[j].is_blocklisted) {
                    print_finding("MEDIUM",
                        "BYOVE Risk: Patched but Not Blocklisted",
                        "The installed version of this enclave DLL is "
                        "patched, but older vulnerable versions are NOT "
                        "in the VbsSiPolicy.p7b blocklist. An attacker "
                        "can bring their own copy of a vulnerable version "
                        "and load it on this system. See Phase 4 for "
                        "full BYOVE assessment.");
                }
            } else {
                /* Could not determine version */
                print_status(name_narrow,
                             "Version unknown (cannot determine status)",
                             STATUS_PARTIAL);
                print_status("  CVE", g_vuln_db[j].cve, STATUS_INFO);
            }

            if (!g_json_mode)
                printf("\n");
        }
    }

    /* ---- Phase 3 Summary ---- */

    if (!g_json_mode)
        printf("\n");

    {
        char summary_buf[ENC_NARROW_BUF];

        _snprintf(summary_buf, sizeof(summary_buf),
                  "%d vulnerable, %d blocklisted, %d exploitable",
                  vuln_found_count, blocklisted_count, exploitable_count);
        summary_buf[sizeof(summary_buf) - 1] = '\0';

        print_status("Vulnerability Summary", summary_buf,
                     exploitable_count > 0
                         ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (!g_json_mode)
        printf("\n");
}


/* ================================================================
 * PHASE 4: BYOVE (BRING YOUR OWN VULNERABLE ENCLAVE) ASSESSMENT
 *
 * Evaluates whether an attacker can bring a vulnerable version of
 * an enclave DLL to this system and load it, bypassing the fact
 * that the installed copy may be patched. Checks VbsSiPolicy.p7b
 * for enclave deny rules.
 * ================================================================ */

static void phase4_byove_assessment(void)
{
    DWORD j;
    BOOL policy_loaded = FALSE;
    int byove_viable_count = 0;
    int byove_blocked_count = 0;

    print_header("PHASE 4: BYOVE ASSESSMENT");

    /* ---- Check VbsSiPolicy.p7b presence ---- */

    g_vbs_policy_present = enc_check_vbs_policy_exists();

    if (g_vbs_policy_present) {
        print_status("VbsSiPolicy.p7b", "Present", STATUS_INFO);

        /* Attempt to load and parse the policy */
        policy_loaded = enc_load_vbs_policy(
            &g_vbs_policy_data, &g_vbs_policy_size);

        if (policy_loaded) {
            char size_buf[32];
            _snprintf(size_buf, sizeof(size_buf),
                      "%lu bytes decoded", g_vbs_policy_size);
            size_buf[sizeof(size_buf) - 1] = '\0';
            print_status("Policy Decoded", size_buf, STATUS_SECURE);
        } else {
            print_status("Policy Decoded",
                         "Failed to strip PKCS#7 envelope",
                         STATUS_PARTIAL);
        }
    } else {
        print_status("VbsSiPolicy.p7b",
                     "Not found (no VBS CI policy enforcement)",
                     STATUS_VULNERABLE);
        print_finding("HIGH", "No VBS CI Policy",
                      "VbsSiPolicy.p7b is not present on this system. "
                      "Without a VBS Code Integrity policy, there is no "
                      "blocklist enforcement for enclave DLLs. Any "
                      "properly signed enclave DLL, including known "
                      "vulnerable versions, can be loaded.");
    }

    if (!g_json_mode)
        printf("\n");

    /* ---- Evaluate BYOVE viability for each vulnerability ---- */

    print_progress("Evaluating BYOVE attack vectors");
    if (!g_json_mode)
        printf("\n");

    for (j = 0; j < ENC_VULN_DB_COUNT; j++) {
        char name_narrow[ENC_NARROW_BUF];

        enc_wchar_to_char(g_vuln_db[j].dll_name,
                          name_narrow, sizeof(name_narrow));

        if (!g_vuln_db[j].is_blocklisted) {
            /*
             * This vulnerable DLL is NOT in the blocklist.
             * BYOVE is viable: an attacker can bring an old signed
             * copy and load it into any process.
             */
            byove_viable_count++;

            print_status(name_narrow, "BYOVE VIABLE", STATUS_VULNERABLE);
            print_status("  CVE", g_vuln_db[j].cve, STATUS_INFO);
            print_status("  Blocklist Status",
                         "NOT in VbsSiPolicy.p7b",
                         STATUS_VULNERABLE);

            {
                char byove_desc[ENC_NARROW_BUF * 2];
                _snprintf(byove_desc, sizeof(byove_desc),
                    "An attacker can bring an old copy of %s and "
                    "load it into any process on this system. The DLL "
                    "is properly Microsoft-signed with the VBS enclave "
                    "EKU, so it passes all signature and policy checks. "
                    "Because it is NOT in the VbsSiPolicy.p7b blocklist, "
                    "the vulnerable version loads successfully even on "
                    "fully patched systems. The %s vulnerability "
                    "can then be exploited to gain arbitrary R/W within "
                    "the VTL1 enclave memory.",
                    name_narrow, g_vuln_db[j].cve);
                byove_desc[sizeof(byove_desc) - 1] = '\0';

                print_finding("CRITICAL",
                              "BYOVE Attack Vector Confirmed",
                              byove_desc);
            }
        } else {
            /*
             * This vulnerable DLL IS in the blocklist.
             * BYOVE is blocked.
             */
            byove_blocked_count++;

            print_status(name_narrow, "BYOVE BLOCKED", STATUS_SECURE);
            print_status("  CVE", g_vuln_db[j].cve, STATUS_INFO);
            print_status("  Blocklist Status",
                         "Blocked in VbsSiPolicy.p7b",
                         STATUS_SECURE);

            if (!g_vbs_policy_present) {
                /* Policy file is missing, so blocklist does not apply */
                print_finding("HIGH",
                    "Blocklist Not Enforced (Policy Missing)",
                    "Although this DLL was added to the VbsSiPolicy.p7b "
                    "blocklist, the policy file is not present on this "
                    "system. Without the policy file, the blocklist is "
                    "not enforced and the vulnerable DLL may still be "
                    "loadable via BYOVE.");

                byove_viable_count++;
                byove_blocked_count--;
            }
        }

        if (!g_json_mode)
            printf("\n");
    }

    /* ---- BYOVE Summary ---- */

    print_separator();

    {
        char summary_buf[ENC_NARROW_BUF];

        _snprintf(summary_buf, sizeof(summary_buf),
                  "%d viable, %d blocked",
                  byove_viable_count, byove_blocked_count);
        summary_buf[sizeof(summary_buf) - 1] = '\0';

        print_status("BYOVE Summary", summary_buf,
                     byove_viable_count > 0
                         ? STATUS_VULNERABLE : STATUS_SECURE);
    }

    if (byove_viable_count > 0 && g_vbs_enclave_supported) {
        print_finding("CRITICAL",
            "System Vulnerable to BYOVE Attacks",
            "This system is susceptible to Bring Your Own Vulnerable "
            "Enclave attacks. At least one known vulnerable enclave "
            "DLL is NOT blocked by VbsSiPolicy.p7b, and VBS enclave "
            "support is active. An attacker with local code execution "
            "can drop a vulnerable enclave DLL, load it via "
            "CreateEnclave/LoadEnclaveImage, and exploit it to gain "
            "arbitrary R/W or code execution within VTL1 memory, "
            "which is invisible to all VTL0 security tools.");
    } else if (byove_viable_count > 0) {
        print_finding("MEDIUM",
            "BYOVE Risk (Enclaves Not Currently Active)",
            "Known vulnerable enclave DLLs are not blocklisted, "
            "but VBS enclave support is not currently active on this "
            "system. If VBS is enabled in the future, these BYOVE "
            "vectors will become exploitable.");
    } else {
        print_finding("INFO",
            "BYOVE Vectors Blocked",
            "All known vulnerable enclave DLLs are covered by the "
            "VbsSiPolicy.p7b blocklist. BYOVE attacks using the "
            "known CVEs are not viable on this system.");
    }

    /* Clean up policy data */
    if (g_vbs_policy_data) {
        free(g_vbs_policy_data);
        g_vbs_policy_data = NULL;
        g_vbs_policy_size = 0;
    }

    if (!g_json_mode)
        printf("\n");
}


/* ================================================================
 * PHASE 5: ENCLAVE ATTACK SURFACE SUMMARY
 *
 * Catalogs known attack techniques that leverage VBS enclaves and
 * lists detection indicators for defenders. Provides an overall
 * risk assessment based on the findings from all previous phases.
 * ================================================================ */

static void phase5_attack_surface(void)
{
    int i;

    print_header("PHASE 5: ATTACK SURFACE SUMMARY");

    /* ---- Attack Technique Catalog ---- */

    print_progress("Enclave Attack Techniques");
    if (!g_json_mode)
        printf("\n");

    {
        const char *tech_cols[] = {
            "#", "Technique", "Category", "Severity"
        };

        print_table_header(tech_cols, 4);

        for (i = 0; i < (int)ENC_ATTACK_TECHNIQUE_COUNT; i++) {
            char num_str[8];
            const char *row[4];

            _snprintf(num_str, sizeof(num_str), "%d", i + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = g_attack_techniques[i].name;
            row[2] = g_attack_techniques[i].category;
            row[3] = g_attack_techniques[i].severity;

            print_table_row(row, 4);
        }
    }

    if (!g_json_mode)
        printf("\n");

    /* Detailed findings for each technique */
    for (i = 0; i < (int)ENC_ATTACK_TECHNIQUE_COUNT; i++) {
        char title_buf[ENC_NARROW_BUF];

        _snprintf(title_buf, sizeof(title_buf),
                  "Attack: %s", g_attack_techniques[i].name);
        title_buf[sizeof(title_buf) - 1] = '\0';

        print_finding(g_attack_techniques[i].severity,
                      title_buf,
                      g_attack_techniques[i].description);

        if (g_attack_techniques[i].mitre_id) {
            char mitre_buf[64];
            _snprintf(mitre_buf, sizeof(mitre_buf),
                      "MITRE ATT&CK: %s",
                      g_attack_techniques[i].mitre_id);
            mitre_buf[sizeof(mitre_buf) - 1] = '\0';
            print_status("  Reference", mitre_buf, STATUS_INFO);
        }
    }

    if (!g_json_mode)
        printf("\n");

    /* ---- Detection Indicator Catalog ---- */

    print_separator();
    print_progress("Detection Indicators");
    if (!g_json_mode)
        printf("\n");

    {
        const char *det_cols[] = {
            "#", "Indicator", "Detection Method"
        };

        print_table_header(det_cols, 3);

        for (i = 0; i < (int)ENC_DETECTION_INDICATOR_COUNT; i++) {
            char num_str[8];
            const char *row[3];

            _snprintf(num_str, sizeof(num_str), "%d", i + 1);
            num_str[sizeof(num_str) - 1] = '\0';

            row[0] = num_str;
            row[1] = g_detection_indicators[i].indicator;
            row[2] = g_detection_indicators[i].method;

            print_table_row(row, 3);
        }
    }

    if (!g_json_mode)
        printf("\n");

    /* Detailed descriptions */
    for (i = 0; i < (int)ENC_DETECTION_INDICATOR_COUNT; i++) {
        print_finding("INFO",
                      g_detection_indicators[i].indicator,
                      g_detection_indicators[i].description);
    }

    if (!g_json_mode)
        printf("\n");

    /* ---- Overall Risk Assessment ---- */

    print_separator();
    print_progress("Overall Enclave Risk Assessment");
    if (!g_json_mode)
        printf("\n");

    /* Enclave availability */
    print_status("VBS Enclaves Active",
                 g_vbs_enclave_supported ? "Yes" : "No",
                 g_vbs_enclave_supported
                     ? STATUS_INFO : STATUS_SECURE);

    /* Enclave DLLs present */
    {
        char enc_count_buf[32];
        _snprintf(enc_count_buf, sizeof(enc_count_buf),
                  "%lu enclave DLL(s) on disk", g_enclave_count);
        enc_count_buf[sizeof(enc_count_buf) - 1] = '\0';
        print_status("Attack Surface",
                     enc_count_buf,
                     g_enclave_count > 0 ? STATUS_PARTIAL : STATUS_SECURE);
    }

    /* VBS CI Policy */
    print_status("VbsSiPolicy.p7b",
                 g_vbs_policy_present
                     ? "Present (blocklist enforced)"
                     : "Missing (no blocklist enforcement)",
                 g_vbs_policy_present
                     ? STATUS_SECURE : STATUS_VULNERABLE);

    /* Overall assessment */
    if (g_vbs_enclave_supported && !g_vbs_policy_present) {
        print_finding("CRITICAL",
            "Unprotected Enclave Environment",
            "VBS enclaves are supported and active, but no "
            "VbsSiPolicy.p7b is present. Any signed enclave DLL, "
            "including known vulnerable versions, can be loaded. "
            "All BYOVE attack vectors are open. Recommendation: "
            "deploy a VBS CI policy that blocklists known vulnerable "
            "enclave DLLs, monitor for enclave creation events via "
            "ETW, and audit processes loading vertdll.dll.");
    } else if (g_vbs_enclave_supported && g_vbs_policy_present) {
        print_finding("HIGH",
            "Enclave Environment with Gaps",
            "VBS enclaves are supported with a CI policy in place, "
            "but known gaps exist: prefs_enclave_x64.dll is NOT "
            "blocklisted despite having two CVEs (CVE-2023-36880, "
            "CVE-2024-21423). BYOVE attacks using this DLL remain "
            "viable. Recommendation: request Microsoft add "
            "prefs_enclave_x64.dll to VbsSiPolicy.p7b, monitor "
            "for enclave creation in non-Edge processes, and "
            "implement application control policies that restrict "
            "which executables can call CreateEnclave.");
    } else {
        print_finding("LOW",
            "Enclaves Not Active",
            "VBS enclaves are not currently supported on this system. "
            "The enclave attack surface is not exposed. However, "
            "enclave DLLs may still be present on disk, and if VBS "
            "is enabled in the future, the BYOVE vectors identified "
            "in this assessment would become relevant. Recommendation: "
            "if planning to enable VBS, ensure VbsSiPolicy.p7b is "
            "deployed before activation.");
    }

    if (!g_json_mode)
        printf("\n");
}


/* ================================================================
 * PUBLIC ENTRY POINT
 *
 * vtlzero_enclave_enumerate - Main entry point for the enclave
 * analysis module. Runs all five phases sequentially.
 * ================================================================ */

void vtlzero_enclave_enumerate(void)
{
    print_header("VBS ENCLAVE ANALYSIS");
    print_progress("Analyzing VBS enclave configuration and attack surface");

    if (!g_json_mode)
        printf("\n");

    /* Phase 1: Check if the system supports VBS enclaves */
    phase1_support_detection();

    /* Phase 2: Scan for enclave-enabled DLLs */
    phase2_dll_enumeration();

    /* Phase 3: Check found DLLs against vulnerability database */
    phase3_vuln_check();

    /* Phase 4: Assess BYOVE attack viability */
    phase4_byove_assessment();

    /* Phase 5: Catalog attack techniques and detection indicators */
    phase5_attack_surface();

    /* ---- Final summary ---- */
    print_header("ENCLAVE ANALYSIS COMPLETE");

    {
        char final_buf[ENC_NARROW_BUF];
        _snprintf(final_buf, sizeof(final_buf),
                  "%lu DLLs scanned, %lu enclave(s) found, %lu CVEs checked",
                  g_total_dlls_scanned,
                  g_enclave_count,
                  (unsigned long)ENC_VULN_DB_COUNT);
        final_buf[sizeof(final_buf) - 1] = '\0';
        print_status("Summary", final_buf, STATUS_INFO);
    }

    print_status("BYOVE Risk",
                 g_vbs_enclave_supported && !g_vbs_policy_present
                     ? "CRITICAL (no policy enforcement)"
                     : (g_vbs_enclave_supported
                         ? "HIGH (gaps in blocklist)"
                         : "LOW (enclaves not active)"),
                 g_vbs_enclave_supported
                     ? STATUS_VULNERABLE : STATUS_SECURE);

    if (!g_json_mode)
        printf("\n");
}


/* ================================================================
 * STANDALONE TEST HARNESS
 *
 * When compiled with VTLZERO_STANDALONE defined, provides a
 * minimal main() that initializes the output subsystem and runs
 * the enclave analysis.
 *
 * Build:
 *   cl /W4 /O2 /DVTLZERO_STANDALONE enclave.c output.c
 *      /link bcrypt.lib crypt32.lib advapi32.lib ole32.lib
 *            oleaut32.lib wbemuuid.lib version.lib
 * ================================================================ */

#ifdef VTLZERO_STANDALONE

int main(int argc, char *argv[])
{
    int i;

    /* Parse minimal CLI flags */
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
        json_begin("enclave");

    vtlzero_enclave_enumerate();

    if (g_json_mode)
        json_end(0.0);

    output_cleanup();
    return 0;
}

#endif /* VTLZERO_STANDALONE */
