/*
 * blocklist.c - HVCI Driver Blocklist Analyzer Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Parses the Microsoft Vulnerable Driver Blocklist (driversipolicy.p7b),
 * enumerates loaded kernel drivers, computes PE Authenticode hashes,
 * and identifies enforcement failures, LOLDrivers coverage gaps,
 * and BYOVD opportunities.
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 blocklist.c /link bcrypt.lib crypt32.lib advapi32.lib kernel32.lib
 *
 * For standalone test binary, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE blocklist.c /link bcrypt.lib crypt32.lib advapi32.lib kernel32.lib
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include "ntapi.h"
#include "blocklist.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

/* ================================================================
 * Console color helpers (matches VTLZero style from vbs_state.c)
 * ================================================================ */

#define CLR_RESET   "\033[0m"
#define CLR_RED     "\033[1;31m"
#define CLR_GREEN   "\033[1;32m"
#define CLR_YELLOW  "\033[1;33m"
#define CLR_CYAN    "\033[1;36m"
#define CLR_WHITE   "\033[1;37m"
#define CLR_DIM     "\033[0;90m"
#define CLR_MAGENTA "\033[1;35m"
#define CLR_BLUE    "\033[1;34m"

/* ================================================================
 * Constants
 * ================================================================ */

#define BL_MAX_PATH             520
#define BL_MAX_DRIVERS          2048
#define BL_MAX_BLOCKLIST        8192
#define BL_SHA256_LEN           32
#define BL_SHA1_LEN             20
#define BL_HASH_CHUNK_SIZE      (64 * 1024)
#define BL_MAX_SIGNER_NAME      256
#define BL_MAX_FILENAME         260

/* Blocklist file path (relative to system directory) */
#define BL_POLICY_SUBPATH       "\\CodeIntegrity\\driversipolicy.p7b"
#define BL_CIPOLICIES_SUBPATH   "\\CodeIntegrity\\CIPolicies\\Active"
#define BL_SIPOLICY_SUBPATH     "\\CodeIntegrity\\SIPolicy.p7b"

/* ================================================================
 * NT API structures for SystemModuleInformation
 *
 * These are defined here (with guards) because ntapi.h does not
 * include SystemModuleInformation support.
 * ================================================================ */

#ifndef VTLZERO_SYSTEM_MODULE_DEFINED
#define VTLZERO_SYSTEM_MODULE_DEFINED

#define SystemModuleInformation_  11

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE  Section;
    PVOID   MappedBase;
    PVOID   ImageBase;
    ULONG   ImageSize;
    ULONG   Flags;
    USHORT  LoadOrderIndex;
    USHORT  InitOrderIndex;
    USHORT  LoadCount;
    USHORT  OffsetToFileName;
    UCHAR   FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG                           NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION  Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

#endif /* VTLZERO_SYSTEM_MODULE_DEFINED */

/* ================================================================
 * Internal data structures
 * ================================================================ */

/* A single hash entry extracted from the blocklist */
typedef struct _BL_HASH_ENTRY {
    BYTE    sha256[BL_SHA256_LEN];
    BYTE    sha1[BL_SHA1_LEN];
    BOOL    has_sha256;
    BOOL    has_sha1;
    BOOL    is_deny;            /* TRUE for deny rules */
    WCHAR   filename[BL_MAX_FILENAME];
} BL_HASH_ENTRY;

/* Collection of blocklist entries */
typedef struct _BL_BLOCKLIST {
    BL_HASH_ENTRY  *entries;
    DWORD           count;
    DWORD           capacity;
    USHORT          format_version;
    DWORD           deny_sha256_count;
    DWORD           deny_sha1_count;
    BOOL            parsed_ok;
} BL_BLOCKLIST;

/* Information about a loaded kernel driver */
typedef struct _BL_DRIVER_INFO {
    char    filepath[BL_MAX_PATH];
    char    filename[BL_MAX_FILENAME];
    BYTE    auth_sha256[BL_SHA256_LEN];
    BYTE    flat_sha256[BL_SHA256_LEN];
    BOOL    hash_valid;
    char    signer[BL_MAX_SIGNER_NAME];
    BOOL    signer_valid;
    BOOL    on_blocklist;
    BOOL    on_loldrivers;
    int     loldriver_index;    /* index into g_loldrivers, or -1 */
    PVOID   image_base;
    ULONG   image_size;
} BL_DRIVER_INFO;

/* Known vulnerable driver entry (LOLDrivers database) */
typedef struct _BL_LOLDRIVER_ENTRY {
    const char *filename;
    const char *description;
    const char *cve;
    const char *capabilities;
} BL_LOLDRIVER_ENTRY;

/* Binary parser state with bounds checking */
typedef struct _BL_PARSER {
    const BYTE *data;
    DWORD       size;
    DWORD       pos;
} BL_PARSER;

/* Summary statistics */
typedef struct _BL_SUMMARY {
    DWORD   blocklist_sha256;
    DWORD   blocklist_sha1;
    DWORD   total_loaded;
    DWORD   enforcement_failures;
    DWORD   loldriver_gaps;
    DWORD   byovd_candidates;
    DWORD   loldriver_loaded;
    BOOL    hvci_running;
    BOOL    blocklist_present;
    BOOL    blocklist_valid;
    DWORD   custom_policies;
} BL_SUMMARY;

/* ================================================================
 * LOLDrivers known vulnerable driver database
 *
 * Curated subset of drivers catalogued by the LOLDrivers project
 * (loldrivers.io). Comparison is by filename (case-insensitive).
 * This embedded database covers the most commonly exploited BYOVD
 * vectors. For exhaustive coverage, load the full LOLDrivers hash
 * database at runtime.
 * ================================================================ */

static const BL_LOLDRIVER_ENTRY g_loldrivers[] = {
    /* MSI Afterburner */
    { "RTCore64.sys",
      "MSI Afterburner - arbitrary kernel memory R/W",
      "CVE-2019-18845",
      "Arbitrary physical/virtual memory read and write" },
    { "RTCore32.sys",
      "MSI Afterburner (32-bit) - arbitrary kernel memory R/W",
      "CVE-2019-18845",
      "Arbitrary physical/virtual memory read and write" },

    /* Dell BIOS Utility */
    { "DBUtil_2_3.sys",
      "Dell BIOS Utility driver - arbitrary kernel memory R/W",
      "CVE-2021-21551",
      "Arbitrary physical memory read and write" },
    { "dbutil_2_5.sys",
      "Dell BIOS Utility driver v2.5",
      "CVE-2021-21551",
      "Arbitrary physical memory read and write" },

    /* GIGABYTE */
    { "gdrv.sys",
      "GIGABYTE kernel driver - arbitrary physical memory R/W",
      "CVE-2018-19320",
      "Arbitrary physical memory read and write, MSR R/W" },
    { "GDrv.sys",
      "GIGABYTE kernel driver (variant casing)",
      "CVE-2018-19320",
      "Arbitrary physical memory read and write" },

    /* Capcom */
    { "Capcom.sys",
      "Capcom anti-cheat driver - Ring 0 code execution by design",
      NULL,
      "Direct Ring 0 code execution (disables SMEP)" },

    /* SysInternals Process Explorer */
    { "PROCEXP152.sys",
      "Process Explorer driver - signed by Microsoft",
      NULL,
      "Kernel-level process access, handle duplication" },
    { "PROCEXP141.sys",
      "Process Explorer driver (older version)",
      NULL,
      "Kernel-level process access" },

    /* Intel Network Adapter Diagnostic */
    { "iqvw64e.sys",
      "Intel Network Adapter Diagnostic Driver",
      "CVE-2015-2291",
      "Arbitrary physical memory R/W, MSR R/W, I/O port" },

    /* ASUS */
    { "AsIO2.sys",
      "ASUS BIOS/firmware access driver",
      NULL,
      "Arbitrary physical memory R/W, I/O port" },
    { "AsIO.sys",
      "ASUS kernel interface driver (legacy)",
      NULL,
      "Physical memory R/W" },
    { "AsIO3.sys",
      "ASUS kernel interface driver v3",
      NULL,
      "Physical memory R/W, I/O port" },

    /* Generic hardware access */
    { "HW.sys",
      "Generic hardware access driver (HW64)",
      NULL,
      "Arbitrary physical memory R/W, I/O port, PCI config" },
    { "HW64.sys",
      "Generic hardware access driver (64-bit)",
      NULL,
      "Arbitrary physical memory R/W, I/O port" },
    { "WinIo64.sys",
      "WinIo kernel driver - physical memory and I/O port access",
      NULL,
      "Physical memory R/W via MmMapIoSpace" },
    { "WinIo32.sys",
      "WinIo kernel driver (32-bit)",
      NULL,
      "Physical memory R/W" },

    /* CPU-Z */
    { "cpuz141.sys",
      "CPU-Z kernel driver - hardware info via physical memory",
      NULL,
      "Physical memory read, MSR read" },

    /* ASRock */
    { "AsrDrv103.sys",
      "ASRock utility driver - arbitrary physical memory R/W",
      NULL,
      "Physical memory R/W, I/O port, PCI config" },
    { "AsrDrv104.sys",
      "ASRock utility driver v104",
      NULL,
      "Physical memory R/W, I/O port" },
    { "AsrDrv106.sys",
      "ASRock utility driver v106",
      NULL,
      "Physical memory R/W" },

    /* ENE Technology */
    { "EneIo64.sys",
      "ENE Technology I/O driver - physical memory access",
      NULL,
      "Physical memory R/W" },

    /* WinRing0 */
    { "WinRing0x64.sys",
      "WinRing0 kernel driver - MSR and physical memory access",
      NULL,
      "MSR R/W, physical memory R/W, I/O port" },
    { "WinRing0.sys",
      "WinRing0 kernel driver (32-bit)",
      NULL,
      "MSR R/W, physical memory R/W" },

    /* DirectIO */
    { "DirectIo64.sys",
      "DirectIO kernel driver - direct I/O port access",
      NULL,
      "I/O port R/W, physical memory" },

    /* Gmer anti-rootkit (can be weaponized) */
    { "gmerdrv.sys",
      "GMER anti-rootkit driver",
      NULL,
      "Kernel-level process/thread manipulation" },

    /* NTIOLib */
    { "NTIOLib.sys",
      "NTIOLib kernel I/O helper",
      NULL,
      "Physical memory R/W, I/O port, PCI config" },
    { "NTIOLib_X64.sys",
      "NTIOLib kernel I/O helper (64-bit)",
      NULL,
      "Physical memory R/W, I/O port" },

    /* Razer */
    { "rzpnk.sys",
      "Razer overlay support driver",
      "CVE-2017-9769",
      "Arbitrary kernel memory read" },

    /* Process Hacker */
    { "kprocesshacker.sys",
      "Process Hacker kernel driver",
      NULL,
      "Process/thread/handle manipulation in kernel" },

    /* Zemana anti-malware */
    { "zemana.sys",
      "Zemana Anti-Malware driver (abusable for EDR bypass)",
      NULL,
      "Kernel callback removal, process termination" },

    /* MSI utility */
    { "MsIo64.sys",
      "MSI utility driver - physical memory and I/O access",
      NULL,
      "Physical memory R/W, I/O port" },
    { "MsIo32.sys",
      "MSI utility driver (32-bit)",
      NULL,
      "Physical memory R/W" },

    /* ATSZIO (ASUSTeK) */
    { "ATSZIO64.sys",
      "ASUSTeK I/O driver - physical memory access",
      NULL,
      "Physical memory R/W, I/O port, PCI config" },

    /* BS_HWMIO (Biostar) */
    { "BS_HWMIO64_W10.sys",
      "Biostar hardware monitor I/O driver",
      NULL,
      "Physical memory R/W" },

    /* elrawdsk */
    { "elrawdsk.sys",
      "EldoS RawDisk driver - raw disk access",
      NULL,
      "Direct disk sector read/write, bypass filesystem" },

    /* TfSysMon (Forcepoint) */
    { "TfSysMon.sys",
      "Forcepoint system monitor driver",
      NULL,
      "Kernel callbacks, process/thread monitoring" },

    /* Echo driver (Microsoft test) */
    { "echo_driver.sys",
      "Microsoft Echo sample driver (test-signed)",
      NULL,
      "Test-signed kernel driver (DSE weakness indicator)" },

    /* viragt (McAfee/Trellix) */
    { "viragt64.sys",
      "McAfee/Trellix agent driver (older vulnerable version)",
      NULL,
      "Kernel-level agent, exploitable IOCTL" },

    /* Egis Technology (fpwinio) */
    { "fpwinio.sys",
      "Egis Technology fingerprint sensor driver - WinIo-class primitives",
      NULL,
      "Physical memory R/W via MmMapIoSpace, SMI trigger" },

    /* inpoutx64 */
    { "inpoutx64.sys",
      "InpOut32/64 direct I/O port driver",
      NULL,
      "Direct I/O port read/write" },

    /* phymem */
    { "phymem_ext.sys",
      "Physical memory extension driver",
      NULL,
      "Physical memory read" },

    /* Sentinel (keep last) */
    { NULL, NULL, NULL, NULL }
};

#define BL_LOLDRIVER_COUNT  (sizeof(g_loldrivers) / sizeof(g_loldrivers[0]) - 1)

/* ================================================================
 * Console output helpers
 * ================================================================ */

static void bl_enable_vt(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  mode = 0;
    if (hOut == INVALID_HANDLE_VALUE) return;
    if (!GetConsoleMode(hOut, &mode)) return;
    mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, mode);
}

static void bl_banner(void)
{
    printf("\n");
    printf(CLR_CYAN
        "  +================================================================+\n"
        "  |                                                                |\n"
        "  |   VTLZero :: HVCI Driver Blocklist Analyzer                    |\n"
        "  |   Microsoft Vulnerable Driver Blocklist vs Loaded Drivers      |\n"
        "  |                                                                |\n"
        "  +================================================================+\n"
        CLR_RESET "\n");
}

static void bl_section(const char *title)
{
    printf("\n" CLR_WHITE "  [*] %-58s" CLR_RESET "\n", title);
    printf(CLR_DIM
        "  ----------------------------------------------------------------"
        CLR_RESET "\n");
}

static void bl_ok(const char *fmt, ...)
{
    va_list ap;
    printf("      " CLR_GREEN "[OK]   " CLR_RESET);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void bl_warn(const char *fmt, ...)
{
    va_list ap;
    printf("      " CLR_YELLOW "[WARN] " CLR_RESET);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void bl_fail(const char *fmt, ...)
{
    va_list ap;
    printf("      " CLR_RED "[FAIL] " CLR_RESET);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void bl_info(const char *fmt, ...)
{
    va_list ap;
    printf("      " CLR_CYAN "[INFO] " CLR_RESET);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void bl_detail(const char *fmt, ...)
{
    va_list ap;
    printf("             " CLR_DIM);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf(CLR_RESET "\n");
}

static void bl_vuln(const char *fmt, ...)
{
    va_list ap;
    printf("      " CLR_RED "[!!]   " CLR_RESET);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

/* ================================================================
 * Hex formatting
 * ================================================================ */

static void bl_hex_string(const BYTE *data, DWORD len, char *out, DWORD out_size)
{
    DWORD i;
    DWORD max_bytes = (out_size - 1) / 2;
    if (len > max_bytes) len = max_bytes;
    for (i = 0; i < len; i++) {
        out[i * 2]     = "0123456789abcdef"[data[i] >> 4];
        out[i * 2 + 1] = "0123456789abcdef"[data[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

/* Print a truncated hex hash for display (first 16 bytes + "...") */
static void bl_print_hash_short(const BYTE *hash)
{
    char buf[33];
    bl_hex_string(hash, 16, buf, sizeof(buf));
    printf(CLR_DIM "%s..." CLR_RESET, buf);
}

/* ================================================================
 * Binary parser helpers (safe, bounds-checked)
 * ================================================================ */

static void parser_init(BL_PARSER *p, const BYTE *data, DWORD size)
{
    p->data = data;
    p->size = size;
    p->pos  = 0;
}

static BOOL parser_remaining(const BL_PARSER *p, DWORD count)
{
    return (p->pos + count <= p->size);
}

static BOOL parser_read(BL_PARSER *p, void *dest, DWORD count)
{
    if (!parser_remaining(p, count)) return FALSE;
    memcpy(dest, p->data + p->pos, count);
    p->pos += count;
    return TRUE;
}

static BOOL parser_skip(BL_PARSER *p, DWORD count)
{
    if (!parser_remaining(p, count)) return FALSE;
    p->pos += count;
    return TRUE;
}

static BOOL parser_read_u16(BL_PARSER *p, USHORT *val)
{
    return parser_read(p, val, sizeof(USHORT));
}

static BOOL parser_read_u32(BL_PARSER *p, DWORD *val)
{
    return parser_read(p, val, sizeof(DWORD));
}

static BOOL parser_read_u64(BL_PARSER *p, ULONGLONG *val)
{
    return parser_read(p, val, sizeof(ULONGLONG));
}

/* ================================================================
 * Blocklist memory management
 * ================================================================ */

static BOOL bl_list_init(BL_BLOCKLIST *bl)
{
    memset(bl, 0, sizeof(*bl));
    bl->capacity = 1024;
    bl->entries = (BL_HASH_ENTRY *)calloc(bl->capacity, sizeof(BL_HASH_ENTRY));
    return (bl->entries != NULL);
}

static BOOL bl_list_add(BL_BLOCKLIST *bl, const BL_HASH_ENTRY *entry)
{
    if (bl->count >= bl->capacity) {
        DWORD new_cap = bl->capacity * 2;
        BL_HASH_ENTRY *tmp;
        if (new_cap > BL_MAX_BLOCKLIST) return FALSE;
        tmp = (BL_HASH_ENTRY *)realloc(bl->entries,
                                        new_cap * sizeof(BL_HASH_ENTRY));
        if (!tmp) return FALSE;
        bl->entries  = tmp;
        bl->capacity = new_cap;
    }
    bl->entries[bl->count] = *entry;
    bl->count++;
    if (entry->is_deny && entry->has_sha256) bl->deny_sha256_count++;
    if (entry->is_deny && entry->has_sha1)   bl->deny_sha1_count++;
    return TRUE;
}

static void bl_list_free(BL_BLOCKLIST *bl)
{
    if (bl->entries) {
        free(bl->entries);
        bl->entries = NULL;
    }
    bl->count    = 0;
    bl->capacity = 0;
}

/* ================================================================
 * PKCS#7 content extraction
 *
 * Reads a .p7b file (DER-encoded PKCS#7 SignedData) and extracts
 * the signed content, which is the raw CI Policy binary.
 * ================================================================ */

static BYTE *bl_extract_p7b_content(const char *filepath,
                                     DWORD *out_size)
{
    HANDLE   hFile = INVALID_HANDLE_VALUE;
    BYTE    *file_data  = NULL;
    BYTE    *content    = NULL;
    DWORD    file_size  = 0;
    DWORD    bytes_read = 0;
    HCRYPTMSG hMsg      = NULL;
    DWORD    content_size = 0;

    *out_size = 0;

    /* Read the entire .p7b file */
    hFile = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        goto cleanup;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size == 0 || file_size > 16 * 1024 * 1024)
        goto cleanup;

    file_data = (BYTE *)malloc(file_size);
    if (!file_data)
        goto cleanup;

    if (!ReadFile(hFile, file_data, file_size, &bytes_read, NULL) ||
        bytes_read != file_size)
        goto cleanup;

    CloseHandle(hFile);
    hFile = INVALID_HANDLE_VALUE;

    /* Decode the PKCS#7 message */
    hMsg = CryptMsgOpenToDecode(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,          /* dwFlags */
        0,          /* dwMsgType: 0 = detect from content */
        0,          /* hCryptProv: 0 = default */
        NULL,       /* pRecipientInfo */
        NULL        /* pStreamInfo */
    );
    if (!hMsg)
        goto cleanup;

    if (!CryptMsgUpdate(hMsg, file_data, file_size, TRUE))
        goto cleanup;

    /* Get the inner content (the CI Policy binary) */
    if (!CryptMsgGetParam(hMsg, CMSG_CONTENT_PARAM, 0, NULL, &content_size))
        goto cleanup;

    if (content_size == 0 || content_size > 16 * 1024 * 1024)
        goto cleanup;

    content = (BYTE *)malloc(content_size);
    if (!content)
        goto cleanup;

    if (!CryptMsgGetParam(hMsg, CMSG_CONTENT_PARAM, 0, content, &content_size))
    {
        free(content);
        content = NULL;
        goto cleanup;
    }

    *out_size = content_size;

cleanup:
    if (hMsg)
        CryptMsgClose(hMsg);
    if (file_data)
        free(file_data);
    if (hFile != INVALID_HANDLE_VALUE)
        CloseHandle(hFile);
    return content;
}

/* ================================================================
 * CI Policy binary parser (structured)
 *
 * Parses the Windows Code Integrity Policy binary format extracted
 * from the PKCS#7 envelope. The format is version-dependent:
 *
 *   Version 2+:  PolicyTypeId (GUID), PlatformId (GUID)
 *   Version 6+:  OptionValuesCount + option DWORDs
 *   Version 7+:  File rules with per-entry hash data
 *   Version 8+:  MaximumFileVersion per file rule
 *
 * Returns TRUE if parsing succeeded, FALSE to trigger fallback.
 * ================================================================ */

static BOOL bl_parse_ci_policy(const BYTE *data, DWORD size,
                                BL_BLOCKLIST *bl)
{
    BL_PARSER   p;
    USHORT      fmt_version;
    DWORD       option_count;
    DWORD       eku_count;
    DWORD       file_rule_count;
    DWORD       i;

    parser_init(&p, data, size);

    /* Format version (USHORT at offset 0) */
    if (!parser_read_u16(&p, &fmt_version))
        return FALSE;

    bl->format_version = fmt_version;

    /* Validate: we handle versions 2 through 12 */
    if (fmt_version < 2 || fmt_version > 20)
        return FALSE;

    /* Skip PolicyTypeId GUID (16 bytes) + PlatformId GUID (16 bytes) */
    if (!parser_skip(&p, 32))
        return FALSE;

    /* Version 6+: option values section */
    if (fmt_version >= 6) {
        if (!parser_read_u32(&p, &option_count))
            return FALSE;
        if (option_count > 256)
            return FALSE;   /* sanity check */
        /* Each option is a DWORD */
        if (!parser_skip(&p, option_count * sizeof(DWORD)))
            return FALSE;
    }

    /* EKU Rules section: count + entries */
    if (!parser_read_u32(&p, &eku_count))
        return FALSE;
    if (eku_count > 1024)
        return FALSE;

    for (i = 0; i < eku_count; i++) {
        USHORT eku_len;
        if (!parser_read_u16(&p, &eku_len))
            return FALSE;
        if (eku_len > 512)
            return FALSE;
        if (!parser_skip(&p, eku_len))
            return FALSE;
    }

    /* File Rules section: count + entries */
    if (!parser_read_u32(&p, &file_rule_count))
        return FALSE;

    if (file_rule_count > BL_MAX_BLOCKLIST)
        return FALSE;

    for (i = 0; i < file_rule_count; i++) {
        BL_HASH_ENTRY  entry;
        USHORT         rule_type;
        USHORT         sha1_len, sha256_len;
        USHORT         sha1_page_len, sha256_page_len;
        USHORT         name_len;
        ULONGLONG      min_ver;

        memset(&entry, 0, sizeof(entry));

        /* Rule type: 0 = Deny, 1 = Allow */
        if (!parser_read_u16(&p, &rule_type))
            return FALSE;
        if (rule_type > 1)
            return FALSE;
        entry.is_deny = (rule_type == 0);

        /* SHA-1 Authenticode hash */
        if (!parser_read_u16(&p, &sha1_len))
            return FALSE;
        if (sha1_len > 64)
            return FALSE;
        if (sha1_len > 0) {
            if (sha1_len == BL_SHA1_LEN) {
                if (!parser_read(&p, entry.sha1, BL_SHA1_LEN))
                    return FALSE;
                entry.has_sha1 = TRUE;
            } else {
                /* Non-standard SHA-1 length, skip */
                if (!parser_skip(&p, sha1_len))
                    return FALSE;
            }
        }

        /* SHA-256 Authenticode hash */
        if (!parser_read_u16(&p, &sha256_len))
            return FALSE;
        if (sha256_len > 64)
            return FALSE;
        if (sha256_len > 0) {
            if (sha256_len == BL_SHA256_LEN) {
                if (!parser_read(&p, entry.sha256, BL_SHA256_LEN))
                    return FALSE;
                entry.has_sha256 = TRUE;
            } else {
                if (!parser_skip(&p, sha256_len))
                    return FALSE;
            }
        }

        /* SHA-1 page hash (variable length, skip) */
        if (!parser_read_u16(&p, &sha1_page_len))
            return FALSE;
        if (sha1_page_len > 8192)
            return FALSE;
        if (!parser_skip(&p, sha1_page_len))
            return FALSE;

        /* SHA-256 page hash (variable length, skip) */
        if (!parser_read_u16(&p, &sha256_page_len))
            return FALSE;
        if (sha256_page_len > 8192)
            return FALSE;
        if (!parser_skip(&p, sha256_page_len))
            return FALSE;

        /* Filename (UTF-16LE, length in bytes) */
        if (!parser_read_u16(&p, &name_len))
            return FALSE;
        if (name_len > (BL_MAX_FILENAME - 1) * 2)
            return FALSE;
        if (name_len > 0) {
            DWORD wchar_count = name_len / sizeof(WCHAR);
            if (wchar_count > 0 && wchar_count < BL_MAX_FILENAME) {
                if (!parser_read(&p, entry.filename,
                                  wchar_count * sizeof(WCHAR)))
                    return FALSE;
                entry.filename[wchar_count] = L'\0';
            } else {
                if (!parser_skip(&p, name_len))
                    return FALSE;
            }
        }

        /* Minimum file version (ULONGLONG) */
        if (!parser_read_u64(&p, &min_ver))
            return FALSE;
        (void)min_ver;  /* stored but unused in this analysis */

        /* Format version 8+: Maximum file version */
        if (fmt_version >= 8) {
            ULONGLONG max_ver;
            if (!parser_read_u64(&p, &max_ver))
                return FALSE;
            (void)max_ver;
        }

        /* Only store entries that have at least one hash */
        if (entry.has_sha256 || entry.has_sha1) {
            if (!bl_list_add(bl, &entry))
                return FALSE;
        }
    }

    bl->parsed_ok = TRUE;
    return TRUE;
}

/* ================================================================
 * CI Policy hash scanner (fallback)
 *
 * When the structured parser fails (unknown format version or
 * corrupt data), scan the binary for hash-shaped patterns.
 *
 * Strategy: look for USHORT length prefixes of 0x0014 (20, SHA-1)
 * or 0x0020 (32, SHA-256) followed by the right number of bytes.
 * We group SHA-256 candidates and check for clustering (many
 * hashes in a contiguous region suggests the file rules section).
 * ================================================================ */

static void bl_scan_for_hashes(const BYTE *data, DWORD size,
                                BL_BLOCKLIST *bl)
{
    DWORD        pos;
    BL_HASH_ENTRY entry;
    DWORD        cluster_start  = 0;
    DWORD        cluster_count  = 0;
    DWORD        best_start     = 0;
    DWORD        best_count     = 0;
    DWORD        last_hash_pos  = 0;

    /*
     * First pass: find the densest cluster of SHA-256-sized patterns.
     * A cluster is a run of 0x0020 length prefixes within 128 bytes
     * of each other.
     */
    for (pos = 0; pos + 2 + BL_SHA256_LEN <= size; pos++) {
        USHORT len_field = *(const USHORT *)(data + pos);
        if (len_field == 0x0020 && pos + 2 + BL_SHA256_LEN <= size) {
            const BYTE *candidate = data + pos + 2;
            /* Quick entropy check: not all zeros or all 0xFF */
            int nonzero = 0, nonff = 0;
            DWORD j;
            for (j = 0; j < BL_SHA256_LEN; j++) {
                if (candidate[j] != 0x00) nonzero++;
                if (candidate[j] != 0xFF) nonff++;
            }
            if (nonzero >= 8 && nonff >= 8) {
                if (pos - last_hash_pos > 256 && cluster_count > 0) {
                    /* Gap too large, start new cluster */
                    if (cluster_count > best_count) {
                        best_count = cluster_count;
                        best_start = cluster_start;
                    }
                    cluster_start = pos;
                    cluster_count = 0;
                }
                if (cluster_count == 0)
                    cluster_start = pos;
                cluster_count++;
                last_hash_pos = pos;
            }
        }
    }
    if (cluster_count > best_count) {
        best_count = cluster_count;
        best_start = cluster_start;
    }

    /*
     * Second pass: extract hashes from the best cluster region
     * (and a generous margin around it). If no good cluster was
     * found, scan the entire binary.
     */
    {
        DWORD scan_start = 0;
        DWORD scan_end   = size;

        if (best_count >= 10) {
            /* Found a credible cluster; scan with margin */
            scan_start = (best_start > 512) ? best_start - 512 : 0;
            scan_end   = size;  /* scan to end since we don't know bounds */
        }

        for (pos = scan_start; pos + 2 <= scan_end; pos++) {
            USHORT len_field = *(const USHORT *)(data + pos);

            if (len_field == 0x0020 && pos + 2 + BL_SHA256_LEN <= size) {
                const BYTE *candidate = data + pos + 2;
                int nonzero = 0, nonff = 0;
                DWORD j;
                for (j = 0; j < BL_SHA256_LEN; j++) {
                    if (candidate[j] != 0x00) nonzero++;
                    if (candidate[j] != 0xFF) nonff++;
                }
                if (nonzero >= 8 && nonff >= 8) {
                    /* Check for duplicate before adding */
                    BOOL dup = FALSE;
                    DWORD k;
                    for (k = 0; k < bl->count && !dup; k++) {
                        if (bl->entries[k].has_sha256 &&
                            memcmp(bl->entries[k].sha256, candidate,
                                   BL_SHA256_LEN) == 0) {
                            dup = TRUE;
                        }
                    }
                    if (!dup) {
                        memset(&entry, 0, sizeof(entry));
                        memcpy(entry.sha256, candidate, BL_SHA256_LEN);
                        entry.has_sha256 = TRUE;
                        entry.is_deny    = TRUE;  /* assume deny in blocklist */
                        bl_list_add(bl, &entry);
                    }
                    pos += 2 + BL_SHA256_LEN - 1;  /* advance past this hash */
                }
            }
            else if (len_field == 0x0014 && pos + 2 + BL_SHA1_LEN <= size) {
                const BYTE *candidate = data + pos + 2;
                int nonzero = 0, nonff = 0;
                DWORD j;
                for (j = 0; j < BL_SHA1_LEN; j++) {
                    if (candidate[j] != 0x00) nonzero++;
                    if (candidate[j] != 0xFF) nonff++;
                }
                if (nonzero >= 5 && nonff >= 5) {
                    BOOL dup = FALSE;
                    DWORD k;
                    for (k = 0; k < bl->count && !dup; k++) {
                        if (bl->entries[k].has_sha1 &&
                            memcmp(bl->entries[k].sha1, candidate,
                                   BL_SHA1_LEN) == 0) {
                            dup = TRUE;
                        }
                    }
                    if (!dup) {
                        memset(&entry, 0, sizeof(entry));
                        memcpy(entry.sha1, candidate, BL_SHA1_LEN);
                        entry.has_sha1 = TRUE;
                        entry.is_deny  = TRUE;
                        bl_list_add(bl, &entry);
                    }
                    pos += 2 + BL_SHA1_LEN - 1;
                }
            }
        }
    }

    /* Mark counts */
    {
        DWORD k;
        bl->deny_sha256_count = 0;
        bl->deny_sha1_count   = 0;
        for (k = 0; k < bl->count; k++) {
            if (bl->entries[k].is_deny && bl->entries[k].has_sha256)
                bl->deny_sha256_count++;
            if (bl->entries[k].is_deny && bl->entries[k].has_sha1)
                bl->deny_sha1_count++;
        }
    }
}

/* ================================================================
 * Blocklist file parsing (top-level)
 *
 * Attempts structured parse first, falls back to scanning.
 * ================================================================ */

static BOOL bl_parse_blocklist_file(const char *filepath,
                                     BL_BLOCKLIST *bl)
{
    BYTE  *content;
    DWORD  content_size;
    BOOL   ok;

    content = bl_extract_p7b_content(filepath, &content_size);
    if (!content || content_size == 0) {
        bl_fail("Failed to extract PKCS#7 content from %s", filepath);
        return FALSE;
    }

    bl_info("Extracted CI Policy binary: %lu bytes", (unsigned long)content_size);

    /* Try structured parse */
    ok = bl_parse_ci_policy(content, content_size, bl);

    if (!ok || bl->count == 0) {
        /* Structured parse failed or found nothing, try scanning */
        bl_warn("Structured CI Policy parse %s, using hash scanner fallback",
                ok ? "found no entries" : "failed");
        bl->count = 0;
        bl->deny_sha256_count = 0;
        bl->deny_sha1_count   = 0;
        bl_scan_for_hashes(content, content_size, bl);

        if (bl->count > 0) {
            bl_info("Hash scanner extracted %lu candidate entries",
                    (unsigned long)bl->count);
            bl->parsed_ok = TRUE;
        } else {
            bl_fail("Hash scanner found no entries either");
            bl->parsed_ok = FALSE;
        }
    } else {
        bl_ok("Structured CI Policy parse succeeded (format version %u)",
              bl->format_version);
    }

    free(content);
    return bl->parsed_ok;
}

/* ================================================================
 * NT API dynamic resolution (local to this module)
 * ================================================================ */

typedef struct _BL_NTAPI {
    HMODULE                     hNtdll;
    PFN_NtQuerySystemInformation pNtQuerySystemInformation;
    BOOL                        loaded;
} BL_NTAPI;

static BL_NTAPI g_bl_nt = { 0 };

static BOOL bl_load_ntapi(void)
{
    if (g_bl_nt.loaded) return TRUE;

    g_bl_nt.hNtdll = GetModuleHandleA("ntdll.dll");
    if (!g_bl_nt.hNtdll) {
        g_bl_nt.hNtdll = LoadLibraryA("ntdll.dll");
        if (!g_bl_nt.hNtdll) return FALSE;
    }

    g_bl_nt.pNtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(g_bl_nt.hNtdll, "NtQuerySystemInformation");

    if (!g_bl_nt.pNtQuerySystemInformation) return FALSE;

    g_bl_nt.loaded = TRUE;
    return TRUE;
}

/* ================================================================
 * Driver path resolution
 *
 * Converts NT kernel paths to Win32 filesystem paths:
 *   \SystemRoot\...  ->  C:\Windows\...
 *   \??\C:\...       ->  C:\...
 *   \Device\...      ->  kept as-is (best effort)
 * ================================================================ */

static void bl_resolve_driver_path(const char *nt_path, char *out,
                                    DWORD out_size)
{
    char win_dir[MAX_PATH];

    if (_strnicmp(nt_path, "\\SystemRoot\\", 12) == 0) {
        if (GetWindowsDirectoryA(win_dir, MAX_PATH)) {
            _snprintf(out, out_size, "%s\\%s", win_dir, nt_path + 12);
        } else {
            _snprintf(out, out_size, "C:\\Windows\\%s", nt_path + 12);
        }
    }
    else if (_strnicmp(nt_path, "\\??\\", 4) == 0) {
        _snprintf(out, out_size, "%s", nt_path + 4);
    }
    else if (nt_path[0] == '\\') {
        /* Best effort: prepend SystemRoot for typical driver paths */
        if (GetWindowsDirectoryA(win_dir, MAX_PATH)) {
            _snprintf(out, out_size, "%s\\system32\\drivers\\%s",
                      win_dir, nt_path);
        } else {
            _snprintf(out, out_size, "%s", nt_path);
        }
    }
    else {
        _snprintf(out, out_size, "%s", nt_path);
    }
    out[out_size - 1] = '\0';
}

/* ================================================================
 * SHA-256 file hashing via Windows CNG (BCrypt)
 *
 * Computes a flat (simple) SHA-256 hash of a file.
 * ================================================================ */

static BOOL bl_hash_file_sha256(const char *filepath,
                                 BYTE hash[BL_SHA256_LEN])
{
    BCRYPT_ALG_HANDLE  hAlg  = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    HANDLE             hFile = INVALID_HANDLE_VALUE;
    BYTE               chunk[BL_HASH_CHUNK_SIZE];
    DWORD              bytes_read;
    BOOL               result = FALSE;
    NTSTATUS           status;

    memset(hash, 0, BL_SHA256_LEN);

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                         NULL, 0);
    if (status != 0) goto done;

    status = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (status != 0) goto done;

    hFile = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) goto done;

    while (ReadFile(hFile, chunk, sizeof(chunk), &bytes_read, NULL)
           && bytes_read > 0) {
        status = BCryptHashData(hHash, chunk, bytes_read, 0);
        if (status != 0) goto done;
    }

    status = BCryptFinishHash(hHash, hash, BL_SHA256_LEN, 0);
    if (status == 0) result = TRUE;

done:
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

/* ================================================================
 * PE Authenticode SHA-256 hash computation
 *
 * Computes the Authenticode hash as defined by the Microsoft PE
 * specification. This hash excludes:
 *   1. The PE checksum field (4 bytes)
 *   2. The Certificate Table data directory entry (8 bytes)
 *   3. The certificate table data (Attribute Certificate Table)
 *
 * This is the hash type used by the WDAC driver blocklist.
 * ================================================================ */

static BOOL bl_hash_authenticode_sha256(const char *filepath,
                                         BYTE hash[BL_SHA256_LEN])
{
    BCRYPT_ALG_HANDLE  hAlg       = NULL;
    BCRYPT_HASH_HANDLE hHash      = NULL;
    HANDLE             hFile      = INVALID_HANDLE_VALUE;
    BYTE              *file_data  = NULL;
    DWORD              file_size  = 0;
    DWORD              bytes_read = 0;
    BOOL               result     = FALSE;
    NTSTATUS           bstatus;

    DWORD  e_lfanew;
    WORD   opt_magic;
    DWORD  opt_hdr_offset;
    DWORD  checksum_offset;
    DWORD  cert_entry_offset;
    DWORD  cert_table_va;      /* file offset to certificate data */
    DWORD  cert_table_size;
    DWORD  num_data_dirs;
    DWORD  pos;

    memset(hash, 0, BL_SHA256_LEN);

    /* Read entire file into memory */
    hFile = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size < 64 ||
        file_size > 256 * 1024 * 1024) {
        CloseHandle(hFile);
        return FALSE;
    }

    file_data = (BYTE *)malloc(file_size);
    if (!file_data) {
        CloseHandle(hFile);
        return FALSE;
    }

    if (!ReadFile(hFile, file_data, file_size, &bytes_read, NULL) ||
        bytes_read != file_size) {
        CloseHandle(hFile);
        free(file_data);
        return FALSE;
    }
    CloseHandle(hFile);
    hFile = INVALID_HANDLE_VALUE;

    /* Validate DOS header */
    if (*(WORD *)file_data != 0x5A4D)   /* "MZ" */
        goto cleanup;

    e_lfanew = *(DWORD *)(file_data + 0x3C);
    if (e_lfanew + 24 > file_size)
        goto cleanup;

    /* Validate PE signature */
    if (*(DWORD *)(file_data + e_lfanew) != 0x00004550)  /* "PE\0\0" */
        goto cleanup;

    /* Optional header offset (after PE signature + file header) */
    opt_hdr_offset = e_lfanew + 4 + 20;
    if (opt_hdr_offset + 2 > file_size)
        goto cleanup;

    opt_magic = *(WORD *)(file_data + opt_hdr_offset);

    if (opt_magic == 0x020B) {
        /* PE32+ (64-bit) */
        checksum_offset = opt_hdr_offset + 64;
        if (opt_hdr_offset + 112 > file_size) goto cleanup;
        num_data_dirs = *(DWORD *)(file_data + opt_hdr_offset + 108);
        if (num_data_dirs < 5) {
            /* No Certificate Table directory entry */
            cert_entry_offset = 0;
            cert_table_va     = 0;
            cert_table_size   = 0;
        } else {
            /* Data directories start at opt_hdr + 112,
               Certificate Table is entry index 4 */
            cert_entry_offset = opt_hdr_offset + 112 + 4 * 8;
            if (cert_entry_offset + 8 > file_size) goto cleanup;
            cert_table_va   = *(DWORD *)(file_data + cert_entry_offset);
            cert_table_size = *(DWORD *)(file_data + cert_entry_offset + 4);
        }
    }
    else if (opt_magic == 0x010B) {
        /* PE32 (32-bit) */
        checksum_offset = opt_hdr_offset + 64;
        if (opt_hdr_offset + 96 > file_size) goto cleanup;
        num_data_dirs = *(DWORD *)(file_data + opt_hdr_offset + 92);
        if (num_data_dirs < 5) {
            cert_entry_offset = 0;
            cert_table_va     = 0;
            cert_table_size   = 0;
        } else {
            cert_entry_offset = opt_hdr_offset + 96 + 4 * 8;
            if (cert_entry_offset + 8 > file_size) goto cleanup;
            cert_table_va   = *(DWORD *)(file_data + cert_entry_offset);
            cert_table_size = *(DWORD *)(file_data + cert_entry_offset + 4);
        }
    }
    else {
        /* Unknown PE format */
        goto cleanup;
    }

    /* Bounds check the computed offsets */
    if (checksum_offset + 4 > file_size)
        goto cleanup;
    if (cert_entry_offset > 0 && cert_entry_offset + 8 > file_size)
        goto cleanup;
    if (cert_table_va > 0 && cert_table_va > file_size)
        goto cleanup;

    /* Compute the Authenticode hash */
    bstatus = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                          NULL, 0);
    if (bstatus != 0) goto cleanup;

    bstatus = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (bstatus != 0) goto cleanup;

    /*
     * Hash everything except:
     *   - Checksum field (4 bytes at checksum_offset)
     *   - Certificate Table entry (8 bytes at cert_entry_offset)
     *   - Certificate table data (cert_table_size bytes at cert_table_va)
     */

    pos = 0;

    /* Region 1: start of file to checksum field */
    if (checksum_offset > pos) {
        bstatus = BCryptHashData(hHash, file_data + pos,
                                  checksum_offset - pos, 0);
        if (bstatus != 0) goto cleanup;
    }
    pos = checksum_offset + 4;  /* skip checksum */

    /* Region 2: after checksum to cert table entry */
    if (cert_entry_offset > 0) {
        if (cert_entry_offset > pos) {
            bstatus = BCryptHashData(hHash, file_data + pos,
                                      cert_entry_offset - pos, 0);
            if (bstatus != 0) goto cleanup;
        }
        pos = cert_entry_offset + 8;  /* skip cert table entry */
    }

    /* Region 3: after cert table entry to cert table data (or EOF) */
    {
        DWORD hash_end;
        if (cert_table_va > 0 && cert_table_size > 0 &&
            cert_table_va <= file_size) {
            hash_end = cert_table_va;
        } else {
            hash_end = file_size;
        }

        if (hash_end > pos) {
            bstatus = BCryptHashData(hHash, file_data + pos,
                                      hash_end - pos, 0);
            if (bstatus != 0) goto cleanup;
        }

        /* If there is data after the cert table, hash that too */
        if (cert_table_va > 0 && cert_table_size > 0) {
            DWORD after_cert = cert_table_va + cert_table_size;
            if (after_cert < file_size) {
                bstatus = BCryptHashData(hHash, file_data + after_cert,
                                          file_size - after_cert, 0);
                if (bstatus != 0) goto cleanup;
            }
        }
    }

    bstatus = BCryptFinishHash(hHash, hash, BL_SHA256_LEN, 0);
    if (bstatus == 0)
        result = TRUE;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    if (file_data) free(file_data);
    return result;
}

/* ================================================================
 * Authenticode signer extraction
 *
 * Extracts the Subject name from the Authenticode signature
 * embedded in a PE file. Uses CryptQueryObject to open the
 * signature, then CryptMsgGetParam and CertFindCertificateInStore
 * to find and read the signer certificate.
 *
 * This is the C equivalent of PowerShell's Get-AuthenticodeSignature.
 * ================================================================ */

static BOOL bl_get_signer(const char *filepath,
                           char *signer_name, DWORD signer_size)
{
    HCERTSTORE      hStore   = NULL;
    HCRYPTMSG       hMsg     = NULL;
    DWORD           dwEncoding, dwContentType, dwFormatType;
    BOOL            result   = FALSE;
    BYTE           *signer_buf = NULL;
    DWORD           signer_buf_size = 0;
    PCCERT_CONTEXT  pCert    = NULL;
    WCHAR           wpath[BL_MAX_PATH];

    signer_name[0] = '\0';

    /* Convert to wide string for CryptQueryObject */
    if (MultiByteToWideChar(CP_ACP, 0, filepath, -1,
                             wpath, BL_MAX_PATH) == 0)
        return FALSE;

    /* Query the embedded PKCS#7 Authenticode signature */
    if (!CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wpath,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &dwEncoding,
            &dwContentType,
            &dwFormatType,
            &hStore,
            &hMsg,
            NULL))
    {
        return FALSE;
    }

    /* Get the signer info */
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0,
                           NULL, &signer_buf_size) ||
        signer_buf_size == 0)
        goto done;

    signer_buf = (BYTE *)malloc(signer_buf_size);
    if (!signer_buf) goto done;

    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0,
                           signer_buf, &signer_buf_size))
        goto done;

    /* Use the signer info to find the certificate */
    {
        CMSG_SIGNER_INFO *pSignerInfo = (CMSG_SIGNER_INFO *)signer_buf;
        CERT_INFO certInfo;

        memset(&certInfo, 0, sizeof(certInfo));
        certInfo.Issuer       = pSignerInfo->Issuer;
        certInfo.SerialNumber = pSignerInfo->SerialNumber;

        pCert = CertFindCertificateInStore(
            hStore,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            &certInfo,
            NULL);

        if (pCert) {
            CertGetNameStringA(
                pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                NULL,
                signer_name,
                signer_size);
            result = (signer_name[0] != '\0');
            CertFreeCertificateContext(pCert);
        }
    }

done:
    if (signer_buf) free(signer_buf);
    if (hMsg)   CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    return result;
}

/* ================================================================
 * Driver enumeration via NtQuerySystemInformation
 *
 * Uses class 11 (SystemModuleInformation) to enumerate all
 * loaded kernel modules.
 * ================================================================ */

static BL_DRIVER_INFO *bl_enumerate_drivers(DWORD *out_count)
{
    NTSTATUS                status;
    PRTL_PROCESS_MODULES    modules = NULL;
    ULONG                   needed  = 0;
    BL_DRIVER_INFO         *drivers = NULL;
    DWORD                   count   = 0;
    DWORD                   i;

    *out_count = 0;

    if (!g_bl_nt.pNtQuerySystemInformation) return NULL;

    /* Query required buffer size */
    status = g_bl_nt.pNtQuerySystemInformation(
        (SYSTEM_INFORMATION_CLASS)SystemModuleInformation_,
        NULL, 0, &needed);

    if (status != STATUS_INFO_LENGTH_MISMATCH || needed == 0)
        return NULL;

    /* Add margin for modules loaded between calls */
    needed += 4096;
    modules = (PRTL_PROCESS_MODULES)malloc(needed);
    if (!modules) return NULL;

    status = g_bl_nt.pNtQuerySystemInformation(
        (SYSTEM_INFORMATION_CLASS)SystemModuleInformation_,
        modules, needed, &needed);

    if (!NT_SUCCESS(status)) {
        free(modules);
        return NULL;
    }

    count = modules->NumberOfModules;
    if (count > BL_MAX_DRIVERS) count = BL_MAX_DRIVERS;

    drivers = (BL_DRIVER_INFO *)calloc(count, sizeof(BL_DRIVER_INFO));
    if (!drivers) {
        free(modules);
        return NULL;
    }

    for (i = 0; i < count; i++) {
        PRTL_PROCESS_MODULE_INFORMATION mod = &modules->Modules[i];
        const char *full_path = (const char *)mod->FullPathName;
        const char *name_ptr  = (const char *)mod->FullPathName +
                                 mod->OffsetToFileName;

        /* Resolve NT path to filesystem path */
        bl_resolve_driver_path(full_path, drivers[i].filepath,
                                sizeof(drivers[i].filepath));

        /* Extract just the filename */
        _snprintf(drivers[i].filename, sizeof(drivers[i].filename),
                  "%s", name_ptr);
        drivers[i].filename[sizeof(drivers[i].filename) - 1] = '\0';

        drivers[i].image_base    = mod->ImageBase;
        drivers[i].image_size    = mod->ImageSize;
        drivers[i].loldriver_index = -1;
    }

    free(modules);
    *out_count = count;
    return drivers;
}

/* ================================================================
 * Blocklist hash comparison
 *
 * Checks an Authenticode SHA-256 hash against the parsed blocklist.
 * Also checks the flat SHA-256 hash as a secondary comparison.
 * ================================================================ */

static BOOL bl_check_blocklist(const BL_BLOCKLIST *bl,
                                const BYTE auth_sha256[BL_SHA256_LEN],
                                const BYTE flat_sha256[BL_SHA256_LEN])
{
    DWORD i;
    for (i = 0; i < bl->count; i++) {
        if (!bl->entries[i].is_deny) continue;
        if (bl->entries[i].has_sha256) {
            if (memcmp(bl->entries[i].sha256, auth_sha256,
                       BL_SHA256_LEN) == 0)
                return TRUE;
            if (memcmp(bl->entries[i].sha256, flat_sha256,
                       BL_SHA256_LEN) == 0)
                return TRUE;
        }
    }
    return FALSE;
}

/* ================================================================
 * LOLDrivers comparison (by filename)
 *
 * Checks a driver filename against the embedded LOLDrivers
 * database. Returns the index into g_loldrivers, or -1 if not found.
 * ================================================================ */

static int bl_check_loldrivers(const char *filename)
{
    DWORD i;
    for (i = 0; i < BL_LOLDRIVER_COUNT; i++) {
        if (g_loldrivers[i].filename == NULL) break;
        if (_stricmp(filename, g_loldrivers[i].filename) == 0)
            return (int)i;
    }
    return -1;
}

/* ================================================================
 * HVCI status check
 *
 * Reads the Code Integrity information to determine whether HVCI
 * (Hypervisor-enforced Code Integrity) is running.
 * ================================================================ */

static BOOL bl_is_hvci_running(void)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    ULONG                           needed = 0;
    NTSTATUS                        status;

    if (!g_bl_nt.pNtQuerySystemInformation)
        return FALSE;

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);

    status = g_bl_nt.pNtQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &ci, sizeof(ci), &needed);

    if (!NT_SUCCESS(status))
        return FALSE;

    return (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED)
        != 0;
}

/* ================================================================
 * WDAC policy discovery
 *
 * Scans the CodeIntegrity directory for active WDAC policies.
 * ================================================================ */

static DWORD bl_discover_wdac_policies(void)
{
    char           search_path[BL_MAX_PATH];
    char           sys_dir[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE         hFind;
    DWORD          count = 0;

    if (!GetSystemDirectoryA(sys_dir, MAX_PATH))
        return 0;

    /* Check CIPolicies\Active directory */
    _snprintf(search_path, sizeof(search_path),
              "%s" BL_CIPOLICIES_SUBPATH "\\*.p7b",
              sys_dir);
    search_path[sizeof(search_path) - 1] = '\0';

    hFind = FindFirstFileA(search_path, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                count++;
                bl_info("Active WDAC policy: %s", fd.cFileName);
            }
        } while (FindNextFileA(hFind, &fd));
        FindClose(hFind);
    }

    /* Check legacy SIPolicy.p7b */
    _snprintf(search_path, sizeof(search_path),
              "%s" BL_SIPOLICY_SUBPATH, sys_dir);
    search_path[sizeof(search_path) - 1] = '\0';
    {
        DWORD attr = GetFileAttributesA(search_path);
        if (attr != INVALID_FILE_ATTRIBUTES &&
            !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            count++;
            bl_info("Legacy WDAC policy: SIPolicy.p7b");
        }
    }

    return count;
}

/* ================================================================
 * Blocklist file metadata
 *
 * Gets the last-modified time and size of the blocklist file
 * for reporting.
 * ================================================================ */

static BOOL bl_get_file_time(const char *filepath,
                              FILETIME *ft_write, DWORD *file_size)
{
    HANDLE hFile = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    *file_size = GetFileSize(hFile, NULL);
    GetFileTime(hFile, NULL, NULL, ft_write);
    CloseHandle(hFile);
    return TRUE;
}

static void bl_filetime_to_string(const FILETIME *ft, char *buf,
                                   DWORD buf_size)
{
    SYSTEMTIME st;
    FileTimeToSystemTime(ft, &st);
    _snprintf(buf, buf_size, "%04d-%02d-%02d %02d:%02d:%02d UTC",
              st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond);
    buf[buf_size - 1] = '\0';
}

/* ================================================================
 * Elevation check
 * ================================================================ */

static BOOL bl_is_elevated(void)
{
    BOOL   elevated = FALSE;
    HANDLE hToken   = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD size = sizeof(elev);
        if (GetTokenInformation(hToken, TokenElevation, &elev,
                                 sizeof(elev), &size)) {
            elevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }
    return elevated;
}

/* ================================================================
 * Main Analysis Function
 * ================================================================ */

void vtlzero_blocklist_analyze(void)
{
    char            sys_dir[MAX_PATH];
    char            blocklist_path[BL_MAX_PATH];
    BL_BLOCKLIST    blocklist;
    BL_DRIVER_INFO *drivers       = NULL;
    DWORD           driver_count  = 0;
    BL_SUMMARY      summary;
    DWORD           i;
    FILETIME        ft_write;
    DWORD           bl_file_size  = 0;
    char            time_str[64];

    memset(&summary, 0, sizeof(summary));

    /* Initialize */
    bl_enable_vt();
    bl_banner();

    /* Check elevation */
    if (!bl_is_elevated()) {
        bl_warn("Not running as Administrator. Some checks may fail.");
        bl_detail("Run from an elevated command prompt for full analysis.");
    }

    /* Load NT API */
    if (!bl_load_ntapi()) {
        bl_fail("Failed to load ntdll.dll exports. Cannot continue.");
        return;
    }

    /* ============================================================
     * Phase 1: Parse the Microsoft Vulnerable Driver Blocklist
     * ============================================================ */

    bl_section("PHASE 1: PARSING MICROSOFT VULNERABLE DRIVER BLOCKLIST");

    if (!GetSystemDirectoryA(sys_dir, MAX_PATH)) {
        bl_fail("Cannot determine system directory.");
        return;
    }

    _snprintf(blocklist_path, sizeof(blocklist_path),
              "%s" BL_POLICY_SUBPATH, sys_dir);
    blocklist_path[sizeof(blocklist_path) - 1] = '\0';

    bl_info("Blocklist path: %s", blocklist_path);

    /* Check if file exists and get metadata */
    {
        DWORD attr = GetFileAttributesA(blocklist_path);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            bl_fail("Blocklist file not found!");
            bl_detail("driversipolicy.p7b is absent from CodeIntegrity.");
            bl_detail("The Microsoft Vulnerable Driver Blocklist is NOT deployed.");
            summary.blocklist_present = FALSE;
            goto phase2;
        }
        summary.blocklist_present = TRUE;
    }

    if (bl_get_file_time(blocklist_path, &ft_write, &bl_file_size)) {
        bl_filetime_to_string(&ft_write, time_str, sizeof(time_str));
        bl_info("File size: %lu bytes", (unsigned long)bl_file_size);
        bl_info("Last modified: %s", time_str);
    }

    /* Initialize and parse the blocklist */
    if (!bl_list_init(&blocklist)) {
        bl_fail("Memory allocation failed for blocklist.");
        goto phase2;
    }

    if (bl_parse_blocklist_file(blocklist_path, &blocklist)) {
        summary.blocklist_valid    = TRUE;
        summary.blocklist_sha256   = blocklist.deny_sha256_count;
        summary.blocklist_sha1     = blocklist.deny_sha1_count;

        bl_ok("Blocklist parsed successfully");
        printf("      " CLR_YELLOW "       " CLR_RESET
               "Deny SHA-256 hashes: " CLR_YELLOW "%lu" CLR_RESET "\n",
               (unsigned long)blocklist.deny_sha256_count);
        printf("      " CLR_YELLOW "       " CLR_RESET
               "Deny SHA-1 hashes:   " CLR_YELLOW "%lu" CLR_RESET "\n",
               (unsigned long)blocklist.deny_sha1_count);
        printf("      " CLR_YELLOW "       " CLR_RESET
               "Total entries:       " CLR_YELLOW "%lu" CLR_RESET "\n",
               (unsigned long)blocklist.count);
        if (blocklist.format_version > 0) {
            printf("      " CLR_YELLOW "       " CLR_RESET
                   "Policy format:       " CLR_CYAN "v%u"
                   CLR_RESET "\n", blocklist.format_version);
        }
    } else {
        bl_fail("Failed to parse blocklist. Hash comparison will be unavailable.");
        summary.blocklist_valid = FALSE;
    }

    /* ============================================================
     * Phase 2: Enumerate and hash loaded kernel drivers
     * ============================================================ */

phase2:
    bl_section("PHASE 2: ENUMERATING LOADED KERNEL DRIVERS");

    drivers = bl_enumerate_drivers(&driver_count);
    if (!drivers || driver_count == 0) {
        bl_fail("Failed to enumerate kernel drivers.");
        bl_detail("NtQuerySystemInformation(SystemModuleInformation) failed.");
        bl_detail("This requires administrator privileges.");
        goto phase5;
    }

    summary.total_loaded = driver_count;
    bl_ok("Enumerated %lu loaded kernel modules", (unsigned long)driver_count);

    /* Hash each driver and extract signer info */
    bl_info("Computing Authenticode SHA-256 hashes...");
    {
        DWORD hashed   = 0;
        DWORD signed_  = 0;
        DWORD errors   = 0;

        for (i = 0; i < driver_count; i++) {
            /* Compute Authenticode hash */
            drivers[i].hash_valid = bl_hash_authenticode_sha256(
                drivers[i].filepath, drivers[i].auth_sha256);

            /* Also compute flat hash as backup */
            if (drivers[i].hash_valid) {
                bl_hash_file_sha256(drivers[i].filepath,
                                     drivers[i].flat_sha256);
                hashed++;
            } else {
                /* Try flat hash if Authenticode parse failed
                   (non-PE files like hal.dll early entries) */
                if (bl_hash_file_sha256(drivers[i].filepath,
                                         drivers[i].flat_sha256)) {
                    memcpy(drivers[i].auth_sha256,
                           drivers[i].flat_sha256, BL_SHA256_LEN);
                    drivers[i].hash_valid = TRUE;
                    hashed++;
                } else {
                    errors++;
                }
            }

            /* Extract signer */
            drivers[i].signer_valid = bl_get_signer(
                drivers[i].filepath,
                drivers[i].signer, sizeof(drivers[i].signer));
            if (drivers[i].signer_valid) signed_++;

            /* Check against LOLDrivers database */
            drivers[i].loldriver_index =
                bl_check_loldrivers(drivers[i].filename);
            if (drivers[i].loldriver_index >= 0)
                drivers[i].on_loldrivers = TRUE;
        }

        bl_ok("Hashed: %lu/%lu  |  Signed: %lu  |  Failed: %lu",
              (unsigned long)hashed, (unsigned long)driver_count,
              (unsigned long)signed_, (unsigned long)errors);
    }

    /* ============================================================
     * Phase 3: Blocklist enforcement check
     * ============================================================ */

    bl_section("PHASE 3: BLOCKLIST ENFORCEMENT CHECK");

    summary.hvci_running = bl_is_hvci_running();

    if (summary.hvci_running) {
        bl_ok("HVCI is " CLR_GREEN "RUNNING" CLR_RESET
              " (hypervisor-level code integrity enforcement)");
    } else {
        bl_warn("HVCI is " CLR_RED "NOT RUNNING" CLR_RESET
                " (blocklist not enforced at hypervisor level)");
        bl_detail("Without HVCI, the driver blocklist is enforced by");
        bl_detail("Windows kernel CI only, which can be bypassed from Ring 0.");
    }

    if (summary.blocklist_valid) {
        DWORD enforcement_failures = 0;
        DWORD lol_gaps             = 0;
        DWORD lol_loaded           = 0;

        bl_info("Checking %lu loaded drivers against %lu blocklist entries...",
                (unsigned long)driver_count,
                (unsigned long)blocklist.count);

        for (i = 0; i < driver_count; i++) {
            if (!drivers[i].hash_valid) continue;

            /* Check against blocklist */
            drivers[i].on_blocklist = bl_check_blocklist(
                &blocklist,
                drivers[i].auth_sha256,
                drivers[i].flat_sha256);

            if (drivers[i].on_blocklist) {
                enforcement_failures++;
                bl_vuln(CLR_RED "%s" CLR_RESET
                        " - ON BLOCKLIST (enforcement failure!)",
                        drivers[i].filename);
                printf("             Hash: ");
                bl_print_hash_short(drivers[i].auth_sha256);
                printf("\n");
                if (drivers[i].signer_valid) {
                    bl_detail("Signer: %s", drivers[i].signer);
                }
                if (summary.hvci_running) {
                    bl_detail("CRITICAL: HVCI is running but this blocked "
                              "driver is loaded!");
                    bl_detail("This indicates an HVCI enforcement bypass or "
                              "policy gap.");
                } else {
                    bl_detail("HVCI not active, so kernel CI enforcement "
                              "may have been bypassed.");
                }
            }

            /* Check LOLDrivers status */
            if (drivers[i].on_loldrivers) {
                lol_loaded++;
                if (!drivers[i].on_blocklist) {
                    lol_gaps++;
                    bl_warn(CLR_YELLOW "%s" CLR_RESET
                            " - On LOLDrivers, " CLR_RED
                            "NOT on MS blocklist" CLR_RESET " (gap!)",
                            drivers[i].filename);
                    {
                        int idx = drivers[i].loldriver_index;
                        bl_detail("LOLDrivers: %s",
                                  g_loldrivers[idx].description);
                        if (g_loldrivers[idx].cve) {
                            bl_detail("CVE: %s", g_loldrivers[idx].cve);
                        }
                        bl_detail("Capabilities: %s",
                                  g_loldrivers[idx].capabilities);
                    }
                    printf("             Hash: ");
                    bl_print_hash_short(drivers[i].auth_sha256);
                    printf("\n");
                    if (drivers[i].signer_valid) {
                        bl_detail("Signer: %s", drivers[i].signer);
                    }
                }
            }
        }

        summary.enforcement_failures = enforcement_failures;
        summary.loldriver_gaps       = lol_gaps;
        summary.loldriver_loaded     = lol_loaded;

        if (enforcement_failures == 0) {
            bl_ok("No blocklist enforcement failures detected");
        } else {
            bl_fail("%lu blocked driver(s) are loaded despite blocklist!",
                    (unsigned long)enforcement_failures);
        }

        if (lol_gaps == 0 && lol_loaded == 0) {
            bl_ok("No LOLDrivers database matches among loaded drivers");
        } else if (lol_gaps > 0) {
            bl_warn("%lu LOLDrivers match(es) NOT on Microsoft blocklist",
                    (unsigned long)lol_gaps);
        }
    } else {
        bl_warn("Blocklist not parsed; skipping hash comparison.");
        bl_detail("Driver hash verification unavailable.");

        /* Still check LOLDrivers by filename */
        for (i = 0; i < driver_count; i++) {
            if (drivers[i].on_loldrivers) {
                summary.loldriver_loaded++;
                int idx = drivers[i].loldriver_index;
                bl_warn(CLR_YELLOW "%s" CLR_RESET
                        " - Known vulnerable driver (LOLDrivers)",
                        drivers[i].filename);
                bl_detail("%s", g_loldrivers[idx].description);
                if (g_loldrivers[idx].cve)
                    bl_detail("CVE: %s", g_loldrivers[idx].cve);
            }
        }
    }

    /* ============================================================
     * Phase 4: BYOVD Opportunity Analysis
     * ============================================================ */

    bl_section("PHASE 4: BYOVD OPPORTUNITY ANALYSIS");

    bl_info("Loaded signed drivers NOT on blocklist (potential BYOVD vectors):");
    printf("\n");

    /* Table header */
    printf("      " CLR_CYAN
           "%-4s %-26s %-30s %-10s"
           CLR_RESET "\n",
           "#", "Driver", "Signer", "LOLDrivers");
    printf("      " CLR_DIM
           "---- -------------------------- "
           "------------------------------ ----------"
           CLR_RESET "\n");

    {
        DWORD byovd_num = 0;

        for (i = 0; i < driver_count; i++) {
            /* Skip if on blocklist or if no valid hash/signer */
            if (drivers[i].on_blocklist) continue;
            if (!drivers[i].signer_valid) continue;

            /* Skip Microsoft-signed OS components (too many, not useful
               for BYOVD unless specifically vulnerable) */
            if (!drivers[i].on_loldrivers) {
                if (_stricmp(drivers[i].signer,
                             "Microsoft Windows") == 0 ||
                    _stricmp(drivers[i].signer,
                             "Microsoft Corporation") == 0 ||
                    _stricmp(drivers[i].signer,
                             "Microsoft Windows Publisher") == 0 ||
                    _stricmp(drivers[i].signer,
                             "Microsoft Code Signing PCA") == 0 ||
                    _stricmp(drivers[i].signer,
                             "Microsoft Windows Hardware Compatibility Publisher") == 0)
                {
                    continue;  /* skip standard MS drivers */
                }
            }

            byovd_num++;
            summary.byovd_candidates++;

            if (drivers[i].on_loldrivers) {
                printf("      " CLR_RED "%-4lu" CLR_RESET
                       " %-26s %-30s " CLR_RED "YES" CLR_RESET "\n",
                       (unsigned long)byovd_num,
                       drivers[i].filename,
                       drivers[i].signer);
                {
                    int idx = drivers[i].loldriver_index;
                    bl_detail("  ^-- %s", g_loldrivers[idx].description);
                    bl_detail("  ^-- %s", g_loldrivers[idx].capabilities);
                    if (g_loldrivers[idx].cve)
                        bl_detail("  ^-- %s", g_loldrivers[idx].cve);
                }
            } else {
                printf("      " CLR_DIM "%-4lu" CLR_RESET
                       " %-26s %-30s " CLR_DIM "no" CLR_RESET "\n",
                       (unsigned long)byovd_num,
                       drivers[i].filename,
                       drivers[i].signer);
            }

            /* Show hash on separate line for each */
            if (drivers[i].hash_valid) {
                printf("             ");
                bl_print_hash_short(drivers[i].auth_sha256);
                printf("\n");
            }
        }

        printf("\n");
        if (byovd_num == 0) {
            bl_info("No third-party signed drivers loaded (only Microsoft OS components).");
        } else {
            bl_info("Total BYOVD candidates: " CLR_YELLOW "%lu" CLR_RESET,
                    (unsigned long)byovd_num);
            bl_detail("These are signed, loaded drivers not on the Microsoft");
            bl_detail("blocklist. LOLDrivers matches are highest priority.");
        }
    }

    /* ============================================================
     * Phase 5: Enforcement Posture and Summary
     * ============================================================ */

phase5:
    bl_section("PHASE 5: ENFORCEMENT POSTURE SUMMARY");

    /* WDAC policy discovery */
    summary.custom_policies = bl_discover_wdac_policies();

    /* Registry checks */
    {
        DWORD dg_enable = 0;
        BOOL has_dg = FALSE;
        HKEY hDgKey = NULL;
        DWORD cbDg = sizeof(DWORD);
        const char *dg_path =
            "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";

        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, dg_path, 0,
                          KEY_READ, &hDgKey) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hDgKey,
                                  "EnableVirtualizationBasedSecurity",
                                  NULL, NULL, (LPBYTE)&dg_enable,
                                  &cbDg) == ERROR_SUCCESS) {
                has_dg = TRUE;
            }
            RegCloseKey(hDgKey);
        }

        printf("\n");

        /* HVCI */
        printf("      %-32s ", "HVCI Status:");
        if (summary.hvci_running)
            printf(CLR_GREEN "RUNNING" CLR_RESET
                   " (hypervisor enforcement active)\n");
        else
            printf(CLR_RED "NOT RUNNING" CLR_RESET
                   " (kernel-only enforcement)\n");

        /* VBS */
        printf("      %-32s ", "VBS Configured:");
        if (has_dg && dg_enable > 0)
            printf(CLR_GREEN "YES" CLR_RESET " (value=%lu)\n",
                   (unsigned long)dg_enable);
        else
            printf(CLR_YELLOW "NO / NOT DETECTED" CLR_RESET "\n");

        /* Blocklist */
        printf("      %-32s ", "Driver Blocklist:");
        if (summary.blocklist_present)
            printf(CLR_GREEN "PRESENT" CLR_RESET "\n");
        else
            printf(CLR_RED "ABSENT" CLR_RESET "\n");

        printf("      %-32s ", "Blocklist Parsed:");
        if (summary.blocklist_valid)
            printf(CLR_GREEN "YES" CLR_RESET " (%lu deny hashes)\n",
                   (unsigned long)(summary.blocklist_sha256 +
                                   summary.blocklist_sha1));
        else
            printf(CLR_RED "NO" CLR_RESET "\n");

        /* WDAC */
        printf("      %-32s ", "Custom WDAC Policies:");
        if (summary.custom_policies > 0)
            printf(CLR_YELLOW "%lu active" CLR_RESET "\n",
                   (unsigned long)summary.custom_policies);
        else
            printf(CLR_DIM "none detected" CLR_RESET "\n");
    }

    /* Final summary table */
    printf("\n");
    printf(CLR_CYAN
        "  +================================================================+\n"
        "  |  ANALYSIS RESULTS                                              |\n"
        "  +================================================================+"
        CLR_RESET "\n\n");

    printf("      %-44s " CLR_YELLOW "%lu" CLR_RESET "\n",
           "Blocked SHA-256 hashes in MS blocklist:",
           (unsigned long)summary.blocklist_sha256);
    printf("      %-44s " CLR_YELLOW "%lu" CLR_RESET "\n",
           "Blocked SHA-1 hashes in MS blocklist:",
           (unsigned long)summary.blocklist_sha1);
    printf("      %-44s " CLR_YELLOW "%lu" CLR_RESET "\n",
           "Total loaded kernel drivers:",
           (unsigned long)summary.total_loaded);

    /* Enforcement failures */
    printf("      %-44s ", "Blocklist matches (enforcement failures):");
    if (summary.enforcement_failures > 0)
        printf(CLR_RED "%lu" CLR_RESET "\n",
               (unsigned long)summary.enforcement_failures);
    else
        printf(CLR_GREEN "0" CLR_RESET "\n");

    /* LOLDrivers gaps */
    printf("      %-44s ", "LOLDrivers not on MS blocklist (gaps):");
    if (summary.loldriver_gaps > 0)
        printf(CLR_RED "%lu" CLR_RESET "\n",
               (unsigned long)summary.loldriver_gaps);
    else
        printf(CLR_GREEN "0" CLR_RESET "\n");

    /* LOLDrivers loaded */
    printf("      %-44s ", "Known vulnerable drivers loaded:");
    if (summary.loldriver_loaded > 0)
        printf(CLR_YELLOW "%lu" CLR_RESET "\n",
               (unsigned long)summary.loldriver_loaded);
    else
        printf(CLR_GREEN "0" CLR_RESET "\n");

    /* BYOVD candidates */
    printf("      %-44s " CLR_YELLOW "%lu" CLR_RESET "\n",
           "BYOVD candidate drivers:",
           (unsigned long)summary.byovd_candidates);

    /* Overall assessment */
    printf("\n      " CLR_WHITE "Overall Assessment: " CLR_RESET);
    if (summary.hvci_running && summary.blocklist_valid &&
        summary.enforcement_failures == 0 && summary.loldriver_gaps == 0) {
        printf(CLR_GREEN "STRONG" CLR_RESET
               " - HVCI active, blocklist enforced, no gaps detected\n");
    }
    else if (summary.hvci_running && summary.enforcement_failures == 0) {
        printf(CLR_YELLOW "MODERATE" CLR_RESET
               " - HVCI active but LOLDrivers coverage gaps exist\n");
    }
    else if (summary.enforcement_failures > 0) {
        printf(CLR_RED "WEAK" CLR_RESET
               " - Blocked drivers loaded despite blocklist!\n");
    }
    else if (!summary.hvci_running && summary.blocklist_present) {
        printf(CLR_YELLOW "MODERATE" CLR_RESET
               " - Blocklist present but HVCI not enforcing at "
               "hypervisor level\n");
    }
    else if (!summary.blocklist_present) {
        printf(CLR_RED "NONE" CLR_RESET
               " - No driver blocklist deployed\n");
    }
    else {
        printf(CLR_YELLOW "UNDETERMINED" CLR_RESET "\n");
    }

    printf("\n" CLR_DIM
        "  ================================================================"
        CLR_RESET "\n\n");

    /* Cleanup */
    bl_list_free(&blocklist);
    if (drivers) free(drivers);
}

/* ================================================================
 * Standalone test entry point
 *
 * Build with /DVTLZERO_STANDALONE for a standalone executable.
 * ================================================================ */

#ifdef VTLZERO_STANDALONE
int main(void)
{
    vtlzero_blocklist_analyze();
    return 0;
}
#endif
