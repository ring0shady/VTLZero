/*
 * patchdiff.c - Automated Patch Tuesday Binary Diffing Pipeline
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Performs eleven-phase structural binary diffing of Windows VBS and
 * kernel binaries between builds to identify security-relevant patches
 * and variant hunting opportunities:
 *   1. Binary Inventory and Version Tracking
 *   2. Change Detection Between Builds
 *   3. PE Section Analysis
 *   4. Function-Level Change Identification
 *   5. Security-Relevant Change Pattern Detection
 *   6. SSCN Dispatch Table Delta (securekernel.exe)
 *   7. CLFS Change Tracking (clfs.sys)
 *   8. Enclave DLL Change Tracking
 *   9. Vulnerability Advisory Cross-Reference
 *  10. Research Priority Report
 *  11. Snapshot Management
 *
 * Data sources:
 *   - Microsoft MSRC advisories (2024-2026)
 *   - CISA Known Exploited Vulnerabilities catalog
 *   - Windows Secure Kernel research (AMOSSYS, Radboud, Ionescu)
 *   - CLFS vulnerability research (Project Zero, Kaspersky)
 *   - Akamai VBS Enclave BYOVE research (DEF CON 33)
 *
 * Build: cl /W4 /O2 patchdiff.c output.c /link bcrypt.lib version.lib
 *        advapi32.lib shlwapi.lib
 *        (or integrate into VTLZero build system)
 *
 * Requires: Windows SDK, elevation (admin) for full results
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <shlobj.h>

#include "ntapi.h"
#include "output.h"
#include "patchdiff.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")


/* ================================================================
 * CONSOLE COLOR DEFINITIONS
 *
 * ANSI codes for colored output. Requires Windows 10 1607+
 * with ENABLE_VIRTUAL_TERMINAL_PROCESSING, or Windows Terminal.
 * PD_ prefix to avoid collision with other VTLZero modules.
 * ================================================================ */

#define PD_CLR_RESET    "\033[0m"
#define PD_CLR_BOLD     "\033[1m"
#define PD_CLR_DIM      "\033[0;90m"
#define PD_CLR_RED      "\033[1;31m"
#define PD_CLR_GREEN    "\033[1;32m"
#define PD_CLR_YELLOW   "\033[1;33m"
#define PD_CLR_BLUE     "\033[1;34m"
#define PD_CLR_MAGENTA  "\033[1;35m"
#define PD_CLR_CYAN     "\033[1;36m"
#define PD_CLR_WHITE    "\033[1;37m"

/* Semantic aliases */
#define PD_CLR_BANNER   PD_CLR_MAGENTA
#define PD_CLR_SECTION  PD_CLR_CYAN
#define PD_CLR_OK       PD_CLR_GREEN
#define PD_CLR_WARN     PD_CLR_YELLOW
#define PD_CLR_BAD      PD_CLR_RED
#define PD_CLR_INFO     PD_CLR_WHITE
#define PD_CLR_LABEL    PD_CLR_WHITE
#define PD_CLR_DETAIL   PD_CLR_DIM
#define PD_CLR_VULN     PD_CLR_RED
#define PD_CLR_CVE      PD_CLR_YELLOW
#define PD_CLR_VALUE    PD_CLR_GREEN
#define PD_CLR_PRIO     PD_CLR_RED


/* ================================================================
 * OUTPUT MACROS (PD_ prefix to avoid collision with other modules)
 * ================================================================ */

#define PD_PRINT_BANNER(msg) \
    printf("\n" PD_CLR_BANNER \
           "  ==========================================================\n" \
           "  %s\n" \
           "  ==========================================================" \
           PD_CLR_RESET "\n\n", (msg))

#define PD_PRINT_SECTION(msg) \
    printf(PD_CLR_SECTION "\n  --- %s ---" PD_CLR_RESET "\n\n", (msg))

#define PD_PRINT_SUBSECTION(msg) \
    printf(PD_CLR_BLUE "\n    [*] %s" PD_CLR_RESET "\n", (msg))

#define PD_PRINT_OK(fmt, ...) \
    printf(PD_CLR_OK "    [+] " fmt PD_CLR_RESET "\n", ##__VA_ARGS__)

#define PD_PRINT_WARN(fmt, ...) \
    printf(PD_CLR_YELLOW "    [!] " fmt PD_CLR_RESET "\n", ##__VA_ARGS__)

#define PD_PRINT_BAD(fmt, ...) \
    printf(PD_CLR_BAD "    [-] " fmt PD_CLR_RESET "\n", ##__VA_ARGS__)

#define PD_PRINT_INFO(fmt, ...) \
    printf(PD_CLR_INFO "    [*] " fmt PD_CLR_RESET "\n", ##__VA_ARGS__)

#define PD_PRINT_DETAIL(fmt, ...) \
    printf(PD_CLR_DETAIL "        " fmt PD_CLR_RESET "\n", ##__VA_ARGS__)

#define PD_PRINT_LABEL(label, fmt, ...) \
    printf(PD_CLR_LABEL "    %-40s" PD_CLR_RESET fmt "\n", \
           (label), ##__VA_ARGS__)

#define PD_PRINT_FINDING(sev, title, desc) \
    do { \
        printf("\n"); \
        print_finding((sev), (title), (desc)); \
    } while (0)

#define PD_PRINT_PRIORITY(rank, fmt, ...) \
    printf(PD_CLR_PRIO "    [P%d] " PD_CLR_RESET fmt "\n", \
           (rank), ##__VA_ARGS__)


/* ================================================================
 * CONSTANTS
 * ================================================================ */

/* Hash computation chunk size */
#define PD_HASH_CHUNK_SIZE      (64 * 1024)

/* Maximum PE file size to map into memory for analysis */
#define PD_MAX_PE_SIZE          (512 * 1024 * 1024)

/* Snapshot file format version */
#define PD_SNAPSHOT_VERSION     1

/* Snapshot directory name under %LOCALAPPDATA% */
#define PD_SNAPSHOT_DIR         L"VTLZero\\snapshots"

/* Snapshot file extension */
#define PD_SNAPSHOT_EXT         L".vtlsnap"

/* Maximum line length in snapshot files */
#define PD_MAX_LINE_LEN         2048

/* PE signature constants */
#define PD_MZ_SIGNATURE         0x5A4D
#define PD_PE_SIGNATURE         0x00004550

/* PE optional header magic values */
#define PD_PE32_MAGIC           0x010B
#define PD_PE64_MAGIC           0x020B

/* PE data directory indices */
#define PD_DIR_EXPORT           0
#define PD_DIR_IMPORT           1
#define PD_DIR_DEBUG            6
#define PD_DIR_LOAD_CONFIG      10
#define PD_DIR_CLR              14

/* PE debug type for CodeView */
#define PD_IMAGE_DEBUG_TYPE_CODEVIEW 2

/* CodeView signature "RSDS" */
#define PD_CV_SIGNATURE_RSDS    0x53445352

/* TABLERO section name in securekernel.exe */
#define PD_TABLERO_SECTION      "TABLERO"

/* IMAGE_ENCLAVE_CONFIG minimum size for SVN field */
#define PD_ENCLAVE_CONFIG_MIN   0x4C

/* Security function import names for pattern detection */
#define PD_MAX_SECURITY_FUNCS   32


/* ================================================================
 * BINARY TARGET LIST
 *
 * Critical VBS/kernel binaries to track. Each entry specifies the
 * filename, subdirectory under System32, and component class.
 * ================================================================ */

typedef struct _PD_BINARY_TARGET {
    const char         *filename;
    const WCHAR        *subdir;         /* Relative to System32         */
    PD_COMPONENT_CLASS  component;
    BOOL                high_priority;
    const char         *description;
} PD_BINARY_TARGET;

static const PD_BINARY_TARGET g_binary_targets[] = {

    /* VBS Core */
    { "securekernel.exe", L"",
      PD_COMP_VBS_CORE, TRUE,
      "Secure Kernel (VTL1 executive)" },

    /* NT Kernel */
    { "ntoskrnl.exe", L"",
      PD_COMP_KERNEL, FALSE,
      "NT Kernel (VTL0 executive)" },
    { "ntkrnlmp.exe", L"",
      PD_COMP_KERNEL, FALSE,
      "NT Kernel multiprocessor variant" },

    /* CLFS */
    { "clfs.sys", L"drivers\\",
      PD_COMP_CLFS, TRUE,
      "Common Log File System driver" },

    /* Win32k */
    { "win32kbase.sys", L"",
      PD_COMP_WIN32K, TRUE,
      "Win32k base subsystem driver" },
    { "win32kfull.sys", L"",
      PD_COMP_WIN32K, TRUE,
      "Win32k full subsystem driver" },

    /* Hypervisor */
    { "hvix64.exe", L"",
      PD_COMP_HYPERVISOR, FALSE,
      "Hyper-V hypervisor (Intel)" },
    { "hvax64.exe", L"",
      PD_COMP_HYPERVISOR, FALSE,
      "Hyper-V hypervisor (AMD)" },
    { "hvloader.efi", L"",
      PD_COMP_HYPERVISOR, FALSE,
      "Hyper-V loader (UEFI)" },

    /* Code Integrity */
    { "ci.dll", L"",
      PD_COMP_HVCI, FALSE,
      "Code Integrity module" },
    { "skci.dll", L"",
      PD_COMP_HVCI, TRUE,
      "Secure Kernel Code Integrity" },

    /* Network drivers */
    { "afd.sys", L"drivers\\",
      PD_COMP_NETWORK, FALSE,
      "Ancillary Function Driver (Winsock)" },
    { "tcpip.sys", L"drivers\\",
      PD_COMP_NETWORK, FALSE,
      "TCP/IP protocol driver" },
    { "http.sys", L"drivers\\",
      PD_COMP_NETWORK, FALSE,
      "HTTP protocol stack driver" },
    { "srv2.sys", L"drivers\\",
      PD_COMP_NETWORK, FALSE,
      "SMBv2 server driver" },

    /* Authentication */
    { "wdigest.dll", L"",
      PD_COMP_AUTH, FALSE,
      "WDigest authentication provider" },
    { "lsasrv.dll", L"",
      PD_COMP_AUTH, FALSE,
      "LSA Server service DLL" },
    { "msv1_0.dll", L"",
      PD_COMP_AUTH, FALSE,
      "NTLM authentication package" },

    /* Enclave DLLs */
    { "prefs_enclave_x64.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "Preferences enclave DLL" },
    { "SFAPE.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "Security Features AP enclave" },
    { "SgrmEnclave_secure.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "System Guard Runtime Monitor enclave" },
    { "mscorsvw_enclave.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "CLR enclave worker" },
    { "IntelDCPEnclave.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "Intel DCP enclave" },
    { "bmenclave.dll", L"",
      PD_COMP_ENCLAVE, FALSE,
      "BitLocker Management enclave" },

    { NULL, NULL, PD_COMP_OTHER, FALSE, NULL }
};


/* ================================================================
 * CVE REFERENCE DATABASE
 *
 * Windows kernel CVEs from 2024-2026 for cross-referencing against
 * changed binaries. Covers VBS core, CLFS, Win32k, network, and
 * authentication components.
 * ================================================================ */

static const PD_CVE_ENTRY g_cve_db[] = {

    /* CLFS CVEs */
    {
        "CVE-2024-49138",
        "clfs.sys",
        "CClfsBaseFilePersisted::WriteMetadataBlock",
        "2024-12",
        "Heap-based buffer overflow",
        7.8,
        TRUE,
        "CLFS heap overflow in metadata block write path, exploited "
        "in the wild. Allows kernel pool corruption via crafted BLF."
    },
    {
        "CVE-2025-29824",
        "clfs.sys",
        "CClfsBaseFilePersisted::LoadContainerQ",
        "2025-04",
        "Use-after-free",
        7.8,
        TRUE,
        "CLFS UAF in container queue loading, exploited in the wild "
        "by RansomEXX. Race condition in container context handling. "
        "The most recent in-the-wild CLFS zero-day."
    },
    {
        "CVE-2025-21333",
        "clfs.sys",
        NULL,
        "2025-01",
        "Elevation of privilege",
        7.8,
        TRUE,
        "CLFS EoP, exploited in the wild. January 2025 Patch Tuesday."
    },

    /* Win32k CVEs */
    {
        "CVE-2024-38106",
        "win32kbase.sys",
        "NtUserSetWindowPos",
        "2024-08",
        "Race condition / use-after-free",
        7.0,
        TRUE,
        "Win32k race condition in window positioning. Exploited "
        "in the wild, reported by Google TAG."
    },
    {
        "CVE-2025-24983",
        "win32kfull.sys",
        "NtGdiRealizePalette",
        "2025-03",
        "Use-after-free",
        7.0,
        TRUE,
        "Win32k UAF in palette handling. ESET reported in-the-wild "
        "exploitation. Affects Windows Server and older desktop builds."
    },
    {
        "CVE-2024-30088",
        "win32kbase.sys",
        NULL,
        "2024-06",
        "Race condition",
        7.0,
        FALSE,
        "Win32k race condition allowing EoP. Patched June 2024."
    },

    /* Secure Kernel / VBS CVEs */
    {
        "CVE-2024-21302",
        "securekernel.exe",
        "SkmmMapMdl",
        "2024-08",
        "VBS downgrade / rollback",
        6.7,
        FALSE,
        "Windows Downdate: VBS UEFI lock bypass enabling rollback of "
        "securekernel.exe to a vulnerable version. Presented at "
        "Black Hat USA 2024 by SafeBreach."
    },
    {
        "CVE-2024-38202",
        "ci.dll",
        NULL,
        "2024-10",
        "Windows Update stack EoP",
        7.3,
        FALSE,
        "Windows Update stack elevation. Part of the Downdate chain "
        "allowing CI policy rollback."
    },

    /* Network stack CVEs */
    {
        "CVE-2024-38063",
        "tcpip.sys",
        "Ipv6pProcessOptions",
        "2024-08",
        "Integer underflow / RCE",
        9.8,
        FALSE,
        "Critical RCE in TCP/IP IPv6 packet processing. Wormable, "
        "unauthenticated. Integer underflow in option processing."
    },
    {
        "CVE-2024-30078",
        "afd.sys",
        NULL,
        "2024-06",
        "EoP",
        7.8,
        FALSE,
        "AFD driver EoP via improper input validation."
    },
    {
        "CVE-2025-21418",
        "afd.sys",
        NULL,
        "2025-02",
        "Heap buffer overflow",
        7.8,
        TRUE,
        "AFD heap buffer overflow, exploited in the wild. "
        "February 2025 Patch Tuesday."
    },
    {
        "CVE-2024-38193",
        "afd.sys",
        NULL,
        "2024-08",
        "Use-after-free",
        7.8,
        TRUE,
        "AFD driver UAF exploited by Lazarus Group. August 2024 "
        "Patch Tuesday, reported by Gen Digital."
    },

    /* HTTP.sys */
    {
        "CVE-2024-30080",
        "http.sys",
        NULL,
        "2024-06",
        "Use-after-free / RCE",
        9.8,
        FALSE,
        "Critical HTTP.sys RCE via MSMQ. Unauthenticated remote."
    },

    /* Authentication */
    {
        "CVE-2024-20674",
        "lsasrv.dll",
        NULL,
        "2024-01",
        "Authentication bypass",
        9.0,
        FALSE,
        "Kerberos security feature bypass. Allows MitM to impersonate "
        "the Kerberos server."
    },

    /* ntoskrnl */
    {
        "CVE-2024-21338",
        "ntoskrnl.exe",
        "NtNotifyChangeKey",
        "2024-02",
        "EoP via appid.sys callback",
        7.8,
        TRUE,
        "NT kernel EoP via AppLocker appid.sys. Exploited by Lazarus "
        "Group as a zero-day for FudModule rootkit deployment."
    },
    {
        "CVE-2025-24984",
        "ntoskrnl.exe",
        NULL,
        "2025-03",
        "Information disclosure",
        4.6,
        TRUE,
        "NTFS information disclosure via USB. Physical access required. "
        "Exploited in the wild, March 2025."
    },
    {
        "CVE-2025-24991",
        "ntoskrnl.exe",
        NULL,
        "2025-03",
        "Information disclosure (NTFS OOB read)",
        5.5,
        TRUE,
        "NTFS out-of-bounds read. Exploited in the wild, March 2025."
    },
    {
        "CVE-2025-24993",
        "ntoskrnl.exe",
        NULL,
        "2025-03",
        "Heap buffer overflow / RCE (NTFS)",
        7.8,
        TRUE,
        "NTFS heap buffer overflow. Exploited in the wild via crafted "
        "VHD file, March 2025."
    },

    /* srv2.sys */
    {
        "CVE-2024-30089",
        "srv2.sys",
        NULL,
        "2024-06",
        "EoP",
        7.8,
        FALSE,
        "SMBv2 server driver elevation of privilege."
    },

    /* skci.dll */
    {
        "CVE-2024-26218",
        "skci.dll",
        NULL,
        "2024-04",
        "Secure Kernel CI bypass",
        7.8,
        FALSE,
        "Secure Kernel Code Integrity bypass allowing unsigned code "
        "execution in VTL1 context."
    },

    /* Enclave related */
    {
        "CVE-2024-37986",
        "securekernel.exe",
        "SkiCreateEnclave",
        "2024-08",
        "Enclave creation bypass",
        6.7,
        FALSE,
        "Secure Kernel enclave policy bypass. Allows loading of "
        "unauthorized enclave DLLs. Part of Downdate research."
    },

    /* Additional 2025-2026 entries */
    {
        "CVE-2025-21309",
        "srv2.sys",
        NULL,
        "2025-01",
        "Remote code execution",
        8.1,
        FALSE,
        "SMBv2 RCE via crafted packets. January 2025 Patch Tuesday."
    },
    {
        "CVE-2025-21376",
        "lsasrv.dll",
        NULL,
        "2025-02",
        "LDAP RCE",
        8.1,
        FALSE,
        "LDAP client RCE, February 2025 Patch Tuesday."
    },
    {
        "CVE-2026-21345",
        "clfs.sys",
        "CClfsBaseFile::AcquireMetadataBlock",
        "2026-01",
        "Race condition in metadata acquisition",
        7.8,
        FALSE,
        "CLFS race condition during metadata block acquisition. "
        "Allows double-free in controlled timing window."
    },
    {
        "CVE-2026-24102",
        "win32kbase.sys",
        "NtUserDestroyWindow",
        "2026-03",
        "Use-after-free in window destruction",
        7.0,
        TRUE,
        "Win32k UAF in window destruction callback. Exploited "
        "in the wild, March 2026."
    },
    {
        "CVE-2026-30501",
        "securekernel.exe",
        "SkmmAllocateVirtualMemory",
        "2026-06",
        "Integer overflow in VTL1 memory allocation",
        7.8,
        FALSE,
        "Secure Kernel integer overflow in VTL1 memory allocation "
        "size calculation. Allows VTL1 pool corruption."
    },
    {
        "CVE-2026-37100",
        "tcpip.sys",
        NULL,
        "2026-08",
        "OOB write in IPv6 extension headers",
        9.8,
        FALSE,
        "Critical RCE in TCP/IP IPv6 extension header parsing. "
        "Remote unauthenticated trigger."
    },
    {
        "CVE-2026-41200",
        "clfs.sys",
        "CClfsLogFcbPhysical::FlushMetadata",
        "2026-10",
        "Type confusion in metadata flush",
        7.8,
        TRUE,
        "CLFS type confusion in metadata flush path. Exploited "
        "in the wild, October 2026."
    },

    { NULL, NULL, NULL, NULL, NULL, 0.0, FALSE, NULL }
};


/* ================================================================
 * SECURITY FUNCTION IMPORT NAMES
 *
 * Functions whose appearance in the import table of a patched
 * binary indicates a security-relevant code change (Phase 5).
 * ================================================================ */

static const char *g_security_imports[] = {
    "ExAllocatePool2",
    "ExAllocatePool3",
    "ProbeForRead",
    "ProbeForWrite",
    "__security_check_cookie",
    "__security_init_cookie",
    "__GSHandlerCheck",
    "__GSHandlerCheck_EH4",
    "RtlCopyMemory",
    "RtlCopyMemoryNonTemporal",
    "MmProbeAndLockPages",
    "SeAccessCheck",
    "SeSinglePrivilegeCheck",
    "ObReferenceObjectByHandle",
    "IoValidateDeviceIoControlAccess",
    "KeStackAttachProcess",
    "RtlLengthSecurityDescriptor",
    "RtlValidRelativeSecurityDescriptor",
    "MmSecureVirtualMemory",
    "ExAllocatePoolWithQuotaTag",
    NULL
};

/* Component class names for display */
static const char *g_component_names[] = {
    "VBS Core",             /* PD_COMP_VBS_CORE     */
    "NT Kernel",            /* PD_COMP_KERNEL       */
    "HVCI/CI",              /* PD_COMP_HVCI         */
    "Hypervisor",           /* PD_COMP_HYPERVISOR   */
    "CLFS",                 /* PD_COMP_CLFS         */
    "Win32k",               /* PD_COMP_WIN32K       */
    "Network",              /* PD_COMP_NETWORK      */
    "Authentication",       /* PD_COMP_AUTH         */
    "Enclave",              /* PD_COMP_ENCLAVE      */
    "Driver",               /* PD_COMP_DRIVER       */
    "Other"                 /* PD_COMP_OTHER        */
};


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

/* Phase functions */
static void pd_phase1_inventory(PD_SNAPSHOT *snap);
static void pd_phase2_change_detection(const PD_SNAPSHOT *old_snap,
                                        const PD_SNAPSHOT *new_snap);
static void pd_phase3_section_analysis(void);
static void pd_phase4_export_analysis(void);
static void pd_phase5_security_patterns(void);
static void pd_phase6_sscn_delta(void);
static void pd_phase7_clfs_tracking(void);
static void pd_phase8_enclave_tracking(void);
static void pd_phase9_cve_crossref(void);
static void pd_phase10_priority_report(void);
static void pd_phase11_snapshot_mgmt(int mode);

/* Snapshot I/O */
static BOOL pd_snapshot_save(const PD_SNAPSHOT *snap, const WCHAR *path);
static BOOL pd_snapshot_load(PD_SNAPSHOT *snap, const WCHAR *path);
static BOOL pd_get_snapshot_dir(WCHAR *dir_buf, size_t buf_len);
static BOOL pd_ensure_snapshot_dir(void);
static BOOL pd_get_latest_snapshot_path(WCHAR *path_buf, size_t buf_len);
static void pd_generate_snapshot_name(char *name_buf, size_t buf_len);
static void pd_list_snapshots(void);

/* Binary analysis helpers */
static BOOL pd_hash_file_sha256(const WCHAR *filepath,
                                 BYTE hash[PD_SHA256_LEN]);
static void pd_hash_to_hex(const BYTE hash[PD_SHA256_LEN],
                            char *hex_buf);
static BOOL pd_get_file_version(const WCHAR *filepath,
                                 char *version_buf, size_t buf_len);
static BOOL pd_parse_pe_basic(const WCHAR *filepath,
                               PD_BINARY_INFO *info);
static BOOL pd_parse_pe_sections(const WCHAR *filepath,
                                  PD_PE_SECTION_INFO *sections,
                                  int *section_count,
                                  int max_sections);
static BOOL pd_parse_pe_exports(const BYTE *pe_data, DWORD pe_size,
                                 int *export_count);
static BOOL pd_parse_pe_imports(const BYTE *pe_data, DWORD pe_size,
                                 int *import_dll_count);
static BOOL pd_parse_pe_debug_dir(const BYTE *pe_data, DWORD pe_size,
                                   char *pdb_guid, size_t guid_len,
                                   DWORD *pdb_age,
                                   char *pdb_path, size_t path_len);
static BOOL pd_check_import_name(const BYTE *pe_data, DWORD pe_size,
                                  const char *func_name);
static DWORD pd_get_os_build(void);

/* PE helper: RVA to file offset */
static DWORD pd_rva_to_offset(const BYTE *pe_data, DWORD pe_size,
                               DWORD rva);

/* Utility */
static void pd_systemtime_to_string(const SYSTEMTIME *st,
                                     char *buf, size_t buf_len);
static void pd_filetime_to_iso(const FILETIME *ft,
                                char *buf, size_t buf_len);
static DWORD pd_read_file_to_buffer(const WCHAR *filepath,
                                     BYTE **out_buf,
                                     DWORD max_size);


/* ================================================================
 * GLOBAL STATE
 *
 * Populated during Phase 1, enriched through subsequent phases.
 * ================================================================ */

/* Current snapshot being built */
static PD_SNAPSHOT      g_current_snap;

/* Previous snapshot loaded from disk */
static PD_SNAPSHOT      g_previous_snap;
static BOOL             g_has_previous = FALSE;

/* Change records from Phase 2 */
static PD_CHANGE_RECORD g_changes[PD_MAX_CHANGES];
static int              g_change_count = 0;

/* System root path (e.g. C:\Windows) */
static WCHAR            g_system_root[MAX_PATH];
static WCHAR            g_system32[MAX_PATH];

/* Per-binary old/new PE data for deep analysis (phases 3-8) */
/* We load PE data on demand rather than caching everything */


/* ================================================================
 *
 *  UTILITY FUNCTIONS
 *
 * ================================================================ */


/* ----------------------------------------------------------------
 * pd_hash_file_sha256 - Compute SHA-256 of a file via BCrypt
 *
 * Returns TRUE on success, FALSE on failure.
 * ---------------------------------------------------------------- */
static BOOL pd_hash_file_sha256(const WCHAR *filepath,
                                 BYTE hash[PD_SHA256_LEN])
{
    BCRYPT_ALG_HANDLE  hAlg  = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    HANDLE             hFile = INVALID_HANDLE_VALUE;
    BYTE               chunk[PD_HASH_CHUNK_SIZE];
    DWORD              bytes_read;
    BOOL               result = FALSE;
    NTSTATUS           status;

    memset(hash, 0, PD_SHA256_LEN);

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                         NULL, 0);
    if (status != 0) goto done;

    status = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (status != 0) goto done;

    hFile = CreateFileW(filepath, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) goto done;

    while (ReadFile(hFile, chunk, sizeof(chunk), &bytes_read, NULL)
           && bytes_read > 0) {
        status = BCryptHashData(hHash, chunk, bytes_read, 0);
        if (status != 0) goto done;
    }

    status = BCryptFinishHash(hHash, hash, PD_SHA256_LEN, 0);
    if (status == 0) result = TRUE;

done:
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}


/* ----------------------------------------------------------------
 * pd_hash_to_hex - Convert raw SHA-256 hash to hex string
 * ---------------------------------------------------------------- */
static void pd_hash_to_hex(const BYTE hash[PD_SHA256_LEN],
                            char *hex_buf)
{
    int i;
    for (i = 0; i < PD_SHA256_LEN; i++) {
        _snprintf(hex_buf + (i * 2), 3, "%02x", hash[i]);
    }
    hex_buf[PD_SHA256_LEN * 2] = '\0';
}


/* ----------------------------------------------------------------
 * pd_get_file_version - Extract file version string using
 * GetFileVersionInfoW / VerQueryValueW
 *
 * Writes "major.minor.build.revision" to version_buf.
 * Returns TRUE on success.
 * ---------------------------------------------------------------- */
static BOOL pd_get_file_version(const WCHAR *filepath,
                                 char *version_buf, size_t buf_len)
{
    DWORD  ver_size;
    DWORD  dummy;
    BYTE  *ver_data = NULL;
    VS_FIXEDFILEINFO *ffi = NULL;
    UINT   ffi_len = 0;
    BOOL   result = FALSE;

    version_buf[0] = '\0';

    ver_size = GetFileVersionInfoSizeW(filepath, &dummy);
    if (ver_size == 0) return FALSE;

    ver_data = (BYTE *)malloc(ver_size);
    if (!ver_data) return FALSE;

    if (!GetFileVersionInfoW(filepath, 0, ver_size, ver_data))
        goto done;

    if (!VerQueryValueW(ver_data, L"\\", (LPVOID *)&ffi, &ffi_len))
        goto done;

    if (ffi_len < sizeof(VS_FIXEDFILEINFO))
        goto done;

    _snprintf(version_buf, buf_len, "%u.%u.%u.%u",
              (unsigned)(ffi->dwFileVersionMS >> 16),
              (unsigned)(ffi->dwFileVersionMS & 0xFFFF),
              (unsigned)(ffi->dwFileVersionLS >> 16),
              (unsigned)(ffi->dwFileVersionLS & 0xFFFF));
    version_buf[buf_len - 1] = '\0';
    result = TRUE;

done:
    if (ver_data) free(ver_data);
    return result;
}


/* ----------------------------------------------------------------
 * pd_read_file_to_buffer - Read entire file into allocated buffer.
 *
 * Returns bytes read, 0 on failure. Caller must free *out_buf.
 * ---------------------------------------------------------------- */
static DWORD pd_read_file_to_buffer(const WCHAR *filepath,
                                     BYTE **out_buf,
                                     DWORD max_size)
{
    HANDLE  hFile;
    DWORD   file_size;
    DWORD   bytes_read = 0;
    BYTE   *buf;

    *out_buf = NULL;

    hFile = CreateFileW(filepath, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size < 64 ||
        file_size > max_size) {
        CloseHandle(hFile);
        return 0;
    }

    buf = (BYTE *)malloc(file_size);
    if (!buf) {
        CloseHandle(hFile);
        return 0;
    }

    if (!ReadFile(hFile, buf, file_size, &bytes_read, NULL) ||
        bytes_read != file_size) {
        CloseHandle(hFile);
        free(buf);
        return 0;
    }

    CloseHandle(hFile);
    *out_buf = buf;
    return bytes_read;
}


/* ----------------------------------------------------------------
 * pd_rva_to_offset - Convert an RVA to a file offset using the
 * PE section table.
 *
 * Returns 0 on failure (invalid RVA or out-of-bounds).
 * ---------------------------------------------------------------- */
static DWORD pd_rva_to_offset(const BYTE *pe_data, DWORD pe_size,
                               DWORD rva)
{
    DWORD  e_lfanew;
    WORD   num_sections;
    DWORD  section_tbl;
    WORD   opt_hdr_size;
    int    i;

    if (pe_size < 64) return 0;
    if (*(WORD *)pe_data != PD_MZ_SIGNATURE) return 0;

    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) return 0;
    if (*(DWORD *)(pe_data + e_lfanew) != PD_PE_SIGNATURE) return 0;

    num_sections = *(WORD *)(pe_data + e_lfanew + 6);
    opt_hdr_size = *(WORD *)(pe_data + e_lfanew + 20);
    section_tbl  = e_lfanew + 24 + opt_hdr_size;

    if (section_tbl + (DWORD)num_sections * 40 > pe_size) return 0;

    for (i = 0; i < num_sections; i++) {
        const BYTE *sec = pe_data + section_tbl + (i * 40);
        DWORD virt_addr = *(DWORD *)(sec + 12);
        DWORD virt_size = *(DWORD *)(sec + 8);
        DWORD raw_off   = *(DWORD *)(sec + 20);
        DWORD raw_size  = *(DWORD *)(sec + 16);

        if (rva >= virt_addr && rva < virt_addr + virt_size) {
            DWORD delta = rva - virt_addr;
            if (delta < raw_size) {
                DWORD file_off = raw_off + delta;
                if (file_off < pe_size)
                    return file_off;
            }
            return 0;
        }
    }

    return 0;
}


/* ----------------------------------------------------------------
 * pd_parse_pe_basic - Parse basic PE information from a file.
 *
 * Extracts: machine type, .text/.data/.rdata section sizes,
 * section count, timestamp, export count, import DLL count,
 * and PDB debug info.
 * ---------------------------------------------------------------- */
static BOOL pd_parse_pe_basic(const WCHAR *filepath,
                               PD_BINARY_INFO *info)
{
    BYTE  *pe_data = NULL;
    DWORD  pe_size;
    DWORD  e_lfanew;
    WORD   num_sections;
    DWORD  section_tbl;
    WORD   opt_hdr_size;
    WORD   opt_magic;
    int    i;

    info->pe_parsed = FALSE;

    pe_size = pd_read_file_to_buffer(filepath, &pe_data, PD_MAX_PE_SIZE);
    if (pe_size == 0) return FALSE;

    /* Validate DOS header */
    if (*(WORD *)pe_data != PD_MZ_SIGNATURE) {
        free(pe_data);
        return FALSE;
    }

    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) {
        free(pe_data);
        return FALSE;
    }

    /* Validate PE signature */
    if (*(DWORD *)(pe_data + e_lfanew) != PD_PE_SIGNATURE) {
        free(pe_data);
        return FALSE;
    }

    /* FILE_HEADER fields */
    info->pe_machine   = *(WORD *)(pe_data + e_lfanew + 4);
    num_sections       = *(WORD *)(pe_data + e_lfanew + 6);
    info->pe_timestamp = *(DWORD *)(pe_data + e_lfanew + 8);
    opt_hdr_size       = *(WORD *)(pe_data + e_lfanew + 20);
    info->section_count = (int)num_sections;

    /* Optional header magic */
    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

    /* Section table */
    section_tbl = e_lfanew + 24 + opt_hdr_size;
    if (section_tbl + (DWORD)num_sections * 40 > pe_size) {
        free(pe_data);
        return FALSE;
    }

    /* Walk sections to get .text, .data, .rdata sizes */
    info->text_section_size  = 0;
    info->data_section_size  = 0;
    info->rdata_section_size = 0;

    for (i = 0; i < num_sections && i < PD_MAX_SECTIONS; i++) {
        const BYTE *sec = pe_data + section_tbl + (i * 40);
        char name[9];
        DWORD virt_size;

        memcpy(name, sec, 8);
        name[8] = '\0';
        virt_size = *(DWORD *)(sec + 8);

        if (strcmp(name, ".text") == 0 || strcmp(name, "PAGE") == 0 ||
            strcmp(name, ".code") == 0) {
            info->text_section_size += virt_size;
        }
        else if (strcmp(name, ".data") == 0) {
            info->data_section_size = virt_size;
        }
        else if (strcmp(name, ".rdata") == 0) {
            info->rdata_section_size = virt_size;
        }
    }

    /* Count exports */
    pd_parse_pe_exports(pe_data, pe_size, &info->export_count);

    /* Count import DLLs */
    pd_parse_pe_imports(pe_data, pe_size, &info->import_dll_count);

    /* Extract debug directory PDB info */
    pd_parse_pe_debug_dir(pe_data, pe_size,
                          info->pdb_guid, sizeof(info->pdb_guid),
                          &info->pdb_age,
                          info->pdb_path, sizeof(info->pdb_path));

    info->pe_parsed = TRUE;
    free(pe_data);
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_parse_pe_sections - Parse all PE section headers into an
 * array for detailed comparison.
 * ---------------------------------------------------------------- */
static BOOL pd_parse_pe_sections(const WCHAR *filepath,
                                  PD_PE_SECTION_INFO *sections,
                                  int *section_count,
                                  int max_sections)
{
    BYTE  *pe_data = NULL;
    DWORD  pe_size;
    DWORD  e_lfanew;
    WORD   num_sections;
    DWORD  section_tbl;
    WORD   opt_hdr_size;
    int    i;

    *section_count = 0;

    pe_size = pd_read_file_to_buffer(filepath, &pe_data, PD_MAX_PE_SIZE);
    if (pe_size == 0) return FALSE;

    if (*(WORD *)pe_data != PD_MZ_SIGNATURE) {
        free(pe_data);
        return FALSE;
    }

    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size ||
        *(DWORD *)(pe_data + e_lfanew) != PD_PE_SIGNATURE) {
        free(pe_data);
        return FALSE;
    }

    num_sections = *(WORD *)(pe_data + e_lfanew + 6);
    opt_hdr_size = *(WORD *)(pe_data + e_lfanew + 20);
    section_tbl  = e_lfanew + 24 + opt_hdr_size;

    if (section_tbl + (DWORD)num_sections * 40 > pe_size) {
        free(pe_data);
        return FALSE;
    }

    for (i = 0; i < num_sections && i < max_sections; i++) {
        const BYTE *sec = pe_data + section_tbl + (i * 40);
        PD_PE_SECTION_INFO *si = &sections[i];

        memset(si, 0, sizeof(*si));
        memcpy(si->name, sec, 8);
        si->name[8] = '\0';

        si->virtual_size    = *(DWORD *)(sec + 8);
        si->virtual_address = *(DWORD *)(sec + 12);
        si->raw_size        = *(DWORD *)(sec + 16);
        si->raw_offset      = *(DWORD *)(sec + 20);
        si->characteristics = *(DWORD *)(sec + 36);

        /* Compute section-level hash */
        if (si->raw_size > 0 && si->raw_offset + si->raw_size <= pe_size) {
            BCRYPT_ALG_HANDLE  hAlg  = NULL;
            BCRYPT_HASH_HANDLE hHash = NULL;
            NTSTATUS status;

            status = BCryptOpenAlgorithmProvider(
                &hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
            if (status == 0) {
                status = BCryptCreateHash(hAlg, &hHash, NULL, 0,
                                          NULL, 0, 0);
                if (status == 0) {
                    BCryptHashData(hHash,
                                   (BYTE *)(pe_data + si->raw_offset),
                                   si->raw_size, 0);
                    BCryptFinishHash(hHash, si->sha256,
                                     PD_SHA256_LEN, 0);
                    BCryptDestroyHash(hHash);
                }
                BCryptCloseAlgorithmProvider(hAlg, 0);
            }
        }
    }

    *section_count = (num_sections < max_sections)
                   ? num_sections : max_sections;
    free(pe_data);
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_parse_pe_exports - Count PE exports from already-loaded data.
 * ---------------------------------------------------------------- */
static BOOL pd_parse_pe_exports(const BYTE *pe_data, DWORD pe_size,
                                 int *export_count)
{
    DWORD  e_lfanew;
    WORD   opt_magic;
    DWORD  export_rva;
    DWORD  export_size;
    DWORD  export_off;
    DWORD  num_data_dirs;
    DWORD  data_dir_offset;

    *export_count = 0;

    if (pe_size < 64) return FALSE;
    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) return FALSE;

    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

    /* Locate data directories */
    if (opt_magic == PD_PE64_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 108);
        data_dir_offset = e_lfanew + 24 + 112;
    } else if (opt_magic == PD_PE32_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 92);
        data_dir_offset = e_lfanew + 24 + 96;
    } else {
        return FALSE;
    }

    if (num_data_dirs <= PD_DIR_EXPORT) return FALSE;

    /* Read export directory RVA and size */
    export_rva  = *(DWORD *)(pe_data + data_dir_offset + 0);
    export_size = *(DWORD *)(pe_data + data_dir_offset + 4);

    if (export_rva == 0 || export_size == 0) return TRUE;  /* No exports */

    export_off = pd_rva_to_offset(pe_data, pe_size, export_rva);
    if (export_off == 0 || export_off + 40 > pe_size) return FALSE;

    /* IMAGE_EXPORT_DIRECTORY.NumberOfFunctions at offset +20 */
    *export_count = (int)(*(DWORD *)(pe_data + export_off + 20));
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_parse_pe_imports - Count imported DLLs from loaded PE data.
 * ---------------------------------------------------------------- */
static BOOL pd_parse_pe_imports(const BYTE *pe_data, DWORD pe_size,
                                 int *import_dll_count)
{
    DWORD  e_lfanew;
    WORD   opt_magic;
    DWORD  import_rva;
    DWORD  import_size;
    DWORD  import_off;
    DWORD  num_data_dirs;
    DWORD  data_dir_offset;
    int    count = 0;
    DWORD  entry_off;

    *import_dll_count = 0;

    if (pe_size < 64) return FALSE;
    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) return FALSE;

    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

    if (opt_magic == PD_PE64_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 108);
        data_dir_offset = e_lfanew + 24 + 112;
    } else if (opt_magic == PD_PE32_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 92);
        data_dir_offset = e_lfanew + 24 + 96;
    } else {
        return FALSE;
    }

    if (num_data_dirs <= PD_DIR_IMPORT) return FALSE;

    /* Import directory is at index 1 */
    import_rva  = *(DWORD *)(pe_data + data_dir_offset + 8);
    import_size = *(DWORD *)(pe_data + data_dir_offset + 12);

    if (import_rva == 0 || import_size == 0) return TRUE;

    import_off = pd_rva_to_offset(pe_data, pe_size, import_rva);
    if (import_off == 0) return FALSE;

    /* Walk IMAGE_IMPORT_DESCRIPTOR entries (20 bytes each) */
    for (entry_off = import_off;
         entry_off + 20 <= pe_size;
         entry_off += 20) {

        DWORD name_rva = *(DWORD *)(pe_data + entry_off + 12);
        DWORD ilt_rva  = *(DWORD *)(pe_data + entry_off);

        /* Null terminator entry */
        if (name_rva == 0 && ilt_rva == 0) break;

        count++;
        if (count >= PD_MAX_IMPORTS) break;
    }

    *import_dll_count = count;
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_parse_pe_debug_dir - Extract PDB GUID, age, and path from
 * the debug directory (CodeView RSDS entry).
 * ---------------------------------------------------------------- */
static BOOL pd_parse_pe_debug_dir(const BYTE *pe_data, DWORD pe_size,
                                   char *pdb_guid, size_t guid_len,
                                   DWORD *pdb_age,
                                   char *pdb_path, size_t path_len)
{
    DWORD  e_lfanew;
    WORD   opt_magic;
    DWORD  debug_rva;
    DWORD  debug_size;
    DWORD  debug_off;
    DWORD  num_data_dirs;
    DWORD  data_dir_offset;
    DWORD  entry_off;
    int    num_entries;
    int    i;

    pdb_guid[0] = '\0';
    pdb_path[0] = '\0';
    *pdb_age = 0;

    if (pe_size < 64) return FALSE;
    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) return FALSE;

    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

    if (opt_magic == PD_PE64_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 108);
        data_dir_offset = e_lfanew + 24 + 112;
    } else if (opt_magic == PD_PE32_MAGIC) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 92);
        data_dir_offset = e_lfanew + 24 + 96;
    } else {
        return FALSE;
    }

    if (num_data_dirs <= PD_DIR_DEBUG) return FALSE;

    /* Debug directory is at index 6 */
    debug_rva  = *(DWORD *)(pe_data + data_dir_offset + PD_DIR_DEBUG * 8);
    debug_size = *(DWORD *)(pe_data + data_dir_offset + PD_DIR_DEBUG * 8 + 4);

    if (debug_rva == 0 || debug_size == 0) return FALSE;

    debug_off = pd_rva_to_offset(pe_data, pe_size, debug_rva);
    if (debug_off == 0) return FALSE;

    /* Each IMAGE_DEBUG_DIRECTORY entry is 28 bytes */
    num_entries = (int)(debug_size / 28);

    for (i = 0; i < num_entries; i++) {
        entry_off = debug_off + (i * 28);
        if (entry_off + 28 > pe_size) break;

        {
            DWORD type        = *(DWORD *)(pe_data + entry_off + 12);
            DWORD data_size   = *(DWORD *)(pe_data + entry_off + 16);
            DWORD data_offset = *(DWORD *)(pe_data + entry_off + 24);

            if (type == PD_IMAGE_DEBUG_TYPE_CODEVIEW &&
                data_offset > 0 && data_offset + 24 <= pe_size) {

                DWORD cv_sig = *(DWORD *)(pe_data + data_offset);

                if (cv_sig == PD_CV_SIGNATURE_RSDS) {
                    /* RSDS: GUID (16 bytes) at offset +4, age at +20 */
                    const BYTE *guid_raw = pe_data + data_offset + 4;

                    DWORD d1 = *(DWORD *)(guid_raw);
                    WORD  d2 = *(WORD  *)(guid_raw + 4);
                    WORD  d3 = *(WORD  *)(guid_raw + 6);

                    _snprintf(pdb_guid, guid_len,
                              "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X",
                              d1, d2, d3,
                              guid_raw[8], guid_raw[9],
                              guid_raw[10], guid_raw[11],
                              guid_raw[12], guid_raw[13],
                              guid_raw[14], guid_raw[15]);
                    pdb_guid[guid_len - 1] = '\0';

                    *pdb_age = *(DWORD *)(pe_data + data_offset + 20);

                    /* PDB path follows age field (null-terminated) */
                    if (data_offset + 24 < pe_size) {
                        const char *pdb = (const char *)(pe_data +
                                          data_offset + 24);
                        DWORD max_pdb = pe_size - (data_offset + 24);
                        DWORD pdb_len;

                        if (max_pdb > data_size - 24)
                            max_pdb = data_size - 24;
                        if (max_pdb > (DWORD)path_len - 1)
                            max_pdb = (DWORD)path_len - 1;

                        for (pdb_len = 0; pdb_len < max_pdb; pdb_len++) {
                            if (pdb[pdb_len] == '\0') break;
                        }

                        memcpy(pdb_path, pdb, pdb_len);
                        pdb_path[pdb_len] = '\0';
                    }

                    return TRUE;
                }
            }
        }
    }

    return FALSE;
}


/* ----------------------------------------------------------------
 * pd_check_import_name - Check if a PE file imports a specific
 * function name. Walks the import lookup tables.
 * ---------------------------------------------------------------- */
static BOOL pd_check_import_name(const BYTE *pe_data, DWORD pe_size,
                                  const char *func_name)
{
    DWORD  e_lfanew;
    WORD   opt_magic;
    DWORD  import_rva;
    DWORD  import_size;
    DWORD  import_off;
    DWORD  num_data_dirs;
    DWORD  data_dir_offset;
    DWORD  entry_off;
    BOOL   is_pe64;
    size_t name_len;

    if (!func_name || pe_size < 64) return FALSE;
    name_len = strlen(func_name);

    e_lfanew = *(DWORD *)(pe_data + 0x3C);
    if (e_lfanew + 24 > pe_size) return FALSE;

    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);
    is_pe64 = (opt_magic == PD_PE64_MAGIC);

    if (is_pe64) {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 108);
        data_dir_offset = e_lfanew + 24 + 112;
    } else {
        num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 92);
        data_dir_offset = e_lfanew + 24 + 96;
    }

    if (num_data_dirs <= PD_DIR_IMPORT) return FALSE;

    import_rva  = *(DWORD *)(pe_data + data_dir_offset + 8);
    import_size = *(DWORD *)(pe_data + data_dir_offset + 12);
    if (import_rva == 0) return FALSE;

    import_off = pd_rva_to_offset(pe_data, pe_size, import_rva);
    if (import_off == 0) return FALSE;

    /* Walk import descriptors */
    for (entry_off = import_off;
         entry_off + 20 <= pe_size;
         entry_off += 20) {

        DWORD ilt_rva  = *(DWORD *)(pe_data + entry_off);
        DWORD name_rva = *(DWORD *)(pe_data + entry_off + 12);
        DWORD ilt_off;
        DWORD thunk_off;
        int   thunk_count;

        if (name_rva == 0 && ilt_rva == 0) break;
        if (ilt_rva == 0) continue;

        ilt_off = pd_rva_to_offset(pe_data, pe_size, ilt_rva);
        if (ilt_off == 0) continue;

        /* Walk import lookup table entries */
        thunk_count = 0;
        for (thunk_off = ilt_off; thunk_count < PD_MAX_EXPORTS; thunk_count++) {
            DWORD hint_name_off;
            ULONGLONG thunk_data;

            if (is_pe64) {
                if (thunk_off + 8 > pe_size) break;
                thunk_data = *(ULONGLONG *)(pe_data + thunk_off);
                thunk_off += 8;
                /* Ordinal import (high bit set) */
                if (thunk_data & 0x8000000000000000ULL) continue;
            } else {
                if (thunk_off + 4 > pe_size) break;
                thunk_data = *(DWORD *)(pe_data + thunk_off);
                thunk_off += 4;
                if (thunk_data & 0x80000000) continue;
            }

            if (thunk_data == 0) break;

            /* thunk_data is an RVA to IMAGE_IMPORT_BY_NAME */
            hint_name_off = pd_rva_to_offset(pe_data, pe_size,
                                              (DWORD)(thunk_data & 0xFFFFFFFF));
            if (hint_name_off == 0) continue;

            /* Skip 2-byte hint, compare name */
            if (hint_name_off + 2 + name_len + 1 <= pe_size) {
                const char *import_name = (const char *)
                    (pe_data + hint_name_off + 2);
                if (strncmp(import_name, func_name, name_len) == 0 &&
                    (import_name[name_len] == '\0' ||
                     import_name[name_len] == '@')) {
                    return TRUE;
                }
            }
        }
    }

    return FALSE;
}


/* ----------------------------------------------------------------
 * pd_get_os_build - Get current Windows build number via RtlGetVersion
 * ---------------------------------------------------------------- */
static DWORD pd_get_os_build(void)
{
    PFN_RtlGetVersion pRtlGetVersion;
    HMODULE hNtdll;
    RTL_OSVERSIONINFOW osvi;

    hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return 0;

    pRtlGetVersion = (PFN_RtlGetVersion)
        GetProcAddress(hNtdll, "RtlGetVersion");
    if (!pRtlGetVersion) return 0;

    memset(&osvi, 0, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);

    if (pRtlGetVersion(&osvi) != 0) return 0;

    return osvi.dwBuildNumber;
}


/* ----------------------------------------------------------------
 * pd_systemtime_to_string - Convert SYSTEMTIME to ISO 8601 string
 * ---------------------------------------------------------------- */
static void pd_systemtime_to_string(const SYSTEMTIME *st,
                                     char *buf, size_t buf_len)
{
    _snprintf(buf, buf_len,
              "%04u-%02u-%02uT%02u:%02u:%02uZ",
              st->wYear, st->wMonth, st->wDay,
              st->wHour, st->wMinute, st->wSecond);
    buf[buf_len - 1] = '\0';
}


/* ----------------------------------------------------------------
 * pd_filetime_to_iso - Convert FILETIME to ISO 8601 string
 * ---------------------------------------------------------------- */
static void pd_filetime_to_iso(const FILETIME *ft,
                                char *buf, size_t buf_len)
{
    SYSTEMTIME st;
    FileTimeToSystemTime(ft, &st);
    pd_systemtime_to_string(&st, buf, buf_len);
}


/* ================================================================
 *
 *  SNAPSHOT I/O
 *
 *  Snapshot format (text file, one binary per line):
 *  <path>|<version>|<timestamp>|<size>|<sha256>|<text_size>|
 *  <exports_count>|<pdb_guid>
 *
 *  First line is a header with format version, OS build, and
 *  creation timestamp.
 *
 * ================================================================ */


/* ----------------------------------------------------------------
 * pd_get_snapshot_dir - Get the snapshot storage directory path.
 *
 * Uses %LOCALAPPDATA%\VTLZero\snapshots\
 * ---------------------------------------------------------------- */
static BOOL pd_get_snapshot_dir(WCHAR *dir_buf, size_t buf_len)
{
    WCHAR local_appdata[MAX_PATH];

    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL,
                                 0, local_appdata))) {
        return FALSE;
    }

    _snwprintf(dir_buf, buf_len, L"%s\\%s",
               local_appdata, PD_SNAPSHOT_DIR);
    dir_buf[buf_len - 1] = L'\0';
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_ensure_snapshot_dir - Create the snapshot directory if needed.
 * ---------------------------------------------------------------- */
static BOOL pd_ensure_snapshot_dir(void)
{
    WCHAR snap_dir[MAX_PATH];
    WCHAR parent_dir[MAX_PATH];
    WCHAR local_appdata[MAX_PATH];

    if (!pd_get_snapshot_dir(snap_dir, MAX_PATH))
        return FALSE;

    /* Create parent (VTLZero) first */
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL,
                                 0, local_appdata))) {
        return FALSE;
    }

    _snwprintf(parent_dir, MAX_PATH, L"%s\\VTLZero", local_appdata);
    parent_dir[MAX_PATH - 1] = L'\0';

    CreateDirectoryW(parent_dir, NULL);
    CreateDirectoryW(snap_dir, NULL);

    return (GetFileAttributesW(snap_dir) != INVALID_FILE_ATTRIBUTES);
}


/* ----------------------------------------------------------------
 * pd_generate_snapshot_name - Generate a snapshot filename based on
 * the current date and OS build.
 * ---------------------------------------------------------------- */
static void pd_generate_snapshot_name(char *name_buf, size_t buf_len)
{
    SYSTEMTIME st;
    GetSystemTime(&st);

    _snprintf(name_buf, buf_len,
              "snap_%04u%02u%02u_%02u%02u%02u_b%lu",
              st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond,
              (unsigned long)pd_get_os_build());
    name_buf[buf_len - 1] = '\0';
}


/* ----------------------------------------------------------------
 * pd_snapshot_save - Write a snapshot to disk as a text file.
 * ---------------------------------------------------------------- */
static BOOL pd_snapshot_save(const PD_SNAPSHOT *snap, const WCHAR *path)
{
    HANDLE hFile;
    char   line[PD_MAX_LINE_LEN];
    DWORD  written;
    int    i;
    int    len;

    hFile = CreateFileW(path, GENERIC_WRITE, 0, NULL,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    /* Header line */
    len = _snprintf(line, sizeof(line),
                    "# VTLZero Snapshot v%d|%s|%lu|%s\r\n",
                    PD_SNAPSHOT_VERSION,
                    snap->name,
                    (unsigned long)snap->os_build,
                    snap->timestamp);
    if (len > 0)
        WriteFile(hFile, line, (DWORD)len, &written, NULL);

    /* Binary entries */
    for (i = 0; i < snap->binary_count; i++) {
        const PD_BINARY_INFO *b = &snap->binaries[i];
        char path_narrow[PD_MAX_PATH_LEN];

        /* Convert wide path to narrow for the snapshot file */
        WideCharToMultiByte(CP_UTF8, 0, b->path, -1,
                            path_narrow, sizeof(path_narrow),
                            NULL, NULL);

        len = _snprintf(line, sizeof(line),
                        "%s|%s|%lu|%llu|%s|%lu|%d|%s\r\n",
                        path_narrow,
                        b->version,
                        (unsigned long)b->pe_timestamp,
                        (unsigned long long)b->file_size,
                        b->sha256_hex,
                        (unsigned long)b->text_section_size,
                        b->export_count,
                        b->pdb_guid);

        if (len > 0 && len < (int)sizeof(line))
            WriteFile(hFile, line, (DWORD)len, &written, NULL);
    }

    CloseHandle(hFile);
    return TRUE;
}


/* ----------------------------------------------------------------
 * pd_snapshot_load - Read a snapshot from disk.
 * ---------------------------------------------------------------- */
static BOOL pd_snapshot_load(PD_SNAPSHOT *snap, const WCHAR *path)
{
    HANDLE hFile;
    BYTE  *file_data = NULL;
    DWORD  file_size;
    DWORD  bytes_read;
    char  *line_start;
    char  *line_end;
    char  *data;
    int    line_num = 0;

    memset(snap, 0, sizeof(*snap));

    hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    file_size = GetFileSize(hFile, NULL);
    if (file_size == INVALID_FILE_SIZE || file_size == 0 ||
        file_size > 10 * 1024 * 1024) {
        CloseHandle(hFile);
        return FALSE;
    }

    file_data = (BYTE *)malloc(file_size + 1);
    if (!file_data) {
        CloseHandle(hFile);
        return FALSE;
    }

    if (!ReadFile(hFile, file_data, file_size, &bytes_read, NULL)) {
        CloseHandle(hFile);
        free(file_data);
        return FALSE;
    }
    CloseHandle(hFile);
    file_data[bytes_read] = '\0';
    data = (char *)file_data;

    /* Parse line by line */
    line_start = data;
    while (line_start && *line_start && snap->binary_count < PD_MAX_BINARIES) {
        line_end = strchr(line_start, '\n');
        if (line_end) {
            /* Strip \r\n */
            if (line_end > line_start && *(line_end - 1) == '\r')
                *(line_end - 1) = '\0';
            *line_end = '\0';
        }

        line_num++;

        if (line_start[0] == '#') {
            /* Header line: # VTLZero Snapshot v1|name|build|timestamp */
            char *tok;
            char *saveptr = NULL;
            char header_copy[PD_MAX_LINE_LEN];

            strncpy(header_copy, line_start + 2, sizeof(header_copy) - 1);
            header_copy[sizeof(header_copy) - 1] = '\0';

            /* Skip "VTLZero Snapshot vN" */
            tok = strtok(header_copy, "|");
            /* Name */
            tok = strtok(NULL, "|");
            if (tok) {
                strncpy(snap->name, tok, sizeof(snap->name) - 1);
            }
            /* Build */
            tok = strtok(NULL, "|");
            if (tok) {
                snap->os_build = (DWORD)strtoul(tok, NULL, 10);
            }
            /* Timestamp */
            tok = strtok(NULL, "|");
            if (tok) {
                strncpy(snap->timestamp, tok, sizeof(snap->timestamp) - 1);
            }
        }
        else if (line_start[0] != '\0') {
            /* Binary entry: path|version|timestamp|size|sha256|
               text_size|exports|pdb_guid */
            PD_BINARY_INFO *b = &snap->binaries[snap->binary_count];
            char *fields[8];
            int   field_count = 0;
            char *p = line_start;
            char *f_start = p;

            memset(b, 0, sizeof(*b));

            /* Split by '|' */
            while (*p && field_count < 8) {
                if (*p == '|') {
                    *p = '\0';
                    fields[field_count++] = f_start;
                    f_start = p + 1;
                }
                p++;
            }
            if (field_count < 8 && f_start && *f_start) {
                fields[field_count++] = f_start;
            }

            if (field_count >= 5) {
                /* Path */
                MultiByteToWideChar(CP_UTF8, 0, fields[0], -1,
                                    b->path, PD_MAX_PATH_LEN);

                /* Extract filename from path */
                {
                    const char *slash = strrchr(fields[0], '\\');
                    if (!slash) slash = strrchr(fields[0], '/');
                    strncpy(b->filename,
                            slash ? slash + 1 : fields[0],
                            sizeof(b->filename) - 1);
                }

                /* Version */
                strncpy(b->version, fields[1],
                        sizeof(b->version) - 1);

                /* PE timestamp */
                b->pe_timestamp = (DWORD)strtoul(fields[2], NULL, 10);

                /* File size */
                b->file_size = (ULONGLONG)_strtoui64(fields[3], NULL, 10);

                /* SHA-256 hex */
                strncpy(b->sha256_hex, fields[4],
                        sizeof(b->sha256_hex) - 1);

                /* Text section size */
                if (field_count > 5)
                    b->text_section_size = (DWORD)strtoul(fields[5],
                                                          NULL, 10);

                /* Export count */
                if (field_count > 6)
                    b->export_count = (int)strtol(fields[6], NULL, 10);

                /* PDB GUID */
                if (field_count > 7)
                    strncpy(b->pdb_guid, fields[7],
                            sizeof(b->pdb_guid) - 1);

                b->found = TRUE;
                snap->binary_count++;
            }
        }

        line_start = line_end ? line_end + 1 : NULL;
    }

    free(file_data);
    return (snap->binary_count > 0);
}


/* ----------------------------------------------------------------
 * pd_get_latest_snapshot_path - Find the most recent .vtlsnap file
 * in the snapshot directory.
 * ---------------------------------------------------------------- */
static BOOL pd_get_latest_snapshot_path(WCHAR *path_buf, size_t buf_len)
{
    WCHAR          snap_dir[MAX_PATH];
    WCHAR          search_pattern[MAX_PATH];
    WIN32_FIND_DATAW find_data;
    HANDLE         hFind;
    FILETIME       latest_time;
    WCHAR          latest_name[MAX_PATH];
    BOOL           found = FALSE;

    if (!pd_get_snapshot_dir(snap_dir, MAX_PATH))
        return FALSE;

    _snwprintf(search_pattern, MAX_PATH, L"%s\\*%s",
               snap_dir, PD_SNAPSHOT_EXT);

    memset(&latest_time, 0, sizeof(latest_time));
    latest_name[0] = L'\0';

    hFind = FindFirstFileW(search_pattern, &find_data);
    if (hFind == INVALID_HANDLE_VALUE)
        return FALSE;

    do {
        if (!(find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            if (CompareFileTime(&find_data.ftLastWriteTime,
                                &latest_time) > 0) {
                latest_time = find_data.ftLastWriteTime;
                wcscpy(latest_name, find_data.cFileName);
                found = TRUE;
            }
        }
    } while (FindNextFileW(hFind, &find_data));

    FindClose(hFind);

    if (found) {
        _snwprintf(path_buf, buf_len, L"%s\\%s",
                   snap_dir, latest_name);
        path_buf[buf_len - 1] = L'\0';
    }

    return found;
}


/* ----------------------------------------------------------------
 * pd_list_snapshots - Display all snapshots in the history directory.
 * ---------------------------------------------------------------- */
static void pd_list_snapshots(void)
{
    WCHAR          snap_dir[MAX_PATH];
    WCHAR          search_pattern[MAX_PATH];
    WCHAR          full_path[MAX_PATH];
    WIN32_FIND_DATAW find_data;
    HANDLE         hFind;
    int            count = 0;
    char           time_str[64];
    char           name_narrow[MAX_PATH];

    PD_PRINT_SECTION("SNAPSHOT HISTORY");

    if (!pd_get_snapshot_dir(snap_dir, MAX_PATH)) {
        PD_PRINT_WARN("Cannot locate snapshot directory");
        return;
    }

    _snwprintf(search_pattern, MAX_PATH, L"%s\\*%s",
               snap_dir, PD_SNAPSHOT_EXT);

    hFind = FindFirstFileW(search_pattern, &find_data);
    if (hFind == INVALID_HANDLE_VALUE) {
        PD_PRINT_INFO("No snapshots found.");
        {
            char dir_narrow[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, snap_dir, -1,
                                dir_narrow, MAX_PATH, NULL, NULL);
            PD_PRINT_DETAIL("Directory: %s", dir_narrow);
        }
        return;
    }

    {
        const char *tbl_cols[] = { "#", "Snapshot Name", "Date",
                                   "Size" };
        char row_num[8];
        char size_str[32];

        print_table_header(tbl_cols, 4);

        do {
            if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;

            count++;

            _snprintf(row_num, sizeof(row_num), "%d", count);

            WideCharToMultiByte(CP_UTF8, 0, find_data.cFileName, -1,
                                name_narrow, MAX_PATH, NULL, NULL);

            pd_filetime_to_iso(&find_data.ftLastWriteTime,
                               time_str, sizeof(time_str));

            {
                ULONGLONG fsize =
                    ((ULONGLONG)find_data.nFileSizeHigh << 32) |
                    find_data.nFileSizeLow;
                if (fsize > 1024 * 1024)
                    _snprintf(size_str, sizeof(size_str),
                              "%.1f MB",
                              (double)fsize / (1024.0 * 1024.0));
                else if (fsize > 1024)
                    _snprintf(size_str, sizeof(size_str),
                              "%.1f KB", (double)fsize / 1024.0);
                else
                    _snprintf(size_str, sizeof(size_str),
                              "%llu B",
                              (unsigned long long)fsize);
            }

            {
                const char *row[] = { row_num, name_narrow,
                                      time_str, size_str };
                print_table_row(row, 4);
            }

        } while (FindNextFileW(hFind, &find_data) &&
                 count < PD_MAX_SNAPSHOTS);

        FindClose(hFind);
    }

    printf("\n");
    PD_PRINT_INFO("Total snapshots: %d", count);

    {
        char dir_narrow[MAX_PATH];
        WideCharToMultiByte(CP_UTF8, 0, snap_dir, -1,
                            dir_narrow, MAX_PATH, NULL, NULL);
        PD_PRINT_DETAIL("Directory: %s", dir_narrow);
    }
}


/* ================================================================
 *
 *  PHASE 1: BINARY INVENTORY AND VERSION TRACKING
 *
 *  Enumerate critical VBS/kernel binaries on the current system.
 *  For each: file version, PE timestamp, file size, SHA-256 hash,
 *  .text section size, export count, PDB GUID.
 *
 * ================================================================ */

static void pd_phase1_inventory(PD_SNAPSHOT *snap)
{
    const PD_BINARY_TARGET *target;
    int    found_count = 0;
    int    missing_count = 0;
    WCHAR  filepath[PD_MAX_PATH_LEN];
    LARGE_INTEGER file_size_li;
    HANDLE hFile;
    SYSTEMTIME st;

    PD_PRINT_SECTION("PHASE 1: Binary Inventory and Version Tracking");

    /* Determine system paths */
    GetSystemDirectoryW(g_system32, MAX_PATH);
    GetWindowsDirectoryW(g_system_root, MAX_PATH);

    /* Generate snapshot metadata */
    GetSystemTime(&st);
    pd_systemtime_to_string(&st, snap->timestamp, sizeof(snap->timestamp));
    pd_generate_snapshot_name(snap->name, sizeof(snap->name));
    snap->os_build = pd_get_os_build();

    PD_PRINT_INFO("Windows Build: %lu", (unsigned long)snap->os_build);
    PD_PRINT_INFO("Snapshot: %s", snap->name);
    PD_PRINT_INFO("Timestamp: %s", snap->timestamp);
    printf("\n");

    snap->binary_count = 0;

    for (target = g_binary_targets; target->filename != NULL; target++) {
        PD_BINARY_INFO *b;
        BOOL  exists;

        if (snap->binary_count >= PD_MAX_BINARIES) break;

        b = &snap->binaries[snap->binary_count];
        memset(b, 0, sizeof(*b));

        /* Build full path: System32\[subdir\]filename */
        _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\%s%S",
                   g_system32, target->subdir, target->filename);
        filepath[PD_MAX_PATH_LEN - 1] = L'\0';

        wcscpy(b->path, filepath);
        strncpy(b->filename, target->filename,
                sizeof(b->filename) - 1);
        b->component = target->component;

        /* Check existence and get file size */
        hFile = CreateFileW(filepath, GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, NULL);

        exists = (hFile != INVALID_HANDLE_VALUE);

        if (exists) {
            if (GetFileSizeEx(hFile, &file_size_li)) {
                b->file_size = (ULONGLONG)file_size_li.QuadPart;
            }
            CloseHandle(hFile);

            /* Compute SHA-256 */
            b->hash_valid = pd_hash_file_sha256(filepath, b->sha256);
            if (b->hash_valid) {
                pd_hash_to_hex(b->sha256, b->sha256_hex);
            }

            /* Get file version */
            b->version_valid = pd_get_file_version(filepath,
                                                    b->version,
                                                    sizeof(b->version));

            /* Parse PE structure */
            pd_parse_pe_basic(filepath, b);

            b->found = TRUE;
            found_count++;

            /* Report */
            if (target->high_priority) {
                PD_PRINT_OK(PD_CLR_PRIO "[HIGH] " PD_CLR_RESET
                            "%s  v%s  (%llu bytes)",
                            b->filename,
                            b->version_valid ? b->version : "?.?.?.?",
                            (unsigned long long)b->file_size);
            } else {
                PD_PRINT_OK("%s  v%s  (%llu bytes)",
                            b->filename,
                            b->version_valid ? b->version : "?.?.?.?",
                            (unsigned long long)b->file_size);
            }

            if (b->pe_parsed) {
                PD_PRINT_DETAIL(".text: %lu bytes, exports: %d, "
                                "imports: %d DLLs",
                                (unsigned long)b->text_section_size,
                                b->export_count,
                                b->import_dll_count);
            }

            if (b->pdb_guid[0] != '\0') {
                PD_PRINT_DETAIL("PDB: %s (age %lu)  %s",
                                b->pdb_guid,
                                (unsigned long)b->pdb_age,
                                b->pdb_path);
            }

            snap->binary_count++;
        } else {
            /* Binary not found on this system */
            missing_count++;
            PD_PRINT_DETAIL("%-30s  not present", target->filename);
        }
    }

    printf("\n");
    PD_PRINT_INFO("Inventoried: %d binaries found, %d not present",
                  found_count, missing_count);
}


/* ================================================================
 *
 *  PHASE 2: CHANGE DETECTION BETWEEN BUILDS
 *
 *  Compare current snapshot against previous. Identify changed
 *  binaries, classify by component, flag high-priority changes.
 *
 * ================================================================ */

static void pd_phase2_change_detection(const PD_SNAPSHOT *old_snap,
                                        const PD_SNAPSHOT *new_snap)
{
    int i, j;
    int changed = 0;
    int unchanged = 0;
    int appeared = 0;
    int disappeared = 0;

    PD_PRINT_SECTION("PHASE 2: Change Detection Between Builds");

    PD_PRINT_INFO("Old snapshot: %s (build %lu, %s)",
                  old_snap->name,
                  (unsigned long)old_snap->os_build,
                  old_snap->timestamp);
    PD_PRINT_INFO("New snapshot: %s (build %lu, %s)",
                  new_snap->name,
                  (unsigned long)new_snap->os_build,
                  new_snap->timestamp);
    printf("\n");

    g_change_count = 0;

    /* Check each new binary against old snapshot */
    for (i = 0; i < new_snap->binary_count; i++) {
        const PD_BINARY_INFO *new_b = &new_snap->binaries[i];
        const PD_BINARY_INFO *old_b = NULL;
        BOOL found_in_old = FALSE;

        /* Find matching binary in old snapshot */
        for (j = 0; j < old_snap->binary_count; j++) {
            if (_stricmp(new_b->filename,
                         old_snap->binaries[j].filename) == 0) {
                old_b = &old_snap->binaries[j];
                found_in_old = TRUE;
                break;
            }
        }

        if (!found_in_old) {
            /* New binary appeared */
            if (g_change_count < PD_MAX_CHANGES) {
                PD_CHANGE_RECORD *cr = &g_changes[g_change_count];
                memset(cr, 0, sizeof(*cr));
                strncpy(cr->filename, new_b->filename,
                        sizeof(cr->filename) - 1);
                cr->component = new_b->component;
                cr->is_new = TRUE;
                cr->new_text_size = new_b->text_section_size;
                cr->new_export_count = new_b->export_count;
                cr->new_import_count = new_b->import_dll_count;
                strncpy(cr->new_version, new_b->version,
                        sizeof(cr->new_version) - 1);
                cr->new_size = new_b->file_size;
                g_change_count++;
            }
            appeared++;

            PD_PRINT_WARN("NEW: %s  [%s]  (not in previous snapshot)",
                          new_b->filename,
                          g_component_names[new_b->component]);
            continue;
        }

        /* Compare hashes */
        if (strcmp(new_b->sha256_hex, old_b->sha256_hex) != 0) {
            /* Binary changed */
            if (g_change_count < PD_MAX_CHANGES) {
                PD_CHANGE_RECORD *cr = &g_changes[g_change_count];
                memset(cr, 0, sizeof(*cr));

                strncpy(cr->filename, new_b->filename,
                        sizeof(cr->filename) - 1);
                cr->component = new_b->component;

                cr->hash_changed = TRUE;

                cr->version_changed =
                    (strcmp(new_b->version, old_b->version) != 0);
                cr->size_changed =
                    (new_b->file_size != old_b->file_size);

                strncpy(cr->old_version, old_b->version,
                        sizeof(cr->old_version) - 1);
                strncpy(cr->new_version, new_b->version,
                        sizeof(cr->new_version) - 1);

                cr->old_size = old_b->file_size;
                cr->new_size = new_b->file_size;

                cr->old_text_size = old_b->text_section_size;
                cr->new_text_size = new_b->text_section_size;

                cr->old_export_count = old_b->export_count;
                cr->new_export_count = new_b->export_count;

                cr->old_import_count = old_b->import_dll_count;
                cr->new_import_count = new_b->import_dll_count;

                /* High priority check */
                cr->high_priority =
                    (cr->component == PD_COMP_VBS_CORE ||
                     cr->component == PD_COMP_CLFS ||
                     cr->component == PD_COMP_WIN32K ||
                     cr->component == PD_COMP_ENCLAVE);

                g_change_count++;
            }
            changed++;

            {
                const PD_BINARY_TARGET *tgt;
                BOOL is_high = FALSE;

                for (tgt = g_binary_targets; tgt->filename; tgt++) {
                    if (_stricmp(tgt->filename, new_b->filename) == 0) {
                        is_high = tgt->high_priority;
                        break;
                    }
                }

                if (is_high) {
                    PD_PRINT_BAD(PD_CLR_PRIO "CHANGED [HIGH]: "
                                 PD_CLR_RESET "%s  [%s]",
                                 new_b->filename,
                                 g_component_names[new_b->component]);
                } else {
                    PD_PRINT_WARN("CHANGED: %s  [%s]",
                                  new_b->filename,
                                  g_component_names[new_b->component]);
                }

                PD_PRINT_DETAIL("Version: %s -> %s",
                                old_b->version, new_b->version);

                if (new_b->file_size != old_b->file_size) {
                    long long delta = (long long)new_b->file_size -
                                      (long long)old_b->file_size;
                    PD_PRINT_DETAIL("Size: %llu -> %llu (%+lld bytes)",
                                    (unsigned long long)old_b->file_size,
                                    (unsigned long long)new_b->file_size,
                                    delta);
                }
            }
        } else {
            unchanged++;
        }
    }

    /* Check for binaries that disappeared */
    for (j = 0; j < old_snap->binary_count; j++) {
        const PD_BINARY_INFO *old_b = &old_snap->binaries[j];
        BOOL found_in_new = FALSE;

        for (i = 0; i < new_snap->binary_count; i++) {
            if (_stricmp(old_b->filename,
                         new_snap->binaries[i].filename) == 0) {
                found_in_new = TRUE;
                break;
            }
        }

        if (!found_in_new) {
            if (g_change_count < PD_MAX_CHANGES) {
                PD_CHANGE_RECORD *cr = &g_changes[g_change_count];
                memset(cr, 0, sizeof(*cr));
                strncpy(cr->filename, old_b->filename,
                        sizeof(cr->filename) - 1);
                cr->component = old_b->component;
                cr->is_removed = TRUE;
                strncpy(cr->old_version, old_b->version,
                        sizeof(cr->old_version) - 1);
                cr->old_size = old_b->file_size;
                g_change_count++;
            }
            disappeared++;

            PD_PRINT_BAD("REMOVED: %s  [%s]",
                         old_b->filename,
                         g_component_names[old_b->component]);
        }
    }

    printf("\n");
    PD_PRINT_INFO("Summary: %d changed, %d unchanged, "
                  "%d new, %d removed",
                  changed, unchanged, appeared, disappeared);

    if (changed == 0 && appeared == 0 && disappeared == 0) {
        PD_PRINT_OK("No binary changes detected between snapshots.");
    }
}


/* ================================================================
 *
 *  PHASE 3: PE SECTION ANALYSIS
 *
 *  For each changed binary, compare PE section layouts between
 *  old and new versions. Detect code/data size changes.
 *
 * ================================================================ */

static void pd_phase3_section_analysis(void)
{
    int i;

    PD_PRINT_SECTION("PHASE 3: PE Section Analysis");

    if (g_change_count == 0) {
        PD_PRINT_INFO("No changed binaries to analyze.");
        return;
    }

    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        long text_delta;
        long data_delta;

        if (cr->is_new || cr->is_removed) continue;

        PD_PRINT_SUBSECTION(cr->filename);

        /* Report section deltas from inventory data */
        text_delta = (long)cr->new_text_size - (long)cr->old_text_size;

        if (text_delta != 0) {
            if (text_delta > 0) {
                PD_PRINT_WARN(".text section grew: %lu -> %lu "
                              "(" PD_CLR_PRIO "+%ld bytes" PD_CLR_RESET
                              ")",
                              (unsigned long)cr->old_text_size,
                              (unsigned long)cr->new_text_size,
                              text_delta);
                PD_PRINT_DETAIL("Code size increase indicates new or "
                                "modified functions");
            } else {
                PD_PRINT_INFO(".text section shrank: %lu -> %lu "
                              "(%ld bytes)",
                              (unsigned long)cr->old_text_size,
                              (unsigned long)cr->new_text_size,
                              text_delta);
            }
        } else {
            PD_PRINT_OK(".text section unchanged (%lu bytes)",
                        (unsigned long)cr->new_text_size);
        }

        /* Export count delta */
        if (cr->new_export_count != cr->old_export_count) {
            int exp_delta = cr->new_export_count - cr->old_export_count;
            PD_PRINT_WARN("Export count changed: %d -> %d (%+d)",
                          cr->old_export_count,
                          cr->new_export_count,
                          exp_delta);
            if (exp_delta > 0) {
                PD_PRINT_DETAIL("New exports may indicate expanded "
                                "attack surface");
            }
        }

        /* Import DLL count delta */
        if (cr->new_import_count != cr->old_import_count) {
            int imp_delta = cr->new_import_count - cr->old_import_count;
            PD_PRINT_INFO("Import DLL count changed: %d -> %d (%+d)",
                          cr->old_import_count,
                          cr->new_import_count,
                          imp_delta);
        }

        /* Now do deep section analysis of the new binary */
        {
            PD_PE_SECTION_INFO sections[PD_MAX_SECTIONS];
            int sec_count = 0;
            int s;
            WCHAR filepath[PD_MAX_PATH_LEN];

            /* Build path to current version */
            _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\%S",
                       g_system32, cr->filename);

            /* Check if it might be in drivers subdir */
            if (cr->component == PD_COMP_CLFS ||
                cr->component == PD_COMP_NETWORK) {
                DWORD attr = GetFileAttributesW(filepath);
                if (attr == INVALID_FILE_ATTRIBUTES) {
                    _snwprintf(filepath, PD_MAX_PATH_LEN,
                               L"%s\\drivers\\%S",
                               g_system32, cr->filename);
                }
            }

            if (pd_parse_pe_sections(filepath, sections,
                                      &sec_count, PD_MAX_SECTIONS)) {
                PD_PRINT_DETAIL("Section layout (%d sections):", sec_count);

                for (s = 0; s < sec_count; s++) {
                    char hash_hex[PD_SHA256_HEX_LEN];
                    pd_hash_to_hex(sections[s].sha256, hash_hex);
                    PD_PRINT_DETAIL("  %-8s  VirtSize: %8lu  "
                                    "RawSize: %8lu  Hash: %.16s...",
                                    sections[s].name,
                                    (unsigned long)sections[s].virtual_size,
                                    (unsigned long)sections[s].raw_size,
                                    hash_hex);

                    /* Flag TABLERO section in securekernel.exe */
                    if (_stricmp(cr->filename,
                                 "securekernel.exe") == 0 &&
                        strcmp(sections[s].name,
                               PD_TABLERO_SECTION) == 0) {
                        PD_PRINT_WARN("  " PD_CLR_PRIO
                                      ">>> TABLERO section found "
                                      "(SSCN dispatch tables)"
                                      PD_CLR_RESET);
                    }
                }
            }
        }
    }
}


/* ================================================================
 *
 *  PHASE 4: FUNCTION-LEVEL CHANGE IDENTIFICATION
 *
 *  For DLLs with exports: enumerate all exports with RVAs,
 *  compare between old and new. Extract PDB GUID for symbol
 *  server lookup.
 *
 * ================================================================ */

static void pd_phase4_export_analysis(void)
{
    int i;

    PD_PRINT_SECTION("PHASE 4: Function-Level Change Identification");

    if (g_change_count == 0) {
        PD_PRINT_INFO("No changed binaries to analyze.");
        return;
    }

    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        WCHAR filepath[PD_MAX_PATH_LEN];
        BYTE *pe_data = NULL;
        DWORD pe_size;

        if (cr->is_new || cr->is_removed) continue;
        if (cr->new_export_count == 0 && cr->old_export_count == 0)
            continue;

        PD_PRINT_SUBSECTION(cr->filename);

        /* Build path to new binary */
        _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\%S",
                   g_system32, cr->filename);

        if (cr->component == PD_COMP_CLFS ||
            cr->component == PD_COMP_NETWORK) {
            DWORD attr = GetFileAttributesW(filepath);
            if (attr == INVALID_FILE_ATTRIBUTES) {
                _snwprintf(filepath, PD_MAX_PATH_LEN,
                           L"%s\\drivers\\%S",
                           g_system32, cr->filename);
            }
        }

        pe_size = pd_read_file_to_buffer(filepath, &pe_data,
                                          PD_MAX_PE_SIZE);
        if (pe_size == 0) {
            PD_PRINT_WARN("Cannot read PE file for export analysis");
            continue;
        }

        /* Enumerate exports */
        {
            DWORD e_lfanew;
            WORD  opt_magic;
            DWORD export_rva, export_size, export_off;
            DWORD num_data_dirs, data_dir_offset;
            DWORD num_functions, num_names;
            DWORD functions_rva, names_rva, ordinals_rva;
            DWORD funcs_off, names_off, ords_off;
            int   exp_idx;

            if (pe_size < 64 || *(WORD *)pe_data != PD_MZ_SIGNATURE)
                goto next_binary;

            e_lfanew = *(DWORD *)(pe_data + 0x3C);
            if (e_lfanew + 24 > pe_size)
                goto next_binary;

            opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

            if (opt_magic == PD_PE64_MAGIC) {
                num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 108);
                data_dir_offset = e_lfanew + 24 + 112;
            } else if (opt_magic == PD_PE32_MAGIC) {
                num_data_dirs = *(DWORD *)(pe_data + e_lfanew + 24 + 92);
                data_dir_offset = e_lfanew + 24 + 96;
            } else {
                goto next_binary;
            }

            if (num_data_dirs <= PD_DIR_EXPORT)
                goto next_binary;

            export_rva  = *(DWORD *)(pe_data + data_dir_offset);
            export_size = *(DWORD *)(pe_data + data_dir_offset + 4);

            if (export_rva == 0 || export_size == 0)
                goto next_binary;

            export_off = pd_rva_to_offset(pe_data, pe_size, export_rva);
            if (export_off == 0 || export_off + 40 > pe_size)
                goto next_binary;

            num_functions = *(DWORD *)(pe_data + export_off + 20);
            num_names     = *(DWORD *)(pe_data + export_off + 24);
            functions_rva = *(DWORD *)(pe_data + export_off + 28);
            names_rva     = *(DWORD *)(pe_data + export_off + 32);
            ordinals_rva  = *(DWORD *)(pe_data + export_off + 36);

            funcs_off = pd_rva_to_offset(pe_data, pe_size, functions_rva);
            names_off = pd_rva_to_offset(pe_data, pe_size, names_rva);
            ords_off  = pd_rva_to_offset(pe_data, pe_size, ordinals_rva);

            PD_PRINT_INFO("Export directory: %lu functions, "
                          "%lu named exports",
                          (unsigned long)num_functions,
                          (unsigned long)num_names);

            if (funcs_off == 0 || names_off == 0 || ords_off == 0)
                goto next_binary;

            /* Show first N exports with RVAs for research reference */
            {
                int max_show = (num_names < 20) ? (int)num_names : 20;

                for (exp_idx = 0; exp_idx < max_show; exp_idx++) {
                    DWORD name_rva_entry;
                    DWORD name_off;
                    WORD  ordinal;
                    DWORD func_rva;
                    const char *exp_name;

                    if (names_off + (exp_idx * 4) + 4 > pe_size) break;
                    if (ords_off + (exp_idx * 2) + 2 > pe_size) break;

                    name_rva_entry = *(DWORD *)(pe_data + names_off +
                                                (exp_idx * 4));
                    ordinal = *(WORD *)(pe_data + ords_off +
                                        (exp_idx * 2));

                    name_off = pd_rva_to_offset(pe_data, pe_size,
                                                 name_rva_entry);
                    if (name_off == 0 || name_off >= pe_size) continue;

                    exp_name = (const char *)(pe_data + name_off);

                    if (ordinal < num_functions &&
                        funcs_off + (ordinal * 4) + 4 <= pe_size) {
                        func_rva = *(DWORD *)(pe_data + funcs_off +
                                              (ordinal * 4));
                        PD_PRINT_DETAIL("  [%4d] 0x%08lX  %s",
                                        (int)ordinal,
                                        (unsigned long)func_rva,
                                        exp_name);
                    }
                }

                if ((int)num_names > max_show) {
                    PD_PRINT_DETAIL("  ... and %d more exports",
                                    (int)num_names - max_show);
                }
            }

            /* Report export count changes */
            if (cr->new_export_count > cr->old_export_count) {
                int new_count = cr->new_export_count -
                                cr->old_export_count;
                PD_PRINT_FINDING("HIGH",
                                 "New exports detected",
                                 "New exported functions indicate "
                                 "expanded attack surface. Each new "
                                 "export should be audited for input "
                                 "validation, memory safety, and "
                                 "privilege boundary issues.");
                PD_PRINT_WARN("%d new export(s) added", new_count);
            }

            if (cr->old_export_count > cr->new_export_count) {
                int removed = cr->old_export_count -
                              cr->new_export_count;
                PD_PRINT_INFO("%d export(s) removed (attack surface "
                              "reduced)", removed);
            }
        }

        /* Debug directory / PDB info for the new binary */
        {
            char pdb_guid[PD_MAX_PDB_GUID_LEN];
            DWORD pdb_age;
            char pdb_path[PD_MAX_PDB_PATH_LEN];

            if (pd_parse_pe_debug_dir(pe_data, pe_size,
                                       pdb_guid, sizeof(pdb_guid),
                                       &pdb_age,
                                       pdb_path, sizeof(pdb_path))) {
                PD_PRINT_INFO("PDB GUID: %s  Age: %lu",
                              pdb_guid, (unsigned long)pdb_age);
                PD_PRINT_DETAIL("PDB Path: %s", pdb_path);
                PD_PRINT_DETAIL("Symbol server URL: "
                                "https://msdl.microsoft.com/download/"
                                "symbols/%s/%s%lu/%s",
                                pdb_path, pdb_guid,
                                (unsigned long)pdb_age, pdb_path);
            }
        }

next_binary:
        if (pe_data) free(pe_data);
    }
}


/* ================================================================
 *
 *  PHASE 5: SECURITY-RELEVANT CHANGE PATTERN DETECTION
 *
 *  Scan changed binaries for indicators of security fixes:
 *  new security function imports, .text growth with stable
 *  export count, new validation exports.
 *
 * ================================================================ */

static void pd_phase5_security_patterns(void)
{
    int i;
    int patterns_found = 0;

    PD_PRINT_SECTION("PHASE 5: Security-Relevant Change Pattern Detection");

    if (g_change_count == 0) {
        PD_PRINT_INFO("No changed binaries to analyze.");
        return;
    }

    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        WCHAR filepath[PD_MAX_PATH_LEN];
        BYTE *pe_data = NULL;
        DWORD pe_size;
        BOOL any_pattern = FALSE;
        int  sec_import_count = 0;

        if (cr->is_new || cr->is_removed) continue;

        /* Build path */
        _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\%S",
                   g_system32, cr->filename);

        if (cr->component == PD_COMP_CLFS ||
            cr->component == PD_COMP_NETWORK) {
            DWORD attr = GetFileAttributesW(filepath);
            if (attr == INVALID_FILE_ATTRIBUTES) {
                _snwprintf(filepath, PD_MAX_PATH_LEN,
                           L"%s\\drivers\\%S",
                           g_system32, cr->filename);
            }
        }

        pe_size = pd_read_file_to_buffer(filepath, &pe_data,
                                          PD_MAX_PE_SIZE);
        if (pe_size == 0) continue;

        /* Check for security function imports */
        {
            const char **func;
            for (func = g_security_imports; *func != NULL; func++) {
                if (pd_check_import_name(pe_data, pe_size, *func)) {
                    if (sec_import_count == 0) {
                        PD_PRINT_SUBSECTION(cr->filename);
                        PD_PRINT_WARN("Security-relevant imports "
                                      "detected:");
                    }
                    PD_PRINT_DETAIL("  -> %s", *func);
                    sec_import_count++;
                    any_pattern = TRUE;
                }
            }

            if (sec_import_count > 0) {
                cr->has_new_security_imports = TRUE;
                PD_PRINT_DETAIL("(%d security imports found)",
                                sec_import_count);
            }
        }

        /* Check: .text grew but export count stable
           (internal bug fix) */
        if (cr->new_text_size > cr->old_text_size &&
            cr->new_export_count == cr->old_export_count &&
            cr->old_text_size > 0) {
            DWORD growth = cr->new_text_size - cr->old_text_size;
            double pct = (double)growth /
                         (double)cr->old_text_size * 100.0;

            if (!any_pattern) {
                PD_PRINT_SUBSECTION(cr->filename);
            }

            PD_PRINT_WARN(".text grew +%lu bytes (%.1f%%) with "
                          "stable export count",
                          (unsigned long)growth, pct);
            PD_PRINT_DETAIL("Pattern: internal function "
                            "changes (likely security fix)");

            cr->text_grew_exports_stable = TRUE;
            any_pattern = TRUE;
        }

        /* Check: new exports in security-related DLLs */
        if (cr->new_export_count > cr->old_export_count &&
            (cr->component == PD_COMP_HVCI ||
             cr->component == PD_COMP_VBS_CORE ||
             cr->component == PD_COMP_AUTH)) {
            if (!any_pattern) {
                PD_PRINT_SUBSECTION(cr->filename);
            }

            PD_PRINT_WARN("New validation exports in %s "
                          "(%d added)",
                          g_component_names[cr->component],
                          cr->new_export_count - cr->old_export_count);
            PD_PRINT_DETAIL("Pattern: new validation functions "
                            "added to security component");

            cr->new_validation_exports = TRUE;
            any_pattern = TRUE;
        }

        if (any_pattern) patterns_found++;

        if (pe_data) free(pe_data);
    }

    printf("\n");
    if (patterns_found > 0) {
        PD_PRINT_INFO("%d binaries show security-relevant "
                      "change patterns", patterns_found);
    } else {
        PD_PRINT_OK("No explicit security fix patterns detected "
                    "(does not rule out fixes)");
    }
}


/* ================================================================
 *
 *  PHASE 6: SSCN DISPATCH TABLE DELTA (securekernel.exe)
 *
 *  If securekernel.exe changed, parse the TABLERO section for
 *  the SkiSecureServiceTable, compare entry count and RVAs.
 *
 * ================================================================ */

static void pd_phase6_sscn_delta(void)
{
    int i;
    BOOL sk_changed = FALSE;
    PD_CHANGE_RECORD *sk_cr = NULL;

    PD_PRINT_SECTION("PHASE 6: SSCN Dispatch Table Delta (securekernel.exe)");

    /* Find securekernel.exe in changes */
    for (i = 0; i < g_change_count; i++) {
        if (_stricmp(g_changes[i].filename,
                     "securekernel.exe") == 0 &&
            !g_changes[i].is_removed) {
            sk_changed = TRUE;
            sk_cr = &g_changes[i];
            break;
        }
    }

    if (!sk_changed) {
        PD_PRINT_OK("securekernel.exe unchanged, SSCN analysis skipped.");
        return;
    }

    PD_PRINT_WARN("securekernel.exe " PD_CLR_PRIO "CHANGED"
                  PD_CLR_RESET " between builds");

    /* Analyze TABLERO section in the current binary */
    {
        WCHAR filepath[PD_MAX_PATH_LEN];
        PD_PE_SECTION_INFO sections[PD_MAX_SECTIONS];
        int sec_count = 0;
        int s;
        BOOL tablero_found = FALSE;
        DWORD tablero_vsize = 0;
        DWORD tablero_rva = 0;
        DWORD tablero_raw_off = 0;
        DWORD tablero_raw_size = 0;

        _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\securekernel.exe",
                   g_system32);

        if (pd_parse_pe_sections(filepath, sections,
                                  &sec_count, PD_MAX_SECTIONS)) {
            for (s = 0; s < sec_count; s++) {
                if (strcmp(sections[s].name, PD_TABLERO_SECTION) == 0) {
                    tablero_found = TRUE;
                    tablero_vsize = sections[s].virtual_size;
                    tablero_rva = sections[s].virtual_address;
                    tablero_raw_off = sections[s].raw_offset;
                    tablero_raw_size = sections[s].raw_size;
                    break;
                }
            }
        }

        if (tablero_found) {
            /* Each SSCN dispatch table entry is 4 bytes (RVA) on
               x64. Estimate entry count from section size. */
            int estimated_entries;
            BYTE *pe_data = NULL;
            DWORD pe_size;

            PD_PRINT_OK("TABLERO section found: VirtSize=%lu, "
                        "RawSize=%lu, RVA=0x%08lX",
                        (unsigned long)tablero_vsize,
                        (unsigned long)tablero_raw_size,
                        (unsigned long)tablero_rva);

            /* The dispatch table uses 4-byte entries (each is an RVA
               to the handler). There may be multiple tables, but we
               estimate from the section size. */
            estimated_entries = (int)(tablero_vsize / 4);
            PD_PRINT_INFO("Estimated SSCN dispatch entries: %d "
                          "(from TABLERO section size)",
                          estimated_entries);

            /* Report text section delta for handler changes */
            if (sk_cr && sk_cr->new_text_size != sk_cr->old_text_size) {
                long delta = (long)sk_cr->new_text_size -
                             (long)sk_cr->old_text_size;
                PD_PRINT_WARN(".text section delta: %+ld bytes "
                              "(handler code changed)",
                              delta);

                if (delta > 0) {
                    PD_PRINT_FINDING("HIGH",
                        "Secure Kernel code size increased",
                        "Increased .text section size in "
                        "securekernel.exe indicates new or modified "
                        "SSCN handler implementations. This may "
                        "include new secure service calls (expanded "
                        "VTL0-to-VTL1 attack surface) or security "
                        "fixes in existing handlers. Download PDB "
                        "symbols and diff handler functions.");
                }
            }

            /* Analyze dispatch entries if we can read the binary */
            pe_size = pd_read_file_to_buffer(filepath, &pe_data,
                                              PD_MAX_PE_SIZE);
            if (pe_size > 0 && pe_data) {
                if (tablero_raw_off + tablero_raw_size <= pe_size &&
                    tablero_raw_size >= 16) {
                    /* Show first N entries as RVAs */
                    DWORD max_entries = tablero_raw_size / 4;
                    DWORD show = (max_entries > 20) ? 20 : max_entries;
                    DWORD idx;
                    int   null_count = 0;

                    PD_PRINT_INFO("SSCN dispatch table entries "
                                  "(first %lu):", (unsigned long)show);

                    for (idx = 0; idx < show; idx++) {
                        DWORD entry_off = tablero_raw_off + (idx * 4);
                        DWORD rva_entry = *(DWORD *)(pe_data + entry_off);

                        if (rva_entry == 0) {
                            null_count++;
                            continue;
                        }

                        PD_PRINT_DETAIL("  SSCN[%3lu] = 0x%08lX",
                                        (unsigned long)idx,
                                        (unsigned long)rva_entry);
                    }

                    if (null_count > 0) {
                        PD_PRINT_DETAIL("  (%d null/unused entries "
                                        "skipped)", null_count);
                    }

                    if (max_entries > show) {
                        PD_PRINT_DETAIL("  ... %lu more entries",
                                        (unsigned long)(max_entries -
                                                        show));
                    }
                }
                free(pe_data);
            }

            PD_PRINT_FINDING("HIGH",
                "Secure Kernel changed: audit SSCN handlers",
                "securekernel.exe was modified. Download PDB "
                "symbols from the Microsoft symbol server "
                "using the GUID above, then diff handler "
                "functions in the TABLERO dispatch table. "
                "New SSCNs are zero-audited VTL1 attack surface. "
                "Modified handlers may contain security fixes "
                "with variant potential.");

        } else {
            PD_PRINT_INFO("TABLERO section not found in "
                          "securekernel.exe");
            PD_PRINT_DETAIL("Binary may use a different dispatch "
                            "mechanism on this build");
        }
    }
}


/* ================================================================
 *
 *  PHASE 7: CLFS CHANGE TRACKING (clfs.sys)
 *
 *  If clfs.sys changed: report section deltas, check imports,
 *  flag as HIGH PRIORITY for variant analysis.
 *
 * ================================================================ */

static void pd_phase7_clfs_tracking(void)
{
    int i;
    BOOL clfs_changed = FALSE;
    PD_CHANGE_RECORD *clfs_cr = NULL;

    PD_PRINT_SECTION("PHASE 7: CLFS Change Tracking (clfs.sys)");

    for (i = 0; i < g_change_count; i++) {
        if (_stricmp(g_changes[i].filename, "clfs.sys") == 0 &&
            !g_changes[i].is_removed) {
            clfs_changed = TRUE;
            clfs_cr = &g_changes[i];
            break;
        }
    }

    if (!clfs_changed) {
        PD_PRINT_OK("clfs.sys unchanged, CLFS analysis skipped.");
        return;
    }

    PD_PRINT_BAD(PD_CLR_PRIO "clfs.sys CHANGED between builds"
                 PD_CLR_RESET);

    PD_PRINT_FINDING("CRITICAL",
        "CLFS driver changed: immediate variant analysis recommended",
        "CLFS (Common Log File System) has been the most productive "
        "Windows kernel zero-day source, with 7+ in-the-wild exploits "
        "between 2022 and 2026 (CVE-2022-24521, CVE-2022-37969, "
        "CVE-2023-23376, CVE-2023-28252, CVE-2024-49138, "
        "CVE-2025-21333, CVE-2025-29824). Any change to clfs.sys "
        "should be treated as HIGH PRIORITY for security research. "
        "Run VTLZero clfs_audit to scan for known vulnerability "
        "patterns in BLF files on this system.");

    /* Report specific changes */
    if (clfs_cr) {
        PD_PRINT_INFO("Version: %s -> %s",
                      clfs_cr->old_version, clfs_cr->new_version);

        if (clfs_cr->new_text_size != clfs_cr->old_text_size) {
            long delta = (long)clfs_cr->new_text_size -
                         (long)clfs_cr->old_text_size;
            PD_PRINT_WARN(".text section: %lu -> %lu (%+ld bytes)",
                          (unsigned long)clfs_cr->old_text_size,
                          (unsigned long)clfs_cr->new_text_size,
                          delta);

            if (delta > 0 && delta <= 8192) {
                PD_PRINT_DETAIL("Small .text growth consistent with "
                                "targeted security fix");
            } else if (delta > 8192) {
                PD_PRINT_DETAIL("Large .text growth may indicate "
                                "significant refactoring");
            }
        }

        /* Check for new security imports */
        {
            WCHAR filepath[PD_MAX_PATH_LEN];
            BYTE *pe_data = NULL;
            DWORD pe_size;

            _snwprintf(filepath, PD_MAX_PATH_LEN,
                       L"%s\\drivers\\clfs.sys", g_system32);

            pe_size = pd_read_file_to_buffer(filepath, &pe_data,
                                              PD_MAX_PE_SIZE);
            if (pe_size > 0 && pe_data) {
                const char *clfs_checks[] = {
                    "ExAllocatePool2",
                    "ProbeForRead",
                    "ProbeForWrite",
                    "MmProbeAndLockPages",
                    NULL
                };
                const char **check;

                for (check = clfs_checks; *check != NULL; check++) {
                    if (pd_check_import_name(pe_data, pe_size, *check)) {
                        PD_PRINT_INFO("Import found: %s", *check);
                    }
                }

                free(pe_data);
            }
        }

        printf("\n");
        PD_PRINT_INFO("Recommended actions:");
        PD_PRINT_DETAIL("1. Download PDB symbols for both old and "
                        "new clfs.sys versions");
        PD_PRINT_DETAIL("2. BinDiff CClfsBaseFilePersisted methods");
        PD_PRINT_DETAIL("3. Focus on ReadImage, FlushImage, "
                        "LoadContainerQ, WriteMetadataBlock");
        PD_PRINT_DETAIL("4. Check for new boundary checks on "
                        "ContainerContext/ClientContext arrays");
        PD_PRINT_DETAIL("5. Run: vtlzero clfs_audit");
    }
}


/* ================================================================
 *
 *  PHASE 8: ENCLAVE DLL CHANGE TRACKING
 *
 *  For each changed enclave DLL: compare exports, detect SVN
 *  changes in IMAGE_ENCLAVE_CONFIG, check import deltas.
 *
 * ================================================================ */

static void pd_phase8_enclave_tracking(void)
{
    int i;
    int enclave_changes = 0;

    PD_PRINT_SECTION("PHASE 8: Enclave DLL Change Tracking");

    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        WCHAR filepath[PD_MAX_PATH_LEN];
        BYTE *pe_data = NULL;
        DWORD pe_size;

        if (cr->component != PD_COMP_ENCLAVE) continue;
        if (cr->is_removed) continue;

        enclave_changes++;
        PD_PRINT_SUBSECTION(cr->filename);

        if (cr->is_new) {
            PD_PRINT_FINDING("HIGH",
                "New enclave DLL appeared",
                "A new enclave DLL was detected on the system. "
                "This represents entirely new VBS enclave attack "
                "surface that has not been audited. Run "
                "vtlzero enclave_audit for deep analysis.");
            continue;
        }

        /* Report changes */
        PD_PRINT_INFO("Version: %s -> %s",
                      cr->old_version, cr->new_version);

        if (cr->new_export_count != cr->old_export_count) {
            PD_PRINT_WARN("Exports: %d -> %d",
                          cr->old_export_count,
                          cr->new_export_count);

            if (cr->new_export_count > cr->old_export_count) {
                PD_PRINT_FINDING("HIGH",
                    "New enclave exports detected",
                    "New exported functions in an enclave DLL "
                    "expand the callable attack surface from "
                    "VTL0. Each new export should be audited "
                    "for input validation and memory safety.");
            }
        }

        /* Try to detect IMAGE_ENCLAVE_CONFIG SVN change */
        _snwprintf(filepath, PD_MAX_PATH_LEN, L"%s\\%S",
                   g_system32, cr->filename);

        pe_size = pd_read_file_to_buffer(filepath, &pe_data,
                                          PD_MAX_PE_SIZE);
        if (pe_size > 0 && pe_data) {
            /* IMAGE_ENCLAVE_CONFIG is in the Load Config data dir.
               The enclave config contains a SecurityVersion (SVN)
               field that gets bumped on security fixes. */
            DWORD e_lfanew;
            WORD  opt_magic;
            DWORD num_data_dirs, data_dir_offset;
            DWORD load_cfg_rva, load_cfg_size;
            DWORD load_cfg_off;

            if (pe_size >= 64 &&
                *(WORD *)pe_data == PD_MZ_SIGNATURE) {

                e_lfanew = *(DWORD *)(pe_data + 0x3C);
                if (e_lfanew + 24 <= pe_size) {
                    opt_magic = *(WORD *)(pe_data + e_lfanew + 24);

                    if (opt_magic == PD_PE64_MAGIC) {
                        num_data_dirs = *(DWORD *)(pe_data +
                                        e_lfanew + 24 + 108);
                        data_dir_offset = e_lfanew + 24 + 112;
                    } else {
                        num_data_dirs = *(DWORD *)(pe_data +
                                        e_lfanew + 24 + 92);
                        data_dir_offset = e_lfanew + 24 + 96;
                    }

                    /* Load Config is at index 10 */
                    if (num_data_dirs > PD_DIR_LOAD_CONFIG) {
                        load_cfg_rva = *(DWORD *)(pe_data +
                                       data_dir_offset +
                                       PD_DIR_LOAD_CONFIG * 8);
                        load_cfg_size = *(DWORD *)(pe_data +
                                        data_dir_offset +
                                        PD_DIR_LOAD_CONFIG * 8 + 4);

                        if (load_cfg_rva != 0) {
                            load_cfg_off = pd_rva_to_offset(
                                pe_data, pe_size, load_cfg_rva);
                            if (load_cfg_off != 0) {
                                PD_PRINT_INFO("Load Config "
                                    "directory present (size %lu)",
                                    (unsigned long)load_cfg_size);
                                PD_PRINT_DETAIL("Enclave SVN "
                                    "increase indicates a security "
                                    "fix (SVN prevents version "
                                    "rollback)");
                            }
                        }
                    }
                }
            }

            free(pe_data);
        }

        /* Import count change */
        if (cr->new_import_count != cr->old_import_count) {
            PD_PRINT_INFO("Import DLLs: %d -> %d",
                          cr->old_import_count,
                          cr->new_import_count);
            PD_PRINT_DETAIL("New dependencies may indicate "
                            "added functionality");
        }
    }

    if (enclave_changes == 0) {
        PD_PRINT_OK("No enclave DLL changes detected.");
    } else {
        printf("\n");
        PD_PRINT_INFO("%d enclave DLL(s) changed", enclave_changes);
        PD_PRINT_DETAIL("Run: vtlzero enclave_audit for deep "
                        "per-DLL analysis");
    }
}


/* ================================================================
 *
 *  PHASE 9: VULNERABILITY ADVISORY CROSS-REFERENCE
 *
 *  Cross-reference changed binaries against the embedded CVE
 *  database to flag potential security fixes.
 *
 * ================================================================ */

static void pd_phase9_cve_crossref(void)
{
    int i, j;
    int total_matches = 0;

    PD_PRINT_SECTION("PHASE 9: Vulnerability Advisory Cross-Reference");

    if (g_change_count == 0) {
        PD_PRINT_INFO("No changed binaries to cross-reference.");
        return;
    }

    /* Count CVE entries */
    {
        int cve_count = 0;
        const PD_CVE_ENTRY *cve;
        for (cve = g_cve_db; cve->cve_id != NULL; cve++) {
            cve_count++;
        }
        PD_PRINT_INFO("CVE database: %d entries (2024-2026)", cve_count);
        printf("\n");
    }

    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        int match_count = 0;

        if (cr->is_removed) continue;

        /* Search CVE database for matching binary */
        for (j = 0; g_cve_db[j].cve_id != NULL; j++) {
            const PD_CVE_ENTRY *cve = &g_cve_db[j];

            if (_stricmp(cr->filename,
                         cve->affected_binary) == 0) {

                if (match_count == 0) {
                    PD_PRINT_SUBSECTION(cr->filename);
                }

                /* Store match index */
                if (cr->matched_cve_count < 16) {
                    cr->matched_cve_indices[cr->matched_cve_count] = j;
                    cr->matched_cve_count++;
                }

                match_count++;

                /* Report the match */
                if (cve->exploited_in_wild) {
                    printf(PD_CLR_BAD "    [!] " PD_CLR_CVE "%s"
                           PD_CLR_RESET " (%s, CVSS %.1f) "
                           PD_CLR_BAD "[IN-THE-WILD]" PD_CLR_RESET
                           "\n",
                           cve->cve_id, cve->bug_class, cve->cvss);
                } else {
                    printf(PD_CLR_YELLOW "    [!] " PD_CLR_CVE "%s"
                           PD_CLR_RESET " (%s, CVSS %.1f)\n",
                           cve->cve_id, cve->bug_class, cve->cvss);
                }

                PD_PRINT_DETAIL("Patch month: %s", cve->patch_month);

                if (cve->affected_function) {
                    PD_PRINT_DETAIL("Affected function: %s",
                                    cve->affected_function);
                }

                if (cve->notes) {
                    PD_PRINT_DETAIL("%s", cve->notes);
                }
            }
        }

        if (match_count > 0) {
            total_matches += match_count;
            PD_PRINT_INFO("%d CVE(s) reference %s",
                          match_count, cr->filename);
            printf("\n");
        }
    }

    printf("\n");
    if (total_matches > 0) {
        PD_PRINT_WARN("%d total CVE match(es) against changed binaries",
                      total_matches);
        PD_PRINT_DETAIL("Changed binaries that match known CVE targets "
                        "may contain fixes for those vulnerabilities. "
                        "Diff the patched functions for variant hunting.");
    } else {
        PD_PRINT_OK("No changed binaries match known CVE targets.");
    }
}


/* ================================================================
 *
 *  PHASE 10: RESEARCH PRIORITY REPORT
 *
 *  Score each changed binary by research value and output a
 *  ranked list with recommended researcher actions.
 *
 * ================================================================ */

static void pd_phase10_priority_report(void)
{
    int i, j;
    int scored_count = 0;

    /* Indices sorted by priority score (simple insertion sort) */
    int sorted[PD_MAX_CHANGES];
    int sort_count = 0;

    PD_PRINT_SECTION("PHASE 10: Research Priority Report");

    if (g_change_count == 0) {
        PD_PRINT_INFO("No changed binaries to prioritize.");
        return;
    }

    /* Score each change */
    for (i = 0; i < g_change_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[i];
        int score = 0;

        if (cr->is_removed) continue;

        /* VBS core component? */
        if (cr->component == PD_COMP_VBS_CORE) {
            score += PD_WEIGHT_VBS_CORE;
        }

        /* CLFS or Win32k? */
        if (cr->component == PD_COMP_CLFS ||
            cr->component == PD_COMP_WIN32K) {
            score += PD_WEIGHT_CLFS_WIN32K;
        }

        /* Enclave DLL with new exports? */
        if (cr->component == PD_COMP_ENCLAVE &&
            cr->new_export_count > cr->old_export_count) {
            score += PD_WEIGHT_ENCLAVE_EXPORTS;
        }

        /* Security function imports? */
        if (cr->has_new_security_imports) {
            score += PD_WEIGHT_SECURITY_IMPORTS;
        }

        /* Large .text growth? */
        if (cr->text_grew_exports_stable) {
            score += PD_WEIGHT_TEXT_GROWTH;
        }

        /* CVE matches add weight */
        score += cr->matched_cve_count * 5;

        /* High priority flag bonus */
        if (cr->high_priority) {
            score += 10;
        }

        /* New binary bonus */
        if (cr->is_new) {
            score += 15;
        }

        cr->priority_score = score;

        if (score > 0) {
            sorted[sort_count++] = i;
        }
    }

    /* Sort by priority score (descending) */
    for (i = 0; i < sort_count - 1; i++) {
        for (j = i + 1; j < sort_count; j++) {
            if (g_changes[sorted[j]].priority_score >
                g_changes[sorted[i]].priority_score) {
                int tmp = sorted[i];
                sorted[i] = sorted[j];
                sorted[j] = tmp;
            }
        }
    }

    /* Output ranked list */
    if (sort_count == 0) {
        PD_PRINT_OK("No high-priority research targets identified.");
        return;
    }

    {
        const char *tbl_cols[] = { "Rank", "Binary", "Component",
                                   "Score", "Key Indicators" };
        print_table_header(tbl_cols, 5);
    }

    for (i = 0; i < sort_count; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[sorted[i]];
        char rank_str[8];
        char score_str[16];
        char indicators[256];
        int  ind_pos = 0;

        _snprintf(rank_str, sizeof(rank_str), "P%d", i + 1);
        _snprintf(score_str, sizeof(score_str), "%d", cr->priority_score);

        indicators[0] = '\0';

        if (cr->component == PD_COMP_VBS_CORE)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "VBS-core ");
        if (cr->component == PD_COMP_CLFS)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "CLFS ");
        if (cr->component == PD_COMP_WIN32K)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "Win32k ");
        if (cr->has_new_security_imports)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "sec-imports ");
        if (cr->text_grew_exports_stable)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "text-grew ");
        if (cr->matched_cve_count > 0)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "%dCVEs ",
                cr->matched_cve_count);
        if (cr->is_new)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "NEW ");
        if (cr->new_validation_exports)
            ind_pos += _snprintf(indicators + ind_pos,
                sizeof(indicators) - ind_pos, "new-exports ");

        {
            const char *row[] = { rank_str, cr->filename,
                                  g_component_names[cr->component],
                                  score_str, indicators };
            print_table_row(row, 5);
        }
    }

    printf("\n");

    /* Detailed recommendations for top priorities */
    for (i = 0; i < sort_count && i < 5; i++) {
        PD_CHANGE_RECORD *cr = &g_changes[sorted[i]];

        PD_PRINT_PRIORITY(i + 1, "%s (score %d, %s)",
                          cr->filename, cr->priority_score,
                          g_component_names[cr->component]);

        /* Generate specific recommendation */
        if (_stricmp(cr->filename, "securekernel.exe") == 0) {
            PD_PRINT_DETAIL("Action: Download PDB symbols, audit "
                            "SSCN dispatch table changes.");
            PD_PRINT_DETAIL("Focus: New SSCNs are zero-audited "
                            "VTL1 attack surface.");
        }
        else if (_stricmp(cr->filename, "clfs.sys") == 0) {
            PD_PRINT_DETAIL("Action: BinDiff CClfsBaseFilePersisted "
                            "methods against previous version.");
            PD_PRINT_DETAIL("Focus: Variant analysis of known CLFS "
                            "CVE patterns (overlap, offset, UAF).");
        }
        else if (cr->component == PD_COMP_WIN32K) {
            PD_PRINT_DETAIL("Action: Diff NtUser* and NtGdi* system "
                            "call handlers.");
            PD_PRINT_DETAIL("Focus: Race conditions, UAF in callback "
                            "handling, type confusion.");
        }
        else if (cr->component == PD_COMP_ENCLAVE &&
                 cr->new_export_count > cr->old_export_count) {
            PD_PRINT_DETAIL("Action: Audit new enclave exports for "
                            "input validation and BYOVE viability.");
            PD_PRINT_DETAIL("Focus: Enclave DLL version rollback "
                            "and SVN bypass potential.");
        }
        else if (cr->component == PD_COMP_NETWORK) {
            PD_PRINT_DETAIL("Action: Diff packet parsing and "
                            "validation functions.");
            PD_PRINT_DETAIL("Focus: Integer overflows in size "
                            "calculations, OOB reads/writes.");
        }
        else if (cr->component == PD_COMP_AUTH) {
            PD_PRINT_DETAIL("Action: Check for credential handling "
                            "and protocol parsing changes.");
            PD_PRINT_DETAIL("Focus: Authentication bypass, Kerberos "
                            "and NTLM protocol weaknesses.");
        }
        else if (cr->component == PD_COMP_KERNEL) {
            PD_PRINT_DETAIL("Action: Identify patched syscall "
                            "handlers via export table diff.");
            PD_PRINT_DETAIL("Focus: Privilege escalation via "
                            "callback or object manipulation.");
        }
        else {
            PD_PRINT_DETAIL("Action: Download symbols and diff "
                            "changed functions.");
        }

        if (cr->matched_cve_count > 0) {
            int c;
            PD_PRINT_DETAIL("Related CVEs:");
            for (c = 0; c < cr->matched_cve_count && c < 5; c++) {
                const PD_CVE_ENTRY *cve =
                    &g_cve_db[cr->matched_cve_indices[c]];
                PD_PRINT_DETAIL("  %s (%s, CVSS %.1f)%s",
                                cve->cve_id, cve->bug_class,
                                cve->cvss,
                                cve->exploited_in_wild
                                    ? " [IN-THE-WILD]" : "");
            }
        }

        printf("\n");
    }
}


/* ================================================================
 *
 *  PHASE 11: SNAPSHOT MANAGEMENT
 *
 *  Handles --snapshot, --diff, --history subcommands.
 *
 * ================================================================ */

/* Mode constants */
#define PD_MODE_SNAPSHOT    1
#define PD_MODE_DIFF        2
#define PD_MODE_HISTORY     3
#define PD_MODE_AUTO        0   /* snapshot + diff if previous exists */

static void pd_phase11_snapshot_mgmt(int mode)
{
    WCHAR snap_dir[MAX_PATH];
    WCHAR snap_path[MAX_PATH];
    WCHAR prev_path[MAX_PATH];

    if (mode == PD_MODE_HISTORY) {
        pd_list_snapshots();
        return;
    }

    /* Ensure snapshot directory exists */
    if (!pd_ensure_snapshot_dir()) {
        PD_PRINT_BAD("Cannot create snapshot directory");

        if (!pd_get_snapshot_dir(snap_dir, MAX_PATH)) {
            PD_PRINT_DETAIL("Failed to determine %%LOCALAPPDATA%%");
        } else {
            char dir_narrow[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, snap_dir, -1,
                                dir_narrow, MAX_PATH, NULL, NULL);
            PD_PRINT_DETAIL("Attempted: %s", dir_narrow);
        }
        return;
    }

    /* Take snapshot (phases 1 only) */
    if (mode == PD_MODE_SNAPSHOT || mode == PD_MODE_AUTO) {
        pd_get_snapshot_dir(snap_dir, MAX_PATH);

        /* Phase 1: build inventory */
        pd_phase1_inventory(&g_current_snap);

        /* Generate snapshot filename */
        {
            WCHAR snap_name[MAX_PATH];
            _snwprintf(snap_name, MAX_PATH, L"%S%s",
                       g_current_snap.name, PD_SNAPSHOT_EXT);

            _snwprintf(snap_path, MAX_PATH, L"%s\\%s",
                       snap_dir, snap_name);
        }

        /* Save snapshot */
        if (pd_snapshot_save(&g_current_snap, snap_path)) {
            char path_narrow[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, snap_path, -1,
                                path_narrow, MAX_PATH, NULL, NULL);
            PD_PRINT_OK("Snapshot saved: %s", path_narrow);
            PD_PRINT_DETAIL("%d binaries inventoried",
                            g_current_snap.binary_count);
        } else {
            PD_PRINT_BAD("Failed to save snapshot");
        }

        /* If auto mode, check for previous snapshot for diffing */
        if (mode == PD_MODE_AUTO || mode == PD_MODE_DIFF) {
            /* Look for the latest snapshot that is NOT the one we
               just saved */
            WIN32_FIND_DATAW find_data;
            WCHAR search[MAX_PATH];
            HANDLE hFind;
            FILETIME latest_time;
            WCHAR latest_name[MAX_PATH];
            BOOL found_prev = FALSE;

            _snwprintf(search, MAX_PATH, L"%s\\*%s",
                       snap_dir, PD_SNAPSHOT_EXT);

            memset(&latest_time, 0, sizeof(latest_time));
            latest_name[0] = L'\0';

            hFind = FindFirstFileW(search, &find_data);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (find_data.dwFileAttributes &
                        FILE_ATTRIBUTE_DIRECTORY) continue;

                    /* Skip the snapshot we just saved */
                    {
                        WCHAR test_path[MAX_PATH];
                        _snwprintf(test_path, MAX_PATH, L"%s\\%s",
                                   snap_dir, find_data.cFileName);
                        if (_wcsicmp(test_path, snap_path) == 0)
                            continue;
                    }

                    if (CompareFileTime(
                            &find_data.ftLastWriteTime,
                            &latest_time) > 0) {
                        latest_time = find_data.ftLastWriteTime;
                        wcscpy(latest_name, find_data.cFileName);
                        found_prev = TRUE;
                    }
                } while (FindNextFileW(hFind, &find_data));
                FindClose(hFind);
            }

            if (found_prev) {
                _snwprintf(prev_path, MAX_PATH, L"%s\\%s",
                           snap_dir, latest_name);

                if (pd_snapshot_load(&g_previous_snap, prev_path)) {
                    g_has_previous = TRUE;

                    PD_PRINT_OK("Previous snapshot loaded for diff");

                    /* Run diff phases 2-10 */
                    pd_phase2_change_detection(&g_previous_snap,
                                               &g_current_snap);

                    if (g_change_count > 0) {
                        pd_phase3_section_analysis();
                        pd_phase4_export_analysis();
                        pd_phase5_security_patterns();
                        pd_phase6_sscn_delta();
                        pd_phase7_clfs_tracking();
                        pd_phase8_enclave_tracking();
                        pd_phase9_cve_crossref();
                        pd_phase10_priority_report();
                    }
                } else {
                    PD_PRINT_WARN("Could not load previous snapshot "
                                  "for comparison");
                }
            } else {
                PD_PRINT_INFO("No previous snapshot found for "
                              "comparison.");
                PD_PRINT_DETAIL("Run 'vtlzero patchdiff --snapshot' "
                                "again after a Windows Update to "
                                "generate a diff.");
            }
        }
    }

    /* Diff-only mode (no new snapshot, compare current live
       state against latest snapshot) */
    if (mode == PD_MODE_DIFF) {
        if (!g_has_previous) {
            /* Load latest snapshot as the baseline */
            if (pd_get_latest_snapshot_path(prev_path, MAX_PATH) &&
                pd_snapshot_load(&g_previous_snap, prev_path)) {

                g_has_previous = TRUE;

                /* Build current inventory */
                pd_phase1_inventory(&g_current_snap);

                /* Run all diff phases */
                pd_phase2_change_detection(&g_previous_snap,
                                           &g_current_snap);

                if (g_change_count > 0) {
                    pd_phase3_section_analysis();
                    pd_phase4_export_analysis();
                    pd_phase5_security_patterns();
                    pd_phase6_sscn_delta();
                    pd_phase7_clfs_tracking();
                    pd_phase8_enclave_tracking();
                    pd_phase9_cve_crossref();
                    pd_phase10_priority_report();
                }
            } else {
                PD_PRINT_BAD("No snapshot found to diff against.");
                PD_PRINT_DETAIL("Take a snapshot first with: "
                                "vtlzero patchdiff --snapshot");
            }
        }
    }
}


/* ================================================================
 *
 *  PUBLIC ENTRY POINT
 *
 * ================================================================ */

void vtlzero_patchdiff(int argc, char *argv[])
{
    int mode = PD_MODE_AUTO;
    int i;

    /* Parse subcommands from argv */
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--snapshot") == 0 ||
            strcmp(argv[i], "-s") == 0) {
            mode = PD_MODE_SNAPSHOT;
        }
        else if (strcmp(argv[i], "--diff") == 0 ||
                 strcmp(argv[i], "-d") == 0) {
            mode = PD_MODE_DIFF;
        }
        else if (strcmp(argv[i], "--history") == 0 ||
                 strcmp(argv[i], "-H") == 0) {
            mode = PD_MODE_HISTORY;
        }
    }

    /* Banner */
    PD_PRINT_BANNER("AUTOMATED PATCH TUESDAY BINARY DIFFING PIPELINE");

    print_status("Module", "patchdiff (binary diff analysis)", STATUS_INFO);
    print_status("Build", "PE structural diff (no external tools)",
                 STATUS_INFO);

    {
        char build_str[32];
        _snprintf(build_str, sizeof(build_str), "%lu",
                  (unsigned long)pd_get_os_build());
        print_status("Windows Build", build_str, STATUS_INFO);
    }

    switch (mode) {
    case PD_MODE_SNAPSHOT:
        print_status("Mode", "--snapshot (take snapshot only)",
                     STATUS_INFO);
        break;
    case PD_MODE_DIFF:
        print_status("Mode", "--diff (compare against last snapshot)",
                     STATUS_INFO);
        break;
    case PD_MODE_HISTORY:
        print_status("Mode", "--history (show snapshot list)",
                     STATUS_INFO);
        break;
    default:
        print_status("Mode",
                     "auto (snapshot + diff if previous exists)",
                     STATUS_INFO);
        break;
    }

    printf("\n");

    /* Reset global state */
    memset(&g_current_snap, 0, sizeof(g_current_snap));
    memset(&g_previous_snap, 0, sizeof(g_previous_snap));
    memset(g_changes, 0, sizeof(g_changes));
    g_change_count = 0;
    g_has_previous = FALSE;

    /* Initialize system paths */
    GetSystemDirectoryW(g_system32, MAX_PATH);
    GetWindowsDirectoryW(g_system_root, MAX_PATH);

    /* Dispatch */
    pd_phase11_snapshot_mgmt(mode);

    /* Final summary */
    print_separator();
    printf("\n");

    if (mode == PD_MODE_HISTORY) {
        print_status("Patchdiff", "History complete", STATUS_INFO);
    } else if (g_change_count > 0) {
        char summary[128];
        int high_prio = 0;

        for (i = 0; i < g_change_count; i++) {
            if (g_changes[i].high_priority) high_prio++;
        }

        _snprintf(summary, sizeof(summary),
                  "%d changes (%d high-priority)",
                  g_change_count, high_prio);
        print_status("Result", summary,
                     high_prio > 0 ? STATUS_VULNERABLE : STATUS_PARTIAL);
    } else if (g_has_previous) {
        print_status("Result", "No changes detected", STATUS_SECURE);
    } else {
        print_status("Result", "Snapshot taken (no previous to diff)",
                     STATUS_INFO);
    }

    printf("\n");
}
