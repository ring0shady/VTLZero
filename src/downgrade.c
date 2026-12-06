/*
 * downgrade.c - VBS Downgrade Attack Detection & Disablement Assessment
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs six-phase analysis of VBS downgrade attack indicators and
 * disablement feasibility:
 *   1. VBS Configuration Integrity (WMI DeviceGuard state)
 *   2. UEFI Lock and Mandatory Flag Assessment
 *   3. Windows Downdate Indicators (CVE-2024-21302 / CVE-2024-38202)
 *   4. BlackLotus Bootkit Indicators (CVE-2022-21894)
 *   5. KB5042562 Rollback Protection Assessment
 *   6. VBS Disablement Methods Assessment (9 methods)
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 downgrade.c output.c /link advapi32.lib
 *          kernel32.lib version.lib iphlpapi.lib
 *
 * For standalone test binary, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE downgrade.c output.c
 *          /link advapi32.lib kernel32.lib version.lib iphlpapi.lib
 *
 * Requires: Windows SDK, elevation (admin), no kernel driver
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ntapi.h"
#include "output.h"
#include "downgrade.h"

/* ================================================================
 * CONSOLE COLOR DEFINITIONS
 *
 * ANSI escape codes for colored output within module-specific
 * formatting. The centralized output module (output.h) uses
 * Windows Console API; these supplement for inline formatting.
 * ================================================================ */

#define CLR_RESET    "\033[0m"
#define CLR_BOLD     "\033[1m"
#define CLR_DIM      "\033[0;90m"
#define CLR_RED      "\033[1;31m"
#define CLR_GREEN    "\033[1;32m"
#define CLR_YELLOW   "\033[1;33m"
#define CLR_BLUE     "\033[1;34m"
#define CLR_MAGENTA  "\033[1;35m"
#define CLR_CYAN     "\033[1;36m"
#define CLR_WHITE    "\033[1;37m"

/* Semantic color aliases */
#define CLR_OK       CLR_GREEN
#define CLR_WARN     CLR_YELLOW
#define CLR_BAD      CLR_RED
#define CLR_INFO     CLR_WHITE
#define CLR_DETAIL   CLR_DIM
#define CLR_SECTION  CLR_CYAN

/* ================================================================
 * INLINE OUTPUT HELPERS
 *
 * Used alongside the centralized output module for detailed
 * findings within phases. The module-specific macros respect
 * g_no_color (declared in output.h).
 * ================================================================ */

#define DG_OK(fmt, ...) do { \
    if (!g_no_color) printf(CLR_OK); \
    printf("    [+] " fmt, ##__VA_ARGS__); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n"); \
} while(0)

#define DG_WARN(fmt, ...) do { \
    if (!g_no_color) printf(CLR_WARN); \
    printf("    [!] " fmt, ##__VA_ARGS__); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n"); \
} while(0)

#define DG_BAD(fmt, ...) do { \
    if (!g_no_color) printf(CLR_BAD); \
    printf("    [-] " fmt, ##__VA_ARGS__); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n"); \
} while(0)

#define DG_INFO(fmt, ...) do { \
    if (!g_no_color) printf(CLR_INFO); \
    printf("    [*] " fmt, ##__VA_ARGS__); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n"); \
} while(0)

#define DG_DETAIL(fmt, ...) do { \
    if (!g_no_color) printf(CLR_DETAIL); \
    printf("        " fmt, ##__VA_ARGS__); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n"); \
} while(0)

#define DG_SECTION(msg) do { \
    if (!g_no_color) printf(CLR_SECTION); \
    printf("\n    --- %s ---", (msg)); \
    if (!g_no_color) printf(CLR_RESET); \
    printf("\n\n"); \
} while(0)


/* ================================================================
 * FINDING TRACKER
 *
 * Collects findings across all six phases for final assessment.
 * ================================================================ */

typedef enum _DG_SEVERITY {
    DG_SEV_INFO     = 0,
    DG_SEV_LOW      = 1,
    DG_SEV_MEDIUM   = 2,
    DG_SEV_HIGH     = 3,
    DG_SEV_CRITICAL = 4
} DG_SEVERITY;

typedef struct _DG_FINDING {
    DG_SEVERITY  severity;
    const char  *title;
    const char  *detail;
    int          phase;
} DG_FINDING;

#define DG_MAX_FINDINGS 64

/*
 * Severity label string lookup for output module integration.
 */
static const char *dg_severity_str(DG_SEVERITY sev)
{
    switch (sev) {
    case DG_SEV_INFO:     return "INFO";
    case DG_SEV_LOW:      return "LOW";
    case DG_SEV_MEDIUM:   return "MEDIUM";
    case DG_SEV_HIGH:     return "HIGH";
    case DG_SEV_CRITICAL: return "CRITICAL";
    default:              return "UNKNOWN";
    }
}


/* ================================================================
 * VBS SECURITY SERVICE IDS
 *
 * From Win32_DeviceGuard WMI class documentation.
 * SecurityServicesConfigured / SecurityServicesRunning values.
 * ================================================================ */

#define DG_SVC_CREDGUARD    1
#define DG_SVC_HVCI         2
#define DG_SVC_SYSGUARD     3
#define DG_SVC_SMM_FW_MEAS  4

/*
 * AvailableSecurityProperties bitmask values.
 */
#define DG_PROP_HYPERVISOR        1
#define DG_PROP_SECUREBOOT        2
#define DG_PROP_DMA_PROTECTION    3
#define DG_PROP_SECURE_MEM_OVERW  4
#define DG_PROP_NX_PROTECTION     5
#define DG_PROP_SMM_MITIGATIONS   6
#define DG_PROP_MBEC              7
#define DG_PROP_APIC_VIRT         8


/* ================================================================
 * ANALYSIS STATE
 *
 * Per-run state threaded through all six phases.
 * ================================================================ */

typedef struct _DG_ANALYSIS_STATE {
    /* Elevation and privilege */
    BOOL    is_elevated;

    /* Phase 1: VBS Configuration Integrity */
    DWORD   vbs_status;              /* 0=not enabled, 1=enabled not running, 2=running */
    BOOL    vbs_status_queried;

    DWORD   services_configured[8];  /* SecurityServicesConfigured values */
    int     services_configured_count;

    DWORD   services_running[8];     /* SecurityServicesRunning values */
    int     services_running_count;

    DWORD   available_properties[16]; /* AvailableSecurityProperties values */
    int     available_properties_count;

    BOOL    services_mismatch;       /* configured != running */

    /* Phase 2: UEFI Lock and Mandatory */
    BOOL    uefi_lock_present;
    DWORD   uefi_lock_value;         /* 0 or 1 */
    BOOL    mandatory_present;
    DWORD   mandatory_value;         /* 0 or 1 */
    BOOL    vbs_enabled_reg;         /* EnableVirtualizationBasedSecurity = 1 */
    DWORD   platform_security;       /* RequirePlatformSecurityFeatures */
    BOOL    platform_security_present;

    /* Phase 3: Windows Downdate indicators */
    BOOL    poqexec_cmdline_suspicious;
    BOOL    pending_xml_suspicious;
    BOOL    pending_xml_found_outside;
    BOOL    ci_dll_vulnerable;
    char    ci_dll_version[64];
    BOOL    securekernel_suspicious;
    char    securekernel_version[64];
    BOOL    skci_suspicious;
    char    skci_version[64];
    BOOL    poqexec_unsigned_found;

    /* Phase 4: BlackLotus indicators */
    BOOL    esp_grubx64_found;
    BOOL    esp_bootload_found;
    BOOL    esp_system32_found;
    BOOL    vbspolicydisable_found;
    BOOL    measuredboot_suspicious;
    BOOL    wtc_cert_found;          /* "When They Cry CA" */
    BOOL    wdboot_suspicious;
    BOOL    wdfilter_suspicious;
    BOOL    hvci_disabled_reg;
    BOOL    winlogon_port80;

    /* Phase 5: KB5042562 rollback protection */
    BOOL    skusipolicy_deployed;
    BOOL    policy_event_found;

    /* Phase 6: Disablement methods feasibility */
    BOOL    hypervisor_launch_off;   /* bcdedit hypervisorlaunchtype */
    BOOL    gp_vbs_disabled;         /* Group Policy disabling VBS */
    BOOL    secure_boot_enabled;

    /* BCD store data */
    DWORD   bcd_hypervisorlaunchtype; /* 0=off, 1=auto */
    BOOL    bcd_queried;

    /* Findings */
    DG_FINDING findings[DG_MAX_FINDINGS];
    int        finding_count;
} DG_ANALYSIS_STATE;


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static BOOL  dg_check_elevation(void);
static void  dg_add_finding(DG_ANALYSIS_STATE *s, int phase,
                            DG_SEVERITY sev, const char *title,
                            const char *detail);

static BOOL  dg_read_reg_dword(HKEY hRoot, const WCHAR *subkey,
                               const WCHAR *valueName, DWORD *out);
static BOOL  dg_read_reg_string(HKEY hRoot, const WCHAR *subkey,
                                const WCHAR *valueName, WCHAR *out,
                                DWORD cchOut);
static BOOL  dg_read_reg_multi_dword(HKEY hRoot, const WCHAR *subkey,
                                     const WCHAR *valueName,
                                     DWORD *out, int maxCount,
                                     int *actualCount);
static BOOL  dg_file_exists(const WCHAR *path);
static BOOL  dg_get_file_version(const WCHAR *path, char *verBuf,
                                 DWORD cchBuf);
static BOOL  dg_check_file_size_nonzero(const WCHAR *path);

static void  dg_phase1_vbs_config_integrity(DG_ANALYSIS_STATE *s);
static void  dg_phase2_uefi_lock_mandatory(DG_ANALYSIS_STATE *s);
static void  dg_phase3_downdate_indicators(DG_ANALYSIS_STATE *s);
static void  dg_phase4_blacklotus_indicators(DG_ANALYSIS_STATE *s);
static void  dg_phase5_rollback_protection(DG_ANALYSIS_STATE *s);
static void  dg_phase6_disablement_methods(DG_ANALYSIS_STATE *s);
static void  dg_print_findings_summary(DG_ANALYSIS_STATE *s);


/* ================================================================
 * UTILITY FUNCTIONS
 * ================================================================ */

/*
 * dg_check_elevation
 *
 * Returns TRUE if the current process is running elevated (admin).
 */
static BOOL dg_check_elevation(void)
{
    BOOL    elevated = FALSE;
    HANDLE  hToken   = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD           cbSize = sizeof(elev);

        if (GetTokenInformation(hToken, TokenElevation,
                                &elev, sizeof(elev), &cbSize)) {
            elevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }

    return elevated;
}

/*
 * dg_add_finding
 *
 * Records a finding for the final security assessment.
 */
static void dg_add_finding(DG_ANALYSIS_STATE *s, int phase,
                           DG_SEVERITY sev, const char *title,
                           const char *detail)
{
    if (!s || s->finding_count >= DG_MAX_FINDINGS)
        return;

    s->findings[s->finding_count].severity = sev;
    s->findings[s->finding_count].title    = title;
    s->findings[s->finding_count].detail   = detail;
    s->findings[s->finding_count].phase    = phase;
    s->finding_count++;
}

/*
 * dg_read_reg_dword
 *
 * Reads a DWORD value from the registry.
 * Returns TRUE on success, FALSE on any error.
 */
static BOOL dg_read_reg_dword(HKEY hRoot, const WCHAR *subkey,
                              const WCHAR *valueName, DWORD *out)
{
    HKEY    hKey   = NULL;
    DWORD   cbData = sizeof(DWORD);
    DWORD   dwType = 0;
    LONG    rc;

    if (!out) return FALSE;

    rc = RegOpenKeyExW(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    rc = RegQueryValueExW(hKey, valueName, NULL, &dwType,
                          (LPBYTE)out, &cbData);
    RegCloseKey(hKey);

    return (rc == ERROR_SUCCESS && dwType == REG_DWORD);
}

/*
 * dg_read_reg_string
 *
 * Reads a REG_SZ or REG_EXPAND_SZ value from the registry.
 * Returns TRUE on success, FALSE on any error.
 */
static BOOL dg_read_reg_string(HKEY hRoot, const WCHAR *subkey,
                               const WCHAR *valueName, WCHAR *out,
                               DWORD cchOut)
{
    HKEY    hKey   = NULL;
    DWORD   cbData = cchOut * sizeof(WCHAR);
    DWORD   dwType = 0;
    LONG    rc;

    if (!out || cchOut == 0) return FALSE;
    out[0] = L'\0';

    rc = RegOpenKeyExW(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    rc = RegQueryValueExW(hKey, valueName, NULL, &dwType,
                          (LPBYTE)out, &cbData);
    RegCloseKey(hKey);

    if (rc != ERROR_SUCCESS)
        return FALSE;

    if (dwType != REG_SZ && dwType != REG_EXPAND_SZ)
        return FALSE;

    /* Ensure null termination */
    if (cbData >= cchOut * sizeof(WCHAR))
        out[cchOut - 1] = L'\0';

    return TRUE;
}

/*
 * dg_read_reg_multi_dword
 *
 * Reads a REG_BINARY or REG_MULTI_SZ value from the registry and
 * interprets it as an array of DWORDs. Used for
 * SecurityServicesConfigured / SecurityServicesRunning which are
 * stored as REG_DWORD arrays in the DeviceGuard WMI-backed registry.
 *
 * Also handles REG_DWORD (single value) for compatibility.
 */
static BOOL dg_read_reg_multi_dword(HKEY hRoot, const WCHAR *subkey,
                                    const WCHAR *valueName,
                                    DWORD *out, int maxCount,
                                    int *actualCount)
{
    HKEY    hKey   = NULL;
    BYTE    buf[256];
    DWORD   cbData = sizeof(buf);
    DWORD   dwType = 0;
    LONG    rc;
    int     i;

    if (!out || !actualCount || maxCount <= 0)
        return FALSE;

    *actualCount = 0;

    rc = RegOpenKeyExW(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    rc = RegQueryValueExW(hKey, valueName, NULL, &dwType,
                          buf, &cbData);
    RegCloseKey(hKey);

    if (rc != ERROR_SUCCESS)
        return FALSE;

    if (dwType == REG_DWORD && cbData == sizeof(DWORD)) {
        out[0] = *(DWORD *)buf;
        *actualCount = 1;
        return TRUE;
    }

    if (dwType == REG_BINARY && cbData >= sizeof(DWORD)) {
        int count = (int)(cbData / sizeof(DWORD));
        if (count > maxCount) count = maxCount;
        for (i = 0; i < count; i++) {
            out[i] = ((DWORD *)buf)[i];
        }
        *actualCount = count;
        return TRUE;
    }

    return FALSE;
}

/*
 * dg_file_exists
 *
 * Returns TRUE if a file exists at the given path.
 */
static BOOL dg_file_exists(const WCHAR *path)
{
    DWORD attr;
    if (!path) return FALSE;
    attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES &&
            !(attr & FILE_ATTRIBUTE_DIRECTORY));
}

/*
 * dg_dir_exists
 *
 * Returns TRUE if a directory exists at the given path.
 */
static BOOL dg_dir_exists(const WCHAR *path)
{
    DWORD attr;
    if (!path) return FALSE;
    attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES &&
            (attr & FILE_ATTRIBUTE_DIRECTORY));
}

/*
 * dg_check_file_size_nonzero
 *
 * Returns TRUE if the file exists and has non-zero size.
 */
static BOOL dg_check_file_size_nonzero(const WCHAR *path)
{
    HANDLE hFile;
    LARGE_INTEGER fileSize;

    if (!path) return FALSE;

    hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    if (!GetFileSizeEx(hFile, &fileSize)) {
        CloseHandle(hFile);
        return FALSE;
    }

    CloseHandle(hFile);
    return (fileSize.QuadPart > 0);
}

/*
 * dg_get_file_version
 *
 * Retrieves the file version string from a PE's version resource.
 * Returns TRUE on success with version written to verBuf.
 */
static BOOL dg_get_file_version(const WCHAR *path, char *verBuf,
                                DWORD cchBuf)
{
    DWORD  dwHandle = 0;
    DWORD  dwSize;
    BYTE  *pData    = NULL;
    VS_FIXEDFILEINFO *pFileInfo = NULL;
    UINT   uLen     = 0;
    BOOL   result   = FALSE;

    if (!path || !verBuf || cchBuf == 0)
        return FALSE;

    verBuf[0] = '\0';

    dwSize = GetFileVersionInfoSizeW(path, &dwHandle);
    if (dwSize == 0)
        return FALSE;

    pData = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwSize);
    if (!pData)
        return FALSE;

    if (!GetFileVersionInfoW(path, dwHandle, dwSize, pData)) {
        HeapFree(GetProcessHeap(), 0, pData);
        return FALSE;
    }

    if (VerQueryValueW(pData, L"\\", (LPVOID *)&pFileInfo, &uLen)) {
        if (pFileInfo && uLen >= sizeof(VS_FIXEDFILEINFO)) {
            _snprintf(verBuf, cchBuf, "%u.%u.%u.%u",
                      (unsigned)(pFileInfo->dwFileVersionMS >> 16),
                      (unsigned)(pFileInfo->dwFileVersionMS & 0xFFFF),
                      (unsigned)(pFileInfo->dwFileVersionLS >> 16),
                      (unsigned)(pFileInfo->dwFileVersionLS & 0xFFFF));
            verBuf[cchBuf - 1] = '\0';
            result = TRUE;
        }
    }

    HeapFree(GetProcessHeap(), 0, pData);
    return result;
}

/*
 * dg_wchar_to_narrow
 *
 * Converts a wide string to narrow (ANSI/UTF-8) for display.
 */
static void dg_wchar_to_narrow(const WCHAR *src, char *dst, int dstLen)
{
    if (!src || !dst || dstLen <= 0) return;
    WideCharToMultiByte(CP_ACP, 0, src, -1, dst, dstLen, NULL, NULL);
    dst[dstLen - 1] = '\0';
}

/*
 * dg_service_name
 *
 * Returns the name string for a DeviceGuard security service ID.
 */
static const char *dg_service_name(DWORD svcId)
{
    switch (svcId) {
    case 0: return "None";
    case 1: return "Credential Guard";
    case 2: return "HVCI (Hypervisor-Enforced Code Integrity)";
    case 3: return "System Guard Secure Launch";
    case 4: return "SMM Firmware Measurement";
    default: return "Unknown Service";
    }
}

/*
 * dg_property_name
 *
 * Returns the name string for a DeviceGuard AvailableSecurityProperties ID.
 */
static const char *dg_property_name(DWORD propId)
{
    switch (propId) {
    case 1: return "Hypervisor Support";
    case 2: return "Secure Boot";
    case 3: return "DMA Protection";
    case 4: return "Secure Memory Overwrite";
    case 5: return "NX Protections";
    case 6: return "SMM Mitigations";
    case 7: return "Mode-Based Execution Control (MBEC)";
    case 8: return "APIC Virtualization";
    default: return "Unknown Property";
    }
}

/*
 * dg_check_service_in_list
 *
 * Returns TRUE if the given service ID is in the DWORD array.
 */
static BOOL dg_check_service_in_list(const DWORD *list, int count,
                                     DWORD svcId)
{
    int i;
    for (i = 0; i < count; i++) {
        if (list[i] == svcId)
            return TRUE;
    }
    return FALSE;
}

/*
 * dg_get_esp_drive_letter
 *
 * Attempts to find the EFI System Partition mount point.
 * On most systems, the ESP is not assigned a drive letter by default.
 * We try common assignments and the standard mountvol approach.
 * Returns the drive letter (e.g., 'S') or 0 if not found.
 *
 * Also checks if the ESP can be located via standard paths.
 */
static char dg_get_esp_drive_letter(void)
{
    char letter;
    WCHAR path[8];
    DWORD driveType;

    /*
     * Try common ESP mount letters used by administrators.
     * Windows doesn't mount ESP by default; this checks if
     * an admin has mounted it for inspection.
     */
    for (letter = 'S'; letter >= 'A'; letter--) {
        if (letter == 'C' || letter == 'D')
            continue;

        _snwprintf(path, 8, L"%c:\\", letter);
        driveType = GetDriveTypeW(path);

        if (driveType == DRIVE_FIXED) {
            /* Check if it has EFI directory structure */
            WCHAR efiDir[32];
            _snwprintf(efiDir, 32, L"%c:\\EFI", letter);
            if (dg_dir_exists(efiDir)) {
                return letter;
            }
        }
    }

    return 0;
}

/*
 * dg_version_compare
 *
 * Compares two version strings "a.b.c.d".
 * Returns: -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
 */
static int dg_version_compare(const char *v1, const char *v2)
{
    unsigned a1, b1, c1, d1;
    unsigned a2, b2, c2, d2;

    if (!v1 || !v2) return 0;

    if (sscanf(v1, "%u.%u.%u.%u", &a1, &b1, &c1, &d1) != 4)
        return 0;
    if (sscanf(v2, "%u.%u.%u.%u", &a2, &b2, &c2, &d2) != 4)
        return 0;

    if (a1 != a2) return (a1 < a2) ? -1 : 1;
    if (b1 != b2) return (b1 < b2) ? -1 : 1;
    if (c1 != c2) return (c1 < c2) ? -1 : 1;
    if (d1 != d2) return (d1 < d2) ? -1 : 1;

    return 0;
}

/*
 * dg_check_event_log
 *
 * Searches a Windows Event Log channel for events matching a given
 * event ID. Returns TRUE if at least one matching event is found.
 *
 * Uses the legacy Event Logging API (OpenEventLog/ReadEventLog)
 * for maximum compatibility.
 */
static BOOL dg_check_event_log(const WCHAR *logName, DWORD eventId)
{
    HANDLE hLog;
    BYTE   buf[4096];
    DWORD  dwRead       = 0;
    DWORD  dwNeeded     = 0;
    BOOL   found        = FALSE;

    if (!logName) return FALSE;

    hLog = OpenEventLogW(NULL, logName);
    if (!hLog)
        return FALSE;

    /*
     * Read events backwards (newest first) for efficiency.
     * We only need to find one matching event.
     */
    while (ReadEventLogW(hLog,
                         EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ,
                         0, buf, sizeof(buf),
                         &dwRead, &dwNeeded)) {
        BYTE *p   = buf;
        BYTE *end = buf + dwRead;

        while (p < end) {
            EVENTLOGRECORD *rec = (EVENTLOGRECORD *)p;
            if (rec->Length == 0) break;

            if (rec->EventID == (DWORD)eventId ||
                (rec->EventID & 0xFFFF) == (eventId & 0xFFFF)) {
                found = TRUE;
                break;
            }

            p += rec->Length;
        }

        if (found) break;
    }

    CloseEventLog(hLog);
    return found;
}

/*
 * dg_check_tcp_connection_pid
 *
 * Checks if a process with the given name has established TCP
 * connections to the specified remote port.
 *
 * Uses GetExtendedTcpTable (iphlpapi.dll) loaded dynamically.
 * Returns TRUE if matching connections found.
 */

/* MIB_TCPROW_OWNER_PID definition for dynamic loading */
typedef struct _DG_MIB_TCPROW_OWNER_PID {
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
    DWORD dwOwningPid;
} DG_MIB_TCPROW_OWNER_PID;

typedef struct _DG_MIB_TCPTABLE_OWNER_PID {
    DWORD                    dwNumEntries;
    DG_MIB_TCPROW_OWNER_PID table[1];
} DG_MIB_TCPTABLE_OWNER_PID;

/* TCP_TABLE_OWNER_PID_ALL = 5 */
#define DG_TCP_TABLE_OWNER_PID_ALL 5

/* MIB_TCP_STATE_ESTAB = 5 */
#define DG_MIB_TCP_STATE_ESTAB 5

typedef DWORD (WINAPI *PFN_GetExtendedTcpTable)(
    PVOID  pTcpTable,
    PDWORD pdwSize,
    BOOL   bOrder,
    ULONG  ulAf,
    int    TableClass,
    ULONG  Reserved
);

/*
 * dg_find_pid_by_name
 *
 * Returns the PID of the first process matching the given name,
 * or 0 if not found. Uses NtQuerySystemInformation.
 */
static DWORD dg_find_pid_by_name(const WCHAR *processName)
{
    HMODULE hNtdll;
    PFN_NtQuerySystemInformation pfnNtQuery;
    PVOID    buf     = NULL;
    ULONG    bufSize = 0x40000;
    NTSTATUS status;
    DWORD    pid     = 0;

    if (!processName) return 0;

    hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return 0;

    pfnNtQuery = (PFN_NtQuerySystemInformation)
        GetProcAddress(hNtdll, "NtQuerySystemInformation");
    if (!pfnNtQuery) return 0;

    for (;;) {
        buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bufSize);
        if (!buf) return 0;

        status = pfnNtQuery(
            (SYSTEM_INFORMATION_CLASS)5, /* SystemProcessInformation */
            buf, bufSize, &bufSize);

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            HeapFree(GetProcessHeap(), 0, buf);
            bufSize *= 2;
            if (bufSize > 0x2000000) return 0; /* 32 MB safety */
            continue;
        }
        break;
    }

    if (NT_SUCCESS(status)) {
        BYTE *p = (BYTE *)buf;
        for (;;) {
            /* Minimal struct: first 4 bytes = NextEntryOffset,
             * ImageName at offset determined by platform.
             * We use the well-known offsets for SYSTEM_PROCESS_INFORMATION. */
            ULONG nextOffset = *(ULONG *)p;

            /* ImageName is a UNICODE_STRING at a known offset.
             * On x64: offset 0x38 (after several LARGE_INTEGERs).
             * We use a simplified approach with pointer arithmetic. */

            /* The ImageName field offset varies by architecture.
             * Use the struct layout from ntapi.h / credguard.c. */
            typedef struct {
                ULONG           NextEntryOffset;
                ULONG           NumberOfThreads;
                LARGE_INTEGER   _reserved[3];
                LARGE_INTEGER   CreateTime;
                LARGE_INTEGER   UserTime;
                LARGE_INTEGER   KernelTime;
                USHORT          NameLength;
                USHORT          NameMaxLength;
                PWSTR           NameBuffer;
            } DG_PROC_INFO_MINI;

            DG_PROC_INFO_MINI *proc = (DG_PROC_INFO_MINI *)p;

            if (proc->NameBuffer && proc->NameLength > 0) {
                if (_wcsicmp(proc->NameBuffer, processName) == 0) {
                    /* UniqueProcessId is at a known offset after ImageName.
                     * On x64 it's the HANDLE after BasePriority. */
                    /* Use safer approach: scan by name, get PID from
                     * offset 0x50 (x64) or use handle count area. */
                    /* For robustness, use the well-known offset for
                     * UniqueProcessId in SYSTEM_PROCESS_INFORMATION.
                     * On x64: offset after ImageName UNICODE_STRING. */

                    /* Actually, the simplest reliable approach on both
                     * x86 and x64 is to read UniqueProcessId from the
                     * known struct offset. For this module's purposes,
                     * we use CreateToolhelp32Snapshot as a fallback. */
                    pid = 0; /* Will use toolhelp below */
                    break;
                }
            }

            if (nextOffset == 0) break;
            p += nextOffset;
        }
    }

    HeapFree(GetProcessHeap(), 0, buf);

    /*
     * Fallback: use CreateToolhelp32Snapshot for reliable PID lookup.
     * This is simpler and works on all architectures.
     */
    if (pid == 0) {
        HANDLE hSnap;
        PROCESSENTRY32W pe;

        hSnap = CreateToolhelp32Snapshot(0x00000002 /* TH32CS_SNAPPROCESS */,
                                        0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe)) {
                do {
                    if (_wcsicmp(pe.szExeFile, processName) == 0) {
                        pid = pe.th32ProcessID;
                        break;
                    }
                } while (Process32NextW(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }
    }

    return pid;
}

static BOOL dg_check_tcp_connection_pid(DWORD targetPid,
                                        DWORD remotePort)
{
    HMODULE hIphlp;
    PFN_GetExtendedTcpTable pfnGetExtTcp;
    DG_MIB_TCPTABLE_OWNER_PID *pTable = NULL;
    DWORD   dwSize = 0;
    DWORD   dwRet;
    BOOL    found  = FALSE;
    DWORD   i;

    if (targetPid == 0) return FALSE;

    hIphlp = LoadLibraryA("iphlpapi.dll");
    if (!hIphlp) return FALSE;

    pfnGetExtTcp = (PFN_GetExtendedTcpTable)
        GetProcAddress(hIphlp, "GetExtendedTcpTable");
    if (!pfnGetExtTcp) {
        FreeLibrary(hIphlp);
        return FALSE;
    }

    /* First call to get required size */
    dwRet = pfnGetExtTcp(NULL, &dwSize, FALSE, AF_INET,
                         DG_TCP_TABLE_OWNER_PID_ALL, 0);
    if (dwRet != ERROR_INSUFFICIENT_BUFFER && dwRet != NO_ERROR) {
        FreeLibrary(hIphlp);
        return FALSE;
    }

    pTable = (DG_MIB_TCPTABLE_OWNER_PID *)
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwSize);
    if (!pTable) {
        FreeLibrary(hIphlp);
        return FALSE;
    }

    dwRet = pfnGetExtTcp(pTable, &dwSize, FALSE, AF_INET,
                         DG_TCP_TABLE_OWNER_PID_ALL, 0);
    if (dwRet == NO_ERROR) {
        for (i = 0; i < pTable->dwNumEntries; i++) {
            DG_MIB_TCPROW_OWNER_PID *row = &pTable->table[i];

            if (row->dwOwningPid == targetPid &&
                row->dwState == DG_MIB_TCP_STATE_ESTAB) {
                /* dwRemotePort is in network byte order */
                DWORD rport = ((row->dwRemotePort & 0xFF) << 8) |
                              ((row->dwRemotePort >> 8) & 0xFF);
                if (rport == remotePort) {
                    found = TRUE;
                    break;
                }
            }
        }
    }

    HeapFree(GetProcessHeap(), 0, pTable);
    FreeLibrary(hIphlp);
    return found;
}

/*
 * dg_get_windir
 *
 * Returns the Windows directory (e.g., "C:\Windows").
 */
static BOOL dg_get_windir(WCHAR *buf, DWORD cchBuf)
{
    UINT len = GetWindowsDirectoryW(buf, cchBuf);
    return (len > 0 && len < cchBuf);
}

/*
 * dg_get_system32
 *
 * Returns the System32 directory path.
 */
static BOOL dg_get_system32(WCHAR *buf, DWORD cchBuf)
{
    UINT len = GetSystemDirectoryW(buf, cchBuf);
    return (len > 0 && len < cchBuf);
}


/* ================================================================
 * PHASE 1: VBS CONFIGURATION INTEGRITY
 *
 * Queries DeviceGuard registry keys (WMI-backed) to determine
 * VBS activation status and service configuration consistency.
 * ================================================================ */

static void dg_phase1_vbs_config_integrity(DG_ANALYSIS_STATE *s)
{
    static const WCHAR *kDeviceGuard =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
        L"\\DeviceGuard";

    DWORD vbsStatus = 0;
    int   i;

    print_header("PHASE 1: VBS CONFIGURATION INTEGRITY");
    print_progress("Querying VBS configuration state");

    /* ---- VirtualizationBasedSecurityStatus ---- */
    DG_SECTION("VBS Activation Status");

    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuard,
                          L"VirtualizationBasedSecurityStatus",
                          &vbsStatus)) {
        s->vbs_status         = vbsStatus;
        s->vbs_status_queried = TRUE;

        switch (vbsStatus) {
        case 0:
            print_status("VBS Status", "Not Enabled (0)",
                         STATUS_VULNERABLE);
            DG_DETAIL("VBS is not configured on this system");
            dg_add_finding(s, 1, DG_SEV_HIGH,
                "VBS is not enabled",
                "Virtualization-Based Security is not configured "
                "on this system. All VBS-dependent protections "
                "(HVCI, Credential Guard, System Guard) are "
                "unavailable.");
            break;

        case 1:
            print_status("VBS Status",
                         "Enabled but NOT RUNNING (1)",
                         STATUS_VULNERABLE);
            print_finding("CRITICAL",
                "VBS configured but not running",
                "VirtualizationBasedSecurityStatus = 1 indicates "
                "VBS is enabled in configuration but the hypervisor "
                "is NOT actively enforcing protections. This is the "
                "STRONGEST tamper indicator, suggesting VBS may have "
                "been disabled through a downgrade attack, boot "
                "configuration manipulation, or hardware "
                "virtualization being turned off.");
            dg_add_finding(s, 1, DG_SEV_CRITICAL,
                "VBS configured but not running (status=1)",
                "Strongest tamper indicator. VBS is enabled in "
                "configuration but the hypervisor is not enforcing "
                "protections. Investigate for downgrade attacks, "
                "boot tampering, or BIOS virtualization disable.");
            break;

        case 2:
            print_status("VBS Status", "Running (2)", STATUS_SECURE);
            DG_OK("VBS hypervisor is actively enforcing protections");
            break;

        default:
            print_status("VBS Status", "Unknown value",
                         STATUS_PARTIAL);
            {
                char buf[64];
                _snprintf(buf, sizeof(buf),
                          "Unexpected VBS status value: %lu",
                          (unsigned long)vbsStatus);
                DG_WARN("%s", buf);
            }
            break;
        }
    } else {
        print_status("VBS Status", "Not configured (key absent)",
                     STATUS_VULNERABLE);
        DG_DETAIL("DeviceGuard registry key or "
                  "VirtualizationBasedSecurityStatus value not found");
        s->vbs_status         = 0;
        s->vbs_status_queried = FALSE;
        dg_add_finding(s, 1, DG_SEV_HIGH,
            "VBS configuration not found",
            "The DeviceGuard registry key does not contain "
            "VirtualizationBasedSecurityStatus. VBS may never "
            "have been configured on this system.");
    }

    /* ---- SecurityServicesConfigured vs SecurityServicesRunning ---- */
    DG_SECTION("Security Services Configuration");

    {
        BOOL gotConfigured = dg_read_reg_multi_dword(
            HKEY_LOCAL_MACHINE, kDeviceGuard,
            L"SecurityServicesConfigured",
            s->services_configured, 8,
            &s->services_configured_count);

        BOOL gotRunning = dg_read_reg_multi_dword(
            HKEY_LOCAL_MACHINE, kDeviceGuard,
            L"SecurityServicesRunning",
            s->services_running, 8,
            &s->services_running_count);

        if (gotConfigured) {
            DG_INFO("SecurityServicesConfigured (%d values):",
                    s->services_configured_count);
            for (i = 0; i < s->services_configured_count; i++) {
                DG_DETAIL("  [%d] %s (ID=%lu)", i,
                          dg_service_name(s->services_configured[i]),
                          (unsigned long)s->services_configured[i]);
            }
        } else {
            DG_WARN("SecurityServicesConfigured: not found or empty");
        }

        if (gotRunning) {
            DG_INFO("SecurityServicesRunning (%d values):",
                    s->services_running_count);
            for (i = 0; i < s->services_running_count; i++) {
                DG_DETAIL("  [%d] %s (ID=%lu)", i,
                          dg_service_name(s->services_running[i]),
                          (unsigned long)s->services_running[i]);
            }
        } else {
            DG_WARN("SecurityServicesRunning: not found or empty");
        }

        /* Mismatch detection */
        if (gotConfigured && gotRunning) {
            BOOL mismatch = FALSE;

            /* Check: every configured service should be running */
            for (i = 0; i < s->services_configured_count; i++) {
                if (s->services_configured[i] == 0) continue;
                if (!dg_check_service_in_list(
                        s->services_running,
                        s->services_running_count,
                        s->services_configured[i])) {
                    mismatch = TRUE;
                    {
                        char detail[256];
                        _snprintf(detail, sizeof(detail),
                            "%s is configured but NOT running",
                            dg_service_name(
                                s->services_configured[i]));
                        DG_BAD("%s", detail);
                    }
                }
            }

            if (mismatch) {
                s->services_mismatch = TRUE;
                print_finding("HIGH",
                    "Security services mismatch detected",
                    "One or more security services are configured "
                    "but not running. This indicates either a "
                    "configuration error, a failed VBS activation, "
                    "or a potential downgrade attack that has "
                    "selectively disabled specific VBS services.");
                dg_add_finding(s, 1, DG_SEV_HIGH,
                    "Configured vs running services mismatch",
                    "Security services are configured but not all "
                    "are running. Investigate for selective "
                    "downgrade or activation failure.");
            } else {
                DG_OK("All configured services are running");
            }

            /* Check: running services not configured (unexpected) */
            for (i = 0; i < s->services_running_count; i++) {
                if (s->services_running[i] == 0) continue;
                if (!dg_check_service_in_list(
                        s->services_configured,
                        s->services_configured_count,
                        s->services_running[i])) {
                    char detail[256];
                    _snprintf(detail, sizeof(detail),
                        "%s is running but NOT configured "
                        "(unexpected)",
                        dg_service_name(s->services_running[i]));
                    DG_WARN("%s", detail);
                }
            }
        }
    }

    /* ---- AvailableSecurityProperties ---- */
    DG_SECTION("Available Security Properties (Hardware Capabilities)");

    {
        BOOL gotProps = dg_read_reg_multi_dword(
            HKEY_LOCAL_MACHINE, kDeviceGuard,
            L"AvailableSecurityProperties",
            s->available_properties, 16,
            &s->available_properties_count);

        if (gotProps && s->available_properties_count > 0) {
            DG_INFO("Hardware security properties available (%d):",
                    s->available_properties_count);
            for (i = 0; i < s->available_properties_count; i++) {
                DG_DETAIL("  [%d] %s (ID=%lu)", i,
                          dg_property_name(
                              s->available_properties[i]),
                          (unsigned long)
                              s->available_properties[i]);
            }

            /* Check for critical missing properties */
            if (!dg_check_service_in_list(s->available_properties,
                    s->available_properties_count,
                    DG_PROP_DMA_PROTECTION)) {
                DG_WARN("DMA Protection (IOMMU) not available");
                DG_DETAIL("System is vulnerable to DMA attacks "
                          "against VBS");
                dg_add_finding(s, 1, DG_SEV_MEDIUM,
                    "DMA Protection not available",
                    "IOMMU/DMA protection is not listed in "
                    "available security properties. The system "
                    "may be vulnerable to physical DMA attacks "
                    "that could bypass VBS protections.");
            }

            if (!dg_check_service_in_list(s->available_properties,
                    s->available_properties_count,
                    DG_PROP_SECUREBOOT)) {
                DG_BAD("Secure Boot not available");
                dg_add_finding(s, 1, DG_SEV_HIGH,
                    "Secure Boot not available",
                    "Secure Boot is not listed in available "
                    "security properties. VBS protections can "
                    "be bypassed through boot-level attacks.");
            }

            if (!dg_check_service_in_list(s->available_properties,
                    s->available_properties_count,
                    DG_PROP_MBEC)) {
                DG_INFO("MBEC not available (HVCI uses restricted "
                        "user mode emulation instead)");
            }
        } else {
            DG_WARN("AvailableSecurityProperties: not found or empty");
            DG_DETAIL("Cannot determine hardware security capabilities");
        }
    }
}


/* ================================================================
 * PHASE 2: UEFI LOCK AND MANDATORY FLAG ASSESSMENT
 *
 * Checks the registry for UEFI lock state and the Mandatory flag,
 * which together determine whether VBS can be disabled through
 * software-only methods.
 * ================================================================ */

static void dg_phase2_uefi_lock_mandatory(DG_ANALYSIS_STATE *s)
{
    static const WCHAR *kDeviceGuard =
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";

    static const WCHAR *kDeviceGuardPolicy =
        L"SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard";

    DWORD val = 0;

    print_header("PHASE 2: UEFI LOCK & MANDATORY FLAG ASSESSMENT");
    print_progress("Checking VBS persistence mechanisms");

    /* ---- UEFI Lock ---- */
    DG_SECTION("UEFI Lock Status");

    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuard,
                          L"Locked", &val)) {
        s->uefi_lock_present = TRUE;
        s->uefi_lock_value   = val;

        if (val == 1) {
            print_status("UEFI Lock", "ENABLED (Locked=1)",
                         STATUS_SECURE);
            DG_OK("VBS configuration is UEFI-locked");
            DG_DETAIL("Cannot be disabled through registry "
                      "modification alone");
            DG_DETAIL("Requires SecConfig.efi with physical "
                      "presence or Secure Boot bypass");
        } else {
            print_status("UEFI Lock", "DISABLED (Locked=0)",
                         STATUS_VULNERABLE);
            DG_BAD("VBS is NOT UEFI-locked");
            DG_DETAIL("VBS can be disabled by modifying "
                      "DeviceGuard registry keys");
            print_finding("HIGH",
                "VBS UEFI lock not enabled",
                "The DeviceGuard Locked value is 0 or absent. "
                "An attacker with admin access can disable VBS "
                "entirely by modifying registry keys under "
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\"
                "DeviceGuard and rebooting. Enable UEFI lock "
                "via Group Policy or DISM to persist VBS "
                "configuration in UEFI firmware variables.");
            dg_add_finding(s, 2, DG_SEV_HIGH,
                "UEFI lock not enabled",
                "VBS can be disabled through registry "
                "modification. Set Locked=1 via UEFI lock "
                "deployment.");
        }
    } else {
        s->uefi_lock_present = FALSE;
        s->uefi_lock_value   = 0;
        print_status("UEFI Lock", "NOT SET (key absent)",
                     STATUS_VULNERABLE);
        DG_BAD("UEFI lock registry value not found");
        dg_add_finding(s, 2, DG_SEV_HIGH,
            "UEFI lock not configured",
            "The DeviceGuard Locked registry value does not exist. "
            "VBS configuration is not persisted in UEFI firmware.");
    }

    /* ---- Mandatory Flag ---- */
    DG_SECTION("Mandatory Flag Status");

    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuard,
                          L"Mandatory", &val)) {
        s->mandatory_present = TRUE;
        s->mandatory_value   = val;

        if (val == 1) {
            print_status("Mandatory Flag", "ENABLED (Mandatory=1)",
                         STATUS_SECURE);
            DG_OK("VBS Mandatory flag is set");
            DG_DETAIL("VBS cannot be disabled through file "
                      "invalidation (Downdate method)");
            DG_DETAIL("Even with UEFI lock bypass, VBS files "
                      "remain trusted");
        } else {
            print_status("Mandatory Flag", "DISABLED (Mandatory=0)",
                         STATUS_VULNERABLE);
            DG_BAD("VBS Mandatory flag is NOT set");
            print_finding("HIGH",
                "VBS Mandatory flag not enabled",
                "The DeviceGuard Mandatory flag is 0 or absent. "
                "Even with UEFI lock present, an attacker can "
                "disable VBS through the Windows Downdate file "
                "invalidation technique (CVE-2024-21302). The "
                "Mandatory flag prevents VBS from being bypassed "
                "by replacing or invalidating VBS-critical "
                "system files.");
            dg_add_finding(s, 2, DG_SEV_HIGH,
                "Mandatory flag not enabled",
                "VBS vulnerable to file invalidation attacks "
                "(Windows Downdate) even with UEFI lock. Set "
                "Mandatory=1 for complete protection.");
        }
    } else {
        s->mandatory_present = FALSE;
        s->mandatory_value   = 0;
        print_status("Mandatory Flag", "NOT SET (key absent)",
                     STATUS_VULNERABLE);
        DG_BAD("Mandatory flag registry value not found");
        dg_add_finding(s, 2, DG_SEV_HIGH,
            "Mandatory flag not configured",
            "The DeviceGuard Mandatory registry value does not "
            "exist. System vulnerable to VBS file invalidation.");
    }

    /* ---- Combined Assessment ---- */
    DG_SECTION("Combined Lock Assessment");

    if (s->uefi_lock_value == 1 && s->mandatory_value == 1) {
        print_status("Combined Protection",
                     "FULL (UEFI Lock + Mandatory)",
                     STATUS_SECURE);
        DG_OK("Full mitigation: BOTH UEFI lock AND Mandatory "
              "flag are enabled");
        DG_DETAIL("Software-only VBS disablement is blocked");
        DG_DETAIL("File invalidation attacks are blocked");
        DG_DETAIL("Disablement requires physical presence "
                  "(SecConfig.efi or BIOS access)");
    } else if (s->uefi_lock_value == 1 && s->mandatory_value != 1) {
        print_status("Combined Protection",
                     "PARTIAL (UEFI Lock only)",
                     STATUS_PARTIAL);
        DG_WARN("UEFI lock present but Mandatory flag missing");
        DG_DETAIL("Registry disable blocked, but file "
                  "invalidation (Downdate) still possible");
        print_finding("MEDIUM",
            "Incomplete VBS lock configuration",
            "UEFI lock prevents registry-based disable, but the "
            "absent Mandatory flag allows VBS bypass through "
            "Windows Downdate file invalidation. Full mitigation "
            "requires BOTH UEFI lock AND Mandatory flag.");
    } else if (s->uefi_lock_value != 1 && s->mandatory_value == 1) {
        print_status("Combined Protection",
                     "PARTIAL (Mandatory only)",
                     STATUS_PARTIAL);
        DG_WARN("Mandatory flag present but UEFI lock missing");
        DG_DETAIL("File invalidation blocked, but registry "
                  "modification can disable VBS");
    } else {
        print_status("Combined Protection",
                     "NONE (no lock, no mandatory)",
                     STATUS_VULNERABLE);
        DG_BAD("No VBS persistence protection");
        DG_DETAIL("VBS can be disabled through multiple methods");
    }

    /* ---- EnableVirtualizationBasedSecurity ---- */
    DG_SECTION("VBS Enable and Platform Security Settings");

    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuard,
                          L"EnableVirtualizationBasedSecurity",
                          &val)) {
        s->vbs_enabled_reg = (val == 1);
        if (val == 1) {
            print_status("EnableVBS (Registry)",
                         "Enabled (1)", STATUS_SECURE);
        } else {
            print_status("EnableVBS (Registry)",
                         "Disabled or unexpected value",
                         STATUS_VULNERABLE);
            {
                char buf[64];
                _snprintf(buf, sizeof(buf), "Value = %lu",
                          (unsigned long)val);
                DG_DETAIL("%s", buf);
            }
        }
    } else {
        s->vbs_enabled_reg = FALSE;
        print_status("EnableVBS (Registry)",
                     "Not set (key absent)", STATUS_PARTIAL);
    }

    /* Check Group Policy path too */
    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuardPolicy,
                          L"EnableVirtualizationBasedSecurity",
                          &val)) {
        if (val == 1) {
            print_status("EnableVBS (Group Policy)",
                         "Enabled (1)", STATUS_SECURE);
        } else {
            print_status("EnableVBS (Group Policy)",
                         "Disabled via GP", STATUS_VULNERABLE);
            s->gp_vbs_disabled = TRUE;
            dg_add_finding(s, 2, DG_SEV_MEDIUM,
                "VBS disabled via Group Policy",
                "Group Policy is configured to disable "
                "Virtualization-Based Security.");
        }
    } else {
        print_status("EnableVBS (Group Policy)",
                     "Not configured", STATUS_INFO);
    }

    /* ---- RequirePlatformSecurityFeatures ---- */
    if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kDeviceGuard,
                          L"RequirePlatformSecurityFeatures",
                          &val)) {
        s->platform_security_present = TRUE;
        s->platform_security         = val;

        switch (val) {
        case 0:
            print_status("Platform Security Requirements",
                         "None (0)", STATUS_PARTIAL);
            DG_DETAIL("No platform security features required "
                      "for VBS");
            break;
        case 1:
            print_status("Platform Security Requirements",
                         "Secure Boot (1)", STATUS_PARTIAL);
            DG_DETAIL("Requires Secure Boot only");
            break;
        case 3:
            print_status("Platform Security Requirements",
                         "Secure Boot + DMA Protection (3)",
                         STATUS_SECURE);
            DG_DETAIL("Requires both Secure Boot and DMA "
                      "protection (IOMMU)");
            break;
        default:
            {
                char buf[64];
                _snprintf(buf, sizeof(buf),
                          "Unknown value (%lu)",
                          (unsigned long)val);
                print_status("Platform Security Requirements",
                             buf, STATUS_INFO);
            }
            break;
        }
    } else {
        s->platform_security_present = FALSE;
        print_status("Platform Security Requirements",
                     "Not set", STATUS_INFO);
    }
}


/* ================================================================
 * PHASE 3: WINDOWS DOWNDATE INDICATORS
 *
 * Checks for artifacts of the SafeBreach Windows Downdate attack
 * (CVE-2024-21302 / CVE-2024-38202) which downgrades VBS-critical
 * system files to vulnerable versions.
 * ================================================================ */

static void dg_phase3_downdate_indicators(DG_ANALYSIS_STATE *s)
{
    WCHAR winDir[MAX_PATH];
    WCHAR sysDir[MAX_PATH];
    WCHAR path[MAX_PATH * 2];

    print_header("PHASE 3: WINDOWS DOWNDATE INDICATORS");
    print_status("CVE Reference",
                 "CVE-2024-21302 / CVE-2024-38202 (SafeBreach)",
                 STATUS_INFO);
    print_progress("Scanning for Windows Downdate attack artifacts");

    if (!dg_get_windir(winDir, MAX_PATH) ||
        !dg_get_system32(sysDir, MAX_PATH)) {
        DG_BAD("Failed to determine Windows/System32 directories");
        return;
    }

    /* ---- PoqexecCmdline Registry Check ---- */
    DG_SECTION("PoqexecCmdline Registry Validation");

    {
        static const WCHAR *kImageState =
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
            L"\\Component Based Servicing";

        WCHAR poqVal[1024];
        BOOL  gotPoq = dg_read_reg_string(
            HKEY_LOCAL_MACHINE, kImageState,
            L"PoqexecCmdline", poqVal, 1024);

        if (gotPoq && poqVal[0] != L'\0') {
            char narrowVal[512];
            dg_wchar_to_narrow(poqVal, narrowVal, sizeof(narrowVal));

            DG_INFO("PoqexecCmdline value found: %s", narrowVal);

            /*
             * Legitimate values should be empty or point to WinSxS.
             * Non-standard paths indicate Downdate manipulation.
             */
            if (wcsstr(poqVal, L"WinSxS") != NULL ||
                wcsstr(poqVal, L"winsxs") != NULL) {
                print_status("PoqexecCmdline", "Standard path (WinSxS)",
                             STATUS_SECURE);
                DG_OK("PoqexecCmdline points to expected WinSxS location");
            } else {
                s->poqexec_cmdline_suspicious = TRUE;
                print_status("PoqexecCmdline",
                             "NON-STANDARD PATH DETECTED",
                             STATUS_VULNERABLE);
                print_finding("CRITICAL",
                    "PoqexecCmdline contains non-standard path",
                    "The PoqexecCmdline registry value points to "
                    "a location outside the expected WinSxS "
                    "directory. This is a primary indicator of "
                    "the Windows Downdate attack, where an "
                    "attacker redirects the servicing stack to "
                    "install downgraded components.");
                dg_add_finding(s, 3, DG_SEV_CRITICAL,
                    "PoqexecCmdline non-standard path",
                    "Windows Downdate primary indicator. "
                    "Servicing stack redirection detected.");
            }
        } else {
            print_status("PoqexecCmdline", "Empty or absent (expected)",
                         STATUS_SECURE);
            DG_OK("No PoqexecCmdline redirection detected");
        }
    }

    /* ---- PendingXmlIdentifier Check ---- */
    DG_SECTION("PendingXmlIdentifier Validation");

    {
        static const WCHAR *kComponents =
            L"COMPONENTS";

        WCHAR pendingId[512];
        BOOL  gotPending = dg_read_reg_string(
            HKEY_LOCAL_MACHINE, kComponents,
            L"PendingXmlIdentifier", pendingId, 512);

        if (gotPending && pendingId[0] != L'\0') {
            char narrowId[256];
            dg_wchar_to_narrow(pendingId, narrowId, sizeof(narrowId));

            DG_INFO("PendingXmlIdentifier value: %s", narrowId);

            /*
             * A PendingXmlIdentifier that persists outside of
             * active servicing operations is suspicious.
             */
            s->pending_xml_suspicious = TRUE;
            print_status("PendingXmlIdentifier",
                         "UNEXPECTED VALUE PRESENT",
                         STATUS_PARTIAL);
            DG_WARN("PendingXmlIdentifier should be empty outside "
                    "of active servicing");
            DG_DETAIL("This may indicate a staged Downdate payload");
            dg_add_finding(s, 3, DG_SEV_MEDIUM,
                "PendingXmlIdentifier contains unexpected value",
                "This registry value should be empty when no "
                "servicing operation is in progress. Its presence "
                "may indicate a staged Windows Downdate payload.");
        } else {
            print_status("PendingXmlIdentifier",
                         "Empty or absent (expected)", STATUS_SECURE);
            DG_OK("No unexpected PendingXmlIdentifier value");
        }
    }

    /* ---- Pending.xml Outside WinSxS ---- */
    DG_SECTION("Pending.xml File Location Check");

    {
        WCHAR searchPaths[4][MAX_PATH * 2];
        int   pathCount = 0;
        int   p;

        /* Check temp directories and non-standard locations */
        _snwprintf(searchPaths[0], MAX_PATH * 2,
                   L"%s\\Temp\\Pending.xml", winDir);
        pathCount++;

        _snwprintf(searchPaths[1], MAX_PATH * 2,
                   L"C:\\Temp\\Pending.xml");
        pathCount++;

        _snwprintf(searchPaths[2], MAX_PATH * 2,
                   L"%s\\Pending.xml", sysDir);
        pathCount++;

        _snwprintf(searchPaths[3], MAX_PATH * 2,
                   L"C:\\Pending.xml");
        pathCount++;

        for (p = 0; p < pathCount; p++) {
            if (dg_file_exists(searchPaths[p])) {
                char narrowPath[512];
                dg_wchar_to_narrow(searchPaths[p], narrowPath,
                                   sizeof(narrowPath));

                s->pending_xml_found_outside = TRUE;
                DG_BAD("Pending.xml found at non-standard location:");
                DG_DETAIL("  %s", narrowPath);

                print_finding("HIGH",
                    "Pending.xml found outside WinSxS",
                    "A Pending.xml file was found in a non-standard "
                    "location. In the Windows Downdate attack, the "
                    "attacker crafts a custom Pending.xml that "
                    "instructs the servicing stack to replace VBS "
                    "components with vulnerable versions.");
                dg_add_finding(s, 3, DG_SEV_HIGH,
                    "Pending.xml in non-standard location",
                    "Downdate attack artifact. Custom Pending.xml "
                    "can instruct servicing stack to downgrade "
                    "VBS components.");
                break;
            }
        }

        if (!s->pending_xml_found_outside) {
            print_status("Pending.xml",
                         "Not found in non-standard locations",
                         STATUS_SECURE);
            DG_OK("No suspicious Pending.xml files detected");
        }
    }

    /* ---- ci.dll Version Check ---- */
    DG_SECTION("Critical VBS Component Version Verification");

    {
        /*
         * ci.dll - Code Integrity module.
         * Vulnerable version used in Downdate DSE bypass:
         *   10.0.22621.1376
         */
        static const char *kCiDllVulnVersion = "10.0.22621.1376";

        _snwprintf(path, MAX_PATH * 2, L"%s\\ci.dll", sysDir);

        if (dg_file_exists(path)) {
            char ver[64];
            if (dg_get_file_version(path, ver, sizeof(ver))) {
                _snprintf(s->ci_dll_version, sizeof(s->ci_dll_version),
                          "%s", ver);

                if (strcmp(ver, kCiDllVulnVersion) == 0) {
                    s->ci_dll_vulnerable = TRUE;
                    print_status("ci.dll Version",
                                 ver, STATUS_VULNERABLE);
                    print_finding("CRITICAL",
                        "ci.dll is at known vulnerable version",
                        "ci.dll version 10.0.22621.1376 is the exact "
                        "version used in the Windows Downdate DSE "
                        "(Driver Signature Enforcement) bypass. This "
                        "version allows loading of unsigned kernel "
                        "drivers and is a critical component of the "
                        "Downdate attack chain.");
                    dg_add_finding(s, 3, DG_SEV_CRITICAL,
                        "ci.dll at vulnerable version (10.0.22621.1376)",
                        "Exact version used in Downdate DSE bypass. "
                        "Driver Signature Enforcement can be "
                        "circumvented.");
                } else if (dg_version_compare(ver,
                           kCiDllVulnVersion) <= 0) {
                    print_status("ci.dll Version",
                                 ver, STATUS_PARTIAL);
                    DG_WARN("ci.dll version is older than or equal "
                            "to the known vulnerable version");
                    dg_add_finding(s, 3, DG_SEV_MEDIUM,
                        "ci.dll is at or below vulnerable version",
                        "ci.dll version may be susceptible to "
                        "Downdate DSE bypass technique.");
                } else {
                    print_status("ci.dll Version",
                                 ver, STATUS_SECURE);
                    DG_OK("ci.dll version is newer than known "
                          "vulnerable version");
                }
            } else {
                print_status("ci.dll Version",
                             "Unable to read version",
                             STATUS_PARTIAL);
                DG_WARN("Could not read ci.dll file version info");
            }
        } else {
            print_status("ci.dll", "Not found in System32",
                         STATUS_PARTIAL);
            DG_WARN("ci.dll not found (unexpected)");
        }

        /* ---- SecureKernel.exe Integrity ---- */
        _snwprintf(path, MAX_PATH * 2,
                   L"%s\\SecureKernel.exe", sysDir);

        if (dg_file_exists(path)) {
            char ver[64];
            if (dg_get_file_version(path, ver, sizeof(ver))) {
                _snprintf(s->securekernel_version,
                          sizeof(s->securekernel_version), "%s", ver);
                print_status("SecureKernel.exe Version",
                             ver, STATUS_INFO);

                /*
                 * Check for suspiciously old versions that could
                 * indicate a downgrade.
                 */
                if (dg_version_compare(ver, "10.0.22621.1") < 0) {
                    s->securekernel_suspicious = TRUE;
                    DG_WARN("SecureKernel.exe version appears "
                            "unusually old");
                    dg_add_finding(s, 3, DG_SEV_MEDIUM,
                        "SecureKernel.exe may be downgraded",
                        "Version is older than expected for this "
                        "OS build. May indicate Downdate attack "
                        "targeting the Secure Kernel.");
                } else {
                    DG_OK("SecureKernel.exe version appears current");
                }
            } else {
                print_status("SecureKernel.exe Version",
                             "Unable to read version",
                             STATUS_PARTIAL);
            }
        } else {
            print_status("SecureKernel.exe", "Not found",
                         STATUS_INFO);
            DG_INFO("SecureKernel.exe not present (VBS may not be "
                    "configured or system is pre-VBS era)");
        }

        /* ---- skci.dll Integrity ---- */
        _snwprintf(path, MAX_PATH * 2, L"%s\\skci.dll", sysDir);

        if (dg_file_exists(path)) {
            char ver[64];
            if (dg_get_file_version(path, ver, sizeof(ver))) {
                _snprintf(s->skci_version,
                          sizeof(s->skci_version), "%s", ver);
                print_status("skci.dll Version",
                             ver, STATUS_INFO);

                if (dg_version_compare(ver, "10.0.22621.1") < 0) {
                    s->skci_suspicious = TRUE;
                    DG_WARN("skci.dll version appears unusually old");
                    dg_add_finding(s, 3, DG_SEV_MEDIUM,
                        "skci.dll may be downgraded",
                        "Secure Kernel Code Integrity module "
                        "version is older than expected.");
                } else {
                    DG_OK("skci.dll version appears current");
                }
            } else {
                print_status("skci.dll Version",
                             "Unable to read version",
                             STATUS_PARTIAL);
            }
        } else {
            print_status("skci.dll", "Not found", STATUS_INFO);
            DG_INFO("skci.dll not present");
        }
    }

    /* ---- Unsigned poqexec.exe Check ---- */
    DG_SECTION("Unsigned poqexec.exe Detection");

    {
        WCHAR checkPaths[4][MAX_PATH * 2];
        int   checkCount = 0;
        int   p;
        BOOL  foundUnsigned = FALSE;

        /* Check non-standard locations for poqexec.exe */
        _snwprintf(checkPaths[0], MAX_PATH * 2,
                   L"C:\\Temp\\poqexec.exe");
        checkCount++;

        _snwprintf(checkPaths[1], MAX_PATH * 2,
                   L"%s\\Temp\\poqexec.exe", winDir);
        checkCount++;

        _snwprintf(checkPaths[2], MAX_PATH * 2,
                   L"C:\\poqexec.exe");
        checkCount++;

        /* Users profile temp */
        {
            WCHAR tempPath[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tempPath)) {
                _snwprintf(checkPaths[3], MAX_PATH * 2,
                           L"%spoqexec.exe", tempPath);
                checkCount++;
            }
        }

        for (p = 0; p < checkCount; p++) {
            if (dg_file_exists(checkPaths[p])) {
                char narrowPath[512];
                dg_wchar_to_narrow(checkPaths[p], narrowPath,
                                   sizeof(narrowPath));

                foundUnsigned = TRUE;
                s->poqexec_unsigned_found = TRUE;
                DG_BAD("poqexec.exe found at non-standard location:");
                DG_DETAIL("  %s", narrowPath);
            }
        }

        if (foundUnsigned) {
            print_finding("HIGH",
                "Unsigned poqexec.exe found in non-standard path",
                "A poqexec.exe binary was found outside the "
                "expected WinSxS servicing directory. In the "
                "Windows Downdate attack, an unsigned or modified "
                "poqexec.exe is placed in a controlled path to "
                "execute the downgrade payload. The legitimate "
                "poqexec.exe should only exist within WinSxS.");
            dg_add_finding(s, 3, DG_SEV_HIGH,
                "poqexec.exe in non-standard path",
                "Potential Downdate attack tool placed outside "
                "WinSxS servicing directory.");
        } else {
            print_status("poqexec.exe",
                         "Not found in non-standard locations",
                         STATUS_SECURE);
            DG_OK("No suspicious poqexec.exe instances detected");
        }
    }
}


/* ================================================================
 * PHASE 4: BLACKLOTUS BOOTKIT INDICATORS
 *
 * Checks for artifacts of the BlackLotus UEFI bootkit
 * (CVE-2022-21894) which can disable VBS, HVCI, and Windows
 * Defender from the boot process.
 * ================================================================ */

static void dg_phase4_blacklotus_indicators(DG_ANALYSIS_STATE *s)
{
    WCHAR winDir[MAX_PATH];
    WCHAR sysDir[MAX_PATH];
    WCHAR path[MAX_PATH * 2];
    char  espDrive;

    print_header("PHASE 4: BLACKLOTUS BOOTKIT INDICATORS");
    print_status("CVE Reference", "CVE-2022-21894", STATUS_INFO);
    print_progress("Scanning for BlackLotus bootkit artifacts");

    if (!dg_get_windir(winDir, MAX_PATH) ||
        !dg_get_system32(sysDir, MAX_PATH)) {
        DG_BAD("Failed to determine Windows/System32 directories");
        return;
    }

    /* ---- EFI System Partition Checks ---- */
    DG_SECTION("EFI System Partition (ESP) Artifact Scan");

    espDrive = dg_get_esp_drive_letter();

    if (espDrive != 0) {
        char driveBuf[4];
        _snprintf(driveBuf, sizeof(driveBuf), "%c:\\", espDrive);
        print_status("ESP Mount", driveBuf, STATUS_INFO);

        /* Check for grubx64.efi (BlackLotus drops this) */
        _snwprintf(path, MAX_PATH * 2,
                   L"%c:\\EFI\\Microsoft\\Boot\\grubx64.efi",
                   espDrive);
        if (dg_file_exists(path)) {
            s->esp_grubx64_found = TRUE;
            DG_BAD("grubx64.efi found on ESP (BlackLotus indicator)");
            print_finding("CRITICAL",
                "grubx64.efi found on EFI System Partition",
                "The file grubx64.efi was found in the Microsoft "
                "Boot directory on the ESP. This is a primary "
                "indicator of the BlackLotus bootkit. BlackLotus "
                "drops this GRUB-based bootloader to chain-load "
                "its malicious boot components before the Windows "
                "boot manager.");
            dg_add_finding(s, 4, DG_SEV_CRITICAL,
                "grubx64.efi on ESP (BlackLotus primary indicator)",
                "GRUB bootloader dropped by BlackLotus. Chains "
                "malicious boot components before Windows.");
        } else {
            print_status("grubx64.efi", "Not found on ESP",
                         STATUS_SECURE);
        }

        /* Check for bootload.efi */
        _snwprintf(path, MAX_PATH * 2,
                   L"%c:\\EFI\\Microsoft\\Boot\\bootload.efi",
                   espDrive);
        if (dg_file_exists(path)) {
            s->esp_bootload_found = TRUE;
            DG_BAD("bootload.efi found on ESP (BlackLotus indicator)");
            print_finding("HIGH",
                "bootload.efi found on EFI System Partition",
                "The file bootload.efi was found in the Microsoft "
                "Boot directory. This file is used by BlackLotus "
                "as part of its boot chain to load the kernel-mode "
                "component.");
            dg_add_finding(s, 4, DG_SEV_HIGH,
                "bootload.efi on ESP",
                "BlackLotus boot chain component detected.");
        } else {
            print_status("bootload.efi", "Not found on ESP",
                         STATUS_SECURE);
        }

        /* Check for staging directory ESP:\system32\ */
        _snwprintf(path, MAX_PATH * 2,
                   L"%c:\\system32", espDrive);
        if (dg_dir_exists(path)) {
            s->esp_system32_found = TRUE;
            DG_BAD("system32\\ staging directory found on ESP");
            print_finding("HIGH",
                "Staging directory on EFI System Partition",
                "A system32 directory was found at the root of "
                "the EFI System Partition. BlackLotus uses this "
                "directory to stage its kernel-mode driver and "
                "HTTP downloader components. A legitimate ESP "
                "should not contain a system32 directory.");
            dg_add_finding(s, 4, DG_SEV_HIGH,
                "system32 staging directory on ESP",
                "BlackLotus staging area for kernel driver "
                "and HTTP downloader.");
        } else {
            print_status("ESP:\\system32\\",
                         "Staging dir not found (expected)",
                         STATUS_SECURE);
        }
    } else {
        print_status("ESP Mount",
                     "Not found (not mounted with drive letter)",
                     STATUS_INFO);
        DG_INFO("EFI System Partition is not assigned a drive letter");
        DG_DETAIL("Mount ESP with: mountvol S: /s");
        DG_DETAIL("Then re-run this assessment for full ESP checks");
    }

    /* ---- VbsPolicyDisable NVRAM Variable ---- */
    DG_SECTION("VbsPolicyDisable NVRAM Variable Check");

    {
        /*
         * BlackLotus sets the VbsPolicyDisable UEFI variable to
         * prevent VBS from starting. We attempt to read it via
         * GetFirmwareEnvironmentVariable.
         *
         * GUID: {77FA9ABD-0359-4D32-BD60-28F4E78F784B}
         * (EFI Global Variable)
         */
        BYTE  varData[64];
        DWORD result;

        result = GetFirmwareEnvironmentVariableW(
            L"VbsPolicyDisabled",
            L"{77FA9ABD-0359-4D32-BD60-28F4E78F784B}",
            varData, sizeof(varData));

        if (result > 0) {
            s->vbspolicydisable_found = TRUE;
            DG_BAD("VbsPolicyDisabled NVRAM variable EXISTS");
            print_finding("CRITICAL",
                "VbsPolicyDisabled UEFI variable detected",
                "The VbsPolicyDisabled NVRAM variable was found "
                "in UEFI firmware storage. BlackLotus sets this "
                "variable to disable Virtualization-Based Security "
                "at boot time, before the Windows kernel can "
                "enforce VBS protections. This is a definitive "
                "indicator of BlackLotus or similar UEFI-level "
                "VBS tampering.");
            dg_add_finding(s, 4, DG_SEV_CRITICAL,
                "VbsPolicyDisabled NVRAM variable present",
                "UEFI-level VBS disable. BlackLotus or similar "
                "bootkit has modified firmware variables.");
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_INVALID_FUNCTION) {
                print_status("VbsPolicyDisabled NVRAM",
                             "Not accessible (legacy BIOS or "
                             "insufficient privilege)",
                             STATUS_INFO);
                DG_DETAIL("UEFI variable query requires firmware "
                          "interface support and admin privileges");
            } else {
                print_status("VbsPolicyDisabled NVRAM",
                             "Not found (expected)", STATUS_SECURE);
                DG_OK("No VbsPolicyDisabled NVRAM variable detected");
            }
        }

        /* Also check the alternative spelling used by some variants */
        result = GetFirmwareEnvironmentVariableW(
            L"VbsPolicyDisable",
            L"{77FA9ABD-0359-4D32-BD60-28F4E78F784B}",
            varData, sizeof(varData));

        if (result > 0 && !s->vbspolicydisable_found) {
            s->vbspolicydisable_found = TRUE;
            DG_BAD("VbsPolicyDisable NVRAM variable EXISTS "
                   "(alternate spelling)");
            dg_add_finding(s, 4, DG_SEV_CRITICAL,
                "VbsPolicyDisable NVRAM variable present (alt)",
                "UEFI-level VBS disable variable found with "
                "alternate name spelling.");
        }
    }

    /* ---- MeasuredBoot Logs ---- */
    DG_SECTION("MeasuredBoot Log Analysis");

    {
        WCHAR measuredBootDir[MAX_PATH * 2];
        _snwprintf(measuredBootDir, MAX_PATH * 2,
                   L"%s\\Logs\\MeasuredBoot", winDir);

        if (dg_dir_exists(measuredBootDir)) {
            WIN32_FIND_DATAW fd;
            HANDLE hFind;
            WCHAR searchPattern[MAX_PATH * 2];
            int   logCount  = 0;
            BOOL  hasRecent = FALSE;

            _snwprintf(searchPattern, MAX_PATH * 2,
                       L"%s\\*", measuredBootDir);

            hFind = FindFirstFileW(searchPattern, &fd);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes &
                          FILE_ATTRIBUTE_DIRECTORY)) {
                        logCount++;

                        /* Check for very recent logs (last 24h) */
                        {
                            FILETIME now;
                            ULARGE_INTEGER logTime, nowTime;
                            SYSTEMTIME st;
                            GetSystemTime(&st);
                            SystemTimeToFileTime(&st, &now);

                            logTime.LowPart  = fd.ftLastWriteTime.dwLowDateTime;
                            logTime.HighPart = fd.ftLastWriteTime.dwHighDateTime;
                            nowTime.LowPart  = now.dwLowDateTime;
                            nowTime.HighPart = now.dwHighDateTime;

                            /* 24 hours in 100ns units */
                            if (nowTime.QuadPart - logTime.QuadPart <
                                (ULONGLONG)864000000000ULL) {
                                hasRecent = TRUE;
                            }
                        }
                    }
                } while (FindNextFileW(hFind, &fd));
                FindClose(hFind);
            }

            {
                char logBuf[64];
                _snprintf(logBuf, sizeof(logBuf),
                          "%d files found", logCount);
                print_status("MeasuredBoot Logs", logBuf, STATUS_INFO);
            }

            if (logCount == 0) {
                DG_WARN("MeasuredBoot directory exists but contains "
                        "no log files");
                DG_DETAIL("Missing MeasuredBoot logs may indicate "
                          "boot measurement tampering");
                s->measuredboot_suspicious = TRUE;
                dg_add_finding(s, 4, DG_SEV_MEDIUM,
                    "MeasuredBoot logs empty",
                    "MeasuredBoot directory exists but no log files "
                    "are present. Missing boot measurement logs "
                    "could indicate tampering with the boot "
                    "measurement chain.");
            } else if (!hasRecent) {
                DG_WARN("No recent MeasuredBoot logs (last 24h)");
                DG_DETAIL("Boot measurements may not be updating");
            } else {
                DG_OK("MeasuredBoot logs present and recently updated");
            }
        } else {
            print_status("MeasuredBoot Logs", "Directory not found",
                         STATUS_PARTIAL);
            DG_INFO("MeasuredBoot directory does not exist");
            DG_DETAIL("Measured Boot may not be configured or "
                      "supported on this system");
        }
    }

    /* ---- "When They Cry CA" Certificate Check ---- */
    DG_SECTION("MOK Certificate Verification");

    {
        /*
         * BlackLotus installs a self-signed certificate named
         * "When They Cry CA" with serial number
         * 570B5D22B723B4A442CC6EEEBC2580E8 into the Machine
         * Owner Key (MOK) store. This allows its bootloader
         * to pass Secure Boot verification.
         *
         * We check the registry for MOK entries.
         */
        static const WCHAR *kMokList =
            L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\GUID"
            L"\\{605dab50-e046-4300-abb6-3dd810dd8b23}";

        HKEY  hKey   = NULL;
        LONG  rc;
        DWORD index  = 0;
        WCHAR valueName[256];
        DWORD cchName;
        BYTE  valueData[4096];
        DWORD cbData;
        DWORD dwType;
        BOOL  found  = FALSE;

        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMokList,
                           0, KEY_READ, &hKey);
        if (rc == ERROR_SUCCESS) {
            for (index = 0; ; index++) {
                cchName = 256;
                cbData  = sizeof(valueData);
                rc = RegEnumValueW(hKey, index, valueName, &cchName,
                                   NULL, &dwType, valueData, &cbData);
                if (rc != ERROR_SUCCESS) break;

                /*
                 * Search the binary data for the serial number
                 * bytes: 57 0B 5D 22 B7 23 B4 A4 42 CC 6E EE BC
                 *         25 80 E8
                 */
                if (cbData > 16) {
                    DWORD j;
                    static const BYTE serial[] = {
                        0x57, 0x0B, 0x5D, 0x22, 0xB7, 0x23,
                        0xB4, 0xA4, 0x42, 0xCC, 0x6E, 0xEE,
                        0xBC, 0x25, 0x80, 0xE8
                    };

                    for (j = 0; j <= cbData - 16; j++) {
                        if (memcmp(&valueData[j], serial, 16) == 0) {
                            found = TRUE;
                            break;
                        }
                    }
                }

                /* Also search for the CN string "When They Cry" */
                if (!found && cbData > 26) {
                    /* Check for UTF-16 encoded string */
                    static const WCHAR wtcStr[] = L"When They Cry";
                    DWORD j;
                    DWORD wtcBytes = (DWORD)(wcslen(wtcStr) *
                                            sizeof(WCHAR));

                    for (j = 0; j <= cbData - wtcBytes; j++) {
                        if (memcmp(&valueData[j], wtcStr,
                                   wtcBytes) == 0) {
                            found = TRUE;
                            break;
                        }
                    }

                    /* Also check ASCII encoding */
                    if (!found) {
                        static const char wtcStrA[] = "When They Cry";
                        DWORD wtcALen = (DWORD)strlen(wtcStrA);
                        for (j = 0; j <= cbData - wtcALen; j++) {
                            if (memcmp(&valueData[j], wtcStrA,
                                       wtcALen) == 0) {
                                found = TRUE;
                                break;
                            }
                        }
                    }
                }

                if (found) break;
            }

            RegCloseKey(hKey);
        }

        if (found) {
            s->wtc_cert_found = TRUE;
            print_finding("CRITICAL",
                "BlackLotus MOK certificate detected",
                "The 'When They Cry CA' certificate (serial "
                "570B5D22B723B4A442CC6EEEBC2580E8) was found in "
                "the Machine Owner Key store. This self-signed "
                "certificate is installed by the BlackLotus "
                "bootkit to allow its malicious bootloader to "
                "pass Secure Boot verification. This is a "
                "DEFINITIVE BlackLotus indicator.");
            dg_add_finding(s, 4, DG_SEV_CRITICAL,
                "'When They Cry CA' certificate in MOK store",
                "Definitive BlackLotus indicator. Malicious "
                "self-signed certificate allows bootkit to "
                "bypass Secure Boot.");
        } else {
            if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) {
                print_status("BlackLotus MOK Certificate",
                             "Not found", STATUS_SECURE);
                DG_OK("No 'When They Cry CA' certificate detected");
            } else {
                print_status("MOK Store",
                             "Unable to access", STATUS_INFO);
                DG_DETAIL("Could not read MOK certificate store");
            }
        }
    }

    /* ---- WdBoot.sys and WdFilter.sys Integrity ---- */
    DG_SECTION("Windows Defender Driver Integrity");

    {
        /*
         * BlackLotus patches the entry points of WdBoot.sys and
         * WdFilter.sys to prevent Windows Defender from loading.
         * We check that these files exist and have valid versions.
         *
         * Full integrity checking would require reading the PE
         * headers and checking the entry point for RET instructions,
         * which requires more privilege than user-mode assessment.
         * We perform version and size-based heuristic checks.
         */
        WCHAR wdBootPath[MAX_PATH * 2];
        WCHAR wdFilterPath[MAX_PATH * 2];

        _snwprintf(wdBootPath, MAX_PATH * 2,
                   L"%s\\drivers\\wd\\WdBoot.sys", sysDir);
        /* Fallback to standard location */
        if (!dg_file_exists(wdBootPath)) {
            _snwprintf(wdBootPath, MAX_PATH * 2,
                       L"%s\\..\\WdBoot.sys", sysDir);
        }
        /* Try Windows Defender program files path */
        if (!dg_file_exists(wdBootPath)) {
            _snwprintf(wdBootPath, MAX_PATH * 2,
                       L"C:\\ProgramData\\Microsoft"
                       L"\\Windows Defender\\Platform"
                       L"\\*\\Drivers\\WdBoot.sys");
            /* Simplified: check common driver location */
            _snwprintf(wdBootPath, MAX_PATH * 2,
                       L"%s\\drivers\\WdBoot.sys", sysDir);
        }

        _snwprintf(wdFilterPath, MAX_PATH * 2,
                   L"%s\\drivers\\wd\\WdFilter.sys", sysDir);
        if (!dg_file_exists(wdFilterPath)) {
            _snwprintf(wdFilterPath, MAX_PATH * 2,
                       L"%s\\drivers\\WdFilter.sys", sysDir);
        }

        if (dg_file_exists(wdBootPath)) {
            char ver[64];
            if (dg_get_file_version(wdBootPath, ver, sizeof(ver))) {
                print_status("WdBoot.sys", ver, STATUS_INFO);

                if (!dg_check_file_size_nonzero(wdBootPath)) {
                    s->wdboot_suspicious = TRUE;
                    DG_BAD("WdBoot.sys has zero size (may be patched)");
                    dg_add_finding(s, 4, DG_SEV_HIGH,
                        "WdBoot.sys has zero size",
                        "Zero-byte WdBoot.sys may indicate "
                        "BlackLotus entry point patching.");
                } else {
                    DG_OK("WdBoot.sys present with valid version");
                }
            } else {
                print_status("WdBoot.sys",
                             "No version info (suspicious)",
                             STATUS_PARTIAL);
                s->wdboot_suspicious = TRUE;
            }
        } else {
            print_status("WdBoot.sys", "Not found",
                         STATUS_PARTIAL);
            DG_INFO("WdBoot.sys not found in expected driver paths");
            DG_DETAIL("Windows Defender boot driver location may differ");
        }

        if (dg_file_exists(wdFilterPath)) {
            char ver[64];
            if (dg_get_file_version(wdFilterPath, ver, sizeof(ver))) {
                print_status("WdFilter.sys", ver, STATUS_INFO);

                if (!dg_check_file_size_nonzero(wdFilterPath)) {
                    s->wdfilter_suspicious = TRUE;
                    DG_BAD("WdFilter.sys has zero size "
                           "(may be patched)");
                    dg_add_finding(s, 4, DG_SEV_HIGH,
                        "WdFilter.sys has zero size",
                        "Zero-byte WdFilter.sys may indicate "
                        "BlackLotus entry point patching.");
                } else {
                    DG_OK("WdFilter.sys present with valid version");
                }
            } else {
                print_status("WdFilter.sys",
                             "No version info (suspicious)",
                             STATUS_PARTIAL);
                s->wdfilter_suspicious = TRUE;
            }
        } else {
            print_status("WdFilter.sys", "Not found",
                         STATUS_PARTIAL);
            DG_INFO("WdFilter.sys not found in expected driver paths");
        }
    }

    /* ---- HVCI Registry Check ---- */
    DG_SECTION("HVCI Registry Configuration");

    {
        static const WCHAR *kHvciKey =
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
            L"\\Scenarios\\HypervisorEnforcedCodeIntegrity";

        DWORD enabled = 0;

        if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kHvciKey,
                              L"Enabled", &enabled)) {
            if (enabled == 0) {
                s->hvci_disabled_reg = TRUE;
                print_status("HVCI Registry", "Enabled=0 (DISABLED)",
                             STATUS_VULNERABLE);
                print_finding("HIGH",
                    "HVCI disabled in registry",
                    "Hypervisor-Enforced Code Integrity (HVCI) "
                    "is set to Enabled=0 in the registry. "
                    "BlackLotus disables HVCI through registry "
                    "modification to allow unsigned kernel "
                    "drivers to load. If HVCI was previously "
                    "enabled, this change may indicate bootkit "
                    "activity.");
                dg_add_finding(s, 4, DG_SEV_HIGH,
                    "HVCI disabled via registry (Enabled=0)",
                    "May indicate BlackLotus or similar bootkit "
                    "disabling HVCI to allow unsigned drivers.");
            } else {
                print_status("HVCI Registry", "Enabled=1",
                             STATUS_SECURE);
                DG_OK("HVCI is enabled in the registry");
            }
        } else {
            print_status("HVCI Registry", "Key not found",
                         STATUS_PARTIAL);
            DG_INFO("HVCI scenario key not present in registry");
        }
    }

    /* ---- Outbound Port 80 from winlogon.exe ---- */
    DG_SECTION("Winlogon.exe Network Activity");

    {
        /*
         * BlackLotus HTTP downloader runs in the context of
         * winlogon.exe and communicates over port 80 to its
         * C2 server. Normal winlogon.exe should NOT have
         * outbound HTTP connections.
         */
        DWORD winlogonPid = dg_find_pid_by_name(L"winlogon.exe");

        if (winlogonPid != 0) {
            {
                char pidBuf[32];
                _snprintf(pidBuf, sizeof(pidBuf), "PID %lu",
                          (unsigned long)winlogonPid);
                print_status("winlogon.exe", pidBuf, STATUS_INFO);
            }

            if (dg_check_tcp_connection_pid(winlogonPid, 80)) {
                s->winlogon_port80 = TRUE;
                print_finding("CRITICAL",
                    "winlogon.exe has outbound port 80 connections",
                    "Active TCP connections on port 80 were detected "
                    "from winlogon.exe. Normal Windows Logon should "
                    "not make outbound HTTP connections. BlackLotus "
                    "injects an HTTP downloader into winlogon.exe "
                    "that communicates with its C2 server on "
                    "port 80. This is a STRONG indicator of active "
                    "BlackLotus infection.");
                dg_add_finding(s, 4, DG_SEV_CRITICAL,
                    "winlogon.exe outbound port 80 connection",
                    "Strong BlackLotus indicator. HTTP downloader "
                    "injected into winlogon.exe for C2 comms.");
            } else {
                print_status("winlogon.exe Port 80",
                             "No connections (expected)",
                             STATUS_SECURE);
                DG_OK("No suspicious outbound connections from "
                      "winlogon.exe");
            }
        } else {
            print_status("winlogon.exe", "PID not found",
                         STATUS_PARTIAL);
            DG_WARN("Could not locate winlogon.exe process");
        }
    }
}


/* ================================================================
 * PHASE 5: KB5042562 ROLLBACK PROTECTION ASSESSMENT
 *
 * Checks whether the rollback protection update (KB5042562) has
 * been deployed, specifically whether SkuSiPolicy.p7b is present
 * on the EFI System Partition.
 * ================================================================ */

static void dg_phase5_rollback_protection(DG_ANALYSIS_STATE *s)
{
    char espDrive;

    print_header("PHASE 5: KB5042562 ROLLBACK PROTECTION");
    print_status("Update Reference",
                 "KB5042562 (Secure Boot Advanced Targeting)",
                 STATUS_INFO);
    print_progress("Checking rollback protection deployment");

    /* ---- SkuSiPolicy.p7b on ESP ---- */
    DG_SECTION("SkuSiPolicy.p7b Deployment Status");

    espDrive = dg_get_esp_drive_letter();

    if (espDrive != 0) {
        WCHAR policyPath[MAX_PATH * 2];

        /* Check primary location */
        _snwprintf(policyPath, MAX_PATH * 2,
                   L"%c:\\EFI\\Microsoft\\Boot\\SKUSiPolicy.p7b",
                   espDrive);

        if (dg_file_exists(policyPath)) {
            s->skusipolicy_deployed = TRUE;
            print_status("SkuSiPolicy.p7b", "DEPLOYED on ESP",
                         STATUS_SECURE);
            DG_OK("Rollback protection policy is deployed");
            DG_DETAIL("Revoked boot managers cannot load on "
                      "this system");
            DG_DETAIL("Protects against BlackLotus Secure Boot "
                      "bypass (CVE-2022-21894)");
        } else {
            /* Check alternate casing */
            _snwprintf(policyPath, MAX_PATH * 2,
                       L"%c:\\EFI\\Microsoft\\Boot\\SkuSiPolicy.p7b",
                       espDrive);

            if (dg_file_exists(policyPath)) {
                s->skusipolicy_deployed = TRUE;
                print_status("SkuSiPolicy.p7b", "DEPLOYED on ESP",
                             STATUS_SECURE);
                DG_OK("Rollback protection policy is deployed");
            } else {
                print_status("SkuSiPolicy.p7b",
                             "NOT FOUND on ESP",
                             STATUS_VULNERABLE);
                print_finding("HIGH",
                    "KB5042562 rollback protection not deployed",
                    "The SkuSiPolicy.p7b Secure Boot revocation "
                    "policy is not present on the EFI System "
                    "Partition. Without this policy, the system "
                    "remains vulnerable to boot manager rollback "
                    "attacks, including BlackLotus (CVE-2022-21894). "
                    "Deploy KB5042562 and follow the three-phase "
                    "Secure Boot hardening process to apply "
                    "revocations: (1) install update, (2) verify "
                    "media compatibility, (3) enable enforcement.");
                dg_add_finding(s, 5, DG_SEV_HIGH,
                    "KB5042562 rollback protection not deployed",
                    "SkuSiPolicy.p7b missing from ESP. System "
                    "vulnerable to boot manager rollback attacks "
                    "including BlackLotus.");
            }
        }
    } else {
        print_status("ESP Mount",
                     "Not accessible (mount for full check)",
                     STATUS_INFO);
        DG_INFO("Cannot verify SkuSiPolicy.p7b without ESP access");
        DG_DETAIL("Mount ESP with: mountvol S: /s");

        /* Try checking the Windows staging area instead */
        {
            WCHAR winDir[MAX_PATH];
            if (dg_get_windir(winDir, MAX_PATH)) {
                WCHAR stagingPath[MAX_PATH * 2];
                _snwprintf(stagingPath, MAX_PATH * 2,
                           L"%s\\Boot\\SKUSiPolicy.p7b", winDir);

                if (dg_file_exists(stagingPath)) {
                    print_status("SkuSiPolicy.p7b (staging)",
                                 "Found in Windows\\Boot",
                                 STATUS_PARTIAL);
                    DG_INFO("Policy file exists in Windows staging "
                            "area but ESP deployment unverified");
                } else {
                    print_status("SkuSiPolicy.p7b (staging)",
                                 "Not found in staging either",
                                 STATUS_PARTIAL);
                }
            }
        }
    }

    /* ---- Event Log Check for Policy Load ---- */
    DG_SECTION("Policy Load Event Verification");

    {
        /*
         * When SkuSiPolicy.p7b loads successfully during boot,
         * Windows logs event ID 3099 in the
         * Microsoft-Windows-CodeIntegrity/Operational log.
         *
         * Event ID 3099: Secure Boot advanced targeting policy loaded.
         * Event ID 3100: Policy load failure.
         */
        BOOL loadEvent = dg_check_event_log(
            L"Microsoft-Windows-CodeIntegrity/Operational",
            3099);

        BOOL failEvent = dg_check_event_log(
            L"Microsoft-Windows-CodeIntegrity/Operational",
            3100);

        if (loadEvent) {
            s->policy_event_found = TRUE;
            print_status("Policy Load Event (3099)",
                         "Found", STATUS_SECURE);
            DG_OK("Secure Boot advanced targeting policy "
                  "successfully loaded at boot");
        } else {
            print_status("Policy Load Event (3099)",
                         "Not found", STATUS_PARTIAL);
            DG_INFO("No Event ID 3099 (policy load confirmation) "
                    "found in CodeIntegrity log");
            DG_DETAIL("Policy may not have been loaded at last boot, "
                      "or event log was cleared");
        }

        if (failEvent) {
            print_status("Policy Failure Event (3100)",
                         "FOUND", STATUS_VULNERABLE);
            DG_BAD("Secure Boot policy load FAILURE event detected");
            DG_DETAIL("Event ID 3100 indicates the rollback "
                      "protection policy failed to load");
            dg_add_finding(s, 5, DG_SEV_HIGH,
                "Secure Boot policy load failure (Event 3100)",
                "The rollback protection policy failed to load "
                "during boot. The system may not be protected "
                "against boot manager rollback attacks.");
        }

        /* Also check the System log for Secure Boot policy events */
        {
            BOOL sysEvent = dg_check_event_log(
                L"System", 1);  /* General system events */

            (void)sysEvent; /* Used for correlation only */
        }
    }

    /* ---- Risk Summary ---- */
    DG_SECTION("Rollback Protection Risk Assessment");

    if (s->skusipolicy_deployed && s->policy_event_found) {
        print_status("Rollback Protection",
                     "DEPLOYED AND ACTIVE", STATUS_SECURE);
        DG_OK("Full rollback protection is in effect");
    } else if (s->skusipolicy_deployed) {
        print_status("Rollback Protection",
                     "DEPLOYED (load unconfirmed)", STATUS_PARTIAL);
        DG_WARN("Policy file is present but load event not found");
        DG_DETAIL("Verify that the policy loaded on next reboot");
    } else {
        print_status("Rollback Protection",
                     "NOT DEPLOYED", STATUS_VULNERABLE);
        DG_BAD("System is NOT protected against boot manager "
               "rollback attacks");
        DG_DETAIL("Deploy KB5042562 and follow the three-phase "
                  "hardening process");
    }
}


/* ================================================================
 * PHASE 6: VBS DISABLEMENT METHODS ASSESSMENT
 *
 * Evaluates the feasibility of 9 known VBS disablement methods
 * against the current system configuration.
 * ================================================================ */

/*
 * VBS disablement method descriptor.
 */
typedef struct _DG_DISABLE_METHOD {
    int         id;
    const char *name;
    const char *description;
    BOOL        reboot_required;
    BOOL        works_uefi_lock;        /* works WITH UEFI lock */
    BOOL        works_mandatory_lock;   /* works WITH mandatory+lock */
    BOOL        feasible;               /* feasible on this system */
    const char *feasibility_detail;
    const char *mitigation;
} DG_DISABLE_METHOD;

static void dg_phase6_disablement_methods(DG_ANALYSIS_STATE *s)
{
    DG_DISABLE_METHOD methods[9];
    int i;
    DWORD bcdVal = 0;

    print_header("PHASE 6: VBS DISABLEMENT METHODS ASSESSMENT");
    print_progress("Evaluating 9 known VBS disablement methods");

    /* ---- Pre-checks ---- */

    /* Check bcdedit hypervisorlaunchtype */
    {
        static const WCHAR *kBcdKey =
            L"BCD00000000\\Objects"
            L"\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
            L"\\Elements\\250000f2";

        if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kBcdKey,
                              L"Element", &bcdVal)) {
            s->bcd_hypervisorlaunchtype = bcdVal;
            s->bcd_queried = TRUE;
        } else {
            /* Try alternate BCD registry path */
            static const WCHAR *kBcdAlt =
                L"BCD00000000\\Objects"
                L"\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
                L"\\Elements\\250000f3";

            if (dg_read_reg_dword(HKEY_LOCAL_MACHINE, kBcdAlt,
                                  L"Element", &bcdVal)) {
                s->bcd_hypervisorlaunchtype = bcdVal;
                s->bcd_queried = TRUE;
            }
        }
    }

    /* Check Secure Boot state */
    {
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (hNtdll) {
            PFN_NtQuerySystemInformation pfnNtQuery;
            pfnNtQuery = (PFN_NtQuerySystemInformation)
                GetProcAddress(hNtdll, "NtQuerySystemInformation");
            if (pfnNtQuery) {
                SYSTEM_SECUREBOOT_INFORMATION sbInfo;
                NTSTATUS status;
                memset(&sbInfo, 0, sizeof(sbInfo));
                status = pfnNtQuery(SystemSecureBootInformation,
                                    &sbInfo, sizeof(sbInfo), NULL);
                if (NT_SUCCESS(status)) {
                    s->secure_boot_enabled = sbInfo.SecureBootEnabled;
                }
            }
        }
    }

    /* ---- Method 1: Registry (DeviceGuard keys) ---- */
    memset(methods, 0, sizeof(methods));

    methods[0].id = 1;
    methods[0].name = "Registry Modification";
    methods[0].description =
        "Modify DeviceGuard registry keys to disable VBS "
        "(EnableVirtualizationBasedSecurity=0)";
    methods[0].reboot_required = TRUE;
    methods[0].works_uefi_lock = FALSE;
    methods[0].works_mandatory_lock = FALSE;

    if (s->uefi_lock_value == 1) {
        methods[0].feasible = FALSE;
        methods[0].feasibility_detail =
            "BLOCKED: UEFI lock prevents registry-based disable";
        methods[0].mitigation = "UEFI lock (active)";
    } else {
        methods[0].feasible = TRUE;
        methods[0].feasibility_detail =
            "FEASIBLE: No UEFI lock. Admin can set "
            "EnableVirtualizationBasedSecurity=0 and reboot";
        methods[0].mitigation = "Enable UEFI lock";
        dg_add_finding(s, 6, DG_SEV_HIGH,
            "Registry-based VBS disable is feasible",
            "No UEFI lock protects DeviceGuard registry keys. "
            "An admin-level attacker can disable VBS by setting "
            "EnableVirtualizationBasedSecurity=0.");
    }

    /* ---- Method 2: bcdedit hypervisorlaunchtype off ---- */
    methods[1].id = 2;
    methods[1].name = "bcdedit Hypervisor Disable";
    methods[1].description =
        "bcdedit /set hypervisorlaunchtype off";
    methods[1].reboot_required = TRUE;
    methods[1].works_uefi_lock = TRUE;
    methods[1].works_mandatory_lock = TRUE;

    if (s->bcd_queried && s->bcd_hypervisorlaunchtype == 0) {
        s->hypervisor_launch_off = TRUE;
        methods[1].feasible = TRUE;
        methods[1].feasibility_detail =
            "ACTIVE: hypervisorlaunchtype is currently OFF. "
            "Hypervisor will not start on next boot";

        print_finding("CRITICAL",
            "Hypervisor launch type is set to OFF",
            "bcdedit shows hypervisorlaunchtype=off. The "
            "hypervisor will not start on the next boot, "
            "which disables ALL VBS protections regardless "
            "of UEFI lock or Mandatory flag settings. This "
            "setting overrides all other VBS configuration.");
        dg_add_finding(s, 6, DG_SEV_CRITICAL,
            "hypervisorlaunchtype is OFF",
            "Hypervisor disabled at boot level. All VBS "
            "protections inactive regardless of other settings.");
    } else {
        methods[1].feasible = TRUE;  /* Always feasible with admin */
        methods[1].feasibility_detail =
            "FEASIBLE: Requires admin. BCD not protected by UEFI "
            "lock. Note: works even WITH UEFI lock and Mandatory";
        methods[1].mitigation =
            "Monitor BCD changes via event log";
    }

    /* ---- Method 3: Group Policy Disable ---- */
    methods[2].id = 3;
    methods[2].name = "Group Policy Disable";
    methods[2].description =
        "Disable VBS via Computer Configuration > Administrative "
        "Templates > System > Device Guard";
    methods[2].reboot_required = TRUE;
    methods[2].works_uefi_lock = FALSE;
    methods[2].works_mandatory_lock = FALSE;

    if (s->gp_vbs_disabled) {
        methods[2].feasible = TRUE;
        methods[2].feasibility_detail =
            "ACTIVE: Group Policy is currently disabling VBS";
        dg_add_finding(s, 6, DG_SEV_HIGH,
            "VBS disabled via Group Policy",
            "Group Policy is configured to disable VBS. "
            "This overrides local registry settings.");
    } else if (s->uefi_lock_value == 1) {
        methods[2].feasible = FALSE;
        methods[2].feasibility_detail =
            "BLOCKED: UEFI lock prevents GP-based disable";
        methods[2].mitigation = "UEFI lock (active)";
    } else {
        methods[2].feasible = TRUE;
        methods[2].feasibility_detail =
            "FEASIBLE: No UEFI lock. Domain admin or local "
            "admin with gpedit access can disable";
        methods[2].mitigation = "Enable UEFI lock";
    }

    /* ---- Method 4: Windows Security App Toggle ---- */
    methods[3].id = 4;
    methods[3].name = "Windows Security Toggle";
    methods[3].description =
        "Disable HVCI via Windows Security > Device Security > "
        "Core Isolation > Memory Integrity toggle";
    methods[3].reboot_required = TRUE;
    methods[3].works_uefi_lock = FALSE;
    methods[3].works_mandatory_lock = FALSE;

    if (s->uefi_lock_value == 1) {
        methods[3].feasible = FALSE;
        methods[3].feasibility_detail =
            "BLOCKED: UEFI lock prevents toggle changes";
        methods[3].mitigation = "UEFI lock (active)";
    } else {
        methods[3].feasible = TRUE;
        methods[3].feasibility_detail =
            "FEASIBLE: No UEFI lock. User with admin rights "
            "can toggle HVCI off via Windows Security app";
        methods[3].mitigation = "Enable UEFI lock";
    }

    /* ---- Method 5: SecConfig.efi ---- */
    methods[4].id = 5;
    methods[4].name = "SecConfig.efi (UEFI Lock Removal)";
    methods[4].description =
        "Legitimate Microsoft tool to remove UEFI lock. Requires "
        "physical presence at the console during boot";
    methods[4].reboot_required = TRUE;
    methods[4].works_uefi_lock = TRUE;
    methods[4].works_mandatory_lock = TRUE;

    methods[4].feasible = TRUE;  /* Always technically feasible */
    methods[4].feasibility_detail =
        "FEASIBLE BUT REQUIRES PHYSICAL PRESENCE: "
        "SecConfig.efi prompts for physical confirmation "
        "at boot. Cannot be executed remotely";
    methods[4].mitigation =
        "Physical security controls";

    /* ---- Method 6: VBS File Invalidation (Downdate) ---- */
    methods[5].id = 6;
    methods[5].name = "VBS File Invalidation (Downdate)";
    methods[5].description =
        "Replace VBS-critical files (SecureKernel.exe, ci.dll, "
        "skci.dll) with vulnerable versions via Windows Update "
        "servicing stack manipulation (CVE-2024-21302)";
    methods[5].reboot_required = TRUE;
    methods[5].works_uefi_lock = TRUE;
    methods[5].works_mandatory_lock = FALSE;

    if (s->mandatory_value == 1 && s->uefi_lock_value == 1) {
        methods[5].feasible = FALSE;
        methods[5].feasibility_detail =
            "BLOCKED: Mandatory flag prevents file invalidation "
            "even with UEFI lock present";
        methods[5].mitigation = "Mandatory flag (active)";
    } else if (s->mandatory_value == 1) {
        methods[5].feasible = FALSE;
        methods[5].feasibility_detail =
            "BLOCKED: Mandatory flag prevents file invalidation";
        methods[5].mitigation = "Mandatory flag (active)";
    } else {
        methods[5].feasible = TRUE;
        methods[5].feasibility_detail =
            "FEASIBLE: No Mandatory flag. VBS files can be "
            "replaced with vulnerable versions. Works even "
            "if UEFI lock is present";
        methods[5].mitigation =
            "Set DeviceGuard Mandatory=1";
        dg_add_finding(s, 6, DG_SEV_HIGH,
            "VBS file invalidation (Downdate) is feasible",
            "No Mandatory flag protects VBS files. An attacker "
            "can use Windows Downdate to replace VBS components "
            "with vulnerable versions, even if UEFI lock is set.");
    }

    /* ---- Method 7: BIOS Virtualization Disable ---- */
    methods[6].id = 7;
    methods[6].name = "BIOS Virtualization Disable";
    methods[6].description =
        "Disable Intel VT-x/AMD-V in BIOS/UEFI firmware settings. "
        "Requires physical access to the machine";
    methods[6].reboot_required = TRUE;
    methods[6].works_uefi_lock = TRUE;
    methods[6].works_mandatory_lock = TRUE;

    methods[6].feasible = TRUE;  /* Always technically feasible */
    methods[6].feasibility_detail =
        "FEASIBLE BUT REQUIRES PHYSICAL ACCESS: "
        "BIOS settings require physical console access "
        "and may be BIOS-password protected";
    methods[6].mitigation =
        "BIOS password, physical security, chassis intrusion";

    /* ---- Method 8: VbsPolicy UEFI Variable Manipulation ---- */
    methods[7].id = 8;
    methods[7].name = "VbsPolicy UEFI Variable Manipulation";
    methods[7].description =
        "Directly modify or delete VBS-related UEFI variables. "
        "Requires Secure Boot bypass or firmware-level access";
    methods[7].reboot_required = TRUE;
    methods[7].works_uefi_lock = TRUE;
    methods[7].works_mandatory_lock = TRUE;

    if (s->secure_boot_enabled) {
        methods[7].feasible = FALSE;
        methods[7].feasibility_detail =
            "BLOCKED: Secure Boot prevents unauthorized UEFI "
            "variable modification from OS level";
        methods[7].mitigation = "Secure Boot (active)";
    } else {
        methods[7].feasible = TRUE;
        methods[7].feasibility_detail =
            "FEASIBLE: Secure Boot is NOT enabled. UEFI "
            "variables may be modifiable from the OS";
        methods[7].mitigation = "Enable Secure Boot";
        dg_add_finding(s, 6, DG_SEV_HIGH,
            "UEFI variable manipulation feasible (no Secure Boot)",
            "Without Secure Boot, UEFI variables controlling "
            "VBS policy can be modified from the operating "
            "system. Enable Secure Boot to protect firmware "
            "variables.");
    }

    /* ---- Method 9: VbsPolicyDisable NVRAM (BlackLotus) ---- */
    methods[8].id = 9;
    methods[8].name = "VbsPolicyDisable NVRAM (BlackLotus)";
    methods[8].description =
        "Set VbsPolicyDisable UEFI variable to prevent VBS from "
        "starting. Used by BlackLotus bootkit (CVE-2022-21894)";
    methods[8].reboot_required = TRUE;
    methods[8].works_uefi_lock = TRUE;
    methods[8].works_mandatory_lock = TRUE;

    if (s->vbspolicydisable_found) {
        methods[8].feasible = TRUE;
        methods[8].feasibility_detail =
            "ACTIVE: VbsPolicyDisable NVRAM variable is PRESENT. "
            "VBS is being disabled at boot by this variable";
    } else if (s->secure_boot_enabled && s->skusipolicy_deployed) {
        methods[8].feasible = FALSE;
        methods[8].feasibility_detail =
            "BLOCKED: Secure Boot + rollback protection prevent "
            "BlackLotus from setting this variable";
        methods[8].mitigation =
            "Secure Boot + KB5042562 (active)";
    } else if (s->secure_boot_enabled) {
        methods[8].feasible = FALSE;
        methods[8].feasibility_detail =
            "PARTIALLY BLOCKED: Secure Boot prevents unsigned "
            "bootloaders, but deploy KB5042562 for full "
            "protection against known Secure Boot bypasses";
        methods[8].mitigation = "Deploy KB5042562";
    } else {
        methods[8].feasible = TRUE;
        methods[8].feasibility_detail =
            "FEASIBLE: No Secure Boot. BlackLotus or similar "
            "bootkit can set VbsPolicyDisable NVRAM variable";
        methods[8].mitigation =
            "Enable Secure Boot, deploy KB5042562";
        dg_add_finding(s, 6, DG_SEV_CRITICAL,
            "BlackLotus VBS disable is feasible",
            "Without Secure Boot, the BlackLotus bootkit "
            "can set the VbsPolicyDisable NVRAM variable to "
            "prevent VBS from starting at boot time.");
    }

    /* ---- Individual Method Details ---- */
    DG_SECTION("Individual Method Analysis");

    for (i = 0; i < 9; i++) {
        char header[128];
        _snprintf(header, sizeof(header),
                  "Method %d: %s", methods[i].id, methods[i].name);

        DG_INFO("%s", header);
        DG_DETAIL("Description: %s", methods[i].description);
        DG_DETAIL("Reboot Required: %s",
                  methods[i].reboot_required ? "Yes" : "No");
        DG_DETAIL("Works with UEFI Lock: %s",
                  methods[i].works_uefi_lock ? "YES" : "No");
        DG_DETAIL("Works with Mandatory+Lock: %s",
                  methods[i].works_mandatory_lock ? "YES" : "No");

        if (methods[i].feasible) {
            DG_BAD("Status: %s", methods[i].feasibility_detail);
        } else {
            DG_OK("Status: %s", methods[i].feasibility_detail);
        }

        if (methods[i].mitigation) {
            DG_DETAIL("Mitigation: %s", methods[i].mitigation);
        }
        printf("\n");
    }

    /* ---- Summary Table ---- */
    DG_SECTION("VBS Disablement Methods Summary Table");

    {
        const char *tbl_cols[] = {
            "Method",
            "Reboot",
            "UEFI Lock Bypass",
            "Mandatory+Lock Bypass",
            "Feasible"
        };

        print_table_header(tbl_cols, 5);

        for (i = 0; i < 9; i++) {
            char methodLabel[64];
            const char *row[5];

            _snprintf(methodLabel, sizeof(methodLabel),
                      "%d. %s", methods[i].id, methods[i].name);
            methodLabel[sizeof(methodLabel) - 1] = '\0';

            /* Truncate long names for table display */
            if (strlen(methodLabel) > 28) {
                methodLabel[25] = '.';
                methodLabel[26] = '.';
                methodLabel[27] = '.';
                methodLabel[28] = '\0';
            }

            row[0] = methodLabel;
            row[1] = methods[i].reboot_required ? "Yes" : "No";
            row[2] = methods[i].works_uefi_lock ? "YES" : "No";
            row[3] = methods[i].works_mandatory_lock ? "YES" : "No";
            row[4] = methods[i].feasible ? "FEASIBLE" : "BLOCKED";

            print_table_row(row, 5);
        }
    }

    /* ---- Feasibility Summary ---- */
    printf("\n");
    {
        int feasible_count = 0;
        int blocked_count  = 0;
        int physical_only  = 0;

        for (i = 0; i < 9; i++) {
            if (methods[i].feasible) {
                feasible_count++;
                /* Methods 5 and 7 require physical access */
                if (methods[i].id == 5 || methods[i].id == 7) {
                    physical_only++;
                }
            } else {
                blocked_count++;
            }
        }

        {
            char summary[128];
            _snprintf(summary, sizeof(summary),
                      "%d feasible (%d physical-only), %d blocked",
                      feasible_count, physical_only, blocked_count);
            print_status("Disablement Methods", summary,
                         feasible_count > physical_only ?
                             STATUS_VULNERABLE : STATUS_PARTIAL);
        }

        if (feasible_count <= physical_only) {
            DG_OK("All remote VBS disablement methods are blocked");
            DG_DETAIL("Only physical-access methods remain feasible");
        } else {
            {
                char buf[64];
                _snprintf(buf, sizeof(buf),
                          "%d remote disablement method(s) are feasible",
                          feasible_count - physical_only);
                DG_BAD("%s", buf);
            }
        }
    }
}


/* ================================================================
 * FINDINGS SUMMARY
 *
 * Outputs all collected findings sorted by severity.
 * ================================================================ */

static void dg_print_findings_summary(DG_ANALYSIS_STATE *s)
{
    int i, j;
    int sev_counts[5] = { 0 };
    int total = s->finding_count;

    print_header("FINDINGS SUMMARY");

    if (total == 0) {
        print_status("Total Findings", "0", STATUS_SECURE);
        DG_OK("No downgrade indicators or configuration "
              "weaknesses detected");
        return;
    }

    /* Count by severity */
    for (i = 0; i < total; i++) {
        if (s->findings[i].severity <= DG_SEV_CRITICAL) {
            sev_counts[s->findings[i].severity]++;
        }
    }

    /* Print severity counts */
    {
        char buf[64];

        _snprintf(buf, sizeof(buf), "%d", total);
        print_status("Total Findings", buf,
                     sev_counts[DG_SEV_CRITICAL] > 0 ?
                         STATUS_VULNERABLE : STATUS_PARTIAL);

        if (sev_counts[DG_SEV_CRITICAL] > 0) {
            _snprintf(buf, sizeof(buf), "%d",
                      sev_counts[DG_SEV_CRITICAL]);
            print_status("  Critical", buf, STATUS_VULNERABLE);
        }
        if (sev_counts[DG_SEV_HIGH] > 0) {
            _snprintf(buf, sizeof(buf), "%d",
                      sev_counts[DG_SEV_HIGH]);
            print_status("  High", buf, STATUS_VULNERABLE);
        }
        if (sev_counts[DG_SEV_MEDIUM] > 0) {
            _snprintf(buf, sizeof(buf), "%d",
                      sev_counts[DG_SEV_MEDIUM]);
            print_status("  Medium", buf, STATUS_PARTIAL);
        }
        if (sev_counts[DG_SEV_LOW] > 0) {
            _snprintf(buf, sizeof(buf), "%d",
                      sev_counts[DG_SEV_LOW]);
            print_status("  Low", buf, STATUS_INFO);
        }
        if (sev_counts[DG_SEV_INFO] > 0) {
            _snprintf(buf, sizeof(buf), "%d",
                      sev_counts[DG_SEV_INFO]);
            print_status("  Info", buf, STATUS_INFO);
        }
    }

    /* Print findings ordered by severity (highest first) */
    printf("\n");

    for (j = DG_SEV_CRITICAL; j >= DG_SEV_INFO; j--) {
        for (i = 0; i < total; i++) {
            if ((int)s->findings[i].severity == j) {
                char phaseTag[32];
                char fullTitle[256];

                _snprintf(phaseTag, sizeof(phaseTag),
                          "[Phase %d] ", s->findings[i].phase);
                _snprintf(fullTitle, sizeof(fullTitle),
                          "%s%s", phaseTag, s->findings[i].title);
                fullTitle[sizeof(fullTitle) - 1] = '\0';

                print_finding(dg_severity_str(s->findings[i].severity),
                              fullTitle,
                              s->findings[i].detail);
            }
        }
    }

    /* ---- Overall Risk Assessment ---- */
    DG_SECTION("Overall Risk Assessment");

    if (sev_counts[DG_SEV_CRITICAL] > 0) {
        print_status("Risk Level", "CRITICAL", STATUS_VULNERABLE);
        DG_BAD("CRITICAL findings detected indicating active "
               "compromise or immediate exploitability");
        DG_DETAIL("Immediate investigation and remediation required");

        if (s->vbs_status == 1) {
            DG_BAD("VBS is configured but NOT running, suggesting "
                   "active tampering");
        }
        if (s->vbspolicydisable_found) {
            DG_BAD("UEFI-level VBS disable detected (BlackLotus "
                   "indicator)");
        }
        if (s->esp_grubx64_found) {
            DG_BAD("BlackLotus bootkit artifacts present on ESP");
        }
        if (s->winlogon_port80) {
            DG_BAD("Active C2 communication from winlogon.exe");
        }
    } else if (sev_counts[DG_SEV_HIGH] > 0) {
        print_status("Risk Level", "HIGH", STATUS_VULNERABLE);
        DG_WARN("HIGH-severity configuration weaknesses detected");
        DG_DETAIL("VBS protections may be bypassed through "
                  "identified methods");
        DG_DETAIL("Prioritize remediation of HIGH findings");
    } else if (sev_counts[DG_SEV_MEDIUM] > 0) {
        print_status("Risk Level", "MEDIUM", STATUS_PARTIAL);
        DG_INFO("MEDIUM-severity items require attention but "
                "are not immediately exploitable");
    } else {
        print_status("Risk Level", "LOW", STATUS_SECURE);
        DG_OK("No significant VBS downgrade risks detected");
    }

    /* ---- Hardening Recommendations ---- */
    DG_SECTION("Hardening Recommendations");

    if (s->uefi_lock_value != 1) {
        DG_INFO("Enable UEFI lock for DeviceGuard to prevent "
                "registry-based VBS disable");
    }
    if (s->mandatory_value != 1) {
        DG_INFO("Set DeviceGuard Mandatory=1 to prevent VBS file "
                "invalidation attacks");
    }
    if (!s->skusipolicy_deployed) {
        DG_INFO("Deploy KB5042562 rollback protection to block "
                "Secure Boot bypass attacks");
    }
    if (!s->secure_boot_enabled) {
        DG_INFO("Enable Secure Boot in UEFI firmware settings");
    }
    if (s->hypervisor_launch_off) {
        DG_INFO("URGENT: Set hypervisorlaunchtype back to Auto: "
                "bcdedit /set hypervisorlaunchtype auto");
    }
    if (s->hvci_disabled_reg) {
        DG_INFO("Re-enable HVCI: Set HypervisorEnforcedCodeIntegrity"
                "\\Enabled=1");
    }
    if (s->uefi_lock_value == 1 && s->mandatory_value == 1 &&
        s->secure_boot_enabled && s->skusipolicy_deployed &&
        !s->hypervisor_launch_off && !s->hvci_disabled_reg) {
        DG_OK("System has strong VBS protection posture");
        DG_DETAIL("UEFI lock, Mandatory flag, Secure Boot, and "
                  "rollback protection are all active");
    }
}


/* ================================================================
 * PUBLIC ENTRY POINT
 * ================================================================ */

void vtlzero_downgrade_assess(void)
{
    DG_ANALYSIS_STATE state;

    /* Zero-initialize all state */
    memset(&state, 0, sizeof(state));

    /* Check elevation */
    state.is_elevated = dg_check_elevation();

    print_header("VBS DOWNGRADE ATTACK DETECTION & DISABLEMENT ASSESSMENT");

    if (state.is_elevated) {
        print_status("Privilege Level", "Administrator (elevated)",
                     STATUS_SECURE);
    } else {
        print_status("Privilege Level", "Standard user (limited)",
                     STATUS_PARTIAL);
        print_finding("LOW",
            "Running without administrator privileges",
            "Some checks require administrator access for full "
            "results. Registry queries to HKLM, UEFI variable "
            "access, BCD store reads, and TCP connection "
            "enumeration may return incomplete data. Run from "
            "an elevated command prompt for comprehensive "
            "assessment.");
    }

    printf("\n");

    /* Execute all six phases */
    dg_phase1_vbs_config_integrity(&state);
    dg_phase2_uefi_lock_mandatory(&state);
    dg_phase3_downdate_indicators(&state);
    dg_phase4_blacklotus_indicators(&state);
    dg_phase5_rollback_protection(&state);
    dg_phase6_disablement_methods(&state);

    /* Print consolidated findings summary */
    dg_print_findings_summary(&state);
}


/* ================================================================
 * STANDALONE TEST ENTRY POINT
 *
 * When compiled with VTLZERO_STANDALONE, provides a main() that
 * directly invokes the downgrade assessment.
 * ================================================================ */

#ifdef VTLZERO_STANDALONE

#include <stdio.h>

int main(int argc, char *argv[])
{
    int i;

    /* Parse arguments */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-color") == 0) {
            g_no_color = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            g_json_mode = 1;
            g_no_color  = 1;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            printf("VTLZero Downgrade Assessment Module\n");
            printf("Usage: downgrade.exe [--no-color] [--json]\n");
            printf("\n");
            printf("Performs VBS downgrade attack detection and\n");
            printf("disablement feasibility assessment.\n");
            printf("\n");
            printf("Requires Administrator privileges for full\n");
            printf("results.\n");
            return 0;
        }
    }

    output_init();

    if (g_json_mode) {
        json_begin("downgrade");
    } else {
        print_banner();
    }

    vtlzero_downgrade_assess();

    if (g_json_mode) {
        json_end(0.0);
    }

    output_cleanup();
    return 0;
}

#endif /* VTLZERO_STANDALONE */
