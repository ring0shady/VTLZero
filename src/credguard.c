/*
 * credguard.c - Credential Guard Analysis & Probing Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs five-phase Credential Guard analysis:
 *   1. State detection (lsaiso.exe, registry, Group Policy, UEFI lock)
 *   2. Attack surface analysis (protected/unprotected creds, weaknesses)
 *   3. VTL1 isolation boundary probing (memory access tests)
 *   4. Known bypass indicator checks (SpecterOps, VBS weaknesses)
 *   5. Security assessment with scored findings
 *
 * Build: cl /W4 /O2 credguard.c /link advapi32.lib
 *        (or integrate into VTLZero build system)
 *
 * Requires: Windows SDK, elevation (admin), no kernel driver
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "ntapi.h"
#include "credguard.h"

/* ================================================================
 * CONSOLE COLOR DEFINITIONS
 *
 * ANSI escape codes for colored output. Requires Windows 10 1607+
 * with ENABLE_VIRTUAL_TERMINAL_PROCESSING, or Windows Terminal.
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
#define CLR_BANNER   CLR_MAGENTA
#define CLR_SECTION  CLR_CYAN
#define CLR_OK       CLR_GREEN
#define CLR_WARN     CLR_YELLOW
#define CLR_BAD      CLR_RED
#define CLR_INFO     CLR_WHITE
#define CLR_LABEL    CLR_WHITE
#define CLR_DETAIL   CLR_DIM

/* ================================================================
 * OUTPUT HELPERS
 * ================================================================ */

#define PRINT_BANNER(msg) \
    printf("\n" CLR_BANNER \
           "  ==========================================================\n" \
           "  %s\n" \
           "  ==========================================================" \
           CLR_RESET "\n\n", (msg))

#define PRINT_SECTION(msg) \
    printf(CLR_SECTION "\n  --- %s ---" CLR_RESET "\n\n", (msg))

#define PRINT_SUBSECTION(msg) \
    printf(CLR_BLUE "    [*] %s" CLR_RESET "\n", (msg))

#define PRINT_OK(fmt, ...) \
    printf(CLR_OK "    [+] " fmt CLR_RESET "\n", ##__VA_ARGS__)

#define PRINT_WARN(fmt, ...) \
    printf(CLR_WARN "    [!] " fmt CLR_RESET "\n", ##__VA_ARGS__)

#define PRINT_BAD(fmt, ...) \
    printf(CLR_BAD "    [-] " fmt CLR_RESET "\n", ##__VA_ARGS__)

#define PRINT_INFO(fmt, ...) \
    printf(CLR_INFO "    [*] " fmt CLR_RESET "\n", ##__VA_ARGS__)

#define PRINT_DETAIL(fmt, ...) \
    printf(CLR_DETAIL "        " fmt CLR_RESET "\n", ##__VA_ARGS__)

#define PRINT_LABEL(label, fmt, ...) \
    printf(CLR_LABEL "    %-36s" CLR_RESET fmt "\n", (label), ##__VA_ARGS__)

#define PRINT_PROTECTED(cred) \
    printf(CLR_GREEN "      [PROTECTED]   " CLR_RESET "%s\n", (cred))

#define PRINT_EXPOSED(cred) \
    printf(CLR_RED   "      [EXPOSED]     " CLR_RESET "%s\n", (cred))


/* ================================================================
 * NT API TYPE DEFINITIONS (LOCAL)
 *
 * CG_ prefix to avoid collisions with winternl.h or WDK headers.
 * These mirror documented (or reverse-engineered) kernel structs.
 * ================================================================ */

/* Additional NTSTATUS values */
#ifndef STATUS_PARTIAL_COPY
#define STATUS_PARTIAL_COPY         ((NTSTATUS)0x8000000DL)
#endif

#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#endif

/* SystemProcessInformation class value */
#define CG_SystemProcessInformation 5

/* ProcessBasicInformation class value */
#define CG_ProcessBasicInformation  0

typedef struct _CG_UNICODE_STRING {
    USHORT  Length;
    USHORT  MaximumLength;
    PWSTR   Buffer;
} CG_UNICODE_STRING;

typedef struct _CG_CLIENT_ID {
    HANDLE  UniqueProcess;
    HANDLE  UniqueThread;
} CG_CLIENT_ID;

typedef struct _CG_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    CG_UNICODE_STRING*  ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} CG_OBJECT_ATTRIBUTES;

/*
 * CG_SYSTEM_PROCESS_INFORMATION
 *
 * Layout matches the Windows kernel SYSTEM_PROCESS_INFORMATION
 * structure on both x86 and x64. Used to walk the process list
 * via NtQuerySystemInformation(SystemProcessInformation).
 */
typedef struct _CG_SYSTEM_PROCESS_INFORMATION {
    ULONG               NextEntryOffset;
    ULONG               NumberOfThreads;
    LARGE_INTEGER        WorkingSetPrivateSize;
    ULONG               HardFaultCount;
    ULONG               NumberOfThreadsHighWatermark;
    ULONGLONG            CycleTime;
    LARGE_INTEGER        CreateTime;
    LARGE_INTEGER        UserTime;
    LARGE_INTEGER        KernelTime;
    CG_UNICODE_STRING    ImageName;
    LONG                 BasePriority;
    HANDLE               UniqueProcessId;
    HANDLE               InheritedFromUniqueProcessId;
    ULONG                HandleCount;
    ULONG                SessionId;
    ULONG_PTR            UniqueProcessKey;
    SIZE_T               PeakVirtualSize;
    SIZE_T               VirtualSize;
    ULONG                PageFaultCount;
    SIZE_T               PeakWorkingSetSize;
    SIZE_T               WorkingSetSize;
    SIZE_T               QuotaPeakPagedPoolUsage;
    SIZE_T               QuotaPagedPoolUsage;
    SIZE_T               QuotaPeakNonPagedPoolUsage;
    SIZE_T               QuotaNonPagedPoolUsage;
    SIZE_T               PagefileUsage;
    SIZE_T               PeakPagefileUsage;
    SIZE_T               PrivatePageCount;
    LARGE_INTEGER        ReadOperationCount;
    LARGE_INTEGER        WriteOperationCount;
    LARGE_INTEGER        OtherOperationCount;
    LARGE_INTEGER        ReadTransferCount;
    LARGE_INTEGER        WriteTransferCount;
    LARGE_INTEGER        OtherTransferCount;
} CG_SYSTEM_PROCESS_INFORMATION;

/*
 * CG_PROCESS_BASIC_INFORMATION
 *
 * Returned by NtQueryInformationProcess(ProcessBasicInformation).
 */
typedef struct _CG_PROCESS_BASIC_INFORMATION {
    NTSTATUS    ExitStatus;
    PVOID       PebBaseAddress;
    ULONG_PTR   AffinityMask;
    LONG        BasePriority;
    HANDLE      UniqueProcessId;
    HANDLE      InheritedFromUniqueProcessId;
} CG_PROCESS_BASIC_INFORMATION;


/* ================================================================
 * NT API FUNCTION POINTER TYPES
 * ================================================================ */

typedef NTSTATUS (NTAPI *PFN_NtOpenProcess)(
    PHANDLE                ProcessHandle,
    ACCESS_MASK            DesiredAccess,
    CG_OBJECT_ATTRIBUTES*  ObjectAttributes,
    CG_CLIENT_ID*          ClientId
);

typedef NTSTATUS (NTAPI *PFN_NtReadVirtualMemory)(
    HANDLE   ProcessHandle,
    PVOID    BaseAddress,
    PVOID    Buffer,
    SIZE_T   BufferSize,
    PSIZE_T  NumberOfBytesRead
);

typedef NTSTATUS (NTAPI *PFN_NtQueryInformationProcess)(
    HANDLE  ProcessHandle,
    ULONG   ProcessInformationClass,
    PVOID   ProcessInformation,
    ULONG   ProcessInformationLength,
    PULONG  ReturnLength
);


/* ================================================================
 * FINDING TRACKER
 *
 * Collects findings across all phases for the final assessment.
 * ================================================================ */

typedef enum _CG_SEVERITY {
    CG_SEV_INFO     = 0,
    CG_SEV_LOW      = 1,
    CG_SEV_MEDIUM   = 2,
    CG_SEV_HIGH     = 3,
    CG_SEV_CRITICAL = 4
} CG_SEVERITY;

typedef struct _CG_FINDING {
    CG_SEVERITY  severity;
    const char*  title;
    const char*  detail;
} CG_FINDING;

#define CG_MAX_FINDINGS 48

/* Per-run analysis state, threaded through all phases */
typedef struct _CG_ANALYSIS_STATE {
    /* NT API function pointers */
    PFN_NtQuerySystemInformation    pfnNtQuerySystemInformation;
    PFN_NtOpenProcess               pfnNtOpenProcess;
    PFN_NtReadVirtualMemory         pfnNtReadVirtualMemory;
    PFN_NtQueryInformationProcess   pfnNtQueryInformationProcess;

    /* Phase 1: state detection */
    BOOL    is_elevated;
    BOOL    lsaiso_running;
    DWORD   lsaiso_pid;
    ULONG   lsaiso_handle_count;
    ULONG   lsaiso_thread_count;
    SIZE_T  lsaiso_working_set;
    BOOL    lsass_running;
    DWORD   lsass_pid;

    BOOL    lsa_cfg_flags_present;
    DWORD   lsa_cfg_flags;              /* 0=off, 1=UEFI lock, 2=no lock */

    BOOL    gp_configured;
    DWORD   gp_vbs_enabled;
    DWORD   gp_lsa_cfg_flags;
    DWORD   gp_platform_security;

    BOOL    dg_scenario_enabled;        /* DeviceGuard\Scenarios\CredentialGuard */

    BOOL    uefi_lock;
    BOOL    uefi_variable_present;

    /* Phase 2: attack surface */
    BOOL    domain_joined;
    WCHAR   domain_name[256];
    BOOL    wdigest_uselogon;

    /* Phase 3: probing results */
    NTSTATUS probe_open_qlim;           /* PROCESS_QUERY_LIMITED_INFORMATION */
    NTSTATUS probe_open_qinfo;          /* PROCESS_QUERY_INFORMATION */
    NTSTATUS probe_open_vmread;         /* PROCESS_VM_READ */
    NTSTATUS probe_open_allaccess;      /* PROCESS_ALL_ACCESS */
    int     regions_total;
    int     regions_protected;
    int     regions_readable;

    /* Phase 4: bypass indicators */
    BOOL    secure_boot;
    BOOL    debug_mode;
    BOOL    test_signing;
    BOOL    hvci_enabled;
    BOOL    secure_launch_enabled;
    BOOL    iommu_required;

    /* Findings */
    CG_FINDING  findings[CG_MAX_FINDINGS];
    int         finding_count;
} CG_ANALYSIS_STATE;


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void  cg_init_console(void);
static BOOL  cg_resolve_ntapi(CG_ANALYSIS_STATE* s);
static BOOL  cg_check_elevation(void);
static BOOL  cg_enable_debug_privilege(void);
static void  cg_add_finding(CG_ANALYSIS_STATE* s, CG_SEVERITY sev,
                            const char* title, const char* detail);
static const char* cg_ntstatus_str(NTSTATUS status);

static void  cg_phase1_state_detection(CG_ANALYSIS_STATE* s);
static void  cg_phase2_attack_surface(CG_ANALYSIS_STATE* s);
static void  cg_phase3_vtl1_probing(CG_ANALYSIS_STATE* s);
static void  cg_phase4_bypass_indicators(CG_ANALYSIS_STATE* s);
static void  cg_phase5_assessment(CG_ANALYSIS_STATE* s);


/* ================================================================
 * UTILITY FUNCTIONS
 * ================================================================ */

/*
 * cg_init_console
 *
 * Enables ANSI escape sequence processing on the console.
 * Required for colored output on Windows 10 builds prior to
 * Windows Terminal (which has it on by default).
 */
static void cg_init_console(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  mode = 0;

    if (hOut == INVALID_HANDLE_VALUE)
        return;

    if (GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | 0x0004 /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */);
    }
}

/*
 * cg_resolve_ntapi
 *
 * Resolves all required NT API function pointers from ntdll.dll.
 * Returns FALSE if any critical function cannot be resolved.
 */
static BOOL cg_resolve_ntapi(CG_ANALYSIS_STATE* s)
{
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        PRINT_BAD("Failed to get ntdll.dll module handle");
        return FALSE;
    }

    s->pfnNtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(hNtdll, "NtQuerySystemInformation");

    s->pfnNtOpenProcess = (PFN_NtOpenProcess)
        GetProcAddress(hNtdll, "NtOpenProcess");

    s->pfnNtReadVirtualMemory = (PFN_NtReadVirtualMemory)
        GetProcAddress(hNtdll, "NtReadVirtualMemory");

    s->pfnNtQueryInformationProcess = (PFN_NtQueryInformationProcess)
        GetProcAddress(hNtdll, "NtQueryInformationProcess");

    if (!s->pfnNtQuerySystemInformation) {
        PRINT_BAD("Failed to resolve NtQuerySystemInformation");
        return FALSE;
    }
    if (!s->pfnNtOpenProcess) {
        PRINT_BAD("Failed to resolve NtOpenProcess");
        return FALSE;
    }
    if (!s->pfnNtReadVirtualMemory) {
        PRINT_BAD("Failed to resolve NtReadVirtualMemory");
        return FALSE;
    }
    if (!s->pfnNtQueryInformationProcess) {
        PRINT_BAD("Failed to resolve NtQueryInformationProcess");
        return FALSE;
    }

    PRINT_OK("NT API functions resolved from ntdll.dll");
    return TRUE;
}

/*
 * cg_check_elevation
 *
 * Returns TRUE if the current process is running elevated (admin).
 */
static BOOL cg_check_elevation(void)
{
    BOOL    elevated = FALSE;
    HANDLE  hToken   = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD           cbSize = sizeof(elev);

        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &cbSize)) {
            elevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }

    return elevated;
}

/*
 * cg_enable_debug_privilege
 *
 * Enables SeDebugPrivilege in the current process token.
 * Required for opening protected processes.
 */
static BOOL cg_enable_debug_privilege(void)
{
    HANDLE           hToken = NULL;
    TOKEN_PRIVILEGES tp;
    LUID             luid;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &hToken)) {
        return FALSE;
    }

    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount           = 1;
    tp.Privileges[0].Luid       = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL result = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err   = GetLastError();
    CloseHandle(hToken);

    return (result && err == ERROR_SUCCESS);
}

/*
 * cg_add_finding
 *
 * Records a finding for the final security assessment.
 */
static void cg_add_finding(CG_ANALYSIS_STATE* s, CG_SEVERITY sev,
                           const char* title, const char* detail)
{
    if (s->finding_count >= CG_MAX_FINDINGS)
        return;

    s->findings[s->finding_count].severity = sev;
    s->findings[s->finding_count].title    = title;
    s->findings[s->finding_count].detail   = detail;
    s->finding_count++;
}

/*
 * cg_ntstatus_str
 *
 * Returns a human-readable string for common NTSTATUS values.
 */
static const char* cg_ntstatus_str(NTSTATUS status)
{
    switch ((ULONG)status) {
    case 0x00000000: return "STATUS_SUCCESS";
    case 0xC0000022: return "STATUS_ACCESS_DENIED";
    case 0xC0000005: return "STATUS_ACCESS_VIOLATION";
    case 0xC0000004: return "STATUS_INFO_LENGTH_MISMATCH";
    case 0xC0000002: return "STATUS_NOT_IMPLEMENTED";
    case 0xC0000003: return "STATUS_INVALID_INFO_CLASS";
    case 0x8000000D: return "STATUS_PARTIAL_COPY";
    case 0xC000000D: return "STATUS_INVALID_PARAMETER";
    case 0xC0000008: return "STATUS_INVALID_HANDLE";
    case 0xC0000018: return "STATUS_NO_SUCH_DEVICE";
    case 0xC0000061: return "STATUS_PRIVILEGE_NOT_HELD";
    case 0xC000009A: return "STATUS_INSUFFICIENT_RESOURCES";
    case 0xC0000700: return "STATUS_SECURE_KERNEL_RESOURCE";
    case 0xC00000BB: return "STATUS_NOT_SUPPORTED";
    default:         return "NTSTATUS_UNKNOWN";
    }
}

/*
 * cg_read_reg_dword
 *
 * Reads a DWORD value from the registry.
 * Returns TRUE on success, FALSE on any error.
 */
static BOOL cg_read_reg_dword(HKEY hRoot, const WCHAR* subkey,
                              const WCHAR* valueName, DWORD* out)
{
    HKEY    hKey    = NULL;
    DWORD   cbData  = sizeof(DWORD);
    DWORD   dwType  = 0;
    LONG    rc;

    rc = RegOpenKeyExW(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    rc = RegQueryValueExW(hKey, valueName, NULL, &dwType,
                          (LPBYTE)out, &cbData);
    RegCloseKey(hKey);

    return (rc == ERROR_SUCCESS && dwType == REG_DWORD);
}

/*
 * cg_memory_protect_str
 *
 * Returns a short string for a memory protection constant.
 */
static const char* cg_memory_protect_str(DWORD protect)
{
    switch (protect & 0xFF) {
    case PAGE_NOACCESS:          return "NO_ACCESS";
    case PAGE_READONLY:          return "READONLY";
    case PAGE_READWRITE:         return "READWRITE";
    case PAGE_WRITECOPY:         return "WRITECOPY";
    case PAGE_EXECUTE:           return "EXECUTE";
    case PAGE_EXECUTE_READ:      return "EXEC_READ";
    case PAGE_EXECUTE_READWRITE: return "EXEC_RW";
    case PAGE_EXECUTE_WRITECOPY: return "EXEC_WC";
    default:                     return "UNKNOWN";
    }
}

static const char* cg_memory_state_str(DWORD state)
{
    switch (state) {
    case MEM_COMMIT:  return "COMMIT";
    case MEM_RESERVE: return "RESERVE";
    case MEM_FREE:    return "FREE";
    default:          return "?";
    }
}

static const char* cg_memory_type_str(DWORD type)
{
    switch (type) {
    case MEM_IMAGE:   return "IMAGE";
    case MEM_MAPPED:  return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    default:          return "?";
    }
}


/* ================================================================
 * PHASE 1: CREDENTIAL GUARD STATE DETECTION
 *
 * Determines whether Credential Guard is configured, running,
 * and in what mode (UEFI lock / without lock).
 * ================================================================ */

/*
 * cg_find_process
 *
 * Walks the SystemProcessInformation list to find a process by
 * image name. Returns TRUE if found, populating pid, handle_count,
 * thread_count, and working_set.
 */
static BOOL cg_find_process(CG_ANALYSIS_STATE* s, const WCHAR* name,
                            DWORD* pid, ULONG* handleCount,
                            ULONG* threadCount, SIZE_T* workingSet)
{
    ULONG    bufSize = 0x40000;   /* 256 KB initial */
    PVOID    buf     = NULL;
    NTSTATUS status;
    BOOL     found   = FALSE;

    for (;;) {
        buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bufSize);
        if (!buf)
            return FALSE;

        status = s->pfnNtQuerySystemInformation(
            (SYSTEM_INFORMATION_CLASS)CG_SystemProcessInformation,
            buf, bufSize, &bufSize);

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            HeapFree(GetProcessHeap(), 0, buf);
            buf      = NULL;
            bufSize *= 2;

            if (bufSize > 0x4000000) {  /* 64 MB safety cap */
                PRINT_WARN("Process list buffer exceeded 64 MB safety cap");
                return FALSE;
            }
            continue;
        }

        if (!NT_SUCCESS(status)) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }
        break;
    }

    /* Walk the process list */
    CG_SYSTEM_PROCESS_INFORMATION* proc = (CG_SYSTEM_PROCESS_INFORMATION*)buf;
    for (;;) {
        if (proc->ImageName.Buffer && proc->ImageName.Length > 0) {
            if (_wcsicmp(proc->ImageName.Buffer, name) == 0) {
                *pid         = (DWORD)(ULONG_PTR)proc->UniqueProcessId;
                *handleCount = proc->HandleCount;
                *threadCount = proc->NumberOfThreads;
                *workingSet  = proc->WorkingSetSize;
                found        = TRUE;
                break;
            }
        }

        if (proc->NextEntryOffset == 0)
            break;
        proc = (CG_SYSTEM_PROCESS_INFORMATION*)
               ((BYTE*)proc + proc->NextEntryOffset);
    }

    HeapFree(GetProcessHeap(), 0, buf);
    return found;
}

/*
 * cg_check_domain_membership
 *
 * Checks if the system is domain-joined by reading the DNS domain
 * name or the registry domain value.
 */
static void cg_check_domain_membership(CG_ANALYSIS_STATE* s)
{
    WCHAR  domainBuf[256];
    DWORD  cbDomain = sizeof(domainBuf) / sizeof(WCHAR);

    s->domain_joined = FALSE;
    s->domain_name[0] = L'\0';

    /* Try GetComputerNameExW for DNS domain */
    if (GetComputerNameExW(ComputerNameDnsDomain, domainBuf, &cbDomain)) {
        if (cbDomain > 0 && domainBuf[0] != L'\0') {
            s->domain_joined = TRUE;
            wcsncpy(s->domain_name, domainBuf,
                    sizeof(s->domain_name) / sizeof(WCHAR) - 1);
            s->domain_name[sizeof(s->domain_name) / sizeof(WCHAR) - 1] = L'\0';
            return;
        }
    }

    /* Fallback: check Tcpip\Parameters\Domain */
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD cbData = sizeof(domainBuf);
        DWORD dwType = 0;
        if (RegQueryValueExW(hKey, L"Domain", NULL, &dwType,
                             (LPBYTE)domainBuf, &cbData) == ERROR_SUCCESS) {
            if (dwType == REG_SZ && domainBuf[0] != L'\0') {
                s->domain_joined = TRUE;
                wcsncpy(s->domain_name, domainBuf,
                        sizeof(s->domain_name) / sizeof(WCHAR) - 1);
                s->domain_name[sizeof(s->domain_name) / sizeof(WCHAR) - 1] = L'\0';
            }
        }
        RegCloseKey(hKey);
    }
}

/*
 * cg_check_uefi_variable
 *
 * Attempts to read the VBS UEFI firmware variable that indicates
 * UEFI lock is engaged. Requires SeSystemEnvironmentPrivilege.
 */
static void cg_check_uefi_variable(CG_ANALYSIS_STATE* s)
{
    HANDLE hToken = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    s->uefi_variable_present = FALSE;

    /* Enable SeSystemEnvironmentPrivilege */
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return;

    if (!LookupPrivilegeValueW(NULL, L"SeSystemEnvironmentPrivilege", &luid)) {
        CloseHandle(hToken);
        return;
    }

    tp.PrivilegeCount           = 1;
    tp.Privileges[0].Luid       = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hToken);

    /*
     * Check for the VBS policy UEFI variable.
     * GUID: {77FA9ABD-0359-4D32-BD60-28F4E78F784B}
     * This is the Device Guard / VBS UEFI namespace.
     */
    BYTE  value[64];
    DWORD result = GetFirmwareEnvironmentVariableW(
        L"VbsPolicy",
        L"{77FA9ABD-0359-4D32-BD60-28F4E78F784B}",
        value,
        sizeof(value));

    if (result > 0) {
        s->uefi_variable_present = TRUE;
    }
}

static void cg_phase1_state_detection(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 1: Credential Guard State Detection");

    /* ---- 1a. Check for lsaiso.exe (the VTL1 LSA isolated process) ---- */
    PRINT_SUBSECTION("Checking for lsaiso.exe (VTL1 LSA Isolated Process)");

    s->lsaiso_running = cg_find_process(
        s, L"lsaiso.exe",
        &s->lsaiso_pid,
        &s->lsaiso_handle_count,
        &s->lsaiso_thread_count,
        &s->lsaiso_working_set);

    if (s->lsaiso_running) {
        PRINT_OK("lsaiso.exe is RUNNING (Credential Guard active in VTL1)");
        PRINT_DETAIL("PID:          %lu", s->lsaiso_pid);
        PRINT_DETAIL("Threads:      %lu", s->lsaiso_thread_count);
        PRINT_DETAIL("Handles:      %lu", s->lsaiso_handle_count);
        PRINT_DETAIL("Working Set:  %llu KB",
                     (unsigned long long)(s->lsaiso_working_set / 1024));
    } else {
        PRINT_BAD("lsaiso.exe is NOT running (Credential Guard not active)");
        cg_add_finding(s, CG_SEV_HIGH,
            "Credential Guard not active",
            "lsaiso.exe (VTL1 isolated LSA) is not running. "
            "Credential material is NOT protected by VBS isolation.");
    }

    /* ---- 1b. Find lsass.exe for reference ---- */
    {
        ULONG  dummyHandles = 0, dummyThreads = 0;
        SIZE_T dummyWs = 0;
        s->lsass_running = cg_find_process(
            s, L"lsass.exe",
            &s->lsass_pid, &dummyHandles, &dummyThreads, &dummyWs);

        if (s->lsass_running) {
            PRINT_DETAIL("lsass.exe PID: %lu (VTL0 LSA)", s->lsass_pid);
        }
    }

    /* ---- 1c. Check LsaCfgFlags registry value ---- */
    PRINT_SUBSECTION("Checking Registry: LsaCfgFlags");

    s->lsa_cfg_flags_present = cg_read_reg_dword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
        L"LsaCfgFlags",
        &s->lsa_cfg_flags);

    if (s->lsa_cfg_flags_present) {
        switch (s->lsa_cfg_flags) {
        case 0:
            PRINT_WARN("LsaCfgFlags = 0 (Credential Guard disabled)");
            break;
        case 1:
            PRINT_OK("LsaCfgFlags = 1 (Enabled WITH UEFI lock)");
            s->uefi_lock = TRUE;
            break;
        case 2:
            PRINT_WARN("LsaCfgFlags = 2 (Enabled WITHOUT UEFI lock)");
            s->uefi_lock = FALSE;
            cg_add_finding(s, CG_SEV_MEDIUM,
                "Credential Guard without UEFI lock",
                "LsaCfgFlags=2 means CG can be disabled via registry "
                "change and reboot, without requiring firmware modification.");
            break;
        default:
            PRINT_INFO("LsaCfgFlags = %lu (unexpected value)", s->lsa_cfg_flags);
            break;
        }
    } else {
        PRINT_INFO("LsaCfgFlags not present (Credential Guard not configured via registry)");
    }

    /* ---- 1d. Check DeviceGuard Scenario: CredentialGuard ---- */
    PRINT_SUBSECTION("Checking DeviceGuard Credential Guard Scenario");

    {
        DWORD scenarioEnabled = 0;
        s->dg_scenario_enabled = cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
            L"\\Scenarios\\CredentialGuard",
            L"Enabled",
            &scenarioEnabled);

        if (s->dg_scenario_enabled && scenarioEnabled == 1) {
            PRINT_OK("DeviceGuard CredentialGuard scenario: Enabled");
        } else {
            PRINT_INFO("DeviceGuard CredentialGuard scenario: Not configured or disabled");
        }
    }

    /* ---- 1e. Check Group Policy configuration ---- */
    PRINT_SUBSECTION("Checking Group Policy (DeviceGuard)");

    s->gp_configured = FALSE;

    if (cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard",
            L"EnableVirtualizationBasedSecurity",
            &s->gp_vbs_enabled)) {
        s->gp_configured = TRUE;
        PRINT_LABEL("GP VBS Enabled:",
                    "%s", s->gp_vbs_enabled ? CLR_OK "Yes" CLR_RESET
                                            : CLR_WARN "No" CLR_RESET);
    }

    if (cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard",
            L"LsaCfgFlags",
            &s->gp_lsa_cfg_flags)) {
        s->gp_configured = TRUE;
        const char* modeStr = "Unknown";
        switch (s->gp_lsa_cfg_flags) {
        case 0: modeStr = "Disabled"; break;
        case 1: modeStr = "Enabled with UEFI lock"; break;
        case 2: modeStr = "Enabled without UEFI lock"; break;
        }
        PRINT_LABEL("GP Credential Guard:", "%s", modeStr);
    }

    if (cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard",
            L"RequirePlatformSecurityFeatures",
            &s->gp_platform_security)) {
        s->gp_configured = TRUE;
        const char* platStr = "Unknown";
        switch (s->gp_platform_security) {
        case 1: platStr = "Secure Boot only"; break;
        case 3: platStr = "Secure Boot + DMA Protection"; break;
        }
        PRINT_LABEL("GP Platform Security:", "%s", platStr);
    }

    if (!s->gp_configured) {
        PRINT_INFO("No Group Policy DeviceGuard settings found");
        PRINT_DETAIL("Credential Guard may be configured locally or not at all");
    }

    /* ---- 1f. UEFI lock determination ---- */
    PRINT_SUBSECTION("Determining UEFI Lock Status");

    cg_check_uefi_variable(s);

    if (s->lsa_cfg_flags_present && s->lsa_cfg_flags == 1) {
        s->uefi_lock = TRUE;
    } else if (s->gp_configured && s->gp_lsa_cfg_flags == 1) {
        s->uefi_lock = TRUE;
    }

    if (s->uefi_lock) {
        PRINT_OK("UEFI Lock: ENGAGED");
        PRINT_DETAIL("Credential Guard cannot be disabled without firmware change");
        if (s->uefi_variable_present) {
            PRINT_DETAIL("VbsPolicy UEFI variable confirmed present in firmware");
        }
    } else if (s->lsaiso_running) {
        PRINT_WARN("UEFI Lock: NOT ENGAGED");
        PRINT_DETAIL("Credential Guard can be disabled via registry + reboot");
    } else {
        PRINT_INFO("UEFI Lock: N/A (Credential Guard not active)");
    }

    /* ---- 1g. Detect configuration drift ---- */
    if (s->gp_configured && s->lsa_cfg_flags_present) {
        if (s->gp_lsa_cfg_flags != s->lsa_cfg_flags) {
            PRINT_WARN("Configuration drift: GP LsaCfgFlags (%lu) differs "
                       "from actual LsaCfgFlags (%lu)",
                       s->gp_lsa_cfg_flags, s->lsa_cfg_flags);
            cg_add_finding(s, CG_SEV_MEDIUM,
                "Credential Guard configuration drift",
                "Group Policy CG setting differs from the actual registry value. "
                "This may indicate policy is not being applied or was overridden.");
        }
    }
}


/* ================================================================
 * PHASE 2: ATTACK SURFACE ANALYSIS
 *
 * Documents the communication surface between lsass.exe (VTL0)
 * and lsaiso.exe (VTL1), and classifies credential types by
 * their protection status.
 * ================================================================ */

static void cg_phase2_attack_surface(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 2: Attack Surface Analysis");

    /* ---- 2a. VTL0-to-VTL1 communication surface ---- */
    PRINT_SUBSECTION("VTL0/VTL1 Communication Surface (lsass <-> lsaiso)");

    if (s->lsaiso_running && s->lsass_running) {
        PRINT_INFO("Active VTL boundary communication detected");
        PRINT_DETAIL("lsass.exe (PID %lu, VTL0) <--> lsaiso.exe (PID %lu, VTL1)",
                     s->lsass_pid, s->lsaiso_pid);
        printf("\n");

        PRINT_INFO("Known Secure Communication Interfaces:");
        PRINT_DETAIL("1. Credential Isolation (IUM Secure RPC)");
        PRINT_DETAIL("   NTLM hash operations delegated to VTL1 trustlet");
        PRINT_DETAIL("   Kerberos TGT acquisition routed through lsaiso");
        PRINT_DETAIL("2. Key Isolation (DPAPI-NG)");
        PRINT_DETAIL("   DPAPI master keys stored in VTL1 secure memory");
        PRINT_DETAIL("   Key unwrap operations executed in isolated context");
        PRINT_DETAIL("3. Secure Credential Derivation");
        PRINT_DETAIL("   Derived credentials computed inside VTL1");
        PRINT_DETAIL("   Only opaque handles returned to VTL0 lsass");
        printf("\n");

        PRINT_INFO("Communication Mechanism:");
        PRINT_DETAIL("Uses Isolated User Mode (IUM) secure calls via hypervisor");
        PRINT_DETAIL("VTL0 kernel mediates through Secure Kernel (securekernel.exe)");
        PRINT_DETAIL("ALPC/RPC within VTL0 is NOT the VTL boundary crossing point");
        PRINT_DETAIL("lsaiso handle count: %lu (indicates active channel objects)",
                     s->lsaiso_handle_count);
    } else if (!s->lsaiso_running) {
        PRINT_BAD("No VTL1 communication surface (lsaiso.exe not running)");
        PRINT_DETAIL("All credential operations occur in VTL0 lsass.exe");
        PRINT_DETAIL("Standard LSASS credential extraction techniques apply");
    }

    /* ---- 2b. Protected credential types ---- */
    PRINT_SUBSECTION("Credential Types: Protection Status");
    printf("\n");

    if (s->lsaiso_running) {
        PRINT_PROTECTED("NTLM password hashes (NTHash derived in VTL1)");
        PRINT_PROTECTED("Kerberos TGTs (Ticket Granting Tickets held in VTL1)");
        PRINT_PROTECTED("Kerberos session keys (derived in VTL1 trustlet)");
        PRINT_PROTECTED("DPAPI master keys (isolated in VTL1 key store)");
        PRINT_PROTECTED("Domain logon derived credentials");
        PRINT_PROTECTED("WDigest plaintext (blocked entirely by CG)");
    } else {
        printf(CLR_DIM "      (Credential Guard not active, nothing protected)\n" CLR_RESET);
    }

    printf("\n");
    PRINT_EXPOSED("Cached domain credentials (MS-Cache v2 / DCC2 hashes)");
    PRINT_EXPOSED("Local SAM database credentials (local accounts)");
    PRINT_EXPOSED("Credential Manager stored passwords");
    PRINT_EXPOSED("Application-specific credentials (browser, RDP saved)");
    PRINT_EXPOSED("Smart card PINs (PIN itself, not the cert private key)");
    PRINT_EXPOSED("Service account passwords (if stored in LSA Secrets)");
    PRINT_EXPOSED("Kerberos service tickets (TGS, only TGTs are protected)");
    PRINT_EXPOSED("NTLM relay attacks (CG protects hashes, not the protocol)");

    /* ---- 2c. Domain membership check ---- */
    printf("\n");
    PRINT_SUBSECTION("Domain Membership Analysis");

    cg_check_domain_membership(s);

    if (s->domain_joined) {
        PRINT_OK("System is domain-joined: %ls", s->domain_name);
        PRINT_DETAIL("Credential Guard protects domain credential material");
    } else {
        PRINT_WARN("System is NOT domain-joined");
        PRINT_DETAIL("Credential Guard value is significantly reduced");
        PRINT_DETAIL("Primary protection target (domain creds) is absent");
        if (s->lsaiso_running) {
            cg_add_finding(s, CG_SEV_LOW,
                "Credential Guard on non-domain system",
                "CG is running but the system is not domain-joined. "
                "The primary credentials CG protects (NTLM domain hashes, "
                "Kerberos TGTs) are not present.");
        }
    }

    /* ---- 2d. WDigest credential caching ---- */
    PRINT_SUBSECTION("WDigest Configuration");

    s->wdigest_uselogon = FALSE;
    {
        DWORD val = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
                L"UseLogonCredential",
                &val)) {
            if (val == 1) {
                s->wdigest_uselogon = TRUE;
                PRINT_BAD("WDigest UseLogonCredential = 1 (plaintext caching ENABLED)");
                PRINT_DETAIL("Even with CG, this registry value indicates misconfiguration");
                if (!s->lsaiso_running) {
                    cg_add_finding(s, CG_SEV_HIGH,
                        "WDigest plaintext credential caching enabled",
                        "UseLogonCredential=1 with no Credential Guard means "
                        "plaintext passwords are cached in lsass.exe memory.");
                } else {
                    PRINT_DETAIL("CG blocks WDigest plaintext extraction despite this setting");
                    cg_add_finding(s, CG_SEV_LOW,
                        "WDigest UseLogonCredential set but CG active",
                        "CG blocks WDigest plaintext extraction, but the "
                        "registry misconfiguration should be corrected.");
                }
            } else {
                PRINT_OK("WDigest UseLogonCredential = 0 (plaintext caching disabled)");
            }
        } else {
            PRINT_OK("WDigest UseLogonCredential not set (default: disabled on Win10+)");
        }
    }

    /* ---- 2e. Deployment weakness checks ---- */
    PRINT_SUBSECTION("Deployment Weakness Assessment");

    if (s->lsaiso_running && !s->uefi_lock) {
        PRINT_WARN("Credential Guard deployed WITHOUT UEFI lock");
        PRINT_DETAIL("An admin can disable CG by clearing LsaCfgFlags and rebooting");
        PRINT_DETAIL("Persistence-stage malware with admin rights can remove CG");
    }

    /* Check for Credential Guard compatibility issues */
    {
        DWORD compatVal = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
                L"CfgCredGuardAllowList",
                &compatVal)) {
            PRINT_WARN("Credential Guard allow-list is configured");
            PRINT_DETAIL("Allow-list may weaken CG by permitting legacy auth");
        }
    }

    /* Check NTLMv1 restriction */
    {
        DWORD lmCompat = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
                L"LmCompatibilityLevel",
                &lmCompat)) {
            if (lmCompat < 3) {
                PRINT_WARN("LmCompatibilityLevel = %lu (NTLMv1 may be allowed)", lmCompat);
                PRINT_DETAIL("CG blocks NTLMv1 by design; legacy apps may break");
                cg_add_finding(s, CG_SEV_LOW,
                    "LmCompatibilityLevel allows NTLMv1",
                    "CG enforces NTLMv2 regardless, but the low setting "
                    "indicates potential compatibility issues.");
            } else {
                PRINT_OK("LmCompatibilityLevel = %lu (NTLMv2 enforced)", lmCompat);
            }
        }
    }
}


/* ================================================================
 * PHASE 3: VTL1 ISOLATION BOUNDARY PROBING
 *
 * Tests the VTL1 isolation boundary by attempting to open and
 * read lsaiso.exe memory from VTL0. Documents the access control
 * enforcement at each level.
 * ================================================================ */

static void cg_phase3_vtl1_probing(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 3: VTL1 Isolation Boundary Probing");

    if (!s->lsaiso_running) {
        PRINT_INFO("Skipping VTL1 probing (lsaiso.exe not running)");
        PRINT_DETAIL("No IUM process to probe against");
        return;
    }

    PRINT_SUBSECTION("NtOpenProcess Access Mask Tests on lsaiso.exe");
    printf("\n");

    CG_OBJECT_ATTRIBUTES oa;
    CG_CLIENT_ID         cid;
    HANDLE               hProcess = NULL;

    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)s->lsaiso_pid;
    cid.UniqueThread  = NULL;

    /*
     * Test 1: PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
     * This is the least-privileged query access.
     */
    s->probe_open_qlim = s->pfnNtOpenProcess(
        &hProcess, 0x1000, &oa, &cid);

    printf(CLR_LABEL "    PROCESS_QUERY_LIMITED_INFORMATION (0x1000): " CLR_RESET);
    if (NT_SUCCESS(s->probe_open_qlim)) {
        printf(CLR_YELLOW "GRANTED" CLR_RESET "\n");
        CloseHandle(hProcess);
        hProcess = NULL;
    } else {
        printf(CLR_GREEN "DENIED (%s)" CLR_RESET "\n",
               cg_ntstatus_str(s->probe_open_qlim));
    }

    /*
     * Test 2: PROCESS_QUERY_INFORMATION (0x0400)
     */
    s->probe_open_qinfo = s->pfnNtOpenProcess(
        &hProcess, 0x0400, &oa, &cid);

    printf(CLR_LABEL "    PROCESS_QUERY_INFORMATION (0x0400):         " CLR_RESET);
    if (NT_SUCCESS(s->probe_open_qinfo)) {
        printf(CLR_YELLOW "GRANTED" CLR_RESET "\n");

        /* Query basic info while we have the handle */
        CG_PROCESS_BASIC_INFORMATION pbi;
        ULONG retLen = 0;
        NTSTATUS qStatus = s->pfnNtQueryInformationProcess(
            hProcess, CG_ProcessBasicInformation,
            &pbi, sizeof(pbi), &retLen);

        if (NT_SUCCESS(qStatus)) {
            PRINT_DETAIL("PEB Base Address: 0x%p", pbi.PebBaseAddress);
            PRINT_DETAIL("Affinity Mask:    0x%llX",
                         (unsigned long long)pbi.AffinityMask);
        }

        CloseHandle(hProcess);
        hProcess = NULL;
    } else {
        printf(CLR_GREEN "DENIED (%s)" CLR_RESET "\n",
               cg_ntstatus_str(s->probe_open_qinfo));
    }

    /*
     * Test 3: PROCESS_VM_READ (0x0010)
     * This is the critical test: can we read VTL1 memory?
     */
    s->probe_open_vmread = s->pfnNtOpenProcess(
        &hProcess, 0x0010, &oa, &cid);

    printf(CLR_LABEL "    PROCESS_VM_READ (0x0010):                   " CLR_RESET);
    if (NT_SUCCESS(s->probe_open_vmread)) {
        printf(CLR_BAD "GRANTED (unexpected for IUM process)" CLR_RESET "\n");
        cg_add_finding(s, CG_SEV_CRITICAL,
            "PROCESS_VM_READ granted on lsaiso.exe",
            "The VTL0 process was able to open lsaiso.exe with VM_READ "
            "access. This should not be possible for an IUM process and "
            "indicates a potential isolation failure.");
        CloseHandle(hProcess);
        hProcess = NULL;
    } else {
        printf(CLR_GREEN "DENIED (%s)" CLR_RESET "\n",
               cg_ntstatus_str(s->probe_open_vmread));
        PRINT_DETAIL("VTL1 isolation is correctly blocking VM_READ access");
    }

    /*
     * Test 4: PROCESS_ALL_ACCESS (0x001FFFFF)
     */
    s->probe_open_allaccess = s->pfnNtOpenProcess(
        &hProcess, 0x001FFFFF, &oa, &cid);

    printf(CLR_LABEL "    PROCESS_ALL_ACCESS (0x001FFFFF):            " CLR_RESET);
    if (NT_SUCCESS(s->probe_open_allaccess)) {
        printf(CLR_BAD "GRANTED (CRITICAL FINDING)" CLR_RESET "\n");
        cg_add_finding(s, CG_SEV_CRITICAL,
            "PROCESS_ALL_ACCESS granted on lsaiso.exe",
            "Full process access was granted to the VTL1 IUM process. "
            "This completely undermines Credential Guard isolation.");
        CloseHandle(hProcess);
        hProcess = NULL;
    } else {
        printf(CLR_GREEN "DENIED (%s)" CLR_RESET "\n",
               cg_ntstatus_str(s->probe_open_allaccess));
    }

    /* ---- Memory region enumeration ---- */
    PRINT_SUBSECTION("Memory Region Enumeration (VirtualQueryEx)");
    printf("\n");

    /*
     * Open with PROCESS_QUERY_INFORMATION for VirtualQueryEx.
     * VirtualQueryEx does not require VM_READ; it only reads the
     * VAD tree metadata, not the actual page contents.
     */
    HANDLE hQueryProcess = NULL;
    NTSTATUS openStatus = s->pfnNtOpenProcess(
        &hQueryProcess, 0x0400, &oa, &cid);

    if (!NT_SUCCESS(openStatus)) {
        /* Try limited info as fallback */
        openStatus = s->pfnNtOpenProcess(
            &hQueryProcess, 0x1000, &oa, &cid);
    }

    s->regions_total     = 0;
    s->regions_protected = 0;
    s->regions_readable  = 0;

    if (NT_SUCCESS(openStatus) && hQueryProcess) {
        MEMORY_BASIC_INFORMATION mbi;
        PVOID                    addr    = NULL;
        int                      printed = 0;

        PRINT_INFO("Enumerating lsaiso.exe memory regions:");
        printf(CLR_DIM "    %-20s %-12s %-10s %-14s %-10s\n" CLR_RESET,
               "BaseAddress", "RegionSize", "State", "Protection", "Type");
        printf(CLR_DIM "    %-20s %-12s %-10s %-14s %-10s\n" CLR_RESET,
               "-------------------", "-----------", "---------",
               "-------------", "---------");

        while (VirtualQueryEx(hQueryProcess, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            s->regions_total++;

            if (mbi.State == MEM_COMMIT) {
                if (printed < 24) {
                    printf(CLR_DIM "    0x%018llX %-12llu %-10s %-14s %-10s" CLR_RESET "\n",
                           (unsigned long long)(ULONG_PTR)mbi.BaseAddress,
                           (unsigned long long)mbi.RegionSize,
                           cg_memory_state_str(mbi.State),
                           cg_memory_protect_str(mbi.Protect),
                           cg_memory_type_str(mbi.Type));
                    printed++;
                }
            }

            /* Advance to next region */
            addr = (PVOID)((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize);
            if ((ULONG_PTR)addr < (ULONG_PTR)mbi.BaseAddress)
                break;  /* overflow, we've wrapped the address space */
        }

        if (s->regions_total > 24) {
            PRINT_DETAIL("... (%d total regions, showing first 24 committed)",
                         s->regions_total);
        }

        /* ---- NtReadVirtualMemory probing ---- */
        PRINT_SUBSECTION("NtReadVirtualMemory Probing");
        printf("\n");

        /*
         * Re-open with VM_READ to test actual memory reads.
         * We expect this to fail for IUM processes.
         */
        HANDLE hReadProcess = NULL;
        NTSTATUS readOpenStatus = s->pfnNtOpenProcess(
            &hReadProcess,
            0x0010 | 0x0400,  /* PROCESS_VM_READ | PROCESS_QUERY_INFORMATION */
            &oa, &cid);

        if (NT_SUCCESS(readOpenStatus) && hReadProcess) {
            PRINT_WARN("VM_READ handle obtained, testing memory reads...");

            /* Reset enumeration */
            addr = NULL;
            int readTests = 0;

            while (VirtualQueryEx(hQueryProcess, addr, &mbi, sizeof(mbi)) == sizeof(mbi)
                   && readTests < 8) {

                if (mbi.State == MEM_COMMIT && mbi.RegionSize > 0) {
                    BYTE    readBuf[64];
                    SIZE_T  bytesRead = 0;

                    NTSTATUS readStatus = s->pfnNtReadVirtualMemory(
                        hReadProcess,
                        mbi.BaseAddress,
                        readBuf,
                        sizeof(readBuf),
                        &bytesRead);

                    printf("    0x%018llX: ",
                           (unsigned long long)(ULONG_PTR)mbi.BaseAddress);

                    if (NT_SUCCESS(readStatus)) {
                        printf(CLR_BAD "READ SUCCEEDED (%llu bytes) "
                               "- VTL1 isolation BREACH" CLR_RESET "\n",
                               (unsigned long long)bytesRead);
                        s->regions_readable++;
                        cg_add_finding(s, CG_SEV_CRITICAL,
                            "VTL1 memory read succeeded",
                            "NtReadVirtualMemory returned data from lsaiso.exe. "
                            "This indicates a VTL1 isolation failure.");
                    } else if ((ULONG)readStatus == (ULONG)STATUS_PARTIAL_COPY) {
                        printf(CLR_YELLOW "PARTIAL COPY (%llu bytes)" CLR_RESET "\n",
                               (unsigned long long)bytesRead);
                    } else {
                        printf(CLR_GREEN "DENIED (%s) - VTL1 protected" CLR_RESET "\n",
                               cg_ntstatus_str(readStatus));
                        s->regions_protected++;
                    }

                    readTests++;
                }

                addr = (PVOID)((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize);
                if ((ULONG_PTR)addr < (ULONG_PTR)mbi.BaseAddress)
                    break;
            }

            CloseHandle(hReadProcess);
        } else {
            PRINT_OK("NtOpenProcess with VM_READ denied (%s)",
                     cg_ntstatus_str(readOpenStatus));
            PRINT_DETAIL("VTL1 isolation prevents opening lsaiso for memory reads");
            PRINT_DETAIL("All committed memory regions are VTL1-protected by design");
            s->regions_protected = s->regions_total;
        }

        CloseHandle(hQueryProcess);
    } else {
        PRINT_INFO("Cannot enumerate lsaiso.exe memory regions");
        PRINT_DETAIL("NtOpenProcess denied even QUERY_INFORMATION access");
        PRINT_DETAIL("IUM process isolation is enforced at the handle level");
    }

    /* ---- Summary ---- */
    printf("\n");
    PRINT_SUBSECTION("VTL1 Isolation Probe Summary");

    PRINT_LABEL("Total memory regions:", "%d", s->regions_total);
    PRINT_LABEL("VTL1-protected regions:", "%d", s->regions_protected);
    PRINT_LABEL("Readable from VTL0:", "%d", s->regions_readable);

    if (s->regions_readable == 0 && s->lsaiso_running) {
        PRINT_OK("VTL1 isolation boundary is INTACT");
        PRINT_DETAIL("No lsaiso.exe memory is readable from VTL0");
    } else if (s->regions_readable > 0) {
        PRINT_BAD("VTL1 isolation boundary COMPROMISED");
        PRINT_DETAIL("%d region(s) readable from VTL0", s->regions_readable);
    }
}


/* ================================================================
 * PHASE 4: KNOWN BYPASS INDICATOR CHECKS
 *
 * Checks for known weaknesses and bypass conditions documented
 * in public research (SpecterOps, Microsoft advisories, etc.).
 * ================================================================ */

static void cg_phase4_bypass_indicators(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 4: Bypass Indicator Checks");

    /* ---- 4a. Secure Boot status ---- */
    PRINT_SUBSECTION("Secure Boot Status");

    {
        SYSTEM_SECUREBOOT_INFORMATION sbInfo;
        ULONG retLen = 0;
        NTSTATUS sbStatus = s->pfnNtQuerySystemInformation(
            SystemSecureBootInformation,
            &sbInfo, sizeof(sbInfo), &retLen);

        if (NT_SUCCESS(sbStatus)) {
            s->secure_boot = sbInfo.SecureBootEnabled;
            if (sbInfo.SecureBootEnabled) {
                PRINT_OK("Secure Boot: ENABLED");
            } else {
                PRINT_BAD("Secure Boot: DISABLED");
                PRINT_DETAIL("VBS/CG relies on Secure Boot for firmware trust chain");
                cg_add_finding(s, CG_SEV_HIGH,
                    "Secure Boot disabled",
                    "Credential Guard depends on Secure Boot to protect the "
                    "boot chain. Without it, bootkits can undermine VBS entirely.");
            }
            if (sbInfo.SecureBootCapable && !sbInfo.SecureBootEnabled) {
                PRINT_DETAIL("Hardware supports Secure Boot but it is turned off");
            }
        } else {
            PRINT_INFO("Could not query Secure Boot status (%s)",
                       cg_ntstatus_str(sbStatus));
        }
    }

    /* ---- 4b. Code Integrity / HVCI ---- */
    PRINT_SUBSECTION("HVCI (Hypervisor-Enforced Code Integrity)");

    {
        SYSTEM_CODEINTEGRITY_INFORMATION ciInfo;
        ciInfo.Length = sizeof(ciInfo);
        ULONG retLen = 0;

        NTSTATUS ciStatus = s->pfnNtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            &ciInfo, sizeof(ciInfo), &retLen);

        if (NT_SUCCESS(ciStatus)) {
            s->hvci_enabled = !!(ciInfo.CodeIntegrityOptions &
                                 CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED);

            if (s->hvci_enabled) {
                PRINT_OK("HVCI: ENABLED");
            } else {
                PRINT_WARN("HVCI: NOT ENABLED");
                PRINT_DETAIL("HVCI strengthens VBS by preventing unsigned kernel code");
                if (s->lsaiso_running) {
                    cg_add_finding(s, CG_SEV_MEDIUM,
                        "HVCI not enabled alongside Credential Guard",
                        "Without HVCI, kernel-mode exploits can more easily "
                        "compromise VBS from VTL0. HVCI should be co-deployed "
                        "with Credential Guard.");
                }
            }

            s->test_signing = !!(ciInfo.CodeIntegrityOptions &
                                 CODEINTEGRITY_OPTION_TESTSIGN);
            s->debug_mode   = !!(ciInfo.CodeIntegrityOptions &
                                 CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED);
        } else {
            PRINT_INFO("Could not query Code Integrity status");
        }
    }

    /* ---- 4c. Test Signing mode ---- */
    PRINT_SUBSECTION("Test Signing Mode");

    if (s->test_signing) {
        PRINT_BAD("Test Signing: ENABLED");
        PRINT_DETAIL("Test-signed drivers can be loaded into the kernel");
        PRINT_DETAIL("This weakens CI enforcement and potentially VBS");
        cg_add_finding(s, CG_SEV_HIGH,
            "Test signing mode enabled",
            "Arbitrary test-signed drivers can be loaded, potentially "
            "including vulnerable or malicious drivers that could attack "
            "VBS from the kernel.");
    } else {
        PRINT_OK("Test Signing: DISABLED");
    }

    /* ---- 4d. Kernel Debug mode ---- */
    PRINT_SUBSECTION("Kernel Debug Mode");

    {
        SYSTEM_KERNEL_DEBUGGER_INFORMATION kdbgInfo;
        ULONG retLen = 0;

        NTSTATUS kdbgStatus = s->pfnNtQuerySystemInformation(
            SystemKernelDebuggerInformation,
            &kdbgInfo, sizeof(kdbgInfo), &retLen);

        if (NT_SUCCESS(kdbgStatus)) {
            if (kdbgInfo.KernelDebuggerEnabled) {
                s->debug_mode = TRUE;
                PRINT_BAD("Kernel Debugger: ENABLED");
                PRINT_DETAIL("Kernel debugging weakens VBS isolation");
                cg_add_finding(s, CG_SEV_HIGH,
                    "Kernel debugger enabled",
                    "An attached kernel debugger can inspect and modify "
                    "VTL0 kernel state, potentially attacking the VBS "
                    "infrastructure from within the kernel.");
            } else {
                PRINT_OK("Kernel Debugger: NOT ENABLED");
            }

            if (!kdbgInfo.KernelDebuggerNotPresent) {
                PRINT_WARN("Kernel debugger is present (but may not be active)");
            }
        }
    }

    /* ---- 4e. IOMMU / DMA Protection ---- */
    PRINT_SUBSECTION("DMA Protection (IOMMU)");

    s->iommu_required = FALSE;
    {
        DWORD platSec = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                L"RequirePlatformSecurityFeatures",
                &platSec)) {
            if (platSec >= 3) {
                s->iommu_required = TRUE;
                PRINT_OK("DMA Protection (IOMMU): REQUIRED by policy (value=%lu)", platSec);
            } else {
                PRINT_WARN("DMA Protection (IOMMU): NOT REQUIRED (value=%lu)", platSec);
                PRINT_DETAIL("Physical DMA attacks (Thunderbolt, PCIe) could bypass VBS");
                cg_add_finding(s, CG_SEV_MEDIUM,
                    "IOMMU/DMA protection not required",
                    "Without DMA protection, physical access attacks via "
                    "Thunderbolt or PCIe devices could read VTL0 memory "
                    "or attack VBS infrastructure.");
            }
        } else if (s->gp_configured && s->gp_platform_security >= 3) {
            s->iommu_required = TRUE;
            PRINT_OK("DMA Protection (IOMMU): REQUIRED by Group Policy");
        } else {
            PRINT_WARN("DMA Protection: Configuration not found");
            PRINT_DETAIL("Cannot determine if IOMMU protection is enforced");
        }
    }

    /* ---- 4f. Secure Launch (System Guard) ---- */
    PRINT_SUBSECTION("Secure Launch (DRTM / System Guard)");

    s->secure_launch_enabled = FALSE;
    {
        DWORD slEnabled = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
                L"\\Scenarios\\SystemGuard",
                L"Enabled",
                &slEnabled)) {
            if (slEnabled == 1) {
                s->secure_launch_enabled = TRUE;
                PRINT_OK("Secure Launch: ENABLED");
                PRINT_DETAIL("DRTM provides measured boot integrity for VBS");
            } else {
                PRINT_INFO("Secure Launch: Configured but not enabled (value=%lu)",
                           slEnabled);
            }
        } else {
            PRINT_INFO("Secure Launch: Not configured");
            PRINT_DETAIL("Without Secure Launch, firmware-level attacks may "
                         "bypass VBS protections");
            if (s->lsaiso_running) {
                cg_add_finding(s, CG_SEV_LOW,
                    "Secure Launch (System Guard) not configured",
                    "DRTM/Secure Launch provides hardware-rooted measurement "
                    "of the boot process. Without it, sophisticated firmware "
                    "attacks could undermine VBS before it initializes.");
            }
        }
    }

    /* ---- 4g. SpecterOps "Catching Credential Guard Off Guard" indicators ---- */
    PRINT_SUBSECTION("SpecterOps CG Research Indicators (Oct 2025)");

    /*
     * Check indicators from SpecterOps' "Catching Credential Guard Off Guard"
     * research. These cover configuration weaknesses, partial deployments,
     * and conditions that allow CG to be undermined.
     */

    int specterops_findings = 0;

    /* Indicator 1: CG without UEFI lock (disable-without-firmware-change) */
    if (s->lsaiso_running && !s->uefi_lock) {
        PRINT_BAD("INDICATOR: CG without UEFI lock (soft-disable possible)");
        PRINT_DETAIL("Attacker with admin can: set LsaCfgFlags=0, reboot");
        PRINT_DETAIL("After reboot, credentials are unprotected in lsass.exe");
        specterops_findings++;
    }

    /* Indicator 2: VBS configuration allows runtime disablement */
    {
        DWORD vbsEnabled = 0;
        BOOL  vbsSet = cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            L"EnableVirtualizationBasedSecurity",
            &vbsEnabled);

        if (vbsSet && !s->uefi_lock) {
            PRINT_BAD("INDICATOR: VBS can be disabled via registry without firmware lock");
            PRINT_DETAIL("VBS EnableVirtualizationBasedSecurity is set but not UEFI-locked");
            specterops_findings++;
        }
    }

    /* Indicator 3: Missing HVCI co-deployment */
    if (s->lsaiso_running && !s->hvci_enabled) {
        PRINT_WARN("INDICATOR: CG deployed without HVCI");
        PRINT_DETAIL("Unsigned kernel code can run, widening the VTL0 attack surface");
        PRINT_DETAIL("Vulnerable drivers can be loaded for kernel-to-VBS attacks");
        specterops_findings++;
    }

    /* Indicator 4: Test signing weakens driver enforcement */
    if (s->lsaiso_running && s->test_signing) {
        PRINT_BAD("INDICATOR: Test signing active with CG");
        PRINT_DETAIL("Arbitrary test-signed drivers can attack VBS from kernel");
        specterops_findings++;
    }

    /* Indicator 5: Kernel debugging active */
    if (s->lsaiso_running && s->debug_mode) {
        PRINT_BAD("INDICATOR: Kernel debugging active with CG");
        PRINT_DETAIL("Debugger can inspect/modify VTL0 kernel, attack VBS");
        specterops_findings++;
    }

    /* Indicator 6: No Secure Boot */
    if (s->lsaiso_running && !s->secure_boot) {
        PRINT_BAD("INDICATOR: CG running without Secure Boot");
        PRINT_DETAIL("Boot chain is unprotected, bootkits can undermine VBS");
        specterops_findings++;
    }

    /* Indicator 7: Policy vs. actual state mismatch */
    if (s->gp_configured && s->gp_lsa_cfg_flags > 0 && !s->lsaiso_running) {
        PRINT_BAD("INDICATOR: GP enables CG but lsaiso.exe is not running");
        PRINT_DETAIL("Credential Guard policy is not effective");
        PRINT_DETAIL("May indicate failed deployment or boot-time bypass");
        specterops_findings++;
        cg_add_finding(s, CG_SEV_HIGH,
            "CG policy configured but not enforced",
            "Group Policy enables Credential Guard but lsaiso.exe is "
            "not running. This may indicate a deployment failure, an "
            "incompatible system, or an active bypass.");
    }

    if (specterops_findings == 0 && s->lsaiso_running) {
        PRINT_OK("No SpecterOps bypass indicators detected");
    } else if (!s->lsaiso_running) {
        PRINT_INFO("SpecterOps indicators not applicable (CG not active)");
    }

    /* ---- 4h. Downgrade attack surface ---- */
    PRINT_SUBSECTION("Downgrade Attack Analysis");

    if (!s->uefi_lock && s->lsaiso_running) {
        PRINT_BAD("Credential Guard can be disabled without firmware change");
        PRINT_DETAIL("Attack sequence:");
        PRINT_DETAIL("  1. Obtain admin/SYSTEM privileges on the target");
        PRINT_DETAIL("  2. Set HKLM\\...\\Lsa\\LsaCfgFlags = 0");
        PRINT_DETAIL("  3. Optionally disable VBS: EnableVirtualizationBasedSecurity = 0");
        PRINT_DETAIL("  4. Force reboot (shutdown /r /f /t 0)");
        PRINT_DETAIL("  5. After reboot, lsaiso.exe will not start");
        PRINT_DETAIL("  6. Credentials are unprotected in lsass.exe");
        cg_add_finding(s, CG_SEV_HIGH,
            "CG downgrade attack possible (no UEFI lock)",
            "An attacker with admin rights can disable Credential Guard "
            "by modifying registry values and forcing a reboot. After the "
            "downgrade, standard credential dumping techniques work.");
    } else if (s->uefi_lock && s->lsaiso_running) {
        PRINT_OK("Downgrade protection: STRONG (UEFI lock engaged)");
        PRINT_DETAIL("Disabling CG requires physical firmware modification");
        PRINT_DETAIL("Registry changes alone will not remove CG");
    } else if (!s->lsaiso_running) {
        PRINT_INFO("Downgrade analysis: N/A (CG not active, nothing to downgrade)");
    }

    /* ---- 4i. VBS-to-CG dependency checks ---- */
    PRINT_SUBSECTION("VBS Dependency Validation");

    {
        DWORD vbsRunning = 0;
        BOOL  vbsQueried = cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            L"VirtualizationBasedSecurityStatus",
            &vbsRunning);

        if (vbsQueried) {
            switch (vbsRunning) {
            case 0:
                PRINT_INFO("VBS Status: Not configured");
                break;
            case 1:
                PRINT_WARN("VBS Status: Enabled but not running");
                if (s->lsaiso_running) {
                    PRINT_DETAIL("WARNING: Inconsistent state, CG running but VBS not?");
                    cg_add_finding(s, CG_SEV_MEDIUM,
                        "VBS status inconsistency",
                        "Registry indicates VBS is not running, but lsaiso.exe "
                        "is active. This is an inconsistent state that warrants "
                        "investigation.");
                }
                break;
            case 2:
                PRINT_OK("VBS Status: Running");
                break;
            default:
                PRINT_INFO("VBS Status: Unknown value (%lu)", vbsRunning);
                break;
            }
        }
    }
}


/* ================================================================
 * PHASE 5: SECURITY ASSESSMENT
 *
 * Scores the deployment and provides a summary of findings
 * with recommendations.
 * ================================================================ */

typedef enum _CG_SCORE {
    CG_SCORE_NOT_PRESENT = 0,
    CG_SCORE_WEAK        = 1,
    CG_SCORE_MODERATE    = 2,
    CG_SCORE_STRONG      = 3
} CG_SCORE;

static const char* cg_score_str(CG_SCORE score)
{
    switch (score) {
    case CG_SCORE_NOT_PRESENT: return "NOT PRESENT";
    case CG_SCORE_WEAK:        return "WEAK";
    case CG_SCORE_MODERATE:    return "MODERATE";
    case CG_SCORE_STRONG:      return "STRONG";
    default:                   return "UNKNOWN";
    }
}

static const char* cg_score_color(CG_SCORE score)
{
    switch (score) {
    case CG_SCORE_NOT_PRESENT: return CLR_BAD;
    case CG_SCORE_WEAK:        return CLR_BAD;
    case CG_SCORE_MODERATE:    return CLR_YELLOW;
    case CG_SCORE_STRONG:      return CLR_GREEN;
    default:                   return CLR_INFO;
    }
}

static const char* cg_severity_str(CG_SEVERITY sev)
{
    switch (sev) {
    case CG_SEV_INFO:     return "INFO";
    case CG_SEV_LOW:      return "LOW";
    case CG_SEV_MEDIUM:   return "MEDIUM";
    case CG_SEV_HIGH:     return "HIGH";
    case CG_SEV_CRITICAL: return "CRITICAL";
    default:              return "?";
    }
}

static const char* cg_severity_color(CG_SEVERITY sev)
{
    switch (sev) {
    case CG_SEV_INFO:     return CLR_INFO;
    case CG_SEV_LOW:      return CLR_BLUE;
    case CG_SEV_MEDIUM:   return CLR_YELLOW;
    case CG_SEV_HIGH:     return CLR_BAD;
    case CG_SEV_CRITICAL: return CLR_BAD;
    default:              return CLR_INFO;
    }
}

/*
 * cg_compute_score
 *
 * Calculates the overall Credential Guard deployment score based
 * on collected findings and state.
 */
static CG_SCORE cg_compute_score(const CG_ANALYSIS_STATE* s)
{
    if (!s->lsaiso_running) {
        /* CG not running at all */
        if (s->lsa_cfg_flags_present && s->lsa_cfg_flags > 0) {
            return CG_SCORE_WEAK;   /* Configured but not running */
        }
        return CG_SCORE_NOT_PRESENT;
    }

    /* CG is running. Assess strength. */
    int deductions = 0;

    /* Critical deductions */
    if (s->regions_readable > 0)    deductions += 100;  /* VTL1 breach */

    /* High deductions */
    if (!s->uefi_lock)              deductions += 20;
    if (!s->secure_boot)            deductions += 20;
    if (s->debug_mode)              deductions += 15;
    if (s->test_signing)            deductions += 15;

    /* Medium deductions */
    if (!s->hvci_enabled)           deductions += 10;
    if (!s->iommu_required)         deductions += 5;
    if (!s->domain_joined)          deductions += 5;

    /* Count high/critical findings */
    int i;
    for (i = 0; i < s->finding_count; i++) {
        if (s->findings[i].severity == CG_SEV_CRITICAL)
            deductions += 50;
        else if (s->findings[i].severity == CG_SEV_HIGH)
            deductions += 10;
    }

    if (deductions >= 30)
        return CG_SCORE_WEAK;
    if (deductions >= 10)
        return CG_SCORE_MODERATE;

    return CG_SCORE_STRONG;
}

static void cg_phase5_assessment(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 5: Security Assessment Summary");

    CG_SCORE score = cg_compute_score(s);

    /* ---- Score display ---- */
    printf("\n");
    printf("    %s", cg_score_color(score));
    printf("    ============================================\n");
    printf("     CREDENTIAL GUARD DEPLOYMENT SCORE: %s\n", cg_score_str(score));
    printf("    ============================================" CLR_RESET "\n");
    printf("\n");

    /* ---- Key state summary ---- */
    PRINT_SUBSECTION("Configuration Summary");

    PRINT_LABEL("Credential Guard Active:",
                "%s", s->lsaiso_running ? CLR_OK "Yes" CLR_RESET
                                        : CLR_BAD "No" CLR_RESET);

    if (s->lsaiso_running) {
        PRINT_LABEL("UEFI Lock:",
                    "%s", s->uefi_lock ? CLR_OK "Engaged" CLR_RESET
                                       : CLR_WARN "Not engaged" CLR_RESET);
    }

    PRINT_LABEL("Secure Boot:",
                "%s", s->secure_boot ? CLR_OK "Enabled" CLR_RESET
                                     : CLR_BAD "Disabled" CLR_RESET);

    PRINT_LABEL("HVCI:",
                "%s", s->hvci_enabled ? CLR_OK "Enabled" CLR_RESET
                                      : CLR_WARN "Disabled" CLR_RESET);

    PRINT_LABEL("Domain-Joined:",
                "%s", s->domain_joined ? CLR_OK "Yes" CLR_RESET
                                       : CLR_INFO "No" CLR_RESET);

    PRINT_LABEL("Test Signing:",
                "%s", s->test_signing ? CLR_BAD "Enabled" CLR_RESET
                                      : CLR_OK "Disabled" CLR_RESET);

    PRINT_LABEL("Kernel Debug:",
                "%s", s->debug_mode ? CLR_BAD "Enabled" CLR_RESET
                                    : CLR_OK "Disabled" CLR_RESET);

    PRINT_LABEL("IOMMU Required:",
                "%s", s->iommu_required ? CLR_OK "Yes" CLR_RESET
                                        : CLR_WARN "No" CLR_RESET);

    PRINT_LABEL("Secure Launch:",
                "%s", s->secure_launch_enabled ? CLR_OK "Enabled" CLR_RESET
                                               : CLR_INFO "Not configured" CLR_RESET);

    if (s->lsaiso_running) {
        PRINT_LABEL("VTL1 Isolation:",
                    "%s", (s->regions_readable == 0) ? CLR_OK "Intact" CLR_RESET
                                                     : CLR_BAD "BREACHED" CLR_RESET);
    }

    /* ---- Findings list ---- */
    if (s->finding_count > 0) {
        printf("\n");
        PRINT_SUBSECTION("Findings");
        printf("\n");

        /* Sort by severity (highest first) using simple selection sort */
        int i, j;
        for (i = 0; i < s->finding_count - 1; i++) {
            int maxIdx = i;
            for (j = i + 1; j < s->finding_count; j++) {
                if (s->findings[j].severity > s->findings[maxIdx].severity)
                    maxIdx = j;
            }
            if (maxIdx != i) {
                CG_FINDING temp     = s->findings[i];
                s->findings[i]      = s->findings[maxIdx];
                s->findings[maxIdx] = temp;
            }
        }

        for (i = 0; i < s->finding_count; i++) {
            CG_FINDING* f = &s->findings[i];
            printf("    %s[%-8s]" CLR_RESET " %s\n",
                   cg_severity_color(f->severity),
                   cg_severity_str(f->severity),
                   f->title);
            if (f->detail) {
                PRINT_DETAIL("%s", f->detail);
            }
        }
    } else {
        printf("\n");
        PRINT_OK("No significant findings recorded");
    }

    /* ---- Recommendations ---- */
    printf("\n");
    PRINT_SUBSECTION("Recommendations");
    printf("\n");

    if (!s->lsaiso_running) {
        PRINT_INFO("1. Enable Credential Guard via Group Policy or registry");
        PRINT_DETAIL("   Set LsaCfgFlags=1 for UEFI lock, or deploy via GP");
        PRINT_INFO("2. Ensure VBS is enabled (EnableVirtualizationBasedSecurity=1)");
        PRINT_INFO("3. Enable HVCI alongside CG for defense-in-depth");
        PRINT_INFO("4. Verify Secure Boot is enabled in firmware");
    } else {
        int rec = 1;

        if (!s->uefi_lock) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Enable UEFI lock (set LsaCfgFlags=1)\n", rec);
            PRINT_DETAIL("   Prevents CG disable via registry + reboot");
            rec++;
        }

        if (!s->hvci_enabled) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Enable HVCI (Hypervisor-Enforced Code Integrity)\n", rec);
            PRINT_DETAIL("   Blocks unsigned kernel code, hardens VBS");
            rec++;
        }

        if (!s->iommu_required) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Require IOMMU/DMA protection (RequirePlatformSecurityFeatures=3)\n",
                   rec);
            PRINT_DETAIL("   Protects against physical DMA attacks");
            rec++;
        }

        if (s->test_signing) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Disable test signing (bcdedit /set testsigning off)\n", rec);
            PRINT_DETAIL("   Prevents loading of test-signed kernel drivers");
            rec++;
        }

        if (s->debug_mode) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Disable kernel debugging (bcdedit /debug off)\n", rec);
            PRINT_DETAIL("   Removes kernel debugger attack surface");
            rec++;
        }

        if (!s->secure_boot) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Enable Secure Boot in UEFI firmware settings\n", rec);
            PRINT_DETAIL("   Required for firmware trust chain integrity");
            rec++;
        }

        if (!s->secure_launch_enabled) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Enable Secure Launch (System Guard) if hardware supports DRTM\n", rec);
            PRINT_DETAIL("   Provides measured boot and firmware attack protection");
            rec++;
        }

        if (s->wdigest_uselogon) {
            printf(CLR_INFO "    %d. " CLR_RESET
                   "Set WDigest UseLogonCredential to 0 or remove the value\n", rec);
            PRINT_DETAIL("   CG blocks WDigest extraction, but clean configuration matters");
            rec++;
        }

        if (rec == 1) {
            PRINT_OK("Credential Guard deployment meets all checked criteria");
            PRINT_DETAIL("Continue monitoring for new bypass research and updates");
        }
    }

    /* ---- Red team implications ---- */
    printf("\n");
    PRINT_SUBSECTION("Red Team Implications");
    printf("\n");

    switch (score) {
    case CG_SCORE_STRONG:
        PRINT_OK("Strong CG deployment detected");
        PRINT_DETAIL("Standard credential dumping (Mimikatz sekurlsa) will fail");
        PRINT_DETAIL("NTLM hashes and Kerberos TGTs are isolated in VTL1");
        PRINT_DETAIL("Focus on: Kerberoasting, cached creds (DCC2), ");
        PRINT_DETAIL("  DCSync (if domain admin), DPAPI user blobs,");
        PRINT_DETAIL("  or lateral movement without credential extraction");
        break;

    case CG_SCORE_MODERATE:
        PRINT_WARN("Moderate CG deployment, exploitable weaknesses exist");
        if (!s->uefi_lock) {
            PRINT_DETAIL("Priority: Downgrade attack (disable CG via registry + reboot)");
        }
        if (!s->hvci_enabled) {
            PRINT_DETAIL("Option: BYOVD kernel driver loading for VTL0 kernel control");
        }
        PRINT_DETAIL("Also viable: Kerberoasting, DCC2, DPAPI, DCSync");
        break;

    case CG_SCORE_WEAK:
        PRINT_BAD("Weak CG deployment or CG configured but not running");
        if (!s->lsaiso_running && s->lsa_cfg_flags_present) {
            PRINT_DETAIL("CG policy exists but is not enforced: investigate why");
            PRINT_DETAIL("Standard credential extraction likely works (Mimikatz etc.)");
        } else {
            PRINT_DETAIL("Multiple weaknesses enable CG bypass or downgrade");
        }
        break;

    case CG_SCORE_NOT_PRESENT:
        PRINT_BAD("No Credential Guard protection");
        PRINT_DETAIL("All standard credential extraction techniques apply:");
        PRINT_DETAIL("  Mimikatz sekurlsa::logonpasswords");
        PRINT_DETAIL("  LSASS memory dump + offline analysis");
        PRINT_DETAIL("  Task Manager / procdump / comsvcs.dll MiniDump");
        PRINT_DETAIL("  Direct NtReadVirtualMemory on lsass.exe");
        break;
    }
}


/* ================================================================
 * ENTRY POINT
 * ================================================================ */

void vtlzero_credguard_probe(void)
{
    CG_ANALYSIS_STATE state;

    /* Zero-initialize all state */
    memset(&state, 0, sizeof(state));

    /* Enable ANSI colors */
    cg_init_console();

    /* Module banner */
    printf("\n");
    printf(CLR_BANNER
           "  ================================================================\n"
           "       VTLZero - Credential Guard Analysis & Probing Module\n"
           "  ================================================================\n"
           CLR_RESET "\n");

    /* Pre-flight checks */
    PRINT_SUBSECTION("Pre-flight Checks");

    state.is_elevated = cg_check_elevation();
    if (state.is_elevated) {
        PRINT_OK("Running elevated (Administrator)");
    } else {
        PRINT_WARN("Not running elevated, results will be limited");
        PRINT_DETAIL("Run as Administrator for full analysis");
    }

    if (cg_enable_debug_privilege()) {
        PRINT_OK("SeDebugPrivilege enabled");
    } else {
        PRINT_WARN("Could not enable SeDebugPrivilege");
        PRINT_DETAIL("Some probing operations may fail");
    }

    if (!cg_resolve_ntapi(&state)) {
        PRINT_BAD("Failed to resolve required NT APIs, aborting");
        return;
    }

    /* Execute all analysis phases */
    cg_phase1_state_detection(&state);
    cg_phase2_attack_surface(&state);
    cg_phase3_vtl1_probing(&state);
    cg_phase4_bypass_indicators(&state);
    cg_phase5_assessment(&state);

    /* Final separator */
    printf("\n" CLR_BANNER
           "  ================================================================\n"
           "       Analysis Complete - %d finding(s) recorded\n"
           "  ================================================================"
           CLR_RESET "\n\n",
           state.finding_count);
}
