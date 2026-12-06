/*
 * credguard.c - Credential Guard Analysis & Probing Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs ten-phase Credential Guard analysis:
 *   1. State detection (lsaiso.exe, registry, Group Policy, UEFI lock)
 *   2. Attack surface analysis (protected/unprotected creds, weaknesses)
 *   3. VTL1 isolation boundary probing (memory access tests)
 *   4. Known bypass indicator checks (SpecterOps, PPL bypasses, VBS weaknesses)
 *   5. Security assessment with scored findings
 *   6. DumpGuard RCG abuse chain (SpecterOps Oct 2025, UNPATCHED)
 *   7. CG-immune attack paths (comprehensive technique table)
 *   8. BTR Reforged Defender kill (Check Point, BH 2026, no CVE)
 *   9. WDigest dynamic offset resolution (itm4n research)
 *  10. Advanced research summary and red team playbook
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

#define CG_MAX_FINDINGS 96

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
static void  cg_phase6_dumpguard_rcg(CG_ANALYSIS_STATE* s);
static void  cg_phase7_immune_paths(CG_ANALYSIS_STATE* s);
static void  cg_phase8_btr_reforged(CG_ANALYSIS_STATE* s);
static void  cg_phase9_wdigest_offsets(CG_ANALYSIS_STATE* s);
static void  cg_phase10_research_summary(CG_ANALYSIS_STATE* s);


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

    /* ---- 4j. KslD.sys PPL Bypass Indicator (fndsec, Apr 2026) ---- */
    PRINT_SUBSECTION("KslD.sys PPL Bypass Indicator (fndsec, Apr 2026)");

    /*
     * Windows Defender's own KslD.sys driver can be abused to bypass
     * Protected Process Light (PPL) protection on lsass.exe.
     * Key point: no driver loading needed, KslD.sys is already present
     * on systems with Windows Defender installed.
     * Microsoft response: "won't fix"
     */
    {
        WCHAR ksldPath[MAX_PATH];
        UINT  sysLen = GetSystemDirectoryW(ksldPath, MAX_PATH);
        BOOL  ksld_present = FALSE;

        if (sysLen > 0 && sysLen < MAX_PATH - 32) {
            wcscat(ksldPath, L"\\drivers\\KslD.sys");
            DWORD attr = GetFileAttributesW(ksldPath);
            ksld_present = (attr != INVALID_FILE_ATTRIBUTES);
        }

        if (ksld_present) {
            PRINT_BAD("KslD.sys PRESENT (Defender PPL bypass vector)");
            PRINT_DETAIL("Windows Defender's own KslD.sys driver can bypass PPL");
            PRINT_DETAIL("No additional driver loading required: already on disk");
            PRINT_DETAIL("Enables LSASS memory access despite PPL protection");
            PRINT_DETAIL("Microsoft response: will not fix (Apr 2026)");
            cg_add_finding(s, CG_SEV_HIGH,
                "KslD.sys PPL bypass vector present",
                "Windows Defender's KslD.sys driver is present and can be "
                "abused to bypass PPL on lsass.exe. No driver loading needed. "
                "Microsoft has stated they will not fix this issue.");
        } else {
            PRINT_OK("KslD.sys not found (Defender PPL bypass vector absent)");
            PRINT_DETAIL("KslD.sys is Defender's driver; absence reduces PPL attack surface");
        }
    }

    /* ---- 4k. Kernel LiveDump PPL Bypass (Slowerzs, May 2024) ---- */
    PRINT_SUBSECTION("Kernel LiveDump PPL Bypass (Slowerzs, May 2024)");

    /*
     * NtSystemDebugControl can be used for stealthy LSASS dumping
     * that bypasses PPL enforcement. Described as the "stealthiest"
     * PPL bypass technique available. Status: UNPATCHED.
     */
    {
        typedef NTSTATUS (NTAPI *PFN_NtSystemDebugControl)(
            ULONG   Command,
            PVOID   InputBuffer,
            ULONG   InputBufferLength,
            PVOID   OutputBuffer,
            ULONG   OutputBufferLength,
            PULONG  ReturnLength
        );

        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        PFN_NtSystemDebugControl pfnDbgCtl = NULL;

        if (hNtdll) {
            pfnDbgCtl = (PFN_NtSystemDebugControl)
                GetProcAddress(hNtdll, "NtSystemDebugControl");
        }

        if (pfnDbgCtl) {
            PRINT_WARN("NtSystemDebugControl available (LiveDump PPL bypass)");
            PRINT_DETAIL("Kernel LiveDump via NtSystemDebugControl can dump LSASS");
            PRINT_DETAIL("Bypasses PPL enforcement without driver loading");
            PRINT_DETAIL("Described as 'stealthiest' PPL bypass technique (Slowerzs)");
            PRINT_DETAIL("Status: UNPATCHED as of current Windows builds");
            PRINT_DETAIL("Technique: kernel live dump captures lsass memory");
            PRINT_DETAIL("without triggering standard AV/EDR dump detection");
            cg_add_finding(s, CG_SEV_MEDIUM,
                "Kernel LiveDump PPL bypass available",
                "NtSystemDebugControl is resolvable, enabling stealthy "
                "LSASS memory dump via kernel LiveDump. This bypasses PPL "
                "and is unpatched. Combined with CG bypass, allows credential "
                "extraction without triggering standard dump detection.");
        } else {
            PRINT_OK("NtSystemDebugControl not resolvable");
            PRINT_DETAIL("LiveDump PPL bypass technique not available");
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
 * PHASE 6: DUMPGUARD RCG ABUSE CHAIN ANALYSIS
 *
 * Analyzes the DumpGuard/Remote Credential Guard (RCG) abuse chain
 * discovered by SpecterOps (Oct 2025). This technique bypasses
 * Credential Guard by abusing the Remote Credential Guard protocol
 * to extract NTLMv1 hashes and Kerberos service tickets.
 *
 * Status: UNPATCHED (Microsoft "will not service", Sept 24, 2025)
 *
 * References:
 *   - SpecterOps "DumpGuard" research (Oct 2025)
 *   - CG IUM interfaces: KerbCredIsoIum, NtlmCredIsoIum,
 *     KerbCredIsoRemote, NtlmCredIsoRemote
 * ================================================================ */

static void cg_phase6_dumpguard_rcg(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 6: DumpGuard RCG Abuse Chain (SpecterOps, Oct 2025)");

    PRINT_INFO("Analyzing Remote Credential Guard (RCG) abuse vectors");
    PRINT_DETAIL("Status: UNPATCHED, Microsoft 'will not service' (Sept 24, 2025)");
    printf("\n");

    /* ---- 6a. RCG Attack Chain Overview ---- */
    PRINT_SUBSECTION("Attack Chain Overview");

    PRINT_INFO("The DumpGuard attack chain exploits Remote Credential Guard");
    PRINT_INFO("to extract credential material despite CG VTL1 isolation:");
    printf("\n");
    PRINT_DETAIL("Step 1: Bypass TSIsLoopback check in termsrv.dll");
    PRINT_DETAIL("  TSIsLoopback prevents RCG usage on loopback connections");
    PRINT_DETAIL("  Bypass: bind to a non-loopback interface or patch the check");
    PRINT_DETAIL("Step 2: Set CREDSSP_FLAG_REDIRECT flag in CredSSP negotiation");
    PRINT_DETAIL("  Signals server to use Remote Credential Guard mode");
    PRINT_DETAIL("  Triggers lsaiso.exe to serve credentials over RCG channel");
    PRINT_DETAIL("Step 3: Reimplement TS SSP server-side authentication");
    PRINT_DETAIL("  Custom SSP server accepts the RCG credential flow");
    PRINT_DETAIL("  Intercepts credential material at the protocol layer");
    PRINT_DETAIL("Step 4: Reimplement Negotiate/Kerberos server sides");
    PRINT_DETAIL("  Full SPNEGO/Kerberos server implementation");
    PRINT_DETAIL("  Captures authentication tokens and ticket data");
    printf("\n");

    /* ---- 6b. NTLMv1 Extraction via Static Challenge ---- */
    PRINT_SUBSECTION("NTLMv1 Extraction via Static Challenge");

    PRINT_BAD("CRITICAL: NTLMv1 hashes extractable with static challenge");
    PRINT_DETAIL("Challenge value: 11 22 33 44 55 66 77 88");
    PRINT_DETAIL("Static challenge enables rainbow table cracking (~1 min)");
    PRINT_DETAIL("Path: MsV1_0Lm20GetChallengeResponse (SRV02 scenario)");
    PRINT_DETAIL("Requirements: SYSTEM privileges + LUID, no SPN needed");
    printf("\n");
    PRINT_INFO("NTLMv1 with static challenge is trivially crackable:");
    PRINT_DETAIL("Pre-computed rainbow tables cover the full DES keyspace");
    PRINT_DETAIL("crack.sh and similar services crack in under 1 minute");
    PRINT_DETAIL("Yields full NTLM hash equivalent for pass-the-hash attacks");

    if (s->lsaiso_running) {
        cg_add_finding(s, CG_SEV_CRITICAL,
            "DumpGuard NTLMv1 extraction bypasses Credential Guard",
            "The DumpGuard RCG abuse chain can extract NTLMv1 hashes "
            "using a static challenge (1122334455667788), rendering "
            "them crackable via rainbow tables in approximately 1 minute. "
            "This completely bypasses CG's NTLM hash protection. "
            "UNPATCHED: Microsoft 'will not service' this issue.");
    }

    /* ---- 6c. Kerberos Ticket Protection Analysis ---- */
    printf("\n");
    PRINT_SUBSECTION("Kerberos Ticket Protection Boundaries");

    PRINT_INFO("Credential Guard Kerberos protection analysis:");
    printf("\n");

    PRINT_PROTECTED("TGTs (Ticket Granting Tickets): session key encrypted by CG");
    PRINT_DETAIL("  TGT session keys are wrapped by VTL1 trustlet");
    PRINT_DETAIL("  TGT itself is opaque to VTL0 without the session key");
    PRINT_DETAIL("  Cannot be exported or replayed from outside lsaiso.exe");
    printf("\n");
    PRINT_EXPOSED("Service Tickets (TGS): NOT protected by Credential Guard");
    PRINT_DETAIL("  Service ticket session keys live in VTL0 lsass memory");
    PRINT_DETAIL("  RCG abuse chain can extract service tickets directly");
    PRINT_DETAIL("  Kerberoasting remains fully viable against CG deployments");
    PRINT_DETAIL("  Service ticket encryption uses service account hash, not CG key");
    printf("\n");

    if (s->lsaiso_running) {
        cg_add_finding(s, CG_SEV_HIGH,
            "Kerberos service tickets not protected by CG",
            "Credential Guard protects TGTs but NOT service tickets. "
            "The DumpGuard chain and standard Kerberoasting can extract "
            "service ticket material from VTL0 lsass memory.");
    }

    /* ---- 6d. Three Attack Scenarios ---- */
    PRINT_SUBSECTION("DumpGuard Attack Scenarios");
    printf("\n");

    printf(CLR_DIM "    %-10s %-16s %-16s %-20s %s\n" CLR_RESET,
           "Scenario", "Privileges", "SPN Required", "Extracts", "Path");
    printf(CLR_DIM "    %-10s %-16s %-16s %-20s %s\n" CLR_RESET,
           "---------", "---------------", "---------------",
           "-------------------", "--------------------");
    printf(CLR_INFO "    %-10s" CLR_RESET " %-16s %-16s %-20s %s\n",
           "1: Own", "Standard user", "Yes", "Own session creds",
           "RCG client flow");
    printf(CLR_WARN "    %-10s" CLR_RESET " %-16s %-16s %-20s %s\n",
           "2: All", "SYSTEM + SPN", "Yes", "ALL session creds",
           "RCG server enum");
    printf(CLR_BAD  "    %-10s" CLR_RESET " %-16s %-16s %-20s %s\n",
           "3: SRV02", "SYSTEM + LUID", "No", "NTLMv1 responses",
           "MsV1_0Lm20Get...");
    printf("\n");

    PRINT_INFO("Scenario 1: Own Credentials");
    PRINT_DETAIL("  Valid SPN for a target service is required");
    PRINT_DETAIL("  Standard user context is sufficient");
    PRINT_DETAIL("  Extracts the current logon session credential material");
    PRINT_DETAIL("  Use case: lateral movement from compromised user account");
    printf("\n");

    PRINT_INFO("Scenario 2: All Credentials");
    PRINT_DETAIL("  Requires both a valid SPN and SYSTEM privileges");
    PRINT_DETAIL("  Local administrator / SYSTEM context required");
    PRINT_DETAIL("  Extracts ALL logon session credentials on the system");
    PRINT_DETAIL("  Use case: full credential harvesting post-compromise");
    printf("\n");

    PRINT_INFO("Scenario 3: Server-Side (SRV02, most dangerous)");
    PRINT_DETAIL("  SYSTEM privileges + LUID needed, NO SPN required");
    PRINT_DETAIL("  Path: MsV1_0Lm20GetChallengeResponse");
    PRINT_DETAIL("  Extracts NTLMv1 challenge-response with static challenge");
    PRINT_DETAIL("  Use case: when no SPN is available, broadest applicability");
    printf("\n");

    /* ---- 6e. CG IUM Interface Analysis ---- */
    PRINT_SUBSECTION("Credential Guard IUM Interface Map");

    PRINT_INFO("CG IUM secure interfaces involved in the attack:");
    printf("\n");
    printf(CLR_DIM "    %-28s %-14s %s\n" CLR_RESET,
           "Interface", "Direction", "Role");
    printf(CLR_DIM "    %-28s %-14s %s\n" CLR_RESET,
           "---------------------------", "-------------",
           "------------------------------------");
    printf(CLR_OK  "    %-28s" CLR_RESET " %-14s %s\n",
           "KerbCredIsoIum", "VTL0 -> VTL1", "Local Kerberos credential isolation");
    printf(CLR_OK  "    %-28s" CLR_RESET " %-14s %s\n",
           "NtlmCredIsoIum", "VTL0 -> VTL1", "Local NTLM credential isolation");
    printf(CLR_BAD "    %-28s" CLR_RESET " %-14s %s\n",
           "KerbCredIsoRemote", "VTL0 -> VTL1", "Remote Kerberos (RCG abuse target)");
    printf(CLR_BAD "    %-28s" CLR_RESET " %-14s %s\n",
           "NtlmCredIsoRemote", "VTL0 -> VTL1", "Remote NTLM (RCG abuse target)");
    printf("\n");
    PRINT_DETAIL("The *Remote interfaces are the DumpGuard attack surface");
    PRINT_DETAIL("They handle Remote Credential Guard protocol flows");
    PRINT_DETAIL("Abuse: reimplementing server-side auth intercepts credential ops");
    PRINT_DETAIL("Local (*Ium) interfaces are not directly exploitable via this chain");

    /* ---- 6f. Detection Guidance ---- */
    printf("\n");
    PRINT_SUBSECTION("DumpGuard Detection Guidance");

    PRINT_INFO("Primary detection: Monitor LsaCallAuthenticationPackage");
    PRINT_BAD("Watch for NTLM challenge: 11 22 33 44 55 66 77 88");
    PRINT_DETAIL("Static challenge is a strong indicator of DumpGuard exploitation");
    PRINT_DETAIL("Normal NTLM challenges are random; a static value is anomalous");
    printf("\n");
    PRINT_INFO("Secondary detection indicators:");
    PRINT_DETAIL("Unusual termsrv.dll / TS SSP initialization patterns");
    PRINT_DETAIL("CredSSP negotiations with CREDSSP_FLAG_REDIRECT from localhost");
    PRINT_DETAIL("Non-standard Negotiate/Kerberos server-side implementations");
    PRINT_DETAIL("MsV1_0Lm20GetChallengeResponse calls from unexpected contexts");
    PRINT_DETAIL("New listening TCP sockets on RDP-adjacent ports from lsass");
    printf("\n");
    PRINT_INFO("ETW providers for monitoring:");
    PRINT_DETAIL("Microsoft-Windows-Security-Kerberos");
    PRINT_DETAIL("Microsoft-Windows-Authentication/AuthenticationPolicyFailures");
    PRINT_DETAIL("Microsoft-Windows-NTLM/Operational");
    PRINT_DETAIL("Microsoft-Windows-TerminalServices-LocalSessionManager");

    /* ---- 6g. Registry indicators for RCG configuration ---- */
    printf("\n");
    PRINT_SUBSECTION("Remote Credential Guard Configuration Check");

    {
        DWORD rcgPolicy = 0;
        BOOL  rcgSet = cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
            L"DisableRestrictedAdmin",
            &rcgPolicy);

        if (rcgSet) {
            PRINT_LABEL("DisableRestrictedAdmin:", "%lu", rcgPolicy);
            if (rcgPolicy == 0) {
                PRINT_DETAIL("Restricted Admin mode is enabled (interacts with RCG)");
            }
        } else {
            PRINT_INFO("DisableRestrictedAdmin not set (default)");
        }

        DWORD rcgMode = 0;
        BOOL  rcgModeSet = cg_read_reg_dword(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation",
            L"RestrictedRemoteAdministration",
            &rcgMode);

        if (rcgModeSet) {
            PRINT_LABEL("RCG Delegation Policy:", "%lu", rcgMode);
            switch (rcgMode) {
            case 1:
                PRINT_DETAIL("Require Restricted Admin: RDP uses restricted admin mode");
                break;
            case 2:
                PRINT_DETAIL("Require Remote Credential Guard: RCG enforced for RDP");
                PRINT_WARN("RCG enforcement increases DumpGuard attack surface");
                if (s->lsaiso_running) {
                    cg_add_finding(s, CG_SEV_HIGH,
                        "Remote Credential Guard enforced (DumpGuard surface)",
                        "RCG is enforced by policy, expanding the DumpGuard "
                        "attack surface. The RCG protocol flow can be abused "
                        "to extract credentials despite Credential Guard.");
                }
                break;
            case 3:
                PRINT_DETAIL("Require Restricted Admin or RCG: either mode accepted");
                break;
            default:
                PRINT_INFO("Unknown RCG delegation policy value: %lu", rcgMode);
                break;
            }
        } else {
            PRINT_INFO("No RCG/Restricted Admin delegation policy configured");
            PRINT_DETAIL("Default: RCG not enforced, reduces DumpGuard surface");
        }

        /* Check CredSSP delegation settings */
        DWORD allowDefCreds = 0;
        if (cg_read_reg_dword(
                HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation",
                L"AllowDefaultCredentials",
                &allowDefCreds)) {
            PRINT_LABEL("AllowDefaultCredentials:", "%lu", allowDefCreds);
            if (allowDefCreds == 1) {
                PRINT_WARN("Default credential delegation allowed via GP");
                PRINT_DETAIL("CredSSP may delegate credentials to configured servers");
            }
        }
    }
}


/* ================================================================
 * PHASE 7: CG-IMMUNE ATTACK PATHS ANALYSIS
 *
 * Comprehensive analysis of attack techniques that are completely
 * unaffected by Credential Guard. These paths work regardless of
 * whether CG is deployed, properly configured, and UEFI-locked.
 *
 * These are NOT bypasses; CG was never designed to prevent them.
 * Red teamers should prioritize these over CG bypass attempts.
 * ================================================================ */

static void cg_phase7_immune_paths(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 7: CG-Immune Attack Paths");

    PRINT_INFO("The following attack paths work REGARDLESS of Credential Guard");
    PRINT_DETAIL("These are not bypasses; CG was never designed to prevent them");
    PRINT_DETAIL("Red teams should prioritize these over CG bypass attempts");
    printf("\n");

    /* ---- 7a. Comprehensive CG-Immune Technique Table ---- */
    PRINT_SUBSECTION("CG-Immune Attack Technique Matrix");
    printf("\n");

    printf(CLR_DIM "    %-34s %-14s %-10s %s\n" CLR_RESET,
           "Attack Technique", "CG Impact", "Severity", "Notes");
    printf(CLR_DIM "    %-34s %-14s %-10s %s\n" CLR_RESET,
           "---------------------------------", "-------------", "---------",
           "------------------------------------");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "Kerberoasting", "IMMUNE", "HIGH",
           "Service tickets NOT protected by CG");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "AS-REP Roasting", "IMMUNE", "HIGH",
           "No TGT needed, pre-auth disabled accts");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "SAM Database Extraction", "IMMUNE", "HIGH",
           "Local account hashes, on-disk storage");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "LSA Secrets Dump", "IMMUNE", "HIGH",
           "Service acct passwords, machine keys");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_YELLOW " %-10s" CLR_RESET
           " %s\n",
           "Cached Credentials (DCC2)", "IMMUNE", "MEDIUM",
           "MS-Cache v2, offline crackable");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "DPAPI User Master Keys", "IMMUNE", "HIGH",
           "NOT protected, decrypt user secrets");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_BAD  " %-10s" CLR_RESET
           " %s\n",
           "Machine Acct Coercion + Relay", "IMMUNE", "CRITICAL",
           "PetitPotam/PrinterBug + NTLM relay");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "RBCD Abuse", "IMMUNE", "HIGH",
           "Resource-Based Constrained Deleg.");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_BAD  " %-10s" CLR_RESET
           " %s\n",
           "DCSync", "IMMUNE", "CRITICAL",
           "Replicates DC hashes via DRSUAPI");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "Silver Ticket (svc key known)", "IMMUNE", "HIGH",
           "Forged service ticket, no DC contact");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_WARN " %-10s" CLR_RESET
           " %s\n",
           "Shadow Credentials", "IMMUNE", "HIGH",
           "msDS-KeyCredentialLink abuse");

    printf(CLR_BAD "    %-34s" CLR_RESET
           CLR_BAD " %-14s" CLR_RESET
           CLR_BAD  " %-10s" CLR_RESET
           " %s\n",
           "AD CS Abuse (ESC1-ESC13)", "IMMUNE", "CRITICAL",
           "Certificate template exploitation");

    printf("\n");

    /* ---- 7b. Kerberoasting Deep Dive ---- */
    PRINT_SUBSECTION("Kerberoasting (CG-Immune, Detailed)");

    PRINT_DETAIL("Service tickets are encrypted with the service account's hash");
    PRINT_DETAIL("CG protects TGTs in VTL1, but service tickets remain in VTL0");
    PRINT_DETAIL("The TGT is used to request the service ticket, but the ticket");
    PRINT_DETAIL("itself is encrypted by the KDC with the service key, not by CG");
    printf("\n");
    PRINT_DETAIL("Tools: Rubeus kerberoast / Impacket GetUserSPNs");
    PRINT_DETAIL("Crack: hashcat -m 13100 (Kerberos 5 TGS-REP etype 23)");
    PRINT_DETAIL("       hashcat -m 19700 (Kerberos 5 TGS-REP etype 17/18)");

    if (s->domain_joined) {
        cg_add_finding(s, CG_SEV_HIGH,
            "Kerberoasting viable on domain-joined system (CG-immune)",
            "Domain-joined system: Kerberos service tickets are not protected "
            "by Credential Guard. Kerberoasting can extract service account "
            "password hashes for offline cracking regardless of CG status.");
    }

    /* ---- 7c. AS-REP Roasting ---- */
    printf("\n");
    PRINT_SUBSECTION("AS-REP Roasting (CG-Immune)");

    PRINT_DETAIL("Targets accounts with 'Do not require Kerberos pre-auth'");
    PRINT_DETAIL("Does not require a TGT: no CG-protected material involved");
    PRINT_DETAIL("AS-REP is encrypted with the user's password hash");
    PRINT_DETAIL("Crackable offline with hashcat -m 18200");
    PRINT_DETAIL("Tools: Rubeus asreproast / Impacket GetNPUsers");
    PRINT_DETAIL("No privileges needed: any domain user can enumerate and request");

    /* ---- 7d. SAM / LSA Secrets / Cached Credentials ---- */
    printf("\n");
    PRINT_SUBSECTION("SAM / LSA Secrets / Cached Credentials (CG-Immune)");

    PRINT_BAD("All three are completely CG-immune (on-disk, not in VTL1):");
    printf("\n");
    PRINT_DETAIL("SAM Database:");
    PRINT_DETAIL("  Local account NTLM hashes stored in SAM registry hive");
    PRINT_DETAIL("  Path: HKLM\\SAM (backed by %%SystemRoot%%\\System32\\config\\SAM)");
    PRINT_DETAIL("  Encrypted with SYSKEY (boot key from SYSTEM hive)");
    PRINT_DETAIL("  CG does not protect local accounts at all");
    printf("\n");
    PRINT_DETAIL("LSA Secrets:");
    PRINT_DETAIL("  Service account plaintext passwords (auto-logon, etc.)");
    PRINT_DETAIL("  Machine account password ($MACHINE.ACC)");
    PRINT_DETAIL("  DefaultPassword (auto-logon), VPN credentials");
    PRINT_DETAIL("  Path: HKLM\\SECURITY\\Policy\\Secrets");
    printf("\n");
    PRINT_DETAIL("Cached Domain Credentials (DCC2 / MS-Cache v2):");
    PRINT_DETAIL("  Last N domain logon password verifiers (default N=10)");
    PRINT_DETAIL("  Path: HKLM\\SECURITY\\Cache");
    PRINT_DETAIL("  Crackable offline: hashcat -m 2100 (slow, PBKDF2-based)");
    PRINT_DETAIL("  NOT plaintext, but can be brute-forced for weak passwords");
    printf("\n");
    PRINT_DETAIL("Tools: secretsdump.py, mimikatz lsadump::sam/secrets/cache");
    PRINT_DETAIL("       reg save HKLM\\SAM sam.bak + reg save HKLM\\SYSTEM sys.bak");

    /* ---- 7e. DPAPI User Master Keys ---- */
    printf("\n");
    PRINT_SUBSECTION("DPAPI User Master Keys (CG-Immune)");

    PRINT_BAD("DPAPI user master keys are NOT protected by Credential Guard");
    printf("\n");
    PRINT_DETAIL("User DPAPI master keys location:");
    PRINT_DETAIL("  %%APPDATA%%\\Microsoft\\Protect\\<SID>\\<GUID>");
    PRINT_DETAIL("  Encrypted with user password-derived key (SHA1/PBKDF2)");
    printf("\n");
    PRINT_DETAIL("What DPAPI master keys protect (all extractable):");
    PRINT_DETAIL("  Chrome/Edge saved passwords and cookies");
    PRINT_DETAIL("  WiFi network passwords (WPA2-PSK keys)");
    PRINT_DETAIL("  RDP saved credentials (.rdg files)");
    PRINT_DETAIL("  Windows Credential Manager entries");
    PRINT_DETAIL("  Certificate private keys (user store)");
    PRINT_DETAIL("  EFS encryption keys");
    printf("\n");
    PRINT_DETAIL("Decryption requires either:");
    PRINT_DETAIL("  - User's current password hash (online/offline)");
    PRINT_DETAIL("  - Domain DPAPI backup key (dpapi::backupkey, domain admin)");
    PRINT_DETAIL("  - Previous user passwords (master key history)");
    printf("\n");
    PRINT_DETAIL("Note: CG protects domain logon credentials used to DERIVE");
    PRINT_DETAIL("DPAPI keys, but master keys themselves remain accessible.");
    PRINT_DETAIL("If the user's password hash is obtained via other means");
    PRINT_DETAIL("(SAM dump, DCC2 crack, etc.), DPAPI keys are decryptable.");

    /* ---- 7f. Machine Account Coercion + NTLM Relay ---- */
    printf("\n");
    PRINT_SUBSECTION("Machine Account Coercion + NTLM Relay (CG-Immune)");

    PRINT_BAD("Machine account authentication coercion is fully functional");
    PRINT_BAD("CG does not protect machine account NTLM authentication");
    printf("\n");
    PRINT_INFO("Coercion techniques (all CG-immune):");
    PRINT_DETAIL("PetitPotam     (MS-EFSRPC)  Coerce machine NTLM to attacker");
    PRINT_DETAIL("PrinterBug     (MS-RPRN)    Coerce auth via SpoolService");
    PRINT_DETAIL("DFSCoerce      (MS-DFSNM)   Coerce auth via DFS Namespace");
    PRINT_DETAIL("ShadowCoerce   (MS-FSRVP)   Coerce auth via File Server VSS");
    PRINT_DETAIL("CheeseOunce    (MS-EVEN)    Coerce auth via EventLog remoting");
    printf("\n");
    PRINT_INFO("Relay targets:");
    PRINT_DETAIL("AD CS Web Enrollment (ESC8)   Obtain certificate as machine");
    PRINT_DETAIL("LDAP/LDAPS                    RBCD setup, shadow credentials");
    PRINT_DETAIL("SMB (if signing not enforced)  Lateral movement");
    PRINT_DETAIL("HTTP (ADFS, Exchange)          Token/session hijacking");

    /* ---- 7g. RBCD Abuse ---- */
    printf("\n");
    PRINT_SUBSECTION("RBCD Abuse (CG-Immune)");

    PRINT_DETAIL("Resource-Based Constrained Delegation works unchanged with CG");
    PRINT_DETAIL("Pure AD object manipulation, no credential extraction needed");
    printf("\n");
    PRINT_DETAIL("Requirements:");
    PRINT_DETAIL("  GenericWrite/GenericAll on target computer object");
    PRINT_DETAIL("  OR: ability to create new machine accounts (default: 10)");
    printf("\n");
    PRINT_DETAIL("Attack flow:");
    PRINT_DETAIL("  1. Create/compromise machine account with known password");
    PRINT_DETAIL("  2. Set msDS-AllowedToActOnBehalfOfOtherIdentity on target");
    PRINT_DETAIL("  3. S4U2Self: request service ticket to self as target user");
    PRINT_DETAIL("  4. S4U2Proxy: forward ticket to target service");
    PRINT_DETAIL("  5. Result: service ticket as any user (e.g., Administrator)");
    PRINT_DETAIL("Tools: Rubeus s4u, Impacket getST, StandIn");

    /* ---- 7h. Additional CG-Immune Paths ---- */
    printf("\n");
    PRINT_SUBSECTION("Additional CG-Immune Attack Paths");

    PRINT_INFO("DCSync (CG-Immune):");
    PRINT_DETAIL("  Requires: Replicating Directory Changes (All) rights");
    PRINT_DETAIL("  Typically: Domain Admin or compromised DC permissions");
    PRINT_DETAIL("  Directly replicates password hashes from the DC via DRSUAPI");
    PRINT_DETAIL("  CG is irrelevant: data comes from DC, not local lsass");
    printf("\n");

    PRINT_INFO("Silver Ticket Forging (CG-Immune):");
    PRINT_DETAIL("  Requires: service account hash (from Kerberoasting, etc.)");
    PRINT_DETAIL("  Forge service tickets without contacting the KDC");
    PRINT_DETAIL("  CG cannot prevent use of externally-obtained service keys");
    printf("\n");

    PRINT_INFO("Shadow Credentials (CG-Immune):");
    PRINT_DETAIL("  Modify msDS-KeyCredentialLink on target user/computer");
    PRINT_DETAIL("  Add attacker-controlled certificate for PKINIT auth");
    PRINT_DETAIL("  Obtain TGT as target without knowing their password");
    PRINT_DETAIL("  Pure AD object manipulation, no local credential access");
    printf("\n");

    PRINT_INFO("AD CS Exploitation (ESC1-ESC13, CG-Immune):");
    PRINT_DETAIL("  Certificate template misconfigurations in AD CS");
    PRINT_DETAIL("  Request certificates as other users/machines");
    PRINT_DETAIL("  Use certificates for PKINIT authentication");
    PRINT_DETAIL("  CG cannot prevent certificate-based attacks");
    PRINT_DETAIL("  ESC8 (web enrollment + NTLM relay) is especially potent");

    if (s->domain_joined && s->lsaiso_running) {
        cg_add_finding(s, CG_SEV_INFO,
            "Multiple CG-immune attack paths available",
            "Despite Credential Guard deployment, numerous attack paths "
            "remain viable: Kerberoasting, AS-REP roasting, SAM/LSA/DCC2 "
            "extraction, DPAPI abuse, machine coercion + relay, RBCD, "
            "DCSync, Shadow Credentials, and AD CS exploitation.");
    }
}


/* ================================================================
 * PHASE 8: BTR REFORGED DEFENDER KILL ANALYSIS
 *
 * Analyzes the BTR Reforged technique (Check Point, Black Hat 2026)
 * that uses Microsoft's own BTR.sys boot-time remediation driver
 * to delete Windows Defender components before they load.
 *
 * Key facts:
 *   - BTR.sys: Microsoft-signed boot-time remediation driver
 *   - RC4-encrypted transaction format, same hardcoded key across
 *     18 builds (trivially decryptable)
 *   - 3.5-minute "Golden Window" before Defender loads
 *   - Can delete WdFilter.sys, WdBoot.sys, MsMpEng.exe at boot
 *   - No CVE assigned, no patch planned
 * ================================================================ */

static void cg_phase8_btr_reforged(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 8: BTR Reforged Defender Kill (Check Point, BH 2026)");

    PRINT_INFO("Analyzing BTR.sys boot-time Defender kill vector");
    PRINT_DETAIL("Research: Check Point, Black Hat 2026");
    PRINT_DETAIL("Status: No CVE assigned, no patch planned by Microsoft");
    printf("\n");

    /* ---- 8a. BTR.sys Driver Presence Check ---- */
    PRINT_SUBSECTION("BTR.sys Boot-Time Remediation Driver");

    PRINT_INFO("BTR.sys is a Microsoft-signed boot-start driver used for");
    PRINT_INFO("'remediation' tasks during early OS initialization.");
    printf("\n");
    PRINT_DETAIL("Driver type:     Boot-start (SERVICE_BOOT_START)");
    PRINT_DETAIL("Signature:       Microsoft-signed (WHQL production certificate)");
    PRINT_DETAIL("Purpose:         Boot-time file/registry remediation");
    PRINT_DETAIL("Abuse potential: Delete Defender components before they load");
    printf("\n");

    {
        WCHAR btrPath[MAX_PATH];
        UINT  sysLen = GetSystemDirectoryW(btrPath, MAX_PATH);
        BOOL  btr_present = FALSE;

        if (sysLen > 0 && sysLen < MAX_PATH - 32) {
            wcscat(btrPath, L"\\drivers\\btr.sys");
            DWORD attr = GetFileAttributesW(btrPath);
            btr_present = (attr != INVALID_FILE_ATTRIBUTES);
        }

        if (btr_present) {
            PRINT_WARN("BTR.sys PRESENT on system");
            PRINT_DETAIL("Boot-time Defender kill vector is available");
        } else {
            PRINT_OK("BTR.sys not found on system");
            PRINT_DETAIL("BTR Reforged attack requires BTR.sys to be present");
            PRINT_DETAIL("Note: BTR.sys may be delivered via Windows Update");
        }
    }

    /* ---- 8b. RC4 Transaction Format Weakness ---- */
    printf("\n");
    PRINT_SUBSECTION("RC4 Transaction Format Weakness");

    PRINT_BAD("BTR.sys uses RC4 encryption with a HARDCODED key");
    PRINT_DETAIL("Transaction files specify boot-time operations (file delete, etc.)");
    PRINT_DETAIL("RC4 key: same hardcoded value across 18 known BTR.sys builds");
    PRINT_DETAIL("Encryption is trivially reversible with the known key");
    PRINT_DETAIL("Attacker can craft arbitrary boot-time remediation transactions");
    printf("\n");
    PRINT_INFO("Attack implication:");
    PRINT_DETAIL("An attacker with admin/SYSTEM can write a crafted transaction");
    PRINT_DETAIL("file that BTR.sys will process at next boot, deleting");
    PRINT_DETAIL("Defender components before the AV engine initializes");
    PRINT_DETAIL("The hardcoded RC4 key is extractable from any BTR.sys binary");

    /* ---- 8c. Golden Window Analysis ---- */
    printf("\n");
    PRINT_SUBSECTION("3.5-Minute Golden Window");

    PRINT_BAD("BTR.sys executes ~3.5 minutes BEFORE Defender loads");
    printf("\n");

    PRINT_INFO("Boot sequence timeline:");
    PRINT_DETAIL("  T+0s       UEFI firmware / Secure Boot validation");
    PRINT_DETAIL("  T+5s       bootmgr / winload.efi");
    PRINT_DETAIL("  T+10s      ntoskrnl.exe + boot-start drivers load");
    PRINT_DETAIL("  T+15s      BTR.sys EXECUTES (boot-start remediation)");
    PRINT_DETAIL("  T+15-30s   BTR processes transaction files (deletes targets)");
    PRINT_DETAIL("  ...        System/Auto-start services initialize");
    PRINT_DETAIL("  T+~210s    MsMpEng.exe starts (Defender service)");
    PRINT_DETAIL("  T+~210s    WdFilter.sys would load (but was deleted)");
    printf("\n");

    PRINT_INFO("Deletable targets during Golden Window:");
    printf("\n");
    printf(CLR_DIM "    %-24s %s\n" CLR_RESET,
           "Component", "Impact");
    printf(CLR_DIM "    %-24s %s\n" CLR_RESET,
           "-----------------------", "--------------------------------------");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "WdFilter.sys", "Defender file system minifilter (real-time scan)");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "WdBoot.sys", "Defender ELAM driver (early launch anti-malware)");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "MsMpEng.exe", "Defender antimalware service executable");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "MpSvc.dll", "Defender service DLL");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "WdNisDrv.sys", "Defender network inspection system driver");
    printf(CLR_BAD "    %-24s" CLR_RESET " %s\n",
           "MpClient.dll", "Defender client interface library");

    /* ---- 8d. Impact on CG Ecosystem ---- */
    printf("\n");
    PRINT_SUBSECTION("Impact on Credential Guard Ecosystem");

    PRINT_INFO("BTR Reforged does not directly bypass CG, but removes the");
    PRINT_INFO("detection layer that monitors for CG bypass attempts:");
    printf("\n");
    PRINT_DETAIL("1. Defender provides behavioral monitoring for credential dumping");
    PRINT_DETAIL("   AMSI scanning, minifilter hooking, ETW consumers all gone");
    PRINT_DETAIL("2. With Defender killed at boot, CG bypass tools run undetected");
    PRINT_DETAIL("   No WdFilter.sys = no file-based tool detection");
    PRINT_DETAIL("   No MsMpEng.exe = no behavioral/heuristic analysis");
    PRINT_DETAIL("3. Combined attack chain (highest impact):");
    PRINT_DETAIL("   Phase A: BTR kill Defender at boot (no detection layer)");
    PRINT_DETAIL("   Phase B: Downgrade CG via registry (if no UEFI lock)");
    PRINT_DETAIL("   Phase C: Reboot, extract credentials unprotected");
    PRINT_DETAIL("   OR Phase B: DumpGuard RCG abuse (CG stays but bypassed)");
    PRINT_DETAIL("4. No CVE, no patch: persistent evasion capability");

    if (s->lsaiso_running) {
        cg_add_finding(s, CG_SEV_HIGH,
            "BTR Reforged enables undetected CG bypass chain",
            "Microsoft-signed BTR.sys can delete Defender components at boot "
            "time using a hardcoded RC4 key. This removes detection coverage "
            "for subsequent CG bypass techniques (DumpGuard, downgrade, "
            "WDigest patching). No CVE assigned, no patch planned.");
    }

    /* ---- 8e. Detection Opportunities ---- */
    printf("\n");
    PRINT_SUBSECTION("BTR Reforged Detection Guidance");

    PRINT_INFO("Detection points for BTR Reforged abuse:");
    printf("\n");
    PRINT_DETAIL("1. Monitor BTR transaction file creation/modification");
    PRINT_DETAIL("   Watch for new files in BTR's transaction directory");
    PRINT_DETAIL("   File content is RC4-encrypted but structure is known");
    printf("\n");
    PRINT_DETAIL("2. Post-boot Defender integrity verification");
    PRINT_DETAIL("   Check WdFilter.sys/WdBoot.sys loaded status after boot");
    PRINT_DETAIL("   Missing ELAM attestation = early boot tampering indicator");
    printf("\n");
    PRINT_DETAIL("3. Tamper Protection cloud telemetry");
    PRINT_DETAIL("   Defender sends cloud alert before deletion takes effect");
    PRINT_DETAIL("   Requires cloud connectivity during boot sequence");
    printf("\n");
    PRINT_DETAIL("4. Third-party EDR as backstop");
    PRINT_DETAIL("   EDR with its own boot-start driver can detect Defender absence");
    PRINT_DETAIL("   BTR only targets Defender components, not third-party EDR");
    PRINT_DETAIL("   CrowdStrike CSAgent.sys, SentinelOne, etc. load independently");
}


/* ================================================================
 * PHASE 9: WDIGEST DYNAMIC OFFSET RESOLUTION
 *
 * Analyzes WDigest credential isolation internals for dynamic
 * offset resolution, based on itm4n's research. This approach
 * resolves WDigest credential storage offsets dynamically rather
 * than using hardcoded per-build offsets (EDRSandblast CSV method).
 *
 * Key technique:
 *   - Analyze wdigest.dll SpInitialize for
 *     SECPKG_STATE_CRED_ISOLATION_ENABLED (0x20)
 *   - Cross-reference SpInitialize/SpAcceptCredentials for
 *     g_IsCredGuardEnabled and g_fParameter_UseLogonCredential
 *   - Superior to hardcoded offsets (survives Windows updates)
 * ================================================================ */

/* SECPKG_STATE flags (not in public SDK headers) */
#define CG_SECPKG_STATE_CRED_ISOLATION_ENABLED  0x00000020

static void cg_phase9_wdigest_offsets(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 9: WDigest Dynamic Offset Resolution (itm4n)");

    PRINT_INFO("Analyzing WDigest credential isolation internals");
    PRINT_DETAIL("Research: itm4n's WDigest SpInitialize analysis");
    PRINT_DETAIL("Goal: Dynamic offset resolution vs. hardcoded CSV approach");
    printf("\n");

    /* ---- 9a. SpInitialize Analysis ---- */
    PRINT_SUBSECTION("WDigest SpInitialize SECPKG_PARAMETERS Analysis");

    PRINT_INFO("WDigest initialization flow for Credential Guard detection:");
    printf("\n");
    PRINT_DETAIL("1. LSA calls SpLsaModeInitialize to get the SSP dispatch table");
    PRINT_DETAIL("2. LSA calls SpInitialize with SECPKG_PARAMETERS struct");
    PRINT_DETAIL("3. SpInitialize reads SECPKG_PARAMETERS.MachineState bitmask");
    PRINT_DETAIL("4. Checks for SECPKG_STATE_CRED_ISOLATION_ENABLED (0x20)");
    PRINT_DETAIL("5. If bit 0x20 set: g_IsCredGuardEnabled = TRUE");
    PRINT_DETAIL("6. This disables WDigest plaintext credential caching");
    printf("\n");

    PRINT_INFO("SECPKG_STATE_CRED_ISOLATION_ENABLED (0x%02X) indicates:",
               CG_SECPKG_STATE_CRED_ISOLATION_ENABLED);
    PRINT_DETAIL("Credential Guard (CG) is active and protecting credentials");
    PRINT_DETAIL("WDigest must not cache plaintext passwords in l_LogSessList");
    PRINT_DETAIL("Credential operations must be delegated to lsaiso.exe");

    /* ---- 9b. Dynamic vs. Hardcoded Offset Resolution ---- */
    printf("\n");
    PRINT_SUBSECTION("Dynamic vs. Hardcoded Offset Resolution");

    PRINT_INFO("Traditional approach: EDRSandblast hardcoded CSV");
    printf("\n");
    PRINT_DETAIL("Maintains a CSV of per-build offsets for WDigest globals:");
    PRINT_DETAIL("  g_IsCredGuardEnabled          offset varies per build");
    PRINT_DETAIL("  g_fParameter_UseLogonCredential  offset varies per build");
    PRINT_DETAIL("  l_LogSessList                 offset varies per build");
    PRINT_DETAIL("Requires CSV update on every Windows cumulative update");
    PRINT_DETAIL("LIMITATION: breaks on unknown/new wdigest.dll versions");
    PRINT_DETAIL("LIMITATION: requires pre-computed database, OPSEC concern");
    printf("\n");

    PRINT_INFO("Dynamic approach: itm4n code-pattern method");
    printf("\n");
    PRINT_DETAIL("Disassemble SpInitialize to find MachineState check:");
    PRINT_DETAIL("  Pattern: TEST [reg], 0x20 -> JZ/JNZ -> MOV [g_IsCredGuardEnabled], 1");
    PRINT_DETAIL("  The MOV target address IS g_IsCredGuardEnabled");
    printf("\n");
    PRINT_DETAIL("Cross-reference SpAcceptCredentials for UseLogonCredential:");
    PRINT_DETAIL("  Pattern: CMP [g_fParameter_UseLogonCredential], 0 -> JZ/JNZ");
    PRINT_DETAIL("  Located by finding the branch that gates credential caching");
    printf("\n");
    PRINT_DETAIL("ADVANTAGE: resolves offsets at runtime from code patterns");
    PRINT_DETAIL("ADVANTAGE: survives Windows updates without CSV maintenance");
    PRINT_DETAIL("ADVANTAGE: smaller on-disk footprint, better OPSEC");

    /* ---- 9c. Live WDigest Module Analysis ---- */
    printf("\n");
    PRINT_SUBSECTION("Live WDigest Module Analysis");

    {
        HMODULE hWdigest = GetModuleHandleW(L"wdigest.dll");

        if (hWdigest) {
            PRINT_OK("wdigest.dll loaded at 0x%p", (void*)hWdigest);
            PRINT_DETAIL("Module is loaded (expected inside lsass.exe context)");

            /* Resolve SpInitialize export */
            FARPROC pSpInit = GetProcAddress(hWdigest, "SpInitialize");
            if (pSpInit) {
                PRINT_OK("SpInitialize found at 0x%p", (void*)pSpInit);
                PRINT_DETAIL("Primary offset resolution target for g_IsCredGuardEnabled");
            } else {
                PRINT_INFO("SpInitialize not directly exported");
                PRINT_DETAIL("Must be located via SpLsaModeInitialize dispatch table");
                PRINT_DETAIL("SpLsaModeInitialize returns SECPKG_FUNCTION_TABLE array");
                PRINT_DETAIL("SpInitialize is at SECPKG_FUNCTION_TABLE.InitializeFn");
            }

            /* Resolve SpAcceptCredentials export */
            FARPROC pSpAccept = GetProcAddress(hWdigest, "SpAcceptCredentials");
            if (pSpAccept) {
                PRINT_OK("SpAcceptCredentials found at 0x%p", (void*)pSpAccept);
                PRINT_DETAIL("Cross-reference target for g_fParameter_UseLogonCredential");
            } else {
                PRINT_INFO("SpAcceptCredentials not directly exported");
                PRINT_DETAIL("Located via SECPKG_FUNCTION_TABLE.AcceptCredentialsFn");
            }

            /* Check SpLsaModeInitialize (always exported) */
            FARPROC pSpLsaInit = GetProcAddress(hWdigest, "SpLsaModeInitialize");
            if (pSpLsaInit) {
                PRINT_OK("SpLsaModeInitialize found at 0x%p", (void*)pSpLsaInit);
                PRINT_DETAIL("Entry point for SSP registration, provides dispatch table");
            }
        } else {
            PRINT_INFO("wdigest.dll not loaded in current process");
            PRINT_DETAIL("Expected: wdigest.dll loads only inside lsass.exe");
            PRINT_DETAIL("Analysis requires lsass.exe context or offline PE parsing");
            PRINT_DETAIL("Offline: parse wdigest.dll PE from System32 directory");
        }
    }

    /* ---- 9d. Key Global Variables Reference ---- */
    printf("\n");
    PRINT_SUBSECTION("WDigest Key Global Variables Reference");
    printf("\n");

    printf(CLR_DIM "    %-38s %-20s %s\n" CLR_RESET,
           "Global Variable", "Resolution Method", "Purpose");
    printf(CLR_DIM "    %-38s %-20s %s\n" CLR_RESET,
           "-------------------------------------", "-------------------",
           "--------------------------------------");
    printf(CLR_INFO "    %-38s" CLR_RESET " %-20s %s\n",
           "g_IsCredGuardEnabled",
           "SpInitialize scan",
           "CG active flag, blocks cred caching");
    printf(CLR_INFO "    %-38s" CLR_RESET " %-20s %s\n",
           "g_fParameter_UseLogonCredential",
           "SpAcceptCreds xref",
           "UseLogonCredential registry mirror");
    printf(CLR_INFO "    %-38s" CLR_RESET " %-20s %s\n",
           "l_LogSessList",
           "SpAcceptCreds scan",
           "Linked list of logon session creds");
    printf(CLR_INFO "    %-38s" CLR_RESET " %-20s %s\n",
           "g_pSPFunctions",
           "SpInitialize param",
           "LSA dispatch function table pointer");
    printf(CLR_INFO "    %-38s" CLR_RESET " %-20s %s\n",
           "g_MachineState",
           "SpInitialize param",
           "SECPKG_PARAMETERS.MachineState copy");
    printf("\n");

    /* ---- 9e. CG Bypass via WDigest Global Manipulation ---- */
    PRINT_SUBSECTION("CG Bypass via WDigest Global Manipulation");

    PRINT_INFO("Attack technique: Patch WDigest globals in lsass.exe memory");
    printf("\n");
    PRINT_DETAIL("1. Obtain kernel read/write primitive (BYOVD, exploit, etc.)");
    PRINT_DETAIL("2. Resolve wdigest.dll base in lsass.exe address space");
    PRINT_DETAIL("3. Scan SpInitialize code for SECPKG_STATE_CRED_ISOLATION check");
    PRINT_DETAIL("   Look for: TEST [reg], 0x20 followed by conditional jump");
    PRINT_DETAIL("   The MOV destination after the branch = g_IsCredGuardEnabled");
    PRINT_DETAIL("4. Patch g_IsCredGuardEnabled = FALSE (0) in lsass memory");
    PRINT_DETAIL("5. Scan SpAcceptCredentials for UseLogonCredential check");
    PRINT_DETAIL("   Look for: CMP [addr], 0 followed by conditional jump");
    PRINT_DETAIL("6. Patch g_fParameter_UseLogonCredential = TRUE (1)");
    PRINT_DETAIL("7. Wait for new user logon (or force via lock screen + unlock)");
    PRINT_DETAIL("8. WDigest caches plaintext credentials in l_LogSessList");
    PRINT_DETAIL("9. Dump l_LogSessList for plaintext passwords");
    printf("\n");

    PRINT_WARN("Requirements for this technique:");
    PRINT_DETAIL("Kernel read/write primitive to patch lsass memory");
    PRINT_DETAIL("PPL bypass needed if RunAsPPL is enabled on lsass");
    PRINT_DETAIL("VTL1 isolation still protects already-cached material");
    PRINT_DETAIL("Only NEW logons after the patch will cache credentials");
    PRINT_DETAIL("Social engineering may be needed to trigger re-authentication");

    if (s->lsaiso_running) {
        cg_add_finding(s, CG_SEV_HIGH,
            "WDigest CG bypass via dynamic global patching viable",
            "Dynamic offset resolution (itm4n method) can locate "
            "g_IsCredGuardEnabled and g_fParameter_UseLogonCredential "
            "in wdigest.dll within lsass.exe. Patching these globals "
            "disables CG WDigest protection for subsequent logons. "
            "Requires kernel r/w primitive or PPL bypass.");
    }

    /* ---- 9f. Registry vs. Runtime CG Enforcement ---- */
    printf("\n");
    PRINT_SUBSECTION("Registry vs. Runtime CG Enforcement Layers");

    PRINT_INFO("CG enforcement operates at two distinct layers:");
    printf("\n");
    printf(CLR_DIM "    %-22s %-32s %s\n" CLR_RESET,
           "Layer", "Mechanism", "Attack Implication");
    printf(CLR_DIM "    %-22s %-32s %s\n" CLR_RESET,
           "---------------------", "-------------------------------",
           "-------------------------------");
    printf(CLR_INFO "    %-22s" CLR_RESET " %-32s %s\n",
           "Boot-time (Registry)",
           "LsaCfgFlags -> lsaiso.exe start",
           "Downgrade via reg + reboot");
    printf(CLR_INFO "    %-22s" CLR_RESET " %-32s %s\n",
           "Runtime (SSP init)",
           "SECPKG_STATE 0x20 -> SSP globals",
           "Patch SSP globals in lsass");
    printf("\n");

    PRINT_DETAIL("Boot-time layer (checked once at boot):");
    PRINT_DETAIL("  HKLM\\...\\Lsa\\LsaCfgFlags = 1|2");
    PRINT_DETAIL("  Controls whether lsaiso.exe starts and VTL1 activates");
    PRINT_DETAIL("  Attack: change to 0 and reboot (if no UEFI lock)");
    printf("\n");
    PRINT_DETAIL("Runtime layer (checked during SSP initialization):");
    PRINT_DETAIL("  SECPKG_STATE_CRED_ISOLATION_ENABLED (0x20)");
    PRINT_DETAIL("  Passed to each SSP's SpInitialize via SECPKG_PARAMETERS");
    PRINT_DETAIL("  Controls per-package behavior (WDigest caching, etc.)");
    PRINT_DETAIL("  Attack: even with lsaiso.exe running (boot-time OK),");
    PRINT_DETAIL("  patching SSP runtime globals re-enables credential caching");
    printf("\n");
    PRINT_INFO("Key insight: the two layers are independent.");
    PRINT_INFO("Patching runtime globals bypasses CG without disabling VBS/VTL1.");
    PRINT_DETAIL("lsaiso.exe keeps running but WDigest ignores it for new logons");
}


/* ================================================================
 * PHASE 10: ADVANCED RESEARCH SUMMARY AND RED TEAM PLAYBOOK
 *
 * Consolidates all advanced research findings into an actionable
 * red team playbook with prioritized attack chains.
 * ================================================================ */

static void cg_phase10_research_summary(CG_ANALYSIS_STATE* s)
{
    PRINT_SECTION("PHASE 10: Advanced Research Summary & Red Team Playbook");

    /* ---- 10a. Unpatched Vulnerability Summary ---- */
    PRINT_SUBSECTION("Unpatched / Won't-Fix Vulnerability Summary");
    printf("\n");

    printf(CLR_DIM "    %-36s %-16s %-14s %s\n" CLR_RESET,
           "Vulnerability", "Vendor Response", "Status", "Impact");
    printf(CLR_DIM "    %-36s %-16s %-14s %s\n" CLR_RESET,
           "-----------------------------------", "---------------",
           "-------------", "---------------------------");
    printf(CLR_BAD "    %-36s" CLR_RESET " %-16s %-14s %s\n",
           "DumpGuard RCG NTLMv1 Extraction",
           "Won't service", "UNPATCHED",
           "Full CG NTLM bypass");
    printf(CLR_BAD "    %-36s" CLR_RESET " %-16s %-14s %s\n",
           "KslD.sys PPL Bypass",
           "Won't fix", "UNPATCHED",
           "PPL bypass via Defender driver");
    printf(CLR_BAD "    %-36s" CLR_RESET " %-16s %-14s %s\n",
           "Kernel LiveDump PPL Bypass",
           "No response", "UNPATCHED",
           "Stealthiest LSASS dump");
    printf(CLR_BAD "    %-36s" CLR_RESET " %-16s %-14s %s\n",
           "BTR Reforged Defender Kill",
           "No CVE/patch", "UNPATCHED",
           "Boot-time AV elimination");
    printf(CLR_WARN "    %-36s" CLR_RESET " %-16s %-14s %s\n",
           "WDigest Global Patching",
           "By design", "KNOWN",
           "CG bypass via SSP manipulation");
    printf("\n");

    /* ---- 10b. Prioritized Attack Chains ---- */
    PRINT_SUBSECTION("Prioritized Attack Chains Against CG");
    printf("\n");

    PRINT_INFO("Chain 1: DumpGuard Direct (HIGHEST PRIORITY, no reboot)");
    PRINT_DETAIL("  Prereqs: SYSTEM on target, termsrv.dll loaded");
    PRINT_DETAIL("  1. Bypass TSIsLoopback check");
    PRINT_DETAIL("  2. Set CREDSSP_FLAG_REDIRECT, reimplement TS SSP server");
    PRINT_DETAIL("  3. Extract NTLMv1 with static challenge 1122334455667788");
    PRINT_DETAIL("  4. Crack via rainbow tables (~1 min)");
    PRINT_DETAIL("  Impact: Full NTLM hash recovery despite CG");
    PRINT_DETAIL("  Detection risk: Low (no memory modification)");
    printf("\n");

    PRINT_INFO("Chain 2: BTR + CG Downgrade (requires reboot)");
    PRINT_DETAIL("  Prereqs: Admin/SYSTEM, no UEFI lock on CG");
    PRINT_DETAIL("  1. Write BTR transaction to kill Defender at next boot");
    PRINT_DETAIL("  2. Set LsaCfgFlags=0 to disable CG");
    PRINT_DETAIL("  3. Force reboot");
    PRINT_DETAIL("  4. Post-boot: no Defender, no CG, standard extraction");
    PRINT_DETAIL("  Impact: Complete credential exposure + no detection");
    PRINT_DETAIL("  Detection risk: Moderate (reboot + config change)");
    printf("\n");

    PRINT_INFO("Chain 3: WDigest Patching (kernel r/w required)");
    PRINT_DETAIL("  Prereqs: Kernel read/write primitive (BYOVD, exploit)");
    PRINT_DETAIL("  1. Optional: KslD.sys or LiveDump for PPL bypass");
    PRINT_DETAIL("  2. Resolve wdigest.dll globals via itm4n method");
    PRINT_DETAIL("  3. Patch g_IsCredGuardEnabled=0, UseLogonCredential=1");
    PRINT_DETAIL("  4. Trigger re-authentication (lock/unlock)");
    PRINT_DETAIL("  5. Dump l_LogSessList for plaintext passwords");
    PRINT_DETAIL("  Impact: Plaintext credentials despite CG (new logons)");
    PRINT_DETAIL("  Detection risk: High (kernel driver + memory patching)");
    printf("\n");

    PRINT_INFO("Chain 4: CG-Immune Paths (no bypass needed)");
    PRINT_DETAIL("  Prereqs: Varies by technique (domain user minimum)");
    PRINT_DETAIL("  Priority order:");
    PRINT_DETAIL("  a. Kerberoasting (any domain user, offline crack)");
    PRINT_DETAIL("  b. Machine coercion + relay (SYSTEM, AD CS ESC8)");
    PRINT_DETAIL("  c. SAM/LSA Secrets/DCC2 dump (admin, offline data)");
    PRINT_DETAIL("  d. RBCD abuse (GenericWrite on computer object)");
    PRINT_DETAIL("  e. DPAPI master key extraction (user password hash)");
    PRINT_DETAIL("  f. DCSync (domain admin level)");
    PRINT_DETAIL("  Impact: Varies, but CG provides zero protection");
    PRINT_DETAIL("  Detection risk: Low to moderate per technique");

    /* ---- 10c. Per-Scenario Decision Matrix ---- */
    printf("\n");
    PRINT_SUBSECTION("Red Team Decision Matrix");
    printf("\n");

    PRINT_INFO("IF CG active + UEFI lock + HVCI + Secure Boot:");
    PRINT_DETAIL("  -> DumpGuard Chain 1 (best, no reboot, no driver)");
    PRINT_DETAIL("  -> CG-Immune paths (Kerberoasting, relay, RBCD)");
    PRINT_DETAIL("  -> WDigest patching (if kernel r/w available)");
    printf("\n");

    PRINT_INFO("IF CG active + NO UEFI lock:");
    PRINT_DETAIL("  -> BTR + Downgrade Chain 2 (if reboot acceptable)");
    PRINT_DETAIL("  -> DumpGuard Chain 1 (if stealth preferred)");
    PRINT_DETAIL("  -> CG-Immune paths as supplementary");
    printf("\n");

    PRINT_INFO("IF CG active + UEFI lock + no HVCI:");
    PRINT_DETAIL("  -> BYOVD for kernel r/w -> WDigest patching Chain 3");
    PRINT_DETAIL("  -> DumpGuard Chain 1 (simpler, no driver)");
    PRINT_DETAIL("  -> CG-Immune paths");
    printf("\n");

    PRINT_INFO("IF CG not active:");
    PRINT_DETAIL("  -> Standard credential extraction (Mimikatz, etc.)");
    PRINT_DETAIL("  -> KslD.sys/LiveDump if PPL is enabled on lsass");
    PRINT_DETAIL("  -> BTR for Defender evasion if needed");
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
    cg_phase6_dumpguard_rcg(&state);
    cg_phase7_immune_paths(&state);
    cg_phase8_btr_reforged(&state);
    cg_phase9_wdigest_offsets(&state);
    cg_phase10_research_summary(&state);

    /* Final separator */
    printf("\n" CLR_BANNER
           "  ================================================================\n"
           "       Analysis Complete - %d finding(s) recorded\n"
           "  ================================================================"
           CLR_RESET "\n\n",
           state.finding_count);
}
