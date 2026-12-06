/*
 * trustlet.c - IUM Trustlet Enumeration & Analysis Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs four-phase IUM (Isolated User Mode) trustlet analysis:
 *   1. Trustlet process enumeration and VTL1 isolation probing
 *   2. Known trustlet ID database correlation
 *   3. Signing policy and .tpolicy section analysis
 *   4. Communication channel enumeration (ALPC, mailbox, secure calls)
 *
 * Build: cl /W4 /O2 trustlet.c /link advapi32.lib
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
#include "trustlet.h"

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

#define PRINT_TABLE_DIVIDER() \
    printf(CLR_DIM "    +------+------------------------" \
           "+------+------------+-------------------+" CLR_RESET "\n")

#define PRINT_TABLE_DIVIDER_WIDE() \
    printf(CLR_DIM "    +------+--------------------------" \
           "+--------------+------------------+" \
           "--------------------+-------------------+" CLR_RESET "\n")

/* ================================================================
 * NT API TYPE DEFINITIONS (LOCAL)
 *
 * TL_ prefix to avoid collisions with winternl.h or WDK headers.
 * These mirror documented (or reverse-engineered) kernel structs.
 * ================================================================ */

/* Additional NTSTATUS values */
#ifndef STATUS_PARTIAL_COPY
#define STATUS_PARTIAL_COPY         ((NTSTATUS)0x8000000DL)
#endif

#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#endif

#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023L)
#endif

/* SystemProcessInformation class value */
#define TL_SystemProcessInformation 5

/* ProcessBasicInformation class value */
#define TL_ProcessBasicInformation  0

/* Process protection information class (Windows 8.1+) */
#define TL_ProcessProtectionInformation 61

typedef struct _TL_UNICODE_STRING {
    USHORT  Length;
    USHORT  MaximumLength;
    PWSTR   Buffer;
} TL_UNICODE_STRING;

typedef struct _TL_CLIENT_ID {
    HANDLE  UniqueProcess;
    HANDLE  UniqueThread;
} TL_CLIENT_ID;

typedef struct _TL_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    TL_UNICODE_STRING*  ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} TL_OBJECT_ATTRIBUTES;

/*
 * TL_SYSTEM_PROCESS_INFORMATION
 *
 * Layout matches the Windows kernel SYSTEM_PROCESS_INFORMATION
 * structure on both x86 and x64. Used to walk the process list
 * via NtQuerySystemInformation(SystemProcessInformation).
 */
typedef struct _TL_SYSTEM_PROCESS_INFORMATION {
    ULONG               NextEntryOffset;
    ULONG               NumberOfThreads;
    LARGE_INTEGER        WorkingSetPrivateSize;
    ULONG               HardFaultCount;
    ULONG               NumberOfThreadsHighWatermark;
    ULONGLONG            CycleTime;
    LARGE_INTEGER        CreateTime;
    LARGE_INTEGER        UserTime;
    LARGE_INTEGER        KernelTime;
    TL_UNICODE_STRING    ImageName;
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
} TL_SYSTEM_PROCESS_INFORMATION;

/*
 * TL_PROCESS_BASIC_INFORMATION
 *
 * Returned by NtQueryInformationProcess(ProcessBasicInformation).
 */
typedef struct _TL_PROCESS_BASIC_INFORMATION {
    NTSTATUS    ExitStatus;
    PVOID       PebBaseAddress;
    ULONG_PTR   AffinityMask;
    LONG        BasePriority;
    HANDLE      UniqueProcessId;
    HANDLE      InheritedFromUniqueProcessId;
} TL_PROCESS_BASIC_INFORMATION;

/*
 * PS_PROTECTION - Process protection level structure.
 *
 * Windows 8.1+ assigns protection levels to processes.
 * IUM trustlets run at PsProtectedSignerWinTcb-Light or higher.
 *
 * Protection Type:
 *   0 = None, 1 = ProtectedLight, 2 = Protected
 *
 * Protection Signer:
 *   0 = None,       1 = Authenticode,  2 = CodeGen
 *   3 = Antimalware, 4 = Lsa,          5 = Windows
 *   6 = WinTcb,     7 = WinSystem,     8 = App
 */
typedef struct _TL_PS_PROTECTION {
    union {
        UCHAR Level;
        struct {
            UCHAR Type   : 3;
            UCHAR Audit  : 1;
            UCHAR Signer : 4;
        } s;
    };
} TL_PS_PROTECTION;


/* ================================================================
 * NT API FUNCTION POINTER TYPES
 * ================================================================ */

typedef NTSTATUS (NTAPI *PFN_NtOpenProcess)(
    PHANDLE                ProcessHandle,
    ACCESS_MASK            DesiredAccess,
    TL_OBJECT_ATTRIBUTES*  ObjectAttributes,
    TL_CLIENT_ID*          ClientId
);

typedef NTSTATUS (NTAPI *PFN_NtQueryInformationProcess)(
    HANDLE  ProcessHandle,
    ULONG   ProcessInformationClass,
    PVOID   ProcessInformation,
    ULONG   ProcessInformationLength,
    PULONG  ReturnLength
);


/* ================================================================
 * TRUSTLET ID DATABASE
 *
 * Known Windows IUM trustlet identifiers, their binaries,
 * purposes, VTL0 agent counterparts, ALPC ports, and
 * special capabilities.
 * ================================================================ */

typedef struct _TRUSTLET_INFO {
    ULONG64     trustletId;
    const char* binary;
    const char* purpose;
    const char* vtl0Agent;
    const char* alpcPort;
    const char* specialCapabilities;
} TRUSTLET_INFO;

/*
 * The known trustlet catalog. IDs 0-3 are assigned by Microsoft.
 * BioIso and fslso do not have publicly documented numeric IDs
 * but are well-known IUM binaries.
 */
static const TRUSTLET_INFO g_known_trustlets[] = {
    {
        0,
        "securekernel.exe",
        "Secure Kernel Process: Device Guard, HVCI policy enforcement",
        "ntoskrnl.exe",
        NULL,
        "HVCI enforcement, VTL1 memory management, "
        "VBS enclave lifecycle, Secure Kernel calls dispatch"
    },
    {
        1,
        "LsaIso.exe",
        "Credential Guard: protects NTLM hashes, Kerberos TGTs, "
        "domain credential secrets in VTL1 isolation",
        "lsass.exe",
        "\\RPC Control\\LSA_ISO_RPC_SERVER",
        "Credential isolation, BCrypt operations in VTL1, "
        "DPAPI master key protection, cloud AP token protection"
    },
    {
        2,
        "vmsp.exe",
        "Host-side Hyper-V virtual TPM service provider, "
        "manages vTPM state for guest VMs",
        "vmwp.exe",
        "\\RPC Control\\VMSP_RPC_SERVER",
        "Only trustlet ID allowed SecureStorageGet, "
        "vTPM state encryption/decryption, VM key hierarchy"
    },
    {
        3,
        "vTPM Provisioning",
        "vTPM initial secret provisioning, writes initial "
        "endorsement key and platform secrets",
        "vmms.exe",
        NULL,
        "Only trustlet ID allowed SecureStoragePut, "
        "one-time provisioning of vTPM identity material"
    },
    {
        0xFFFF0001ULL,
        "BioIso.exe",
        "Secure Biometrics: Enhanced Sign-in Security (ESS) "
        "face-matching and fingerprint template processing",
        "WinBioSrvc (winbiometrics.dll)",
        "\\RPC Control\\BIOISO_RPC_SERVER",
        "Windows Hello face/fingerprint matching in VTL1, "
        "anti-spoofing validation, biometric template isolation"
    },
    {
        0xFFFF0002ULL,
        "fslso.exe",
        "Secure Frame Server: processes camera frames in VTL1 "
        "isolation for Windows Hello face authentication",
        "FrameServer (FrameServer.dll)",
        "\\RPC Control\\FSLSO_RPC_SERVER",
        "Camera frame decryption in VTL1, "
        "anti-tampering for biometric capture pipeline"
    },
    {
        0xFFFF0003ULL,
        "NgcIso.exe",
        "Windows Hello NGC (Next Generation Credential) key "
        "isolation, protects PIN-derived keys in VTL1",
        "NgcSvc (ngcsvc.dll)",
        "\\RPC Control\\NGCISO_RPC_SERVER",
        "NGC key generation and storage in VTL1, "
        "PIN unlock key protection, FIDO2 credential isolation"
    }
};

#define KNOWN_TRUSTLET_COUNT \
    (sizeof(g_known_trustlets) / sizeof(g_known_trustlets[0]))


/* ================================================================
 * TRUSTLET PROCESS RECORD
 *
 * Stores enumeration results for each discovered trustlet process.
 * ================================================================ */

#define TL_MAX_PROCESSES 32

typedef struct _TL_FOUND_PROCESS {
    DWORD   pid;
    DWORD   parentPid;
    ULONG   sessionId;
    ULONG   handleCount;
    ULONG   threadCount;
    SIZE_T  workingSetSize;
    WCHAR   imageName[260];
    char    imageNameA[260];

    /* Protection level (from ProcessProtectionInformation) */
    BOOL                protectionQueried;
    TL_PS_PROTECTION    protection;

    /* Access probing results */
    NTSTATUS    probe_query_limited;
    NTSTATUS    probe_query_info;
    NTSTATUS    probe_vm_read;
    NTSTATUS    probe_all_access;

    /* Matched trustlet DB entry index, -1 if unmatched */
    int         trustletDbIndex;
} TL_FOUND_PROCESS;


/* ================================================================
 * IUM SYSTEM CALL TABLE
 *
 * The 48 system calls accessible from IUM (vs. ~480 in full NT).
 * These are the only NT kernel services available to trustlets.
 * ================================================================ */

typedef struct _IUM_SYSCALL_ENTRY {
    int         index;
    const char* name;
    const char* category;
} IUM_SYSCALL_ENTRY;

static const IUM_SYSCALL_ENTRY g_ium_syscalls[] = {
    {  0, "NtAlpcCreatePort",                 "ALPC"},
    {  1, "NtAlpcSendWaitReceivePort",        "ALPC"},
    {  2, "NtAlpcConnectPort",                "ALPC"},
    {  3, "NtAlpcAcceptConnectPort",          "ALPC"},
    {  4, "NtAlpcDisconnectPort",             "ALPC"},
    {  5, "NtClose",                          "Object"},
    {  6, "NtCreateEvent",                    "Sync"},
    {  7, "NtSetEvent",                       "Sync"},
    {  8, "NtClearEvent",                     "Sync"},
    {  9, "NtCreateMutant",                   "Sync"},
    { 10, "NtReleaseMutant",                  "Sync"},
    { 11, "NtWaitForSingleObject",            "Sync"},
    { 12, "NtWaitForMultipleObjects",         "Sync"},
    { 13, "NtDuplicateObject",               "Object"},
    { 14, "NtQueryObject",                   "Object"},
    { 15, "NtAllocateVirtualMemory",          "Memory"},
    { 16, "NtFreeVirtualMemory",              "Memory"},
    { 17, "NtProtectVirtualMemory",           "Memory"},
    { 18, "NtQueryVirtualMemory",             "Memory"},
    { 19, "NtMapViewOfSection",               "Memory"},
    { 20, "NtUnmapViewOfSection",             "Memory"},
    { 21, "NtCreateSection",                  "Memory"},
    { 22, "NtOpenSection",                    "Memory"},
    { 23, "NtCreateThread",                   "Thread"},
    { 24, "NtTerminateThread",                "Thread"},
    { 25, "NtQueryInformationThread",         "Thread"},
    { 26, "NtSetInformationThread",           "Thread"},
    { 27, "NtGetContextThread",               "Thread"},
    { 28, "NtSetContextThread",               "Thread"},
    { 29, "NtQueueApcThread",                 "Thread"},
    { 30, "NtRaiseException",                 "Exception"},
    { 31, "NtContinue",                       "Exception"},
    { 32, "NtQuerySystemInformation",         "System"},
    { 33, "NtQueryPerformanceCounter",        "System"},
    { 34, "NtYieldExecution",                 "System"},
    { 35, "NtDelayExecution",                 "System"},
    { 36, "NtFlushInstructionCache",          "System"},
    { 37, "NtRegisterThreadTerminatePort",    "ALPC"},
    { 38, "NtAlpcCreateSecurityContext",      "ALPC"},
    { 39, "NtAlpcDeleteSecurityContext",      "ALPC"},
    { 40, "NtAlpcRevokeSecurityContext",      "ALPC"},
    { 41, "NtAlpcQueryInformation",           "ALPC"},
    { 42, "NtAlpcSetInformation",             "ALPC"},
    { 43, "NtAlpcCreatePortSection",          "ALPC"},
    { 44, "NtAlpcDeletePortSection",          "ALPC"},
    { 45, "NtAlpcCreateResourceReserve",      "ALPC"},
    { 46, "NtAlpcDeleteResourceReserve",      "ALPC"},
    { 47, "NtAlpcCreateSectionView",          "ALPC"},
};

#define IUM_SYSCALL_COUNT \
    (sizeof(g_ium_syscalls) / sizeof(g_ium_syscalls[0]))


/* ================================================================
 * CREDENTIAL GUARD IUM INTERFACE CATALOG
 *
 * The RPC interfaces exposed by LsaIso.exe for Credential Guard
 * operations. Each interface handles a specific credential
 * operation domain within VTL1.
 * ================================================================ */

typedef struct _CG_IUM_INTERFACE {
    const char* name;
    const char* purpose;
    const char* callerDll;
} CG_IUM_INTERFACE;

static const CG_IUM_INTERFACE g_credguard_ium_interfaces[] = {
    {
        "BCryptIum",
        "Cryptographic operations (AES, RSA, ECDH) executed "
        "entirely within VTL1 isolation boundary",
        "bcryptprimitives.dll"
    },
    {
        "KerberosIum",
        "Kerberos AS-REQ/TGS-REQ processing, TGT encryption "
        "and session key derivation in VTL1",
        "kerberos.dll"
    },
    {
        "NtlmIum",
        "NTLM challenge-response computation and NTHash "
        "operations within VTL1 isolation",
        "msv1_0.dll"
    },
    {
        "KerbCredIsoIum",
        "Kerberos credential isolation: long-term key "
        "storage and ticket cache in VTL1",
        "kerberos.dll"
    },
    {
        "NtlmCredIsoIum",
        "NTLM credential isolation: NTHash and LM hash "
        "storage and OWF computation in VTL1",
        "msv1_0.dll"
    },
    {
        "ProvIum",
        "Provisioning interface for initial credential "
        "material injection into VTL1 trustlet",
        "lsasrv.dll"
    },
    {
        "LsaIsoMgmtIum",
        "LSA Iso management: trustlet lifecycle, health "
        "reporting, policy refresh, diagnostics",
        "lsasrv.dll"
    },
    {
        "CloudApIum",
        "Azure AD / Cloud AP token protection, Primary "
        "Refresh Token (PRT) isolation in VTL1",
        "cloudap.dll"
    }
};

#define CG_IUM_INTERFACE_COUNT \
    (sizeof(g_credguard_ium_interfaces) / sizeof(g_credguard_ium_interfaces[0]))


/* ================================================================
 * NORMAL MODE CALL OPERATIONS
 *
 * Operations the Secure Kernel uses when calling back to
 * the NT kernel (VTL0) on behalf of IUM trustlets.
 * ================================================================ */

typedef struct _NORMAL_MODE_CALL {
    int         opcode;
    const char* name;
    const char* description;
} NORMAL_MODE_CALL;

static const NORMAL_MODE_CALL g_normal_mode_calls[] = {
    {
        0,
        "Normal Service",
        "Generic service request from SK to NT kernel, "
        "used for miscellaneous VTL0 operations"
    },
    {
        1,
        "IUM Return",
        "Return from an IUM secure call back to the VTL0 "
        "caller (lsass.exe, vmwp.exe, etc.)"
    },
    {
        2,
        "IUM Normal Syscall",
        "IUM trustlet issues a system call that must be "
        "serviced by the NT kernel in VTL0"
    },
    {
        3,
        "SKM Normal Syscall",
        "Secure Kernel Module issues a system call requiring "
        "NT kernel services in VTL0"
    },
    {
        4,
        "Virtual Interrupt",
        "Secure Kernel delivers a virtual interrupt to the "
        "VTL0 partition for processing"
    }
};

#define NORMAL_MODE_CALL_COUNT \
    (sizeof(g_normal_mode_calls) / sizeof(g_normal_mode_calls[0]))


/* ================================================================
 * SK CAPABILITIES ACCESS CONTROL
 *
 * Access control modes used by the Secure Kernel to gate
 * trustlet access to privileged capabilities.
 * ================================================================ */

typedef struct _SK_CAPABILITY_MODE {
    const char* mode;
    const char* description;
    const char* securityImplication;
} SK_CAPABILITY_MODE;

static const SK_CAPABILITY_MODE g_sk_capability_modes[] = {
    {
        "AllowAll",
        "Any trustlet can invoke the capability without restriction",
        "Broad access: if a trustlet is compromised, it can freely "
        "use this capability. Applies to basic memory management "
        "and synchronization primitives."
    },
    {
        "CheckByTrustletId",
        "Access gated by the numeric Trustlet ID embedded in the "
        "trustlet's .tpolicy PE section",
        "ID-based gating: only specific trustlet binaries can invoke. "
        "Example: SecureStorageGet restricted to ID 2 (vmsp.exe), "
        "SecureStoragePut restricted to ID 3 (vTPM provisioning)."
    },
    {
        "CheckByTrustletInstanceGuid",
        "Access gated by the Instance GUID assigned to the trustlet "
        "at creation time by the Secure Kernel",
        "Instance-level isolation: even two copies of the same trustlet "
        "binary get different GUIDs. Used for Secure Storage data "
        "partitioning between trustlet instances."
    }
};

#define SK_CAPABILITY_MODE_COUNT \
    (sizeof(g_sk_capability_modes) / sizeof(g_sk_capability_modes[0]))


/* ================================================================
 * TPOLICY SECTION DEFINITIONS
 *
 * The .tpolicy PE section contains trustlet identification and
 * policy configuration. Present in all IUM trustlet binaries.
 * ================================================================ */

/* Known .tpolicy attribute IDs */
#define TPOLICY_ATTR_ETW_ALLOWED        0x0001
#define TPOLICY_ATTR_DEBUG_ENABLED      0x0002
#define TPOLICY_ATTR_CRASHDUMP_ENABLED  0x0003
#define TPOLICY_ATTR_SVN                0x0004

typedef struct _TPOLICY_ATTR_INFO {
    ULONG       attrId;
    const char* name;
    const char* description;
    const char* securityNote;
} TPOLICY_ATTR_INFO;

static const TPOLICY_ATTR_INFO g_tpolicy_attrs[] = {
    {
        TPOLICY_ATTR_ETW_ALLOWED,
        "EtwAllowed",
        "Controls whether ETW tracing is permitted from within "
        "the trustlet's VTL1 execution context",
        "When enabled, event data flows from VTL1 to VTL0 ETW "
        "infrastructure, potentially leaking trustlet internals"
    },
    {
        TPOLICY_ATTR_DEBUG_ENABLED,
        "DebugEnabled",
        "Controls whether kernel debugging of the trustlet's "
        "VTL1 code is permitted",
        "CRITICAL: When enabled, a kernel debugger can attach "
        "to the trustlet, read VTL1 memory, and extract secrets. "
        "Should never be set on production systems."
    },
    {
        TPOLICY_ATTR_CRASHDUMP_ENABLED,
        "CrashdumpEnabled",
        "Controls whether crash dump generation includes the "
        "trustlet's VTL1 memory pages",
        "When enabled, a crashdump contains VTL1 secrets. An "
        "attacker with disk access can extract credential material "
        "from dump files."
    },
    {
        TPOLICY_ATTR_SVN,
        "SecurityVersionNumber",
        "Monotonically increasing version for anti-rollback "
        "enforcement of the trustlet binary",
        "Prevents loading older, potentially vulnerable versions "
        "of the trustlet. Sealed data is bound to this SVN."
    }
};

#define TPOLICY_ATTR_COUNT \
    (sizeof(g_tpolicy_attrs) / sizeof(g_tpolicy_attrs[0]))


/* ================================================================
 * IUM SIGNING REQUIREMENT DEFINITIONS
 *
 * Documents the Code Integrity signing requirements for
 * loading trustlet binaries into VTL1.
 * ================================================================ */

typedef struct _IUM_SIGNING_REQ {
    const char* requirement;
    const char* oid;
    const char* detail;
} IUM_SIGNING_REQ;

static const IUM_SIGNING_REQ g_ium_signing_reqs[] = {
    {
        "Minimum Signing Level",
        "N/A",
        "Level 12 or higher (SigningLevelWindows or "
        "SigningLevelSignedPolicy). Standard Authenticode "
        "(Level 8) is insufficient for IUM binaries."
    },
    {
        "Windows System Component EKU",
        "1.3.6.1.4.1.311.10.3.6",
        "Extended Key Usage OID for Windows System Component "
        "Verification. Required to prove the binary is a "
        "legitimate Windows component signed by Microsoft."
    },
    {
        "Isolated User Mode (IUM) EKU",
        "1.3.6.1.4.1.311.10.3.37",
        "Extended Key Usage OID specific to Isolated User Mode. "
        "Without this EKU, the Secure Kernel refuses to load "
        "the binary into VTL1, even if all other checks pass."
    },
    {
        "WHQL Signing (optional)",
        "1.3.6.1.4.1.311.10.3.5",
        "Windows Hardware Quality Labs signing. Present on "
        "some trustlet binaries but not strictly required "
        "for IUM loading."
    }
};

#define IUM_SIGNING_REQ_COUNT \
    (sizeof(g_ium_signing_reqs) / sizeof(g_ium_signing_reqs[0]))


/* ================================================================
 * FINDING TRACKER
 *
 * Collects findings across all phases for the final assessment.
 * ================================================================ */

typedef enum _TL_SEVERITY {
    TL_SEV_INFO     = 0,
    TL_SEV_LOW      = 1,
    TL_SEV_MEDIUM   = 2,
    TL_SEV_HIGH     = 3,
    TL_SEV_CRITICAL = 4
} TL_SEVERITY;

typedef struct _TL_FINDING {
    TL_SEVERITY  severity;
    const char*  title;
    const char*  detail;
} TL_FINDING;

#define TL_MAX_FINDINGS 48


/* ================================================================
 * PER-RUN ANALYSIS STATE
 *
 * Threaded through all four phases. Contains NT API pointers,
 * discovered process records, and accumulated findings.
 * ================================================================ */

typedef struct _TL_ANALYSIS_STATE {
    /* NT API function pointers */
    PFN_NtQuerySystemInformation    pfnNtQuerySystemInformation;
    PFN_NtOpenProcess               pfnNtOpenProcess;
    PFN_NtQueryInformationProcess   pfnNtQueryInformationProcess;

    /* Environment */
    BOOL    is_elevated;
    BOOL    test_signing;
    BOOL    hvci_ium_enabled;
    BOOL    debug_mode;

    /* Phase 1: discovered trustlet processes */
    TL_FOUND_PROCESS    processes[TL_MAX_PROCESSES];
    int                 process_count;

    /* Phase 3: code integrity state */
    ULONG   ci_options;
    BOOL    ci_queried;

    /* Findings */
    TL_FINDING  findings[TL_MAX_FINDINGS];
    int         finding_count;
} TL_ANALYSIS_STATE;


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void  tl_init_console(void);
static BOOL  tl_resolve_ntapi(TL_ANALYSIS_STATE* s);
static BOOL  tl_check_elevation(void);
static BOOL  tl_enable_debug_privilege(void);
static void  tl_add_finding(TL_ANALYSIS_STATE* s, TL_SEVERITY sev,
                            const char* title, const char* detail);
static const char* tl_ntstatus_str(NTSTATUS status);
static const char* tl_protection_signer_str(UCHAR signer);
static const char* tl_protection_type_str(UCHAR type);
static void  tl_resolve_process_name(TL_ANALYSIS_STATE* s,
                                     DWORD pid, char* buf, size_t bufLen);

static void  tl_phase1_process_enumeration(TL_ANALYSIS_STATE* s);
static void  tl_phase2_trustlet_database(TL_ANALYSIS_STATE* s);
static void  tl_phase3_signing_policy(TL_ANALYSIS_STATE* s);
static void  tl_phase4_communication(TL_ANALYSIS_STATE* s);
static void  tl_phase5_assessment(TL_ANALYSIS_STATE* s);


/* ================================================================
 * UTILITY FUNCTIONS
 * ================================================================ */

/*
 * tl_init_console
 *
 * Enables ANSI escape sequence processing on the console.
 * Required for colored output on older Windows 10 builds.
 */
static void tl_init_console(void)
{
    HANDLE hOut;
    DWORD  mode;

    hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;

    if (GetConsoleMode(hOut, &mode)) {
        mode |= 0x0004; /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
        SetConsoleMode(hOut, mode);
    }
}

/*
 * tl_resolve_ntapi
 *
 * Dynamically resolves NT API function pointers from ntdll.dll.
 * Returns TRUE if all required functions are resolved.
 */
static BOOL tl_resolve_ntapi(TL_ANALYSIS_STATE* s)
{
    HMODULE hNtdll;

    hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        PRINT_BAD("Failed to get ntdll.dll handle");
        return FALSE;
    }

    s->pfnNtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(hNtdll, "NtQuerySystemInformation");

    s->pfnNtOpenProcess = (PFN_NtOpenProcess)
        GetProcAddress(hNtdll, "NtOpenProcess");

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

    if (!s->pfnNtQueryInformationProcess) {
        PRINT_WARN("Failed to resolve NtQueryInformationProcess "
                   "(protection level query will be skipped)");
        /* Not fatal: we can still enumerate processes */
    }

    return TRUE;
}

/*
 * tl_check_elevation
 *
 * Returns TRUE if the current process is running with admin rights.
 */
static BOOL tl_check_elevation(void)
{
    BOOL elevated = FALSE;
    HANDLE hToken = NULL;
    TOKEN_ELEVATION te;
    DWORD cbSize = sizeof(TOKEN_ELEVATION);

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        if (GetTokenInformation(hToken, TokenElevation, &te,
                                sizeof(te), &cbSize)) {
            elevated = (te.TokenIsElevated != 0);
        }
        CloseHandle(hToken);
    }

    return elevated;
}

/*
 * tl_enable_debug_privilege
 *
 * Enables SeDebugPrivilege in the current process token.
 * Required for opening protected processes.
 */
static BOOL tl_enable_debug_privilege(void)
{
    HANDLE            hToken;
    TOKEN_PRIVILEGES  tp;
    LUID              luid;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &hToken)) {
        return FALSE;
    }

    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hToken);

    return (GetLastError() == ERROR_SUCCESS);
}

/*
 * tl_add_finding
 *
 * Records a finding for the final assessment phase.
 */
static void tl_add_finding(TL_ANALYSIS_STATE* s, TL_SEVERITY sev,
                           const char* title, const char* detail)
{
    if (s->finding_count >= TL_MAX_FINDINGS) return;

    s->findings[s->finding_count].severity = sev;
    s->findings[s->finding_count].title    = title;
    s->findings[s->finding_count].detail   = detail;
    s->finding_count++;
}

/*
 * tl_ntstatus_str
 *
 * Returns a human-readable string for common NTSTATUS values.
 */
static const char* tl_ntstatus_str(NTSTATUS status)
{
    switch ((ULONG)status) {
        case 0x00000000: return "SUCCESS";
        case 0xC0000022: return "ACCESS_DENIED";
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC0000004: return "INFO_LENGTH_MISMATCH";
        case 0xC0000002: return "NOT_IMPLEMENTED";
        case 0xC0000003: return "INVALID_INFO_CLASS";
        case 0x8000000D: return "PARTIAL_COPY";
        case 0xC0000023: return "BUFFER_TOO_SMALL";
        case 0xC000000D: return "INVALID_PARAMETER";
        case 0xC0000008: return "INVALID_HANDLE";
        case 0xC000003A: return "OBJECT_PATH_NOT_FOUND";
        default: {
            static char buf[32];
            _snprintf(buf, sizeof(buf), "0x%08X", (ULONG)status);
            return buf;
        }
    }
}

/*
 * tl_protection_signer_str
 *
 * Returns a human-readable string for a PS_PROTECTION Signer value.
 */
static const char* tl_protection_signer_str(UCHAR signer)
{
    switch (signer) {
        case 0: return "None";
        case 1: return "Authenticode";
        case 2: return "CodeGen";
        case 3: return "Antimalware";
        case 4: return "Lsa";
        case 5: return "Windows";
        case 6: return "WinTcb";
        case 7: return "WinSystem";
        case 8: return "App";
        default: return "Unknown";
    }
}

/*
 * tl_protection_type_str
 *
 * Returns a human-readable string for a PS_PROTECTION Type value.
 */
static const char* tl_protection_type_str(UCHAR type)
{
    switch (type) {
        case 0: return "None";
        case 1: return "ProtectedLight";
        case 2: return "Protected";
        default: return "Unknown";
    }
}

/*
 * tl_resolve_process_name
 *
 * Resolves a PID to a process name string.
 * Falls back to "[PID xxxx]" if the name cannot be determined.
 */
static void tl_resolve_process_name(TL_ANALYSIS_STATE* s,
                                    DWORD pid, char* buf, size_t bufLen)
{
    HANDLE hProc;
    TL_OBJECT_ATTRIBUTES oa;
    TL_CLIENT_ID cid;
    NTSTATUS status;

    if (pid == 0) {
        _snprintf(buf, bufLen, "System Idle");
        return;
    }
    if (pid == 4) {
        _snprintf(buf, bufLen, "System");
        return;
    }

    /* Try opening the process for limited query */
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    memset(&cid, 0, sizeof(cid));
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;

    hProc = NULL;
    status = s->pfnNtOpenProcess(
        &hProc,
        0x1000, /* PROCESS_QUERY_LIMITED_INFORMATION */
        &oa,
        &cid);

    if (NT_SUCCESS(status) && hProc) {
        WCHAR pathW[MAX_PATH];
        DWORD pathLen = MAX_PATH;

        if (QueryFullProcessImageNameW(hProc, 0, pathW, &pathLen)) {
            /* Extract just the filename */
            WCHAR* lastSlash = wcsrchr(pathW, L'\\');
            if (lastSlash) {
                WideCharToMultiByte(CP_ACP, 0, lastSlash + 1, -1,
                                    buf, (int)bufLen, NULL, NULL);
            } else {
                WideCharToMultiByte(CP_ACP, 0, pathW, -1,
                                    buf, (int)bufLen, NULL, NULL);
            }
            CloseHandle(hProc);
            return;
        }
        CloseHandle(hProc);
    }

    _snprintf(buf, bufLen, "[PID %lu]", pid);
}

/*
 * tl_is_known_trustlet
 *
 * Checks if a process name matches any known trustlet binary.
 * Returns the index into g_known_trustlets, or -1 if no match.
 */
static int tl_is_known_trustlet(const char* imageName)
{
    size_t i;
    for (i = 0; i < KNOWN_TRUSTLET_COUNT; i++) {
        if (_stricmp(imageName, g_known_trustlets[i].binary) == 0) {
            return (int)i;
        }
    }
    return -1;
}


/* ================================================================
 * PHASE 1: TRUSTLET PROCESS ENUMERATION
 *
 * Enumerates all running processes, identifies known IUM trustlets,
 * and probes VTL1 isolation boundaries with escalating access masks.
 * ================================================================ */

/*
 * Known trustlet process names to scan for.
 */
static const char* g_trustlet_names[] = {
    "LsaIso.exe",
    "vmsp.exe",
    "BioIso.exe",
    "fslso.exe",
    "NgcIso.exe",
    "securekernel.exe"
};

#define TRUSTLET_NAME_COUNT \
    (sizeof(g_trustlet_names) / sizeof(g_trustlet_names[0]))


/*
 * tl_probe_access
 *
 * Attempts to open a process with the given access mask.
 * Returns the NTSTATUS result without keeping the handle.
 */
static NTSTATUS tl_probe_access(TL_ANALYSIS_STATE* s,
                                DWORD pid, ACCESS_MASK access)
{
    HANDLE               hProc = NULL;
    TL_OBJECT_ATTRIBUTES oa;
    TL_CLIENT_ID         cid;
    NTSTATUS             status;

    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    memset(&cid, 0, sizeof(cid));
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;

    status = s->pfnNtOpenProcess(&hProc, access, &oa, &cid);

    if (NT_SUCCESS(status) && hProc) {
        CloseHandle(hProc);
    }

    return status;
}

/*
 * tl_query_protection
 *
 * Queries the protection level of a process via
 * NtQueryInformationProcess(ProcessProtectionInformation).
 */
static BOOL tl_query_protection(TL_ANALYSIS_STATE* s,
                                DWORD pid, TL_PS_PROTECTION* prot)
{
    HANDLE               hProc = NULL;
    TL_OBJECT_ATTRIBUTES oa;
    TL_CLIENT_ID         cid;
    NTSTATUS             status;
    ULONG                retLen = 0;

    if (!s->pfnNtQueryInformationProcess) return FALSE;

    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    memset(&cid, 0, sizeof(cid));
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;

    /* Open with query limited info to read protection */
    status = s->pfnNtOpenProcess(
        &hProc,
        0x1000, /* PROCESS_QUERY_LIMITED_INFORMATION */
        &oa,
        &cid);

    if (!NT_SUCCESS(status) || !hProc) return FALSE;

    memset(prot, 0, sizeof(*prot));
    status = s->pfnNtQueryInformationProcess(
        hProc,
        TL_ProcessProtectionInformation,
        prot,
        sizeof(*prot),
        &retLen);

    CloseHandle(hProc);
    return NT_SUCCESS(status);
}

/*
 * tl_phase1_process_enumeration
 *
 * Core Phase 1: walks the system process list, identifies trustlets,
 * probes their VTL1 isolation, and reports results in table format.
 */
static void tl_phase1_process_enumeration(TL_ANALYSIS_STATE* s)
{
    PVOID  buffer = NULL;
    ULONG  bufSize = 1024 * 1024;   /* Start with 1 MB */
    ULONG  retLen = 0;
    NTSTATUS status;
    TL_SYSTEM_PROCESS_INFORMATION* proc;
    int    i;
    int    total_processes = 0;

    PRINT_BANNER("PHASE 1: IUM TRUSTLET PROCESS ENUMERATION");

    /* Check elevation and enable debug privilege */
    s->is_elevated = tl_check_elevation();
    if (s->is_elevated) {
        PRINT_OK("Running with administrator privileges");
        if (tl_enable_debug_privilege()) {
            PRINT_OK("SeDebugPrivilege enabled");
        } else {
            PRINT_WARN("Failed to enable SeDebugPrivilege");
        }
    } else {
        PRINT_WARN("Not running as administrator, results will be limited");
        tl_add_finding(s, TL_SEV_LOW,
            "Not elevated",
            "Running without administrator privileges. Some trustlet "
            "processes may not be visible and access probing will be "
            "restricted.");
    }

    /* Allocate buffer and query process list */
    PRINT_SUBSECTION("Querying system process list via "
                     "NtQuerySystemInformation(SystemProcessInformation)");

    for (;;) {
        buffer = HeapAlloc(GetProcessHeap(),
                           HEAP_ZERO_MEMORY, bufSize);
        if (!buffer) {
            PRINT_BAD("Failed to allocate %lu bytes for process list",
                      bufSize);
            return;
        }

        status = s->pfnNtQuerySystemInformation(
            (SYSTEM_INFORMATION_CLASS)TL_SystemProcessInformation,
            buffer, bufSize, &retLen);

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            HeapFree(GetProcessHeap(), 0, buffer);
            bufSize = retLen + (256 * 1024);
            continue;
        }
        break;
    }

    if (!NT_SUCCESS(status)) {
        PRINT_BAD("NtQuerySystemInformation failed: %s",
                  tl_ntstatus_str(status));
        HeapFree(GetProcessHeap(), 0, buffer);
        return;
    }

    /*
     * Walk the process list and identify trustlet processes.
     */
    s->process_count = 0;
    proc = (TL_SYSTEM_PROCESS_INFORMATION*)buffer;

    for (;;) {
        total_processes++;

        if (proc->ImageName.Buffer && proc->ImageName.Length > 0) {
            char nameA[260];
            WideCharToMultiByte(CP_ACP, 0,
                proc->ImageName.Buffer,
                proc->ImageName.Length / sizeof(WCHAR),
                nameA, sizeof(nameA) - 1, NULL, NULL);
            nameA[proc->ImageName.Length / sizeof(WCHAR)] = '\0';

            /* Check against known trustlet names */
            {
                size_t t;
                for (t = 0; t < TRUSTLET_NAME_COUNT; t++) {
                    if (_stricmp(nameA, g_trustlet_names[t]) == 0 &&
                        s->process_count < TL_MAX_PROCESSES) {
                        TL_FOUND_PROCESS* fp =
                            &s->processes[s->process_count];

                        fp->pid = (DWORD)(ULONG_PTR)proc->UniqueProcessId;
                        fp->parentPid = (DWORD)(ULONG_PTR)
                            proc->InheritedFromUniqueProcessId;
                        fp->sessionId = proc->SessionId;
                        fp->handleCount = proc->HandleCount;
                        fp->threadCount = proc->NumberOfThreads;
                        fp->workingSetSize = proc->WorkingSetSize;

                        wcsncpy(fp->imageName,
                                proc->ImageName.Buffer,
                                proc->ImageName.Length / sizeof(WCHAR));
                        fp->imageName[
                            proc->ImageName.Length / sizeof(WCHAR)] = L'\0';

                        strncpy(fp->imageNameA, nameA,
                                sizeof(fp->imageNameA) - 1);
                        fp->imageNameA[sizeof(fp->imageNameA) - 1] = '\0';

                        fp->trustletDbIndex = tl_is_known_trustlet(nameA);

                        s->process_count++;
                        break;
                    }
                }
            }
        }

        if (proc->NextEntryOffset == 0) break;
        proc = (TL_SYSTEM_PROCESS_INFORMATION*)
            ((BYTE*)proc + proc->NextEntryOffset);
    }

    HeapFree(GetProcessHeap(), 0, buffer);

    PRINT_INFO("Scanned %d processes, found %d trustlet process(es)",
               total_processes, s->process_count);
    printf("\n");

    /*
     * Display discovered trustlet processes.
     */
    if (s->process_count == 0) {
        PRINT_BAD("No IUM trustlet processes found");
        PRINT_DETAIL("This system may not have VBS/Credential Guard enabled,");
        PRINT_DETAIL("or trustlet processes may not be visible at this "
                     "privilege level.");
        tl_add_finding(s, TL_SEV_INFO,
            "No trustlet processes detected",
            "No known IUM trustlet processes were found running. "
            "VBS and Credential Guard may not be enabled on this system.");
        return;
    }

    PRINT_SECTION("Discovered Trustlet Processes");

    for (i = 0; i < s->process_count; i++) {
        TL_FOUND_PROCESS* fp = &s->processes[i];
        char parentName[260];

        tl_resolve_process_name(s, fp->parentPid,
                                parentName, sizeof(parentName));

        printf(CLR_CYAN "    [%d] " CLR_WHITE "%s" CLR_RESET "\n",
               i + 1, fp->imageNameA);

        PRINT_LABEL("  Process ID:",
                    CLR_WHITE "%lu" CLR_RESET, fp->pid);
        PRINT_LABEL("  Parent Process:",
                    CLR_WHITE "%s (PID %lu)" CLR_RESET,
                    parentName, fp->parentPid);
        PRINT_LABEL("  Session ID:",
                    "%lu", fp->sessionId);
        PRINT_LABEL("  Handle Count:",
                    "%lu", fp->handleCount);
        PRINT_LABEL("  Thread Count:",
                    "%lu", fp->threadCount);
        PRINT_LABEL("  Working Set:",
                    "%llu KB",
                    (unsigned long long)(fp->workingSetSize / 1024));

        /* Query protection level */
        fp->protectionQueried = tl_query_protection(
            s, fp->pid, &fp->protection);

        if (fp->protectionQueried) {
            PRINT_LABEL("  Protection Type:",
                        CLR_YELLOW "%s" CLR_RESET,
                        tl_protection_type_str(fp->protection.s.Type));
            PRINT_LABEL("  Protection Signer:",
                        CLR_YELLOW "%s" CLR_RESET,
                        tl_protection_signer_str(fp->protection.s.Signer));
            PRINT_LABEL("  Protection Level:",
                        "0x%02X", fp->protection.Level);
        } else {
            PRINT_LABEL("  Protection Level:",
                        CLR_DIM "(query failed)" CLR_RESET);
        }

        /* Report trustlet DB match */
        if (fp->trustletDbIndex >= 0) {
            const TRUSTLET_INFO* ti =
                &g_known_trustlets[fp->trustletDbIndex];
            PRINT_LABEL("  Trustlet ID:",
                        CLR_CYAN "0x%llX" CLR_RESET,
                        (unsigned long long)ti->trustletId);
            PRINT_LABEL("  Purpose:",
                        "%s", ti->purpose);
            if (ti->vtl0Agent) {
                PRINT_LABEL("  VTL0 Agent:",
                            "%s", ti->vtl0Agent);
            }
        }

        printf("\n");
    }

    /*
     * Phase 1b: VTL1 Isolation Boundary Probing
     *
     * Attempt to open each trustlet with escalating access masks
     * to characterize the VTL1 isolation boundary enforcement.
     */
    PRINT_SECTION("VTL1 Isolation Boundary Probing");

    PRINT_SUBSECTION("Testing access control enforcement for each "
                     "trustlet process");
    PRINT_DETAIL("Access masks tested:");
    PRINT_DETAIL("  PROCESS_QUERY_LIMITED_INFORMATION (0x1000) "
                 "- should succeed");
    PRINT_DETAIL("  PROCESS_QUERY_INFORMATION         (0x0400) "
                 "- may fail for IUM");
    PRINT_DETAIL("  PROCESS_VM_READ                   (0x0010) "
                 "- should fail (VTL1)");
    PRINT_DETAIL("  PROCESS_ALL_ACCESS                (0x1FFFFF) "
                 "- should fail");
    printf("\n");

    /* Table header */
    printf(CLR_DIM
           "    +-----------------+----------+-----------"
           "+-----------+-------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | %-15s | %-8s | %-9s | %-9s | %-11s |"
           CLR_RESET "\n",
           "Process", "QLIM", "QINFO", "VM_READ", "ALL_ACCESS");
    printf(CLR_DIM
           "    +-----------------+----------+-----------"
           "+-----------+-------------+" CLR_RESET "\n");

    for (i = 0; i < s->process_count; i++) {
        TL_FOUND_PROCESS* fp = &s->processes[i];
        const char* qlim_clr;
        const char* qinfo_clr;
        const char* vmread_clr;
        const char* allaccess_clr;

        /* Probe with escalating access */
        fp->probe_query_limited = tl_probe_access(
            s, fp->pid, 0x1000);  /* PROCESS_QUERY_LIMITED_INFORMATION */
        fp->probe_query_info = tl_probe_access(
            s, fp->pid, 0x0400);  /* PROCESS_QUERY_INFORMATION */
        fp->probe_vm_read = tl_probe_access(
            s, fp->pid, 0x0010);  /* PROCESS_VM_READ */
        fp->probe_all_access = tl_probe_access(
            s, fp->pid, 0x1FFFFF); /* PROCESS_ALL_ACCESS */

        /* Color coding: green for expected, red for unexpected */
        qlim_clr = NT_SUCCESS(fp->probe_query_limited)
                   ? CLR_GREEN : CLR_RED;
        qinfo_clr = NT_SUCCESS(fp->probe_query_info)
                    ? CLR_YELLOW : CLR_GREEN;
        vmread_clr = NT_SUCCESS(fp->probe_vm_read)
                     ? CLR_RED : CLR_GREEN;
        allaccess_clr = NT_SUCCESS(fp->probe_all_access)
                        ? CLR_RED : CLR_GREEN;

        printf("    | " CLR_WHITE "%-15s" CLR_RESET
               " | %s%-8s" CLR_RESET
               " | %s%-9s" CLR_RESET
               " | %s%-9s" CLR_RESET
               " | %s%-11s" CLR_RESET " |\n",
               fp->imageNameA,
               qlim_clr,
               tl_ntstatus_str(fp->probe_query_limited),
               qinfo_clr,
               tl_ntstatus_str(fp->probe_query_info),
               vmread_clr,
               tl_ntstatus_str(fp->probe_vm_read),
               allaccess_clr,
               tl_ntstatus_str(fp->probe_all_access));

        /* Record findings based on probe results */
        if (NT_SUCCESS(fp->probe_vm_read)) {
            tl_add_finding(s, TL_SEV_CRITICAL,
                "VTL1 isolation breach: VM_READ succeeded",
                "PROCESS_VM_READ was granted on an IUM trustlet "
                "process. This should never succeed for a VTL1-isolated "
                "process. Credential material in VTL1 may be readable "
                "from VTL0.");
        }

        if (NT_SUCCESS(fp->probe_all_access)) {
            tl_add_finding(s, TL_SEV_CRITICAL,
                "VTL1 isolation breach: ALL_ACCESS succeeded",
                "PROCESS_ALL_ACCESS was granted on an IUM trustlet. "
                "The process may not be running with IUM protection, "
                "or VBS isolation is not properly enforced.");
        }

        if (!NT_SUCCESS(fp->probe_query_limited)) {
            tl_add_finding(s, TL_SEV_LOW,
                "Cannot query trustlet process (limited info denied)",
                "Even PROCESS_QUERY_LIMITED_INFORMATION was denied. "
                "This may indicate the process is not visible at this "
                "privilege level.");
        }
    }

    printf(CLR_DIM
           "    +-----------------+----------+-----------"
           "+-----------+-------------+" CLR_RESET "\n");
    printf("\n");

    /* Interpretation */
    PRINT_SUBSECTION("Access Control Interpretation");
    PRINT_DETAIL("QLIM granted + QINFO/VM_READ/ALL_ACCESS denied = "
                 CLR_GREEN "VTL1 isolation enforced" CLR_RESET);
    PRINT_DETAIL("QINFO granted = "
                 CLR_YELLOW "Extended info leaked (non-critical)" CLR_RESET);
    PRINT_DETAIL("VM_READ granted = "
                 CLR_RED "CRITICAL: VTL1 memory readable from VTL0"
                 CLR_RESET);
    PRINT_DETAIL("ALL_ACCESS granted = "
                 CLR_RED "CRITICAL: Full process control from VTL0"
                 CLR_RESET);
}


/* ================================================================
 * PHASE 2: KNOWN TRUSTLET ID DATABASE
 *
 * Correlates discovered processes with the known trustlet catalog
 * and reports status of each known trustlet.
 * ================================================================ */

static void tl_phase2_trustlet_database(TL_ANALYSIS_STATE* s)
{
    size_t i;
    int j;
    int active_count = 0;
    int absent_count = 0;

    PRINT_BANNER("PHASE 2: KNOWN TRUSTLET ID DATABASE");

    PRINT_SUBSECTION("Correlating running processes with known "
                     "trustlet catalog");
    printf("\n");

    /*
     * Display full trustlet catalog with status.
     */
    printf(CLR_DIM
           "    +--------+-------------------+--------+"
           "-----------------------------------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | %-6s | %-17s | %-6s | %-39s |"
           CLR_RESET "\n",
           "ID", "Binary", "Status", "Purpose");
    printf(CLR_DIM
           "    +--------+-------------------+--------+"
           "-----------------------------------------+" CLR_RESET "\n");

    for (i = 0; i < KNOWN_TRUSTLET_COUNT; i++) {
        const TRUSTLET_INFO* ti = &g_known_trustlets[i];
        BOOL found = FALSE;
        DWORD foundPid = 0;
        char idStr[32];
        char purposeShort[40];

        /* Check if this trustlet is currently running */
        for (j = 0; j < s->process_count; j++) {
            if (s->processes[j].trustletDbIndex == (int)i) {
                found = TRUE;
                foundPid = s->processes[j].pid;
                break;
            }
        }

        if (found) active_count++;
        else       absent_count++;

        /* Format the trustlet ID */
        if (ti->trustletId <= 0xFFFF) {
            _snprintf(idStr, sizeof(idStr), "%llu",
                      (unsigned long long)ti->trustletId);
        } else {
            _snprintf(idStr, sizeof(idStr), "0x%llX",
                      (unsigned long long)ti->trustletId);
        }

        /* Truncate purpose for table display */
        strncpy(purposeShort, ti->purpose, 39);
        purposeShort[39] = '\0';
        /* Cut at last space if truncated */
        if (strlen(ti->purpose) > 39) {
            char* lastSpace = strrchr(purposeShort, ' ');
            if (lastSpace && (lastSpace - purposeShort) > 20) {
                *lastSpace = '\0';
                strcat(purposeShort, "...");
            }
        }

        printf("    | " CLR_CYAN "%-6s" CLR_RESET
               " | " CLR_WHITE "%-17s" CLR_RESET
               " | %s%-6s" CLR_RESET
               " | %-39s |\n",
               idStr,
               ti->binary,
               found ? CLR_GREEN : CLR_DIM,
               found ? "ACTIVE" : "ABSENT",
               purposeShort);
    }

    printf(CLR_DIM
           "    +--------+-------------------+--------+"
           "-----------------------------------------+" CLR_RESET "\n");

    printf("\n");
    PRINT_INFO("Active trustlets: %d, Absent: %d, Total known: %d",
               active_count, absent_count, (int)KNOWN_TRUSTLET_COUNT);
    printf("\n");

    /*
     * Display detailed information for each active trustlet.
     */
    if (active_count > 0) {
        PRINT_SECTION("Active Trustlet Details");

        for (i = 0; i < KNOWN_TRUSTLET_COUNT; i++) {
            const TRUSTLET_INFO* ti = &g_known_trustlets[i];
            BOOL found = FALSE;

            for (j = 0; j < s->process_count; j++) {
                if (s->processes[j].trustletDbIndex == (int)i) {
                    found = TRUE;
                    break;
                }
            }

            if (!found) continue;

            printf(CLR_CYAN "    [Trustlet ID %llu] " CLR_WHITE "%s"
                   CLR_RESET "\n",
                   (unsigned long long)ti->trustletId, ti->binary);

            PRINT_LABEL("  Purpose:", "%s", ti->purpose);

            if (ti->vtl0Agent) {
                PRINT_LABEL("  VTL0 Agent:", "%s", ti->vtl0Agent);
                PRINT_DETAIL("The VTL0 agent communicates with this "
                             "trustlet via ALPC/secure calls.");
            }

            if (ti->alpcPort) {
                PRINT_LABEL("  ALPC Port:", CLR_YELLOW "%s" CLR_RESET,
                            ti->alpcPort);
            }

            if (ti->specialCapabilities) {
                PRINT_LABEL("  Special Capabilities:", "");
                PRINT_DETAIL("%s", ti->specialCapabilities);
            }

            printf("\n");
        }
    }

    /*
     * Report absent trustlets with security implications.
     */
    if (absent_count > 0) {
        PRINT_SECTION("Absent Trustlet Analysis");

        for (i = 0; i < KNOWN_TRUSTLET_COUNT; i++) {
            const TRUSTLET_INFO* ti = &g_known_trustlets[i];
            BOOL found = FALSE;

            for (j = 0; j < s->process_count; j++) {
                if (s->processes[j].trustletDbIndex == (int)i) {
                    found = TRUE;
                    break;
                }
            }

            if (found) continue;

            /* Skip entries that are not expected to always run */
            if (ti->trustletId == 0 || ti->trustletId == 3) continue;

            if (ti->trustletId == 1) {
                PRINT_WARN("LsaIso.exe not running: Credential Guard "
                           "is not active");
                PRINT_DETAIL("NTLM hashes, Kerberos TGTs, and domain "
                             "credentials are stored in lsass.exe "
                             "without VTL1 isolation.");
                PRINT_DETAIL("Credential dumping tools (Mimikatz, "
                             "etc.) can extract secrets directly.");
                tl_add_finding(s, TL_SEV_HIGH,
                    "Credential Guard not active",
                    "LsaIso.exe is not running. Domain credentials "
                    "are stored in lsass.exe without VTL1 isolation "
                    "and are vulnerable to credential dumping.");
            } else if (ti->trustletId == 2) {
                PRINT_INFO("vmsp.exe not running: vTPM not in use");
                PRINT_DETAIL("No Hyper-V virtual TPM operations active. "
                             "This is normal for non-Hyper-V hosts.");
            } else {
                PRINT_INFO("%s not running", ti->binary);
                PRINT_DETAIL("%s", ti->purpose);
            }
        }
    }
}


/* ================================================================
 * PHASE 3: TRUSTLET SIGNING & POLICY ANALYSIS
 *
 * Analyzes IUM signing requirements, checks for Test Signing
 * (potential attacker path), and documents .tpolicy section.
 * ================================================================ */

static void tl_phase3_signing_policy(TL_ANALYSIS_STATE* s)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    ULONG retLen = 0;
    NTSTATUS status;
    size_t i;

    PRINT_BANNER("PHASE 3: TRUSTLET SIGNING & POLICY ANALYSIS");

    /*
     * Query Code Integrity state to check test signing and IUM status.
     */
    PRINT_SECTION("Code Integrity State");

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);

    status = s->pfnNtQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &ci, sizeof(ci), &retLen);

    if (NT_SUCCESS(status)) {
        s->ci_queried = TRUE;
        s->ci_options = ci.CodeIntegrityOptions;

        s->test_signing = !!(ci.CodeIntegrityOptions &
                             CODEINTEGRITY_OPTION_TESTSIGN);
        s->hvci_ium_enabled = !!(ci.CodeIntegrityOptions &
                                  CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED);
        s->debug_mode = !!(ci.CodeIntegrityOptions &
                           CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED);

        PRINT_LABEL("Code Integrity Options:",
                    "0x%08X", ci.CodeIntegrityOptions);

        /* CI enabled */
        if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED) {
            PRINT_OK("Code Integrity is enabled");
        } else {
            PRINT_BAD("Code Integrity is disabled");
        }

        /* HVCI IUM */
        if (s->hvci_ium_enabled) {
            PRINT_OK("HVCI IUM enforcement is enabled");
        } else {
            PRINT_WARN("HVCI IUM enforcement is NOT enabled");
            tl_add_finding(s, TL_SEV_MEDIUM,
                "HVCI IUM enforcement disabled",
                "The HVCI_IUM_ENABLED flag is not set. IUM trustlet "
                "code integrity enforcement may rely on software CI "
                "alone rather than hypervisor-backed enforcement.");
        }

        /* Test Signing */
        if (s->test_signing) {
            PRINT_BAD("TEST SIGNING IS ENABLED");
            PRINT_DETAIL(CLR_RED
                "CRITICAL FINDING: Test Signing bypasses the "
                "Windows System Component EKU requirement." CLR_RESET);
            PRINT_DETAIL(CLR_RED
                "An attacker with a test-signing certificate can "
                "sign a custom IUM binary and load it into VTL1."
                CLR_RESET);
            PRINT_DETAIL(CLR_RED
                "This provides a code execution path within "
                "the Secure Kernel's trust boundary." CLR_RESET);

            tl_add_finding(s, TL_SEV_CRITICAL,
                "Test Signing enabled: VTL1 code execution path",
                "Test Signing mode bypasses the system-component EKU "
                "check for IUM binaries. An attacker with a test-signing "
                "certificate can sign a custom trustlet binary with the "
                "IUM EKU (1.3.6.1.4.1.311.10.3.37) and load it into "
                "VTL1 for arbitrary code execution in the Secure Kernel "
                "trust boundary.");
        } else {
            PRINT_OK("Test Signing is disabled");
        }

        /* Debug mode */
        if (s->debug_mode) {
            PRINT_WARN("Debug mode is enabled");
            PRINT_DETAIL("Kernel debugging of trustlet processes "
                         "may be possible.");
            tl_add_finding(s, TL_SEV_HIGH,
                "Debug mode enabled",
                "CI debug mode is active. A kernel debugger may be "
                "able to attach to IUM trustlet processes, potentially "
                "exposing VTL1 memory contents including credential "
                "material.");
        } else {
            PRINT_OK("Debug mode is disabled");
        }

        /* UMCI */
        if (ci.CodeIntegrityOptions &
            CODEINTEGRITY_OPTION_UMCI_ENABLED) {
            PRINT_OK("User Mode Code Integrity (UMCI) is enabled");
        }

        /* HVCI KMCI */
        if (ci.CodeIntegrityOptions &
            CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
            PRINT_OK("Hypervisor-enforced KMCI is enabled");
        }
    } else {
        PRINT_WARN("Failed to query Code Integrity information: %s",
                   tl_ntstatus_str(status));
        s->ci_queried = FALSE;
    }

    /*
     * Display IUM signing requirements.
     */
    PRINT_SECTION("IUM Binary Signing Requirements");

    PRINT_SUBSECTION("Requirements for loading a binary into VTL1 "
                     "(Isolated User Mode)");
    printf("\n");

    printf(CLR_DIM
           "    +----+------------------------------------+"
           "------------------------------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | ## | %-34s | %-34s |" CLR_RESET "\n",
           "Requirement", "OID / Detail");
    printf(CLR_DIM
           "    +----+------------------------------------+"
           "------------------------------------+" CLR_RESET "\n");

    for (i = 0; i < IUM_SIGNING_REQ_COUNT; i++) {
        const IUM_SIGNING_REQ* req = &g_ium_signing_reqs[i];
        char detailShort[35];

        strncpy(detailShort, req->oid, 34);
        detailShort[34] = '\0';

        printf("    | " CLR_CYAN "%2d" CLR_RESET
               " | " CLR_WHITE "%-34s" CLR_RESET
               " | %-34s |\n",
               (int)(i + 1), req->requirement, detailShort);
    }

    printf(CLR_DIM
           "    +----+------------------------------------+"
           "------------------------------------+" CLR_RESET "\n");
    printf("\n");

    /* Detail each requirement */
    for (i = 0; i < IUM_SIGNING_REQ_COUNT; i++) {
        const IUM_SIGNING_REQ* req = &g_ium_signing_reqs[i];
        printf(CLR_CYAN "    [%d] " CLR_WHITE "%s" CLR_RESET "\n",
               (int)(i + 1), req->requirement);
        if (strcmp(req->oid, "N/A") != 0) {
            PRINT_LABEL("  OID:", CLR_YELLOW "%s" CLR_RESET, req->oid);
        }
        PRINT_DETAIL("%s", req->detail);
        printf("\n");
    }

    /*
     * Third-party trustlet assessment.
     */
    PRINT_SECTION("Third-Party Trustlet Loading Assessment");

    if (s->test_signing) {
        PRINT_BAD("ATTACKER PATH AVAILABLE: Test Signing + Custom IUM "
                  "Binary");
        printf("\n");
        PRINT_DETAIL("Attack chain:");
        PRINT_DETAIL("  1. Generate a test-signing certificate "
                     "(makecert.exe / New-SelfSignedCertificate)");
        PRINT_DETAIL("  2. Build a custom PE binary with .tpolicy "
                     "section (Trustlet ID, SVN, policy entries)");
        PRINT_DETAIL("  3. Sign with test certificate + IUM EKU "
                     "(1.3.6.1.4.1.311.10.3.37)");
        PRINT_DETAIL("  4. Test Signing bypasses the Windows System "
                     "Component EKU check (1.3.6.1.4.1.311.10.3.6)");
        PRINT_DETAIL("  5. Load the signed binary as a trustlet via "
                     "CreateProcess with PROC_THREAD_ATTRIBUTE_"
                     "PROTECTION_LEVEL");
        PRINT_DETAIL("  6. Code executes in VTL1 within the Secure "
                     "Kernel trust boundary");
        printf("\n");
        PRINT_BAD("This provides arbitrary VTL1 code execution.");
        PRINT_DETAIL("Mitigations: disable Test Signing, enable "
                     "Secure Boot, apply UEFI lock.");
    } else {
        PRINT_OK("Third-party trustlets cannot be loaded on "
                 "production systems without Microsoft signing");
        printf("\n");
        PRINT_DETAIL("On production Windows (Test Signing disabled):");
        PRINT_DETAIL("  - Binaries must be signed at Level 12+ "
                     "(Windows or higher)");
        PRINT_DETAIL("  - Both the System Component EKU and IUM EKU "
                     "must be present");
        PRINT_DETAIL("  - Only Microsoft can issue certificates with "
                     "these EKUs");
        PRINT_DETAIL("  - The .tpolicy PE section must contain a valid "
                     "Trustlet ID and policy");
        PRINT_DETAIL("  - Secure Kernel validates the entire chain "
                     "before loading into VTL1");
    }

    /*
     * Document .tpolicy section structure.
     */
    PRINT_SECTION(".tpolicy PE Section Structure");

    PRINT_SUBSECTION("Every IUM trustlet binary contains a .tpolicy "
                     "PE section with these fields:");
    printf("\n");

    PRINT_LABEL("  Version Byte:", "Identifies the policy format version");
    PRINT_LABEL("  Trustlet ID:", "Numeric identifier (0-3 for system "
                "trustlets)");
    PRINT_LABEL("  SVN:", "Security Version Number for anti-rollback");
    printf("\n");

    PRINT_SUBSECTION("Policy Attributes in .tpolicy:");
    printf("\n");

    printf(CLR_DIM
           "    +--------+----------------------+"
           "-----------------------------------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | %-6s | %-20s | %-39s |"
           CLR_RESET "\n",
           "AttrID", "Name", "Security Note");
    printf(CLR_DIM
           "    +--------+----------------------+"
           "-----------------------------------------+" CLR_RESET "\n");

    for (i = 0; i < TPOLICY_ATTR_COUNT; i++) {
        const TPOLICY_ATTR_INFO* attr = &g_tpolicy_attrs[i];
        char noteShort[40];

        strncpy(noteShort, attr->securityNote, 39);
        noteShort[39] = '\0';

        printf("    | " CLR_CYAN "0x%04X" CLR_RESET
               " | " CLR_WHITE "%-20s" CLR_RESET
               " | %-39s |\n",
               attr->attrId, attr->name, noteShort);
    }

    printf(CLR_DIM
           "    +--------+----------------------+"
           "-----------------------------------------+" CLR_RESET "\n");
    printf("\n");

    /* Detail each attribute */
    for (i = 0; i < TPOLICY_ATTR_COUNT; i++) {
        const TPOLICY_ATTR_INFO* attr = &g_tpolicy_attrs[i];
        printf(CLR_CYAN "    [0x%04X] " CLR_WHITE "%s" CLR_RESET "\n",
               attr->attrId, attr->name);
        PRINT_DETAIL("%s", attr->description);
        PRINT_DETAIL(CLR_YELLOW "Security: %s" CLR_RESET,
                     attr->securityNote);
        printf("\n");
    }
}


/* ================================================================
 * PHASE 4: TRUSTLET COMMUNICATION ANALYSIS
 *
 * Enumerates ALPC ports, documents communication channels,
 * the restricted IUM syscall set, and Credential Guard interfaces.
 * ================================================================ */

static void tl_phase4_communication(TL_ANALYSIS_STATE* s)
{
    int i;
    size_t j;
    int alpc_count;
    int mem_count, alpc_sys, sync_count, obj_count, thread_count;
    int exc_count, sys_count;

    PRINT_BANNER("PHASE 4: TRUSTLET COMMUNICATION ANALYSIS");

    /*
     * 4a: ALPC Ports associated with trustlets
     */
    PRINT_SECTION("ALPC Communication Ports");

    PRINT_SUBSECTION("Known ALPC ports for active trustlets:");
    printf("\n");

    alpc_count = 0;
    for (i = 0; i < s->process_count; i++) {
        TL_FOUND_PROCESS* fp = &s->processes[i];
        if (fp->trustletDbIndex >= 0) {
            const TRUSTLET_INFO* ti =
                &g_known_trustlets[fp->trustletDbIndex];
            if (ti->alpcPort) {
                printf(CLR_WHITE "    %-18s" CLR_RESET " --> "
                       CLR_YELLOW "%s" CLR_RESET "\n",
                       ti->binary, ti->alpcPort);
                alpc_count++;
            }
        }
    }

    if (alpc_count == 0) {
        PRINT_INFO("No ALPC ports found (no active trustlets with "
                   "known ports)");
    }

    printf("\n");
    PRINT_DETAIL("ALPC (Advanced Local Procedure Call) is the primary "
                 "RPC mechanism");
    PRINT_DETAIL("between VTL0 agents and VTL1 trustlets. Each trustlet "
                 "creates one");
    PRINT_DETAIL("ALPC server port that its VTL0 counterpart connects to.");
    PRINT_DETAIL("The Secure Kernel marshals messages across the VTL "
                 "boundary.");

    /*
     * 4b: Five IUM communication channels
     */
    PRINT_SECTION("IUM Communication Channels");

    PRINT_SUBSECTION("Five communication mechanisms between VTL0 and "
                     "VTL1 trustlets:");
    printf("\n");

    /* Channel 1: ALPC Server Ports */
    printf(CLR_CYAN "    [1] " CLR_WHITE "ALPC Server Ports" CLR_RESET "\n");
    PRINT_DETAIL("Each trustlet exposes one ALPC server port for "
                 "receiving requests from its VTL0 agent.");
    PRINT_DETAIL("The port name is embedded in the trustlet binary "
                 "and registered at startup.");
    PRINT_DETAIL("VTL0 agents connect via NtAlpcConnectPort; the "
                 "Secure Kernel validates the connection.");
    PRINT_DETAIL("Message size limit: determined by port creation "
                 "parameters (typically 256-4096 bytes).");
    printf("\n");

    /* Channel 2: Mailboxes */
    printf(CLR_CYAN "    [2] " CLR_WHITE
           "Mailboxes (IumPostMailbox)" CLR_RESET "\n");
    PRINT_DETAIL("Up to 8 mailbox slots per trustlet, each holding "
                 "up to 4,092 bytes.");
    PRINT_DETAIL("Used for lightweight, asynchronous data exchange "
                 "between VTL0 and VTL1.");
    PRINT_DETAIL("Mailbox contents are protected by VTL1 memory "
                 "isolation.");
    PRINT_DETAIL("Total mailbox capacity per trustlet: 8 x 4,092 = "
                 "32,736 bytes.");
    printf("\n");

    /* Channel 3: Secure Storage */
    printf(CLR_CYAN "    [3] " CLR_WHITE
           "Secure Storage (Instance GUID)" CLR_RESET "\n");
    PRINT_DETAIL("Data sharing between trustlets with the same "
                 "Instance GUID.");
    PRINT_DETAIL("Access control: CheckByTrustletId restricts "
                 "Get/Put to specific trustlet IDs.");
    PRINT_DETAIL("SecureStorageGet: restricted to Trustlet ID 2 "
                 "(vmsp.exe).");
    PRINT_DETAIL("SecureStoragePut: restricted to Trustlet ID 3 "
                 "(vTPM provisioning).");
    PRINT_DETAIL("Storage is backed by the hypervisor and is not "
                 "accessible from VTL0.");
    printf("\n");

    /* Channel 4: Secure Calls */
    printf(CLR_CYAN "    [4] " CLR_WHITE
           "Secure Calls (SK Marshalling)" CLR_RESET "\n");
    PRINT_DETAIL("The Secure Kernel marshals VTL0 agent requests "
                 "into the trustlet's VTL1 context.");
    PRINT_DETAIL("The agent issues a system call that traps into "
                 "the hypervisor.");
    PRINT_DETAIL("The hypervisor transitions the VP (Virtual "
                 "Processor) from VTL0 to VTL1.");
    PRINT_DETAIL("The SK dispatches the call to the target trustlet "
                 "and returns the result.");
    PRINT_DETAIL("Parameters are validated by the SK before delivery "
                 "to prevent type confusion.");
    printf("\n");

    /* Channel 5: Normal Mode Calls */
    printf(CLR_CYAN "    [5] " CLR_WHITE
           "Normal Mode Calls (SK to NT)" CLR_RESET "\n");
    PRINT_DETAIL("Operations the Secure Kernel uses when calling "
                 "back to the NT kernel:");
    printf("\n");

    printf(CLR_DIM
           "    +--------+----------------------+"
           "----------------------------------------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | %-6s | %-20s | %-44s |"
           CLR_RESET "\n",
           "Opcode", "Operation", "Description");
    printf(CLR_DIM
           "    +--------+----------------------+"
           "----------------------------------------------+" CLR_RESET "\n");

    for (j = 0; j < NORMAL_MODE_CALL_COUNT; j++) {
        const NORMAL_MODE_CALL* nmc = &g_normal_mode_calls[j];
        char descShort[45];

        strncpy(descShort, nmc->description, 44);
        descShort[44] = '\0';

        printf("    | " CLR_CYAN "%-6d" CLR_RESET
               " | " CLR_WHITE "%-20s" CLR_RESET
               " | %-44s |\n",
               nmc->opcode, nmc->name, descShort);
    }

    printf(CLR_DIM
           "    +--------+----------------------+"
           "----------------------------------------------+" CLR_RESET "\n");

    /*
     * 4c: IUM Restricted System Call Set
     */
    PRINT_SECTION("IUM Restricted System Call Set");

    PRINT_SUBSECTION("IUM trustlets can invoke only 48 system calls "
                     "(vs. ~480 in full NT)");
    PRINT_DETAIL("This radical syscall reduction is a core VTL1 "
                 "attack surface limitation.");
    PRINT_DETAIL("Notably absent: file I/O, registry access, "
                 "process creation, network,");
    PRINT_DETAIL("named pipes, power management, and all device "
                 "I/O operations.");
    printf("\n");

    /* Count syscalls by category */
    alpc_sys = 0; mem_count = 0; sync_count = 0;
    obj_count = 0; thread_count = 0;
    exc_count = 0; sys_count = 0;

    for (j = 0; j < IUM_SYSCALL_COUNT; j++) {
        if (strcmp(g_ium_syscalls[j].category, "ALPC") == 0)
            alpc_sys++;
        else if (strcmp(g_ium_syscalls[j].category, "Memory") == 0)
            mem_count++;
        else if (strcmp(g_ium_syscalls[j].category, "Sync") == 0)
            sync_count++;
        else if (strcmp(g_ium_syscalls[j].category, "Object") == 0)
            obj_count++;
        else if (strcmp(g_ium_syscalls[j].category, "Thread") == 0)
            thread_count++;
        else if (strcmp(g_ium_syscalls[j].category, "Exception") == 0)
            exc_count++;
        else if (strcmp(g_ium_syscalls[j].category, "System") == 0)
            sys_count++;
    }

    /* Category summary */
    PRINT_LABEL("  ALPC (communication):",
                CLR_CYAN "%d syscalls" CLR_RESET, alpc_sys);
    PRINT_LABEL("  Memory management:",
                CLR_CYAN "%d syscalls" CLR_RESET, mem_count);
    PRINT_LABEL("  Synchronization:",
                CLR_CYAN "%d syscalls" CLR_RESET, sync_count);
    PRINT_LABEL("  Object management:",
                CLR_CYAN "%d syscalls" CLR_RESET, obj_count);
    PRINT_LABEL("  Thread management:",
                CLR_CYAN "%d syscalls" CLR_RESET, thread_count);
    PRINT_LABEL("  Exception handling:",
                CLR_CYAN "%d syscalls" CLR_RESET, exc_count);
    PRINT_LABEL("  System services:",
                CLR_CYAN "%d syscalls" CLR_RESET, sys_count);
    PRINT_LABEL("  TOTAL:",
                CLR_WHITE "%d / ~480 NT syscalls (%.1f%%)" CLR_RESET,
                (int)IUM_SYSCALL_COUNT,
                (double)IUM_SYSCALL_COUNT / 480.0 * 100.0);
    printf("\n");

    /* Full syscall table */
    PRINT_SUBSECTION("Complete IUM System Call Table:");
    printf("\n");

    printf(CLR_DIM
           "    +-----+------------------------------------------+"
           "------------+" CLR_RESET "\n");
    printf(CLR_WHITE
           "    | %-3s | %-40s | %-10s |" CLR_RESET "\n",
           "Idx", "System Call", "Category");
    printf(CLR_DIM
           "    +-----+------------------------------------------+"
           "------------+" CLR_RESET "\n");

    for (j = 0; j < IUM_SYSCALL_COUNT; j++) {
        const IUM_SYSCALL_ENTRY* sc = &g_ium_syscalls[j];
        const char* catClr;

        if (strcmp(sc->category, "ALPC") == 0)          catClr = CLR_CYAN;
        else if (strcmp(sc->category, "Memory") == 0)    catClr = CLR_GREEN;
        else if (strcmp(sc->category, "Sync") == 0)      catClr = CLR_YELLOW;
        else if (strcmp(sc->category, "Object") == 0)    catClr = CLR_MAGENTA;
        else if (strcmp(sc->category, "Thread") == 0)    catClr = CLR_BLUE;
        else if (strcmp(sc->category, "Exception") == 0) catClr = CLR_RED;
        else                                             catClr = CLR_WHITE;

        printf("    | " CLR_DIM "%3d" CLR_RESET
               " | " CLR_WHITE "%-40s" CLR_RESET
               " | %s%-10s" CLR_RESET " |\n",
               sc->index, sc->name, catClr, sc->category);
    }

    printf(CLR_DIM
           "    +-----+------------------------------------------+"
           "------------+" CLR_RESET "\n");
    printf("\n");

    /* Notable absences */
    PRINT_SUBSECTION("Notable Absent Syscall Categories "
                     "(attack surface reduction):");
    printf("\n");
    PRINT_DETAIL("File I/O:        NtCreateFile, NtReadFile, NtWriteFile "
                 "- no filesystem access");
    PRINT_DETAIL("Registry:        NtCreateKey, NtSetValueKey "
                 "- no registry manipulation");
    PRINT_DETAIL("Process:         NtCreateProcessEx, NtTerminateProcess "
                 "- no process creation");
    PRINT_DETAIL("Network:         No Winsock/TDI calls "
                 "- no network communication");
    PRINT_DETAIL("Device I/O:      NtDeviceIoControlFile "
                 "- no hardware interaction");
    PRINT_DETAIL("Tokens/Security: NtAdjustPrivilegesToken "
                 "- no privilege escalation");
    PRINT_DETAIL("Named Pipes:     NtCreateNamedPipeFile "
                 "- no pipe communication");
    PRINT_DETAIL("Power:           NtSetSystemPowerState "
                 "- no power management");

    /*
     * 4d: SK Capabilities Access Control
     */
    PRINT_SECTION("Secure Kernel Capabilities Access Control");

    PRINT_SUBSECTION("Three access control modes gate trustlet "
                     "access to SK capabilities:");
    printf("\n");

    for (j = 0; j < SK_CAPABILITY_MODE_COUNT; j++) {
        const SK_CAPABILITY_MODE* mode = &g_sk_capability_modes[j];

        printf(CLR_CYAN "    [Mode %d] " CLR_WHITE "%s" CLR_RESET "\n",
               (int)(j + 1), mode->mode);
        PRINT_DETAIL("%s", mode->description);
        PRINT_DETAIL(CLR_YELLOW "Security: %s" CLR_RESET,
                     mode->securityImplication);
        printf("\n");
    }

    /*
     * 4e: Credential Guard IUM Interface Catalog
     */
    PRINT_SECTION("Credential Guard IUM Interface Catalog");

    PRINT_SUBSECTION("RPC interfaces exposed by LsaIso.exe within VTL1:");
    printf("\n");

    /* Check if LsaIso is active */
    {
        BOOL lsaiso_active = FALSE;
        for (i = 0; i < s->process_count; i++) {
            if (_stricmp(s->processes[i].imageNameA, "LsaIso.exe") == 0) {
                lsaiso_active = TRUE;
                break;
            }
        }

        if (lsaiso_active) {
            PRINT_OK("LsaIso.exe is active, the following interfaces "
                     "are operational:");
        } else {
            PRINT_WARN("LsaIso.exe is not running. Interfaces listed "
                       "for reference only:");
        }
    }

    printf("\n");

    printf(CLR_DIM
           "    +----+-------------------+"
           "----------------------------+----------------------+"
           CLR_RESET "\n");
    printf(CLR_WHITE
           "    | ## | %-17s | %-26s | %-20s |"
           CLR_RESET "\n",
           "Interface", "Purpose (short)", "VTL0 Caller DLL");
    printf(CLR_DIM
           "    +----+-------------------+"
           "----------------------------+----------------------+"
           CLR_RESET "\n");

    for (j = 0; j < CG_IUM_INTERFACE_COUNT; j++) {
        const CG_IUM_INTERFACE* iface = &g_credguard_ium_interfaces[j];
        char purposeShort[27];

        strncpy(purposeShort, iface->purpose, 26);
        purposeShort[26] = '\0';

        printf("    | " CLR_CYAN "%2d" CLR_RESET
               " | " CLR_WHITE "%-17s" CLR_RESET
               " | %-26s"
               " | " CLR_YELLOW "%-20s" CLR_RESET " |\n",
               (int)(j + 1), iface->name,
               purposeShort, iface->callerDll);
    }

    printf(CLR_DIM
           "    +----+-------------------+"
           "----------------------------+----------------------+"
           CLR_RESET "\n");
    printf("\n");

    /* Detailed interface descriptions */
    for (j = 0; j < CG_IUM_INTERFACE_COUNT; j++) {
        const CG_IUM_INTERFACE* iface = &g_credguard_ium_interfaces[j];
        printf(CLR_CYAN "    [%d] " CLR_WHITE "%s" CLR_RESET "\n",
               (int)(j + 1), iface->name);
        PRINT_DETAIL("%s", iface->purpose);
        PRINT_LABEL("  VTL0 Caller:", "%s", iface->callerDll);
        printf("\n");
    }
}


/* ================================================================
 * PHASE 5: SECURITY ASSESSMENT
 *
 * Scores the overall trustlet/IUM security posture and reports
 * all accumulated findings sorted by severity.
 * ================================================================ */

static void tl_phase5_assessment(TL_ANALYSIS_STATE* s)
{
    int i;
    int crit_count = 0, high_count = 0, med_count = 0;
    int low_count = 0, info_count = 0;
    const char* overall_rating;
    const char* overall_color;
    const char* severity_names[] = {
        "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    };
    const char* severity_colors[] = {
        CLR_BLUE, CLR_GREEN, CLR_YELLOW, CLR_RED, CLR_RED
    };

    PRINT_BANNER("SECURITY ASSESSMENT: IUM TRUSTLET POSTURE");

    /* Count findings by severity */
    for (i = 0; i < s->finding_count; i++) {
        switch (s->findings[i].severity) {
            case TL_SEV_CRITICAL: crit_count++; break;
            case TL_SEV_HIGH:     high_count++; break;
            case TL_SEV_MEDIUM:   med_count++;  break;
            case TL_SEV_LOW:      low_count++;  break;
            case TL_SEV_INFO:     info_count++; break;
        }
    }

    /* Determine overall rating */
    if (crit_count > 0) {
        overall_rating = "CRITICAL: VTL1 isolation compromised";
        overall_color = CLR_RED;
    } else if (high_count > 0) {
        overall_rating = "WEAK: Significant weaknesses in IUM posture";
        overall_color = CLR_RED;
    } else if (med_count > 0) {
        overall_rating = "MODERATE: Some hardening gaps present";
        overall_color = CLR_YELLOW;
    } else if (s->process_count > 0) {
        overall_rating = "STRONG: IUM trustlets properly isolated";
        overall_color = CLR_GREEN;
    } else {
        overall_rating = "NOT PRESENT: No IUM trustlets detected";
        overall_color = CLR_DIM;
    }

    PRINT_LABEL("Overall IUM Posture:", "%s%s" CLR_RESET,
                overall_color, overall_rating);
    printf("\n");

    /* Finding counts */
    PRINT_LABEL("  Critical findings:", CLR_RED "%d" CLR_RESET,
                crit_count);
    PRINT_LABEL("  High findings:", CLR_RED "%d" CLR_RESET,
                high_count);
    PRINT_LABEL("  Medium findings:", CLR_YELLOW "%d" CLR_RESET,
                med_count);
    PRINT_LABEL("  Low findings:", CLR_GREEN "%d" CLR_RESET,
                low_count);
    PRINT_LABEL("  Informational:", CLR_BLUE "%d" CLR_RESET,
                info_count);
    PRINT_LABEL("  Total findings:", CLR_WHITE "%d" CLR_RESET,
                s->finding_count);
    printf("\n");

    /* Report each finding, sorted by severity (highest first) */
    if (s->finding_count > 0) {
        PRINT_SECTION("Detailed Findings");

        /* Sort: Critical, then High, then Medium, Low, Info */
        {
            int sev;
            int finding_num = 0;

            for (sev = TL_SEV_CRITICAL; sev >= TL_SEV_INFO; sev--) {
                for (i = 0; i < s->finding_count; i++) {
                    if (s->findings[i].severity == (TL_SEVERITY)sev) {
                        finding_num++;

                        printf("%s    [%s] " CLR_WHITE "%s" CLR_RESET "\n",
                               severity_colors[sev],
                               severity_names[sev],
                               s->findings[i].title);
                        PRINT_DETAIL("%s", s->findings[i].detail);
                        printf("\n");
                    }
                }
            }
        }
    }

    /*
     * Summary of key security properties.
     */
    PRINT_SECTION("IUM Security Properties Summary");

    if (s->process_count > 0) {
        PRINT_LABEL("  IUM Trustlets Active:",
                    CLR_GREEN "Yes (%d processes)" CLR_RESET,
                    s->process_count);
    } else {
        PRINT_LABEL("  IUM Trustlets Active:", "%s",
                    CLR_DIM "No" CLR_RESET);
    }

    PRINT_LABEL("  Test Signing:", "%s",
                s->ci_queried
                    ? (s->test_signing
                       ? CLR_RED "ENABLED (attacker path)" CLR_RESET
                       : CLR_GREEN "Disabled" CLR_RESET)
                    : CLR_DIM "Unknown" CLR_RESET);

    PRINT_LABEL("  HVCI IUM Enforcement:", "%s",
                s->ci_queried
                    ? (s->hvci_ium_enabled
                       ? CLR_GREEN "Enabled" CLR_RESET
                       : CLR_YELLOW "Not enabled" CLR_RESET)
                    : CLR_DIM "Unknown" CLR_RESET);

    PRINT_LABEL("  Debug Mode:", "%s",
                s->ci_queried
                    ? (s->debug_mode
                       ? CLR_RED "Enabled" CLR_RESET
                       : CLR_GREEN "Disabled" CLR_RESET)
                    : CLR_DIM "Unknown" CLR_RESET);

    /* Credential Guard specific summary */
    {
        BOOL cg_active = FALSE;
        for (i = 0; i < s->process_count; i++) {
            if (_stricmp(s->processes[i].imageNameA, "LsaIso.exe") == 0) {
                cg_active = TRUE;
                break;
            }
        }

        PRINT_LABEL("  Credential Guard:", "%s",
                    cg_active
                        ? CLR_GREEN "Active (LsaIso.exe running)" CLR_RESET
                        : CLR_RED "Not active" CLR_RESET);
    }

    /* Allowed IUM syscalls */
    PRINT_LABEL("  IUM Syscall Surface:",
                CLR_CYAN "%d / ~480 (%.1f%% reduction)" CLR_RESET,
                (int)IUM_SYSCALL_COUNT,
                100.0 - ((double)IUM_SYSCALL_COUNT / 480.0 * 100.0));

    printf("\n");

    /*
     * Recommendations
     */
    PRINT_SECTION("Recommendations");

    if (s->test_signing) {
        PRINT_BAD("PRIORITY 1: Disable Test Signing immediately");
        PRINT_DETAIL("bcdedit /set testsigning off");
        PRINT_DETAIL("Test Signing provides a direct VTL1 code "
                     "execution path for attackers.");
    }

    if (s->debug_mode) {
        PRINT_WARN("PRIORITY 2: Disable debug mode");
        PRINT_DETAIL("bcdedit /set debug off");
        PRINT_DETAIL("Debug mode allows kernel debugger attachment "
                     "to IUM trustlets.");
    }

    if (s->process_count == 0) {
        PRINT_WARN("Enable Credential Guard and VBS");
        PRINT_DETAIL("Enable VBS via Group Policy or DISM to activate "
                     "IUM trustlet isolation.");
        PRINT_DETAIL("Credential Guard protects domain credentials "
                     "from memory scraping.");
    }

    if (s->ci_queried && !s->hvci_ium_enabled) {
        PRINT_WARN("Enable HVCI IUM enforcement");
        PRINT_DETAIL("HVCI IUM enforcement ensures trustlet code "
                     "integrity is validated by the hypervisor.");
    }

    PRINT_OK("Apply UEFI lock to prevent runtime disabling of VBS");
    PRINT_OK("Ensure Secure Boot is enabled to prevent boot-time "
             "attacks");
    PRINT_OK("Monitor for unexpected trustlet processes that could "
             "indicate test-signed IUM binaries");
}


/* ================================================================
 * PUBLIC ENTRY POINT
 * ================================================================ */

void vtlzero_trustlet_enumerate(void)
{
    TL_ANALYSIS_STATE state;

    /* Initialize */
    memset(&state, 0, sizeof(state));
    tl_init_console();

    PRINT_BANNER("VTLZero IUM Trustlet Enumeration & Analysis");
    PRINT_INFO("Analyzing Isolated User Mode (IUM) trustlet processes,");
    PRINT_INFO("signing policies, and communication channels.");
    printf("\n");

    /* Resolve NT API functions */
    PRINT_SUBSECTION("Resolving NT API functions from ntdll.dll");
    if (!tl_resolve_ntapi(&state)) {
        PRINT_BAD("Critical NT API resolution failure. Cannot continue.");
        return;
    }
    PRINT_OK("NT API functions resolved successfully");
    printf("\n");

    /* Execute all four analysis phases */
    tl_phase1_process_enumeration(&state);
    tl_phase2_trustlet_database(&state);
    tl_phase3_signing_policy(&state);
    tl_phase4_communication(&state);

    /* Security assessment (phase 5) */
    tl_phase5_assessment(&state);

    /* Final separator */
    printf(CLR_DIM
           "  =========================================================="
           CLR_RESET "\n");
    PRINT_INFO("IUM Trustlet analysis complete.");
    printf("\n");
}
