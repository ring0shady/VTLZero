/*
 * ntapi.h - NT API definitions for VTLZero VBS Enumeration
 *
 * Inline NT structures and function prototypes required for
 * NtQuerySystemInformation calls. Eliminates WDK dependency.
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 */

#ifndef VTLZERO_NTAPI_H
#define VTLZERO_NTAPI_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------
 * NTSTATUS helpers
 * ---------------------------------------------------------------- */
typedef LONG NTSTATUS;

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#endif

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#ifndef STATUS_NOT_IMPLEMENTED
#define STATUS_NOT_IMPLEMENTED  ((NTSTATUS)0xC0000002L)
#endif

#ifndef STATUS_INVALID_INFO_CLASS
#define STATUS_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003L)
#endif

#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED    ((NTSTATUS)0xC0000022L)
#endif

/* ----------------------------------------------------------------
 * SYSTEM_INFORMATION_CLASS - selected entries
 * ---------------------------------------------------------------- */
typedef enum _SYSTEM_INFORMATION_CLASS {
    SystemBasicInformation                  = 0,
    SystemCodeIntegrityInformation          = 103,
    SystemSecureBootInformation             = 145,
    SystemSecureBootPolicyInformation       = 146,
    SystemKernelDebuggerInformation         = 35,
    SystemKernelDebuggerInformationEx       = 149,
    SystemCodeIntegrityPolicyInformation    = 246,
} SYSTEM_INFORMATION_CLASS;

/* ----------------------------------------------------------------
 * SYSTEM_CODEINTEGRITY_INFORMATION
 *
 * Returned by NtQuerySystemInformation(SystemCodeIntegrityInformation).
 * CodeIntegrityOptions is a bitmask of CI flags.
 * ---------------------------------------------------------------- */
typedef struct _SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION, *PSYSTEM_CODEINTEGRITY_INFORMATION;

/*
 * CodeIntegrityOptions bit definitions.
 * These are the CODEINTEGRITY_OPTION_* values from the kernel.
 */
#define CODEINTEGRITY_OPTION_ENABLED                        0x0001
#define CODEINTEGRITY_OPTION_TESTSIGN                       0x0002
#define CODEINTEGRITY_OPTION_UMCI_ENABLED                   0x0004
#define CODEINTEGRITY_OPTION_UMCI_AUDITMODE_ENABLED         0x0008
#define CODEINTEGRITY_OPTION_UMCI_EXCLUSIONPATHS_ENABLED    0x0010
#define CODEINTEGRITY_OPTION_TEST_BUILD                     0x0020
#define CODEINTEGRITY_OPTION_PREPRODUCTION_BUILD            0x0040
#define CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED              0x0080
#define CODEINTEGRITY_OPTION_FLIGHT_BUILD                   0x0100
#define CODEINTEGRITY_OPTION_FLIGHTING_ENABLED              0x0200
#define CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED              0x0400
#define CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED    0x0800
#define CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED   0x1000
#define CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED               0x2000
#define CODEINTEGRITY_OPTION_WHQL_ENFORCEMENT_ENABLED       0x4000
#define CODEINTEGRITY_OPTION_WHQL_AUDITMODE_ENABLED         0x8000

/* ----------------------------------------------------------------
 * SYSTEM_SECUREBOOT_INFORMATION
 *
 * Returned by NtQuerySystemInformation(SystemSecureBootInformation).
 * ---------------------------------------------------------------- */
typedef struct _SYSTEM_SECUREBOOT_INFORMATION {
    BOOLEAN SecureBootEnabled;
    BOOLEAN SecureBootCapable;
} SYSTEM_SECUREBOOT_INFORMATION, *PSYSTEM_SECUREBOOT_INFORMATION;

/* ----------------------------------------------------------------
 * SYSTEM_KERNEL_DEBUGGER_INFORMATION
 *
 * Returned by NtQuerySystemInformation(SystemKernelDebuggerInformation).
 * ---------------------------------------------------------------- */
typedef struct _SYSTEM_KERNEL_DEBUGGER_INFORMATION {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
} SYSTEM_KERNEL_DEBUGGER_INFORMATION, *PSYSTEM_KERNEL_DEBUGGER_INFORMATION;

/* ----------------------------------------------------------------
 * NtQuerySystemInformation prototype
 * ---------------------------------------------------------------- */
typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID                    SystemInformation,
    ULONG                    SystemInformationLength,
    PULONG                   ReturnLength
);

/* ----------------------------------------------------------------
 * RtlGetVersion - get OS version without deprecation warnings
 * ---------------------------------------------------------------- */
typedef NTSTATUS (NTAPI *PFN_RtlGetVersion)(
    PRTL_OSVERSIONINFOW lpVersionInformation
);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_NTAPI_H */
