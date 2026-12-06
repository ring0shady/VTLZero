/*
 * sysinfo.h - System Information Queries
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Provides functions to query the host system's identity,
 * privilege level, virtualization state, and firmware
 * configuration relevant to VBS assessment.
 */

#ifndef VTLZERO_SYSINFO_H
#define VTLZERO_SYSINFO_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------
 * Data structures
 * ---------------------------------------------------------------- */

typedef struct vtlzero_os_info {
    DWORD major;
    DWORD minor;
    DWORD build;
    char  display_name[128];   /* "Windows 11 23H2"                */
    char  build_string[64];    /* "Build 22631"                    */
    char  arch[16];            /* "x64", "x86", "ARM64"           */
} VtlzeroOsInfo;

typedef struct vtlzero_vm_info {
    int  is_vm;
    char hypervisor_name[64];  /* "Hyper-V", "VMware", "None" ... */
} VtlzeroVmInfo;

typedef struct vtlzero_cpu_info {
    char brand_string[64];     /* Full processor brand string      */
    char vendor_id[16];        /* "GenuineIntel", "AuthenticAMD"   */
    int  hypervisor_present;   /* CPUID ECX.31 (hypervisor bit)    */
} VtlzeroCpuInfo;

typedef struct vtlzero_secureboot {
    int enabled;
    int capable;
} VtlzeroSecureBoot;

/* ----------------------------------------------------------------
 * Query functions
 *
 * Each function fills the provided struct and returns 1 on success,
 * 0 on failure. Fields are zero-initialized on failure.
 * ---------------------------------------------------------------- */

/*
 * get_os_version - Windows version, build number, and architecture.
 * Uses RtlGetVersion (ntdll) to bypass the deprecated
 * GetVersionEx manifest-dependency requirement.
 */
int get_os_version(VtlzeroOsInfo *info);

/*
 * is_admin - Check whether the current process token belongs to
 * the Administrators group (i.e., running elevated).
 * Returns 1 if admin, 0 otherwise.
 */
int is_admin(void);

/*
 * is_virtual_machine - Detect VMware, Hyper-V, VirtualBox, QEMU/KVM,
 * and other hypervisors via CPUID and SMBIOS registry heuristics.
 */
int is_virtual_machine(VtlzeroVmInfo *info);

/*
 * get_cpu_info - Processor brand string, vendor ID, and
 * hypervisor-present flag via CPUID.
 */
int get_cpu_info(VtlzeroCpuInfo *info);

/*
 * get_secure_boot_state - Query UEFI Secure Boot status via
 * NtQuerySystemInformation(SystemSecureBootInformation).
 */
int get_secure_boot_state(VtlzeroSecureBoot *info);

/*
 * print_system_info_header - Collect all system metadata and
 * print a formatted summary block using the output module.
 * Call after output_init() and before command dispatch.
 */
void print_system_info_header(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_SYSINFO_H */
