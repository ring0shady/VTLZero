/*
 * sysinfo.c - System Information Queries
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Queries OS version, administrator privileges, virtualization
 * state, CPU features, and Secure Boot configuration.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <intrin.h>       /* __cpuid on MSVC                    */

#include "sysinfo.h"
#include "output.h"
#include "ntapi.h"

/* ----------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------- */

/*
 * reg_read_string - Read a REG_SZ value from the registry.
 * Returns 1 on success, 0 on failure. The buffer is always
 * null-terminated.
 */
static int reg_read_string(HKEY root, const char *subkey,
                           const char *name, char *buf, DWORD bufsz)
{
    HKEY hk  = NULL;
    DWORD type = 0;
    DWORD cb   = bufsz - 1;
    LONG  rc;

    buf[0] = '\0';
    rc = RegOpenKeyExA(root, subkey, 0, KEY_READ, &hk);
    if (rc != ERROR_SUCCESS) return 0;

    rc = RegQueryValueExA(hk, name, NULL, &type, (LPBYTE)buf, &cb);
    RegCloseKey(hk);

    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        buf[0] = '\0';
        return 0;
    }
    buf[cb < bufsz ? cb : bufsz - 1] = '\0';
    return 1;
}

/*
 * Map Windows 10/11 build numbers to their release display names.
 * Only the most common builds are listed; unlisted builds fall
 * back to "Build NNNNN".
 */
static const char *build_to_release(DWORD build)
{
    /* Windows 11 */
    if (build >= 26100) return "Windows 11 24H2";
    if (build >= 22631) return "Windows 11 23H2";
    if (build >= 22621) return "Windows 11 22H2";
    if (build >= 22000) return "Windows 11 21H2";

    /* Windows 10 */
    if (build >= 19045) return "Windows 10 22H2";
    if (build >= 19044) return "Windows 10 21H2";
    if (build >= 19043) return "Windows 10 21H1";
    if (build >= 19042) return "Windows 10 20H2";
    if (build >= 19041) return "Windows 10 2004";
    if (build >= 18363) return "Windows 10 1909";
    if (build >= 18362) return "Windows 10 1903";
    if (build >= 17763) return "Windows 10 1809";
    if (build >= 17134) return "Windows 10 1803";
    if (build >= 16299) return "Windows 10 1709";
    if (build >= 15063) return "Windows 10 1703";
    if (build >= 14393) return "Windows 10 1607";
    if (build >= 10240) return "Windows 10 1507";

    /* Windows Server */
    if (build >= 20348) return "Windows Server 2022";
    if (build >= 17763) return "Windows Server 2019";

    return NULL;
}

/* ----------------------------------------------------------------
 * get_os_version
 * ---------------------------------------------------------------- */
int get_os_version(VtlzeroOsInfo *info)
{
    HMODULE hNtdll;
    PFN_RtlGetVersion pRtlGetVersion;
    RTL_OSVERSIONINFOW osvi;
    SYSTEM_INFO si;
    const char *release;

    if (!info) return 0;
    memset(info, 0, sizeof(*info));

    /* Use RtlGetVersion to bypass GetVersionEx manifest limits */
    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return 0;

    pRtlGetVersion = (PFN_RtlGetVersion)GetProcAddress(hNtdll,
                                                        "RtlGetVersion");
    if (!pRtlGetVersion) return 0;

    memset(&osvi, 0, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (!NT_SUCCESS(pRtlGetVersion(&osvi))) return 0;

    info->major = osvi.dwMajorVersion;
    info->minor = osvi.dwMinorVersion;
    info->build = osvi.dwBuildNumber;

    /* Architecture */
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        _snprintf(info->arch, sizeof(info->arch), "x64");
        break;
    case PROCESSOR_ARCHITECTURE_INTEL:
        _snprintf(info->arch, sizeof(info->arch), "x86");
        break;
#ifdef PROCESSOR_ARCHITECTURE_ARM64
    case PROCESSOR_ARCHITECTURE_ARM64:
        _snprintf(info->arch, sizeof(info->arch), "ARM64");
        break;
#endif
    default:
        _snprintf(info->arch, sizeof(info->arch), "Unknown");
        break;
    }

    /* Build string */
    _snprintf(info->build_string, sizeof(info->build_string),
              "Build %lu", (unsigned long)info->build);

    /* Friendly display name */
    release = build_to_release(info->build);
    if (release) {
        _snprintf(info->display_name, sizeof(info->display_name),
                  "%s (%s)", release, info->build_string);
    } else {
        _snprintf(info->display_name, sizeof(info->display_name),
                  "Windows %lu.%lu (%s)",
                  (unsigned long)info->major,
                  (unsigned long)info->minor,
                  info->build_string);
    }

    return 1;
}

/* ----------------------------------------------------------------
 * is_admin
 * ---------------------------------------------------------------- */
int is_admin(void)
{
    SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    PSID admin_group = NULL;
    BOOL is_member   = FALSE;

    if (!AllocateAndInitializeSid(&nt_authority, 2,
                                  SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0,
                                  &admin_group)) {
        return 0;
    }

    if (!CheckTokenMembership(NULL, admin_group, &is_member)) {
        is_member = FALSE;
    }

    FreeSid(admin_group);
    return is_member ? 1 : 0;
}

/* ----------------------------------------------------------------
 * get_cpu_info
 * ---------------------------------------------------------------- */
int get_cpu_info(VtlzeroCpuInfo *info)
{
#if defined(_M_IX86) || defined(_M_X64)
    int regs[4];         /* EAX, EBX, ECX, EDX */
    int max_extended;
    int i;

    if (!info) return 0;
    memset(info, 0, sizeof(*info));

    /* Vendor ID string (CPUID leaf 0) */
    __cpuid(regs, 0);
    memcpy(info->vendor_id + 0, &regs[1], 4);  /* EBX */
    memcpy(info->vendor_id + 4, &regs[3], 4);  /* EDX */
    memcpy(info->vendor_id + 8, &regs[2], 4);  /* ECX */
    info->vendor_id[12] = '\0';

    /* Hypervisor present bit (CPUID leaf 1, ECX bit 31) */
    __cpuid(regs, 1);
    info->hypervisor_present = (regs[2] & (1 << 31)) ? 1 : 0;

    /* Brand string (CPUID leaves 0x80000002 - 0x80000004) */
    __cpuid(regs, 0x80000000);
    max_extended = regs[0];

    if ((unsigned int)max_extended >= 0x80000004u) {
        char brand[48];
        int  leaf;
        char *dst;

        memset(brand, 0, sizeof(brand));
        dst = brand;
        for (leaf = 0x80000002; leaf <= 0x80000004; leaf++) {
            __cpuid(regs, leaf);
            memcpy(dst, regs, 16);
            dst += 16;
        }
        brand[47] = '\0';

        /* Trim leading spaces */
        dst = brand;
        while (*dst == ' ') dst++;
        _snprintf(info->brand_string, sizeof(info->brand_string),
                  "%s", dst);
    } else {
        /* Fallback: read from registry */
        reg_read_string(
            HKEY_LOCAL_MACHINE,
            "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
            "ProcessorNameString",
            info->brand_string,
            sizeof(info->brand_string));
    }

    /* Trim trailing spaces from brand string */
    i = (int)strlen(info->brand_string);
    while (i > 0 && info->brand_string[i - 1] == ' ') {
        info->brand_string[--i] = '\0';
    }

    return 1;
#else
    /* ARM or other: read from registry */
    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    info->hypervisor_present = 0;
    reg_read_string(
        HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString",
        info->brand_string,
        sizeof(info->brand_string));
    return (info->brand_string[0] != '\0') ? 1 : 0;
#endif
}

/* ----------------------------------------------------------------
 * is_virtual_machine
 * ---------------------------------------------------------------- */

/*
 * Known hypervisor ID strings returned by CPUID leaf 0x40000000.
 * Each signature is exactly 12 bytes (3 x 32-bit registers: EBX ECX EDX).
 */
typedef struct {
    const char *signature;
    const char *name;
} HypervisorSig;

static const HypervisorSig s_hv_sigs[] = {
    { "Microsoft Hv", "Hyper-V"     },
    { "VMwareVMware", "VMware"      },
    { "VBoxVBoxVBox", "VirtualBox"  },
    { "KVMKVMKVM",    "KVM/QEMU"   },
    { "XenVMMXenVMM", "Xen"        },
    { "pabortalibvi", "Parallels"   },
    { "TCGTCGTCGTCG", "QEMU (TCG)" },
    { "bhyve bhyve ", "bhyve"       },
    { NULL, NULL }
};

int is_virtual_machine(VtlzeroVmInfo *info)
{
    char manufacturer[128];
    char product_name[128];
    int  found = 0;

    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    _snprintf(info->hypervisor_name, sizeof(info->hypervisor_name), "None");

#if defined(_M_IX86) || defined(_M_X64)
    /* Method 1: CPUID hypervisor bit + vendor leaf */
    {
        int regs[4];
        __cpuid(regs, 1);
        if (regs[2] & (1 << 31)) {
            char hv_id[13];
            const HypervisorSig *sig;

            __cpuid(regs, 0x40000000);
            memcpy(hv_id + 0, &regs[1], 4); /* EBX */
            memcpy(hv_id + 4, &regs[2], 4); /* ECX */
            memcpy(hv_id + 8, &regs[3], 4); /* EDX */
            hv_id[12] = '\0';

            for (sig = s_hv_sigs; sig->signature != NULL; sig++) {
                if (memcmp(hv_id, sig->signature,
                           strlen(sig->signature)) == 0) {
                    _snprintf(info->hypervisor_name,
                              sizeof(info->hypervisor_name),
                              "%s", sig->name);
                    info->is_vm = 1;
                    return 1;
                }
            }

            /* Unknown hypervisor, but the bit is set */
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name),
                      "Unknown (%.12s)", hv_id);
            info->is_vm = 1;
            return 1;
        }
    }
#endif

    /* Method 2: SMBIOS data via registry */
    if (reg_read_string(HKEY_LOCAL_MACHINE,
                        "HARDWARE\\DESCRIPTION\\System\\BIOS",
                        "SystemManufacturer",
                        manufacturer, sizeof(manufacturer))) {
        if (_strnicmp(manufacturer, "VMware",          6) == 0 ||
            _strnicmp(manufacturer, "innotek",         7) == 0 ||
            _strnicmp(manufacturer, "Oracle",          6) == 0 ||
            _strnicmp(manufacturer, "QEMU",            4) == 0 ||
            _strnicmp(manufacturer, "Xen",             3) == 0 ||
            _strnicmp(manufacturer, "Microsoft",       9) == 0 ||
            _strnicmp(manufacturer, "Parallels",       9) == 0) {
            found = 1;
        }
    }

    if (!found && reg_read_string(HKEY_LOCAL_MACHINE,
                        "HARDWARE\\DESCRIPTION\\System\\BIOS",
                        "SystemProductName",
                        product_name, sizeof(product_name))) {
        if (strstr(product_name, "Virtual")  != NULL ||
            strstr(product_name, "VMware")   != NULL ||
            strstr(product_name, "VirtualBox") != NULL ||
            strstr(product_name, "QEMU")     != NULL ||
            strstr(product_name, "HVM")      != NULL ||
            strstr(product_name, "KVM")      != NULL) {
            found = 1;
        }
    }

    if (found) {
        info->is_vm = 1;

        /* Best-effort name from manufacturer */
        if (_strnicmp(manufacturer, "VMware", 6) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "VMware");
        } else if (_strnicmp(manufacturer, "innotek", 7) == 0 ||
                   _strnicmp(manufacturer, "Oracle",  6) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "VirtualBox");
        } else if (_strnicmp(manufacturer, "QEMU", 4) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "QEMU/KVM");
        } else if (_strnicmp(manufacturer, "Microsoft", 9) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "Hyper-V");
        } else if (_strnicmp(manufacturer, "Xen", 3) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "Xen");
        } else if (_strnicmp(manufacturer, "Parallels", 9) == 0) {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "Parallels");
        } else {
            _snprintf(info->hypervisor_name,
                      sizeof(info->hypervisor_name), "Unknown VM");
        }
        return 1;
    }

    /* Not a VM */
    info->is_vm = 0;
    return 1;
}

/* ----------------------------------------------------------------
 * get_secure_boot_state
 * ---------------------------------------------------------------- */
int get_secure_boot_state(VtlzeroSecureBoot *info)
{
    HMODULE hNtdll;
    PFN_NtQuerySystemInformation pNtQuery;
    SYSTEM_SECUREBOOT_INFORMATION sb;
    NTSTATUS status;

    if (!info) return 0;
    memset(info, 0, sizeof(*info));

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return 0;

    pNtQuery = (PFN_NtQuerySystemInformation)GetProcAddress(
                   hNtdll, "NtQuerySystemInformation");
    if (!pNtQuery) return 0;

    memset(&sb, 0, sizeof(sb));
    status = pNtQuery(SystemSecureBootInformation,
                      &sb, sizeof(sb), NULL);

    if (!NT_SUCCESS(status)) {
        /*
         * Access denied is common on non-UEFI or older systems.
         * Fall back to registry / firmware variable.
         */
        DWORD val  = 0;
        DWORD size = sizeof(val);
        HKEY  hk   = NULL;

        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                0, KEY_READ, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "UEFISecureBootEnabled",
                    NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
                info->enabled = (val != 0) ? 1 : 0;
                info->capable = 1;
            }
            RegCloseKey(hk);
            return 1;
        }

        return 0;
    }

    info->enabled = sb.SecureBootEnabled ? 1 : 0;
    info->capable = sb.SecureBootCapable ? 1 : 0;
    return 1;
}

/* ----------------------------------------------------------------
 * print_system_info_header
 * ---------------------------------------------------------------- */
void print_system_info_header(void)
{
    VtlzeroOsInfo     os;
    VtlzeroCpuInfo    cpu;
    VtlzeroVmInfo     vm;
    VtlzeroSecureBoot sb;
    int admin;
    char hostname[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD hostname_sz = sizeof(hostname);

    print_header("SYSTEM INFORMATION");

    /* Hostname */
    if (GetComputerNameA(hostname, &hostname_sz)) {
        print_status("Hostname", hostname, STATUS_INFO);
    }

    /* OS version */
    if (get_os_version(&os)) {
        print_status("Operating System", os.display_name, STATUS_INFO);
        print_status("Architecture", os.arch, STATUS_INFO);
    } else {
        print_status("Operating System", "Detection failed", STATUS_PARTIAL);
    }

    /* CPU */
    if (get_cpu_info(&cpu)) {
        print_status("Processor", cpu.brand_string, STATUS_INFO);
    }

    /* Admin check */
    admin = is_admin();
    print_status("Privileges",
                 admin ? "Administrator (elevated)" : "Standard user",
                 admin ? STATUS_SECURE : STATUS_PARTIAL);
    if (!admin) {
        print_finding("MEDIUM", "Not running as Administrator",
                      "Many VBS queries require elevation. "
                      "Results may be incomplete. "
                      "Re-run as Administrator for full assessment.");
    }

    /* VM detection */
    if (is_virtual_machine(&vm)) {
        if (vm.is_vm) {
            char vm_msg[128];
            _snprintf(vm_msg, sizeof(vm_msg),
                      "Virtual Machine (%s)", vm.hypervisor_name);
            print_status("Environment", vm_msg, STATUS_INFO);
        } else {
            print_status("Environment", "Bare Metal", STATUS_INFO);
        }
    }

    /* Secure Boot */
    if (get_secure_boot_state(&sb)) {
        if (sb.enabled) {
            print_status("Secure Boot", "Enabled", STATUS_SECURE);
        } else if (sb.capable) {
            print_status("Secure Boot", "Capable but Disabled",
                         STATUS_VULNERABLE);
        } else {
            print_status("Secure Boot", "Not Supported",
                         STATUS_VULNERABLE);
        }
    } else {
        print_status("Secure Boot", "Query failed", STATUS_PARTIAL);
    }

    print_separator();
}
