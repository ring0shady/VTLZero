/*
 * vbs_state.c - VBS Enumeration Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Comprehensive enumeration of Windows Virtualization-Based Security
 * posture using NT kernel APIs, firmware variables, and registry queries.
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 vbs_state.c /link advapi32.lib kernel32.lib
 *
 * For standalone test binary, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE vbs_state.c /link advapi32.lib kernel32.lib
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>

#include "ntapi.h"
#include "vbs_state.h"

/* ================================================================
 * Console color helpers
 * ================================================================ */

#define CLR_RESET   "\033[0m"
#define CLR_RED     "\033[1;31m"
#define CLR_GREEN   "\033[1;32m"
#define CLR_YELLOW  "\033[1;33m"
#define CLR_CYAN    "\033[1;36m"
#define CLR_WHITE   "\033[1;37m"
#define CLR_DIM     "\033[0;90m"
#define CLR_MAGENTA "\033[1;35m"

static void enable_vt_processing(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  mode = 0;

    if (hOut == INVALID_HANDLE_VALUE)
        return;

    if (!GetConsoleMode(hOut, &mode))
        return;

    mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, mode);
}

/* ================================================================
 * Output formatting helpers
 * ================================================================ */

static void vbs_print_banner(void)
{
    printf("\n");
    printf(CLR_CYAN
        "  ╔══════════════════════════════════════════════════════════════╗\n"
        "  ║                                                            ║\n"
        "  ║   ██╗   ██╗████████╗██╗     ███████╗███████╗██████╗  ██████╗  ║\n"
        "  ║   ██║   ██║╚══██╔══╝██║     ╚══███╔╝██╔════╝██╔══██╗██╔═══██╗║\n"
        "  ║   ██║   ██║   ██║   ██║       ███╔╝ █████╗  ██████╔╝██║   ██║║\n"
        "  ║   ╚██╗ ██╔╝   ██║   ██║      ███╔╝  ██╔══╝  ██╔══██╗██║   ██║║\n"
        "  ║    ╚████╔╝    ██║   ███████╗███████╗███████╗██║  ██║╚██████╔╝║\n"
        "  ║     ╚═══╝     ╚═╝   ╚══════╝╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝║\n"
        "  ║                                                            ║\n"
        "  ║          VBS Enumeration Module  v1.0                      ║\n"
        "  ║          Windows Virtualization-Based Security Recon        ║\n"
        "  ║                                                            ║\n"
        "  ╚══════════════════════════════════════════════════════════════╝\n"
        CLR_RESET "\n");
}

static void print_section(const char *title)
{
    printf("\n" CLR_WHITE "  [*] %-58s" CLR_RESET "\n", title);
    printf(CLR_DIM "  ----------------------------------------------------------------" CLR_RESET "\n");
}

static void print_status_enabled(const char *label, const char *detail)
{
    printf("      " CLR_GREEN "[ENABLED]  " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_status_running(const char *label, const char *detail)
{
    printf("      " CLR_GREEN "[RUNNING]  " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_status_disabled(const char *label, const char *detail)
{
    printf("      " CLR_RED   "[DISABLED] " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_status_partial(const char *label, const char *detail)
{
    printf("      " CLR_YELLOW "[PARTIAL]  " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_status_info(const char *label, const char *detail)
{
    printf("      " CLR_CYAN  "[INFO]     " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_status_error(const char *label, const char *detail)
{
    printf("      " CLR_MAGENTA "[ERROR]    " CLR_RESET "%-22s %s" CLR_DIM " %s" CLR_RESET "\n",
           label, CLR_DIM, detail);
}

static void print_implication(const char *text)
{
    printf("      " CLR_DIM "  -> %s" CLR_RESET "\n", text);
}

/* ================================================================
 * NT API dynamic resolution
 * ================================================================ */

typedef struct _NTAPI_STATE {
    HMODULE                     hNtdll;
    PFN_NtQuerySystemInformation pNtQuerySystemInformation;
    PFN_RtlGetVersion           pRtlGetVersion;
    BOOL                        bLoaded;
} NTAPI_STATE;

static NTAPI_STATE g_nt = { 0 };

static BOOL load_ntapi(void)
{
    if (g_nt.bLoaded)
        return TRUE;

    g_nt.hNtdll = GetModuleHandleA("ntdll.dll");
    if (!g_nt.hNtdll) {
        g_nt.hNtdll = LoadLibraryA("ntdll.dll");
        if (!g_nt.hNtdll)
            return FALSE;
    }

    g_nt.pNtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(g_nt.hNtdll, "NtQuerySystemInformation");

    g_nt.pRtlGetVersion = (PFN_RtlGetVersion)
        GetProcAddress(g_nt.hNtdll, "RtlGetVersion");

    g_nt.bLoaded = TRUE;
    return TRUE;
}

/* ================================================================
 * Registry helpers
 * ================================================================ */

static BOOL reg_read_dword(HKEY hRoot, const char *subkey, const char *value, DWORD *out)
{
    HKEY  hKey   = NULL;
    DWORD cbData = sizeof(DWORD);
    DWORD dwType = 0;
    LONG  rc;

    rc = RegOpenKeyExA(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    rc = RegQueryValueExA(hKey, value, NULL, &dwType, (LPBYTE)out, &cbData);
    RegCloseKey(hKey);

    if (rc != ERROR_SUCCESS || dwType != REG_DWORD)
        return FALSE;

    return TRUE;
}

static BOOL reg_key_exists(HKEY hRoot, const char *subkey)
{
    HKEY hKey = NULL;
    LONG rc = RegOpenKeyExA(hRoot, subkey, 0, KEY_READ, &hKey);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return TRUE;
    }
    return FALSE;
}

/* ================================================================
 * Elevation check
 * ================================================================ */

static BOOL is_elevated(void)
{
    BOOL   fElevated = FALSE;
    HANDLE hToken    = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD           cbSize = sizeof(elev);
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &cbSize)) {
            fElevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }
    return fElevated;
}

/* ================================================================
 * CHECK 1: VBS Status
 *
 * DeviceGuard registry key:
 *   EnableVirtualizationBasedSecurity:
 *     0 = disabled, 1 = enabled with UEFI lock,
 *     2 = enabled without lock, 3 = enabled (not configured)
 *
 * VirtualizationBasedSecurityStatus (WMI-populated):
 *     0 = not configured, 1 = enabled but not running, 2 = running
 * ================================================================ */

static void check_vbs_status(void)
{
    DWORD dwEnable = 0;
    DWORD dwStatus = 0;
    BOOL  bEnable, bStatus;
    const char *regpath = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";

    print_section("VIRTUALIZATION-BASED SECURITY (VBS)");

    bEnable = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "EnableVirtualizationBasedSecurity", &dwEnable);
    bStatus = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "VirtualizationBasedSecurityStatus", &dwStatus);

    if (!bEnable && !bStatus) {
        print_status_disabled("VBS", "Not configured on this system");
        print_implication("VTL1 is not active. No hypervisor-backed isolation.");
        return;
    }

    if (bEnable) {
        switch (dwEnable) {
        case 0:
            print_status_disabled("VBS Policy", "Explicitly disabled via policy");
            print_implication("VBS can be enabled via Group Policy or registry.");
            break;
        case 1:
            print_status_enabled("VBS Policy", "Enabled with UEFI lock");
            print_implication("Cannot be disabled without clearing Secure Boot vars.");
            break;
        case 2:
            print_status_partial("VBS Policy", "Enabled without UEFI lock");
            print_implication("Can be disabled without firmware intervention.");
            break;
        default:
            print_status_info("VBS Policy", "Unknown enable value");
            break;
        }
    }

    if (bStatus) {
        switch (dwStatus) {
        case 0:
            print_status_disabled("VBS Runtime", "Not running");
            print_implication("Hypervisor not enforcing VBS despite policy.");
            break;
        case 1:
            print_status_partial("VBS Runtime", "Enabled but NOT running");
            print_implication("Policy set but hypervisor isolation not active. Reboot may be needed.");
            break;
        case 2:
            print_status_running("VBS Runtime", "Running with hypervisor enforcement");
            print_implication("Full VTL1 isolation active. Direct kernel attacks restricted.");
            break;
        default:
            print_status_info("VBS Runtime", "Unknown status value");
            break;
        }
    }
}

/* ================================================================
 * CHECK 2: HVCI (Hypervisor-Enforced Code Integrity)
 * ================================================================ */

static void check_hvci(void)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    ULONG    cbRet = 0;
    NTSTATUS status;
    DWORD    dwHvci = 0;
    BOOL     bReg;
    const char *regpath = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity";

    print_section("HVCI (HYPERVISOR-ENFORCED CODE INTEGRITY)");

    /* Registry check */
    bReg = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "Enabled", &dwHvci);

    /* NtQuerySystemInformation check */
    if (g_nt.pNtQuerySystemInformation) {
        memset(&ci, 0, sizeof(ci));
        ci.Length = sizeof(ci);

        status = g_nt.pNtQuerySystemInformation(
            SystemCodeIntegrityInformation, &ci, sizeof(ci), &cbRet);

        if (NT_SUCCESS(status)) {
            if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
                print_status_running("HVCI (Kernel)", "Hypervisor protecting kernel code integrity");
                print_implication("Unsigned kernel code execution blocked. Kernel exploits significantly harder.");
            } else {
                print_status_disabled("HVCI (Kernel)", "Not enforced by hypervisor");
                print_implication("Kernel-mode code integrity relies on software CI only.");
            }

            if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED) {
                print_status_enabled("HVCI Strict Mode", "Strict kernel CI enforcement");
                print_implication("All kernel code must be WHQL-signed. No exceptions.");
            }

            if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED) {
                print_status_partial("HVCI Audit Mode", "Logging violations but NOT blocking");
                print_implication("Unsigned kernel code runs but is logged. Audit-to-enforce transition possible.");
            }

            if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED) {
                print_status_enabled("IUM (Isolated User Mode)", "VTL1 user-mode processes active");
                print_implication("Trustlets running in secure world. Credential Guard likely active.");
            }

            /* Raw value for analysis */
            printf("      " CLR_DIM "[RAW]      CodeIntegrityOptions = 0x%08lX" CLR_RESET "\n",
                   ci.CodeIntegrityOptions);
        } else {
            print_status_error("HVCI Query", "NtQuerySystemInformation failed");
            if (status == STATUS_ACCESS_DENIED)
                print_implication("Access denied. Run as Administrator for full results.");
        }
    }

    if (bReg) {
        if (dwHvci)
            print_status_enabled("HVCI Registry", "Policy configured to enable HVCI");
        else
            print_status_disabled("HVCI Registry", "Policy set to disabled");
    }
}

/* ================================================================
 * CHECK 3: Credential Guard
 * ================================================================ */

static void check_credential_guard(void)
{
    DWORD dwLsaCfg = 0;
    DWORD dwCgStatus = 0;
    BOOL  bLsa, bCgStatus;
    const char *regpath = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard";
    const char *lsa_path = "SYSTEM\\CurrentControlSet\\Control\\Lsa";

    print_section("CREDENTIAL GUARD");

    bLsa = reg_read_dword(HKEY_LOCAL_MACHINE, lsa_path, "LsaCfgFlags", &dwLsaCfg);
    bCgStatus = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "Enabled", &dwCgStatus);

    if (bCgStatus && dwCgStatus) {
        print_status_running("Credential Guard", "LSA secrets isolated in VTL1");
        print_implication("NTLM hashes, Kerberos TGTs protected. Mimikatz sekurlsa:: blocked.");
    } else {
        print_status_disabled("Credential Guard", "Not active");
        print_implication("LSA secrets in VTL0 process memory. Standard credential dumping viable.");
    }

    if (bLsa) {
        switch (dwLsaCfg) {
        case 0:
            print_status_disabled("LsaCfgFlags", "Credential Guard disabled via policy");
            break;
        case 1:
            print_status_enabled("LsaCfgFlags", "Enabled with UEFI lock");
            print_implication("Cannot disable CG without clearing Secure Boot variables.");
            break;
        case 2:
            print_status_partial("LsaCfgFlags", "Enabled without UEFI lock");
            print_implication("CG can be disabled via registry edit + reboot.");
            break;
        default:
            print_status_info("LsaCfgFlags", "Unknown configuration value");
            break;
        }
    }

    /* Check for lsaiso.exe (Credential Guard isolated LSA process) */
    {
        HANDLE         hSnap;
        PROCESSENTRY32 pe32;
        BOOL           bLsaIso = FALSE;

        hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            pe32.dwSize = sizeof(pe32);
            if (Process32First(hSnap, &pe32)) {
                do {
                    if (_stricmp(pe32.szExeFile, "lsaiso.exe") == 0) {
                        bLsaIso = TRUE;
                        break;
                    }
                } while (Process32Next(hSnap, &pe32));
            }
            CloseHandle(hSnap);
        }

        if (bLsaIso) {
            print_status_running("lsaiso.exe", "Isolated LSA process confirmed in process list");
            print_implication("VTL1 trustlet actively protecting credentials.");
        } else {
            print_status_disabled("lsaiso.exe", "Not found in process list");
            print_implication("No isolated LSA detected. CG may not be truly active.");
        }
    }
}

/* ================================================================
 * CHECK 4: Secure Boot
 * ================================================================ */

static void check_secure_boot(void)
{
    SYSTEM_SECUREBOOT_INFORMATION sbi;
    ULONG    cbRet  = 0;
    NTSTATUS status;
    BOOL     bNtOk  = FALSE;

    print_section("SECURE BOOT");

    /* Method 1: NtQuerySystemInformation */
    if (g_nt.pNtQuerySystemInformation) {
        memset(&sbi, 0, sizeof(sbi));

        status = g_nt.pNtQuerySystemInformation(
            SystemSecureBootInformation, &sbi, sizeof(sbi), &cbRet);

        if (NT_SUCCESS(status)) {
            bNtOk = TRUE;

            if (sbi.SecureBootEnabled) {
                print_status_enabled("Secure Boot", "UEFI Secure Boot is ON");
                print_implication("Boot chain validated. Unsigned bootloaders/drivers rejected at boot.");
            } else {
                print_status_disabled("Secure Boot", "UEFI Secure Boot is OFF");
                print_implication("Boot chain unvalidated. Bootkits and unsigned boot drivers possible.");
            }

            if (sbi.SecureBootCapable) {
                print_status_info("SB Capable", "Firmware supports Secure Boot");
            } else {
                print_status_info("SB Capable", "Firmware may not support Secure Boot");
            }
        }
    }

    /* Method 2: GetFirmwareEnvironmentVariable (requires SE_SYSTEM_ENVIRONMENT_NAME) */
    if (!bNtOk) {
        BYTE  bSecureBoot = 0;
        DWORD cbRead;

        /*
         * EFI variable {8BE4DF61-93CA-11D2-AA0D-00E098032B8C}:SecureBoot
         * Returns 1 byte: 0 = disabled, 1 = enabled.
         */
        cbRead = GetFirmwareEnvironmentVariableA(
            "SecureBoot",
            "{8be4df61-93ca-11d2-aa0d-00e098032b8c}",
            &bSecureBoot,
            sizeof(bSecureBoot));

        if (cbRead > 0) {
            if (bSecureBoot) {
                print_status_enabled("Secure Boot (FW)", "Firmware variable confirms SB ON");
                print_implication("Boot chain validated via UEFI.");
            } else {
                print_status_disabled("Secure Boot (FW)", "Firmware variable confirms SB OFF");
                print_implication("Boot chain unvalidated.");
            }
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_INVALID_FUNCTION) {
                print_status_info("Secure Boot", "System booted in Legacy BIOS mode (no UEFI)");
                print_implication("Secure Boot not applicable. BIOS boot has no chain of trust.");
            } else if (err == ERROR_ACCESS_DENIED) {
                print_status_error("Secure Boot (FW)", "Access denied. Requires elevation.");
            } else {
                print_status_error("Secure Boot (FW)", "Could not query firmware variable");
            }
        }
    }
}

/* ================================================================
 * CHECK 5: VTL (Virtual Trust Level) Configuration
 * ================================================================ */

static void check_vtl_config(void)
{
    DWORD dwVbsStatus = 0;
    BOOL  bSecureKernel = FALSE;

    print_section("VIRTUAL TRUST LEVEL (VTL) CONFIGURATION");

    /* VTL0 is always present */
    print_status_running("VTL0 (Normal World)", "Standard NT kernel and user mode");
    print_implication("All normal processes execute here.");

    /* VTL1 presence inferred from VBS running status */
    if (reg_read_dword(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            "VirtualizationBasedSecurityStatus", &dwVbsStatus) && dwVbsStatus == 2) {
        print_status_running("VTL1 (Secure World)", "Secure kernel active, isolated from VTL0");
        print_implication("Trustlets (IUM processes) executing in VTL1. VTL0-to-VTL1 boundary enforced.");
    } else {
        /* Also check for securekernel.exe */
        HANDLE         hSnap;
        PROCESSENTRY32 pe32;

        hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            pe32.dwSize = sizeof(pe32);
            if (Process32First(hSnap, &pe32)) {
                do {
                    if (_stricmp(pe32.szExeFile, "securekernel.exe") == 0) {
                        bSecureKernel = TRUE;
                        break;
                    }
                } while (Process32Next(hSnap, &pe32));
            }
            CloseHandle(hSnap);
        }

        if (bSecureKernel) {
            print_status_running("VTL1 (Secure World)", "Secure kernel detected in process list");
            print_implication("VTL1 appears active despite registry not confirming.");
        } else {
            print_status_disabled("VTL1 (Secure World)", "Not active");
            print_implication("No VTL1 isolation. All kernel memory accessible from VTL0.");
        }
    }

    /* Check required security properties for VTL activation */
    {
        DWORD dwReq = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                "RequireMicrosoftSignedBootChain", &dwReq) && dwReq) {
            print_status_enabled("MS Signed Boot Chain", "Required for VBS activation");
        }
    }
}

/* ================================================================
 * CHECK 6: Secure Kernel Presence
 * ================================================================ */

static void check_secure_kernel(void)
{
    HANDLE         hSnap;
    PROCESSENTRY32 pe32;
    BOOL           bSecKernel   = FALSE;
    BOOL           bLsaIso      = FALSE;
    BOOL           bBioIso      = FALSE;
    BOOL           bKeyIso      = FALSE;
    int            nTrustlets   = 0;

    print_section("SECURE KERNEL AND TRUSTLETS");

    hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        print_status_error("Process Snapshot", "Failed to create process snapshot");
        return;
    }

    pe32.dwSize = sizeof(pe32);
    if (Process32First(hSnap, &pe32)) {
        do {
            if (_stricmp(pe32.szExeFile, "securekernel.exe") == 0)
                bSecKernel = TRUE;
            else if (_stricmp(pe32.szExeFile, "lsaiso.exe") == 0)
                { bLsaIso = TRUE; nTrustlets++; }
            else if (_stricmp(pe32.szExeFile, "bioiso.exe") == 0)
                { bBioIso = TRUE; nTrustlets++; }
            else if (_stricmp(pe32.szExeFile, "keyiso.exe") == 0)
                { bKeyIso = TRUE; nTrustlets++; }
        } while (Process32Next(hSnap, &pe32));
    }
    CloseHandle(hSnap);

    if (bSecKernel) {
        print_status_running("securekernel.exe", "VTL1 secure kernel loaded and running");
        print_implication("Hypervisor-backed isolation active. VTL1 managing secure memory.");
    } else {
        print_status_disabled("securekernel.exe", "Not found in process list");
        print_implication("No secure kernel. VBS may not be fully operational.");
    }

    if (bLsaIso) {
        print_status_running("lsaiso.exe", "Credential Guard trustlet running in VTL1");
    }
    if (bBioIso) {
        print_status_running("bioiso.exe", "Biometric isolation trustlet running in VTL1");
    }
    if (bKeyIso) {
        print_status_running("keyiso.exe", "Key isolation trustlet running in VTL1");
    }

    if (nTrustlets > 0) {
        char buf[64];
        sprintf(buf, "%d VTL1 trustlet(s) detected", nTrustlets);
        print_status_info("Trustlet Count", buf);
    } else {
        print_status_info("Trustlet Count", "No VTL1 trustlets detected");
    }
}

/* ================================================================
 * CHECK 7: UEFI Lock Status
 * ================================================================ */

static void check_uefi_lock(void)
{
    DWORD dwEnable = 0;
    DWORD dwLsa    = 0;
    BOOL  bVbsLock = FALSE;
    BOOL  bCgLock  = FALSE;

    print_section("UEFI LOCK STATUS");

    if (reg_read_dword(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            "EnableVirtualizationBasedSecurity", &dwEnable)) {
        if (dwEnable == 1) {
            bVbsLock = TRUE;
            print_status_enabled("VBS UEFI Lock", "VBS locked via UEFI Secure Boot variables");
            print_implication("Disabling VBS requires clearing SB vars from firmware setup.");
        } else if (dwEnable == 2) {
            print_status_disabled("VBS UEFI Lock", "VBS enabled WITHOUT UEFI lock");
            print_implication("VBS can be disabled via registry + reboot. No firmware persistence.");
        }
    } else {
        print_status_info("VBS UEFI Lock", "VBS not configured; UEFI lock not applicable");
    }

    if (reg_read_dword(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            "LsaCfgFlags", &dwLsa)) {
        if (dwLsa == 1) {
            bCgLock = TRUE;
            print_status_enabled("CG UEFI Lock", "Credential Guard locked via UEFI");
            print_implication("CG requires firmware intervention to disable.");
        } else if (dwLsa == 2) {
            print_status_disabled("CG UEFI Lock", "Credential Guard NOT locked via UEFI");
            print_implication("CG can be disabled from OS without firmware access.");
        }
    }

    if (bVbsLock && bCgLock) {
        print_implication("Both VBS and CG are firmware-locked. Full disablement requires physical access.");
    }
}

/* ================================================================
 * CHECK 8: Test Signing Mode
 * ================================================================ */

static void check_test_signing(void)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    ULONG    cbRet = 0;
    NTSTATUS status;

    print_section("TEST SIGNING MODE");

    if (!g_nt.pNtQuerySystemInformation) {
        print_status_error("Test Signing", "NtQuerySystemInformation not available");
        return;
    }

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);

    status = g_nt.pNtQuerySystemInformation(
        SystemCodeIntegrityInformation, &ci, sizeof(ci), &cbRet);

    if (!NT_SUCCESS(status)) {
        if (status == STATUS_ACCESS_DENIED)
            print_status_error("Test Signing", "Access denied. Requires elevation.");
        else
            print_status_error("Test Signing", "Query failed");
        return;
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN) {
        print_status_disabled("Test Signing", "ENABLED (test-signed drivers allowed)");
        print_implication("CRITICAL: Any test-signed driver loads. BYOVD trivial. HVCI undermined.");
    } else {
        print_status_enabled("Test Signing", "DISABLED (production signing required)");
        print_implication("Only production-signed drivers load. Standard code signing enforced.");
    }
}

/* ================================================================
 * CHECK 9: Kernel Debugging Status
 * ================================================================ */

static void check_kernel_debugging(void)
{
    SYSTEM_KERNEL_DEBUGGER_INFORMATION kd;
    ULONG    cbRet = 0;
    NTSTATUS status;
    DWORD    dwBcdDebug = 0;

    print_section("KERNEL DEBUGGING STATUS");

    if (g_nt.pNtQuerySystemInformation) {
        memset(&kd, 0, sizeof(kd));

        status = g_nt.pNtQuerySystemInformation(
            SystemKernelDebuggerInformation, &kd, sizeof(kd), &cbRet);

        if (NT_SUCCESS(status)) {
            if (kd.KernelDebuggerEnabled) {
                print_status_disabled("Kernel Debugger", "ENABLED (debugger attached or enabled)");
                print_implication("CRITICAL: Kernel debugging active. Full system introspection possible.");
            } else {
                print_status_enabled("Kernel Debugger", "Not enabled");
                print_implication("No kernel debugger attached. Standard kernel protection in place.");
            }

            if (kd.KernelDebuggerNotPresent) {
                print_status_info("Debugger Presence", "No debugger detected in boot config");
            } else {
                print_status_partial("Debugger Presence", "Debugger may be configured in BCD");
                print_implication("BCD debug entry exists. Debugger could attach at boot.");
            }
        } else if (status == STATUS_ACCESS_DENIED) {
            print_status_error("Kernel Debugger", "Access denied. Requires elevation.");
        }
    }

    /* BCD registry check as supplement */
    if (reg_read_dword(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control",
            "SystemStartOptions", &dwBcdDebug)) {
        /* This is actually a string, so the DWORD read will fail.
           Included for completeness; the NT API check above is authoritative. */
    }
}

/* ================================================================
 * CHECK 10: Driver Signature Enforcement
 * ================================================================ */

static void check_driver_signing(void)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    ULONG    cbRet = 0;
    NTSTATUS status;

    print_section("DRIVER SIGNATURE ENFORCEMENT");

    if (!g_nt.pNtQuerySystemInformation) {
        print_status_error("DSE", "NtQuerySystemInformation not available");
        return;
    }

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);

    status = g_nt.pNtQuerySystemInformation(
        SystemCodeIntegrityInformation, &ci, sizeof(ci), &cbRet);

    if (!NT_SUCCESS(status)) {
        if (status == STATUS_ACCESS_DENIED)
            print_status_error("DSE", "Access denied. Requires elevation.");
        else
            print_status_error("DSE", "Query failed");
        return;
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED) {
        print_status_enabled("Code Integrity", "Kernel-mode code integrity ENABLED");
        print_implication("Driver Signature Enforcement active. Unsigned drivers rejected.");
    } else {
        print_status_disabled("Code Integrity", "Kernel-mode code integrity DISABLED");
        print_implication("CRITICAL: Unsigned kernel drivers can load. Full kernel access possible.");
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_UMCI_ENABLED) {
        print_status_enabled("UMCI", "User-mode code integrity ENABLED");
        print_implication("Application whitelisting active. Unsigned user-mode code restricted.");
    } else {
        print_status_disabled("UMCI", "User-mode code integrity not enforced");
        print_implication("No WDAC/AppLocker-level user-mode CI. Standard execution policy.");
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_UMCI_AUDITMODE_ENABLED) {
        print_status_partial("UMCI Audit", "User-mode CI in audit mode (logging, not blocking)");
        print_implication("Violations logged to event log but execution not blocked.");
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_WHQL_ENFORCEMENT_ENABLED) {
        print_status_enabled("WHQL Enforcement", "Only WHQL-certified drivers allowed");
        print_implication("Drivers must pass Windows Hardware Quality Labs testing.");
    } else if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_WHQL_AUDITMODE_ENABLED) {
        print_status_partial("WHQL Audit", "WHQL enforcement in audit mode");
    }

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) {
        print_status_disabled("CI Debug Mode", "Code Integrity debug mode ACTIVE");
        print_implication("CI debug mode weakens enforcement. Potential bypass vector.");
    }
}

/* ================================================================
 * CHECK 11: Microsoft Vulnerable Driver Blocklist
 * ================================================================ */

static void check_vuln_driver_blocklist(void)
{
    DWORD dwBlocklist = 0;
    DWORD dwHvci      = 0;
    BOOL  bBlocklist;
    const char *ci_path  = "SYSTEM\\CurrentControlSet\\Control\\CI\\Config";
    const char *dg_path  = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity";

    print_section("MICROSOFT VULNERABLE DRIVER BLOCKLIST");

    bBlocklist = reg_read_dword(HKEY_LOCAL_MACHINE, ci_path, "VulnerableDriverBlocklistEnable", &dwBlocklist);

    if (bBlocklist) {
        if (dwBlocklist) {
            print_status_enabled("Driver Blocklist", "Microsoft vulnerable driver blocklist ACTIVE");
            print_implication("Known BYOVD drivers (e.g., RTCore64, DBUtil) blocked from loading.");
        } else {
            print_status_disabled("Driver Blocklist", "Vulnerable driver blocklist DISABLED");
            print_implication("Known vulnerable drivers CAN load. BYOVD attacks feasible.");
        }
    } else {
        /* Blocklist may be enabled implicitly when HVCI is on */
        if (reg_read_dword(HKEY_LOCAL_MACHINE, dg_path, "Enabled", &dwHvci) && dwHvci) {
            print_status_partial("Driver Blocklist", "No explicit setting, but HVCI enabled");
            print_implication("HVCI may implicitly enforce the blocklist. Check with driver load test.");
        } else {
            print_status_disabled("Driver Blocklist", "No configuration found");
            print_implication("Vulnerable driver blocklist not explicitly configured.");
        }
    }

    /* Check for the blocklist policy file */
    {
        char siPolicy[MAX_PATH];
        DWORD attr;

        if (GetWindowsDirectoryA(siPolicy, MAX_PATH)) {
            strncat(siPolicy, "\\System32\\CodeIntegrity\\driversipolicy.p7b",
                    MAX_PATH - strlen(siPolicy) - 1);
            attr = GetFileAttributesA(siPolicy);
            if (attr != INVALID_FILE_ATTRIBUTES) {
                print_status_info("Blocklist File", "driversipolicy.p7b present in CodeIntegrity");
                print_implication("Driver block policy file exists on disk.");
            } else {
                print_status_info("Blocklist File", "driversipolicy.p7b not found");
            }
        }
    }
}

/* ================================================================
 * CHECK 12: Device Guard Policy
 * ================================================================ */

static void check_device_guard(void)
{
    DWORD dwConfigCI   = 0;
    DWORD dwUmci       = 0;
    char  siPolicy[MAX_PATH];
    DWORD attr;
    const char *ci_pol  = "SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard";

    print_section("DEVICE GUARD / WDAC POLICY");

    /* Check for WDAC (Windows Defender Application Control) policy */
    if (reg_read_dword(HKEY_LOCAL_MACHINE, ci_pol, "DeployConfigCIPolicies", &dwConfigCI)) {
        if (dwConfigCI) {
            print_status_enabled("WDAC Deployment", "ConfigCI policies deployed via Group Policy");
            print_implication("Application control policies active. Unauthorized code blocked.");
        } else {
            print_status_disabled("WDAC Deployment", "ConfigCI policies not deployed");
        }
    }

    if (reg_read_dword(HKEY_LOCAL_MACHINE, ci_pol, "EnableVirtualizationBasedSecurity", &dwUmci)) {
        print_status_info("DG via GPO", "Device Guard configured through Group Policy");
    }

    /* Check for SIPolicy.p7b (the enforced WDAC policy) */
    if (GetWindowsDirectoryA(siPolicy, MAX_PATH)) {
        strncat(siPolicy, "\\System32\\CodeIntegrity\\SIPolicy.p7b",
                MAX_PATH - strlen(siPolicy) - 1);
        attr = GetFileAttributesA(siPolicy);
        if (attr != INVALID_FILE_ATTRIBUTES) {
            print_status_enabled("SIPolicy.p7b", "Active WDAC code integrity policy on disk");
            print_implication("Application whitelisting enforced at kernel level.");
        } else {
            print_status_disabled("SIPolicy.p7b", "No enforced CI policy found");
            print_implication("No WDAC policy file. Standard execution policy applies.");
        }
    }

    /* Check for multiple policies (Windows 10 1903+) */
    if (GetWindowsDirectoryA(siPolicy, MAX_PATH)) {
        char ciPoliciesDir[MAX_PATH];
        _snprintf(ciPoliciesDir, MAX_PATH - 1, "%s\\System32\\CodeIntegrity\\CIPolicies\\Active", siPolicy);
        ciPoliciesDir[MAX_PATH - 1] = '\0';
        attr = GetFileAttributesA(ciPoliciesDir);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            WIN32_FIND_DATAA fd;
            HANDLE           hFind;
            int              nPolicies = 0;
            char             searchPath[MAX_PATH];

            _snprintf(searchPath, MAX_PATH - 1, "%s\\*.cip", ciPoliciesDir);
            searchPath[MAX_PATH - 1] = '\0';
            hFind = FindFirstFileA(searchPath, &fd);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    nPolicies++;
                } while (FindNextFileA(hFind, &fd));
                FindClose(hFind);
            }

            if (nPolicies > 0) {
                char buf[64];
                sprintf(buf, "%d active CIP policy file(s) found", nPolicies);
                print_status_enabled("Multi-Policy CI", buf);
                print_implication("Multiple code integrity policies layered. Complex WDAC deployment.");
            }
        }
    }
}

/* ================================================================
 * CHECK 13: System Guard Runtime Monitor
 * ================================================================ */

static void check_system_guard(void)
{
    const char *sgrm_path = "SYSTEM\\CurrentControlSet\\Services\\SgrmAgent";
    const char *sgrm_broker = "SYSTEM\\CurrentControlSet\\Services\\SgrmBroker";

    print_section("SYSTEM GUARD RUNTIME MONITOR");

    if (reg_key_exists(HKEY_LOCAL_MACHINE, sgrm_path)) {
        DWORD dwStart = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, sgrm_path, "Start", &dwStart)) {
            if (dwStart <= 2) {
                print_status_enabled("SgrmAgent", "System Guard Runtime Monitor agent configured");
                print_implication("Runtime attestation active. Boot and runtime integrity verified.");
            } else {
                print_status_disabled("SgrmAgent", "Service registered but set to manual/disabled");
                print_implication("Runtime attestation not actively running.");
            }
        }
    } else {
        print_status_disabled("SgrmAgent", "System Guard Runtime Monitor agent not installed");
        print_implication("No runtime attestation. Boot-time and runtime tampering not detected.");
    }

    if (reg_key_exists(HKEY_LOCAL_MACHINE, sgrm_broker)) {
        DWORD dwStart = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, sgrm_broker, "Start", &dwStart)) {
            if (dwStart <= 2) {
                print_status_enabled("SgrmBroker", "System Guard broker service configured");
            } else {
                print_status_disabled("SgrmBroker", "Broker service not set to auto-start");
            }
        }
    }

    /* Check DRTM (Dynamic Root of Trust for Measurement) */
    {
        DWORD dwDrtm = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                "EnableDrtm", &dwDrtm)) {
            if (dwDrtm) {
                print_status_enabled("DRTM", "Dynamic Root of Trust for Measurement enabled");
                print_implication("Secure Launch active. Late launch protects boot integrity.");
            } else {
                print_status_disabled("DRTM", "Dynamic Root of Trust not configured");
            }
        }
    }
}

/* ================================================================
 * CHECK 14: VBS Required vs. Available Security Properties
 * ================================================================ */

/*
 * DeviceGuard registry values:
 *   RequiredSecurityProperties (DWORD bitmask):
 *     Bit 0: Nothing
 *     Bit 1: HypervisorEnforced
 *     Bit 2: SecureBoot
 *     Bit 3: DMAProtection
 *     Bit 4: SecureMemoryOverwrite
 *     Bit 5: EFIRuntimeMeasured
 *     Bit 6: DisableHibernateBoot
 *
 *   AvailableSecurityProperties (DWORD bitmask, same encoding)
 */

typedef struct _SECPROP_ENTRY {
    DWORD       bit;
    const char *name;
    const char *explanation;
} SECPROP_ENTRY;

static const SECPROP_ENTRY s_secprops[] = {
    { 0x01, "BaseVirtualization",  "Basic hypervisor support required" },
    { 0x02, "SecureBoot",          "UEFI Secure Boot chain required" },
    { 0x04, "DMAProtection",       "IOMMU / DMA protection required (blocks DMA attacks)" },
    { 0x08, "SecureMemoryOverwrite","Memory cleared on reboot (cold boot attack mitigation)" },
    { 0x10, "NXProtection",        "NX (No-Execute) protection for UEFI runtime services" },
    { 0x20, "SMMMitigations",      "SMM firmware mitigations (WSMT table) present" },
    { 0x40, "ModeBasedExecution",   "Mode-Based Execution Control (MBEC) for HVCI performance" },
    { 0x80, "APICVirtualization",   "APIC virtualization (hardware interrupt remapping)" },
};

static void check_security_properties(void)
{
    DWORD dwRequired  = 0;
    DWORD dwAvailable = 0;
    BOOL  bReq, bAvail;
    size_t i;
    const char *regpath = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";

    print_section("VBS SECURITY PROPERTIES (REQUIRED vs. AVAILABLE)");

    bReq   = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "RequiredSecurityProperties", &dwRequired);
    bAvail = reg_read_dword(HKEY_LOCAL_MACHINE, regpath, "AvailableSecurityProperties", &dwAvailable);

    if (!bReq && !bAvail) {
        print_status_info("Security Properties", "Not configured or not populated (VBS may not be set up)");
        return;
    }

    if (bReq) {
        printf("      " CLR_DIM "[RAW]      RequiredSecurityProperties  = 0x%08lX" CLR_RESET "\n", dwRequired);
    }
    if (bAvail) {
        printf("      " CLR_DIM "[RAW]      AvailableSecurityProperties = 0x%08lX" CLR_RESET "\n", dwAvailable);
    }
    printf("\n");

    for (i = 0; i < sizeof(s_secprops) / sizeof(s_secprops[0]); i++) {
        BOOL required  = (bReq   && (dwRequired  & s_secprops[i].bit)) ? TRUE : FALSE;
        BOOL available = (bAvail && (dwAvailable & s_secprops[i].bit)) ? TRUE : FALSE;

        if (required && available) {
            print_status_enabled(s_secprops[i].name, "Required AND available");
            print_implication(s_secprops[i].explanation);
        } else if (required && !available) {
            print_status_disabled(s_secprops[i].name, "REQUIRED but NOT available!");
            print_implication("MISCONFIGURATION: VBS requires this but hardware/firmware lacks it.");
        } else if (!required && available) {
            print_status_partial(s_secprops[i].name, "Available but not required by policy");
            print_implication(s_secprops[i].explanation);
        }
        /* Skip properties that are neither required nor available */
    }

    /* Gap analysis */
    if (bReq && bAvail) {
        DWORD dwGap = dwRequired & ~dwAvailable;
        if (dwGap) {
            printf("\n");
            print_status_disabled("GAP DETECTED", "Some required properties are NOT available");
            print_implication("VBS may not be fully operational. Check firmware/hardware support.");
        } else if (dwRequired != 0) {
            printf("\n");
            print_status_enabled("No Gaps", "All required security properties are available");
            print_implication("Hardware meets all VBS security requirements.");
        }
    }
}

/* ================================================================
 * System information summary
 * ================================================================ */

static void print_system_info(void)
{
    RTL_OSVERSIONINFOW osvi;
    char computerName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD cbName = sizeof(computerName);

    printf(CLR_DIM "  System Information:" CLR_RESET "\n");

    if (g_nt.pRtlGetVersion) {
        memset(&osvi, 0, sizeof(osvi));
        osvi.dwOSVersionInfoSize = sizeof(osvi);

        if (NT_SUCCESS(g_nt.pRtlGetVersion(&osvi))) {
            printf(CLR_DIM "    OS Version: Windows %lu.%lu.%lu" CLR_RESET "\n",
                   osvi.dwMajorVersion, osvi.dwMinorVersion, osvi.dwBuildNumber);
        }
    }

    if (GetComputerNameA(computerName, &cbName)) {
        printf(CLR_DIM "    Computer:   %s" CLR_RESET "\n", computerName);
    }

    if (is_elevated()) {
        printf(CLR_GREEN "    Privilege:  Elevated (Administrator)" CLR_RESET "\n");
    } else {
        printf(CLR_YELLOW "    Privilege:  Standard user (some checks may be limited)" CLR_RESET "\n");
    }
}

/* ================================================================
 * Public API: vtlzero_enumerate
 * ================================================================ */

void vtlzero_enumerate(void)
{
    enable_vt_processing();

    vbs_print_banner();

    if (!load_ntapi()) {
        printf(CLR_RED "  [!] FATAL: Could not load ntdll.dll exports" CLR_RESET "\n");
        return;
    }

    print_system_info();

    /* Run all enumeration checks */
    check_vbs_status();
    check_hvci();
    check_credential_guard();
    check_secure_boot();
    check_vtl_config();
    check_secure_kernel();
    check_uefi_lock();
    check_test_signing();
    check_kernel_debugging();
    check_driver_signing();
    check_vuln_driver_blocklist();
    check_device_guard();
    check_system_guard();
    check_security_properties();

    /* Summary footer */
    printf("\n" CLR_DIM "  ----------------------------------------------------------------" CLR_RESET "\n");
    printf(CLR_WHITE "  [*] Enumeration complete." CLR_RESET "\n");
    printf(CLR_DIM "      Legend: ");
    printf(CLR_GREEN "[ENABLED/RUNNING]" CLR_DIM "=secure  ");
    printf(CLR_RED "[DISABLED]" CLR_DIM "=vulnerable  ");
    printf(CLR_YELLOW "[PARTIAL]" CLR_DIM "=degraded");
    printf(CLR_RESET "\n\n");
}

/* ================================================================
 * Standalone test entry point
 * ================================================================ */

#ifdef VTLZERO_STANDALONE
int main(void)
{
    vtlzero_enumerate();
    return 0;
}
#endif
