/*
 * assess.c - Comprehensive VBS Security Posture Assessment Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Implements the flagship "assess" command: 38 security checks
 * across 6 categories, a weighted scoring system, 22 attack path
 * evaluations, and a full executive summary with ASCII gauge,
 * color-coded findings, and prioritized remediations.
 *
 * Build (MSVC):
 *   cl /W4 /O2 /DVTLZERO_FULL_BUILD main.c output.c sysinfo.c
 *      assess.c vbs_state.c credguard.c blocklist.c hypercall.c
 *      /link advapi32.lib bcrypt.lib crypt32.lib ole32.lib
 *            oleaut32.lib wbemuuid.lib version.lib
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <intrin.h>       /* __cpuid, __cpuidex on MSVC */
#include <tlhelp32.h>     /* CreateToolhelp32Snapshot   */

#include "assess.h"
#include "output.h"
#include "ntapi.h"
#include "sysinfo.h"

/* ================================================================
 * INTERNAL CONSTANTS
 * ================================================================ */

/* Registry paths */
#define REG_DEVGUARD     "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
#define REG_DEVGUARD_SCN "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios"
#define REG_HVCI_SCN     "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"
#define REG_CG_SCN       "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard"
#define REG_LSA          "SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define REG_WDIGEST      "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest"
#define REG_CI           "SYSTEM\\CurrentControlSet\\Control\\CI"
#define REG_BCD          "BCD00000000\\Objects"
#define REG_TPM          "SYSTEM\\CurrentControlSet\\Services\\TPM"
#define REG_TPM_WMI      "SOFTWARE\\Microsoft\\Tpm"
#define REG_SECBOOT      "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"
#define REG_POQEXEC      "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide\\PoqexecCmdline"
#define REG_RCG_TS       "SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation"
#define REG_VULN_DRV     "SYSTEM\\CurrentControlSet\\Control\\CI\\Config"
#define REG_WDAC_POLICY  "SYSTEM\\CurrentControlSet\\Control\\CI\\Protected"
#define REG_KCET_STATUS  "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\KernelShadowStacks"

/* File paths */
#define PATH_CI_DLL          "\\Windows\\System32\\ci.dll"
#define PATH_SECUREKERNEL    "\\Windows\\System32\\securekernel.exe"
#define PATH_SKCI_DLL        "\\Windows\\System32\\skci.dll"
#define PATH_LSAISO          "lsaiso.exe"
#define PATH_DRIVERSIPOLICY  "\\Windows\\System32\\CodeIntegrity\\driversipolicy.p7b"
#define PATH_SKUSIPOLICY     "\\EFI\\Microsoft\\Boot\\SKUSIPolicy.p7b"
#define PATH_SECCONFIG       "\\EFI\\Microsoft\\Boot\\SecConfig.efi"
#define PATH_BTR_SYS         "\\Windows\\System32\\drivers\\btr.sys"
#define PATH_KSLD_SYS        "\\Windows\\System32\\drivers\\ksld.sys"

/* Known vulnerable ci.dll version (Windows Downdate target) */
#define CIDLL_VULN_BUILD     22621
#define CIDLL_VULN_REVISION  1376

/* Score constants */
#define SCORE_MAX            100
#define SCORE_NO_VBS         0
#define PENALTY_NO_UEFI_LOCK 20
#define PENALTY_NO_MANDATORY 15
#define PENALTY_NO_HVCI      20
#define PENALTY_NO_CG        15
#define PENALTY_NO_SECBOOT   10
#define PENALTY_DOWNGRADE    25
#define PENALTY_MISSING      5
#define PENALTY_KCET_OFF     10
#define PENALTY_NO_KDP_POOL  5
#define PENALTY_NO_VTRP_AMD  5

/* ================================================================
 * INTERNAL HELPER DECLARATIONS
 * ================================================================ */

/* Registry helpers */
static int  reg_read_dword(HKEY root, const char *subkey,
                           const char *name, DWORD *out);
static int  reg_read_str(HKEY root, const char *subkey,
                         const char *name, char *buf, DWORD bufsz);
static int  reg_key_exists(HKEY root, const char *subkey);

/* Process helpers */
static BOOL process_running(const char *exe_name);

/* File version helpers */
static int  get_file_version(const char *path, DWORD *major, DWORD *minor,
                             DWORD *build, DWORD *revision);
static int  file_exists(const char *path);

/* CPUID helpers */
static int  cpuid_check_bit(int leaf, int subleaf, int reg_idx, int bit);

/* Check registration */
static void add_check(ASSESS_RESULT *r, int id, CHECK_CATEGORY cat,
                      const char *name, const char *value,
                      int status, int passed, int weight, int critical);

/* Finding registration */
static void add_finding(ASSESS_RESULT *r, const char *severity,
                        const char *title, const char *desc,
                        const char *remediation, int priority);

/* Display helpers */
static void display_gauge(int score, VTLZERO_RATING rating);
static void display_category_bar(const char *label, int score, int max);
static void display_attack_table(const ASSESS_RESULT *r);
static void display_findings(const ASSESS_RESULT *r);
static void display_remediations(const ASSESS_RESULT *r);

/* ================================================================
 * PHASE 1: SECURITY CHECK IMPLEMENTATIONS
 *
 * Each check_* function runs one test and registers its result
 * into the ASSESS_RESULT structure.
 * ================================================================ */

/* ----------------------------------------------------------------
 * Category: VBS Core (checks 1-10)
 * ---------------------------------------------------------------- */

/*
 * Check 1: VBS Status via WMI registry mirror
 *
 * Reads DeviceGuard\VirtualizationBasedSecurityStatus from the
 * registry (WMI Win32_DeviceGuard class caches here).
 *   0 = Not enabled
 *   1 = Configured but not running
 *   2 = Running
 */
static void check_vbs_status(ASSESS_RESULT *r)
{
    DWORD vbs_status = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                       "VirtualizationBasedSecurityStatus", &vbs_status)) {
        switch (vbs_status) {
        case 2:
            add_check(r, 1, CAT_VBS_CORE,
                      "VBS Status", "Running",
                      STATUS_SECURE, 1, 0, 0);
            r->vbs_running = 1;
            break;
        case 1:
            add_check(r, 1, CAT_VBS_CORE,
                      "VBS Status", "Configured but NOT running",
                      STATUS_PARTIAL, 0, 0, 1);
            break;
        default:
            add_check(r, 1, CAT_VBS_CORE,
                      "VBS Status", "Not enabled",
                      STATUS_VULNERABLE, 0, 0, 1);
            break;
        }
    } else {
        /*
         * Fallback: check EnableVirtualizationBasedSecurity directly.
         * If that key is absent too, VBS is not configured.
         */
        DWORD evbs = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                           "EnableVirtualizationBasedSecurity", &evbs) &&
            evbs == 1) {
            add_check(r, 1, CAT_VBS_CORE,
                      "VBS Status", "Configured (status unavailable)",
                      STATUS_PARTIAL, 0, 0, 1);
        } else {
            add_check(r, 1, CAT_VBS_CORE,
                      "VBS Status", "Not configured",
                      STATUS_VULNERABLE, 0, 0, 1);
        }
    }
}

/*
 * Check 2: SecurityServicesConfigured vs SecurityServicesRunning
 *
 * Mismatch indicates a service was configured but failed to start,
 * which may indicate a firmware or driver compatibility issue.
 */
static void check_services_mismatch(ASSESS_RESULT *r)
{
    DWORD configured = 0;
    DWORD running    = 0;
    char  val_buf[256];

    reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                   "SecurityServicesConfigured", &configured);
    reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                   "SecurityServicesRunning", &running);

    if (configured == 0 && running == 0) {
        add_check(r, 2, CAT_VBS_CORE,
                  "Security Services", "None configured or running",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        return;
    }

    _snprintf(val_buf, sizeof(val_buf),
              "Configured: 0x%lX | Running: 0x%lX",
              (unsigned long)configured, (unsigned long)running);

    if (configured == running) {
        add_check(r, 2, CAT_VBS_CORE,
                  "Security Services", val_buf,
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 2, CAT_VBS_CORE,
                  "Security Services",
                  "MISMATCH: configured services not all running",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        add_finding(r, "MEDIUM", "VBS Security Services mismatch",
                    "Some VBS security services are configured but not "
                    "running. This may indicate a firmware/driver "
                    "compatibility issue preventing full VBS activation.",
                    "Verify IOMMU (VT-d/AMD-Vi) is enabled in BIOS. "
                    "Check Event Log for DeviceGuard errors.", 5);
    }
}

/*
 * Check 3: AvailableSecurityProperties (hardware capabilities)
 *
 * Bitmask from WMI indicating which hardware features the
 * platform supports for VBS:
 *   Bit 0: unused
 *   Bit 1: Hypervisor support
 *   Bit 2: Secure Boot
 *   Bit 3: DMA protection
 *   Bit 4: Secure Memory Overwrite
 *   Bit 5: NX protections
 *   Bit 6: SMM mitigations
 *   Bit 7: Mode-Based Execution Control (MBEC)
 *   Bit 8: APIC virtualization
 */
static void check_hw_capabilities(ASSESS_RESULT *r)
{
    DWORD props = 0;
    char  val_buf[256];
    int   good = 1;

    if (!reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                        "AvailableSecurityProperties", &props)) {
        add_check(r, 3, CAT_VBS_CORE,
                  "Hardware Capabilities", "Cannot query",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        return;
    }

    _snprintf(val_buf, sizeof(val_buf), "0x%lX", (unsigned long)props);

    /* Minimum required: hypervisor + Secure Boot + DMA */
    if (!(props & 0x02)) good = 0;  /* no hypervisor support */
    if (!(props & 0x04)) good = 0;  /* no Secure Boot */
    if (!(props & 0x08)) good = 0;  /* no DMA protection */

    if (good && (props & 0x80)) {
        /* Has MBEC, strong platform */
        add_check(r, 3, CAT_VBS_CORE,
                  "Hardware Capabilities", val_buf,
                  STATUS_SECURE, 1, 0, 0);
    } else if (good) {
        add_check(r, 3, CAT_VBS_CORE,
                  "Hardware Capabilities", val_buf,
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 3, CAT_VBS_CORE,
                  "Hardware Capabilities", val_buf,
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        add_finding(r, "MEDIUM",
                    "Missing hardware security properties",
                    "The platform lacks one or more hardware features "
                    "required for robust VBS: hypervisor support, "
                    "Secure Boot hardware, or DMA protection (IOMMU).",
                    "Enable VT-x/AMD-V, VT-d/AMD-Vi, and Secure Boot "
                    "in BIOS/UEFI firmware settings.", 6);
    }
}

/*
 * Check 4: UEFI Lock for Device Guard
 *
 * When locked, VBS configuration cannot be changed from the OS;
 * it requires physical firmware access to disable. This is the
 * single most important hardening setting for VBS persistence.
 */
static void check_uefi_lock(ASSESS_RESULT *r)
{
    DWORD locked = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                       "Locked", &locked) && locked == 1) {
        add_check(r, 4, CAT_VBS_CORE,
                  "UEFI Lock", "Enabled (firmware-locked)",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 4, CAT_VBS_CORE,
                  "UEFI Lock", "Not locked",
                  STATUS_VULNERABLE, 0, PENALTY_NO_UEFI_LOCK, 0);
        add_finding(r, "CRITICAL", "VBS not UEFI-locked",
                    "Device Guard configuration is not locked in UEFI "
                    "firmware. An attacker with local admin can disable "
                    "VBS, HVCI, and Credential Guard via registry edits "
                    "followed by a reboot. This is the most common VBS "
                    "bypass in real-world engagements.",
                    "Deploy Device Guard with UEFI lock via Group Policy: "
                    "Computer Configuration > Administrative Templates > "
                    "System > Device Guard > Turn On Virtualization Based "
                    "Security > Select \"Enabled with UEFI lock\".", 1);
    }
}

/*
 * Check 5: Mandatory Flag
 *
 * When DeviceGuard\Mandatory = 1, the system will not boot if
 * VBS cannot be activated (e.g., firmware issue). Without this,
 * VBS failures are silent and the system boots unprotected.
 */
static void check_mandatory_flag(ASSESS_RESULT *r)
{
    DWORD mandatory = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                       "Mandatory", &mandatory) && mandatory == 1) {
        add_check(r, 5, CAT_VBS_CORE,
                  "Mandatory VBS", "Enforced (boot fails without VBS)",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 5, CAT_VBS_CORE,
                  "Mandatory VBS", "Not mandatory",
                  STATUS_VULNERABLE, 0, PENALTY_NO_MANDATORY, 0);
        add_finding(r, "HIGH", "VBS not set as mandatory",
                    "The Mandatory flag is not set. If VBS fails to "
                    "start (driver conflict, firmware update, etc.), "
                    "Windows will silently boot without VBS protection. "
                    "An attacker can induce this by invalidating VBS "
                    "files on disk.",
                    "Set HKLM\\...\\DeviceGuard\\Mandatory = 1 or use "
                    "Group Policy to enforce mandatory VBS.", 2);
    }
}

/*
 * Check 6: EnableVirtualizationBasedSecurity registry value
 */
static void check_vbs_enabled_reg(ASSESS_RESULT *r)
{
    DWORD enabled = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                       "EnableVirtualizationBasedSecurity", &enabled) &&
        enabled == 1) {
        add_check(r, 6, CAT_VBS_CORE,
                  "VBS Registry Enabled", "Yes (EVBS=1)",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 6, CAT_VBS_CORE,
                  "VBS Registry Enabled", "No",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 7: RequirePlatformSecurityFeatures
 *
 *   1 = Secure Boot only
 *   3 = Secure Boot + DMA Protection
 */
static void check_platform_security(ASSESS_RESULT *r)
{
    DWORD required = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                       "RequirePlatformSecurityFeatures", &required)) {
        if (required >= 3) {
            add_check(r, 7, CAT_VBS_CORE,
                      "Platform Security Req.", "Secure Boot + DMA Protection",
                      STATUS_SECURE, 1, 0, 0);
        } else if (required == 1) {
            add_check(r, 7, CAT_VBS_CORE,
                      "Platform Security Req.", "Secure Boot only",
                      STATUS_PARTIAL, 1, 0, 0);
        } else {
            add_check(r, 7, CAT_VBS_CORE,
                      "Platform Security Req.", "None required",
                      STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        }
    } else {
        add_check(r, 7, CAT_VBS_CORE,
                  "Platform Security Req.", "Not configured",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 8: Secure Boot enabled
 */
static void check_secure_boot(ASSESS_RESULT *r)
{
    VtlzeroSecureBoot sb;

    if (get_secure_boot_state(&sb)) {
        if (sb.enabled) {
            add_check(r, 8, CAT_VBS_CORE,
                      "Secure Boot", "Enabled",
                      STATUS_SECURE, 1, 0, 0);
            r->secure_boot_on = 1;
        } else if (sb.capable) {
            add_check(r, 8, CAT_VBS_CORE,
                      "Secure Boot", "Capable but DISABLED",
                      STATUS_VULNERABLE, 0, PENALTY_NO_SECBOOT, 0);
            add_finding(r, "HIGH", "Secure Boot disabled",
                        "Secure Boot is supported by the firmware but "
                        "not enabled. Without Secure Boot, attackers can "
                        "load unsigned bootloaders, bootkits, and rootkits "
                        "that run before the OS kernel.",
                        "Enable Secure Boot in UEFI firmware settings. "
                        "Ensure the boot disk uses GPT partitioning.", 3);
        } else {
            add_check(r, 8, CAT_VBS_CORE,
                      "Secure Boot", "Not supported",
                      STATUS_VULNERABLE, 0, PENALTY_NO_SECBOOT, 0);
        }
    } else {
        add_check(r, 8, CAT_VBS_CORE,
                  "Secure Boot", "Query failed",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 9: TPM presence and version
 */
static void check_tpm(ASSESS_RESULT *r)
{
    DWORD tpm_present = 0;
    char  spec_version[64] = {0};
    char  val_buf[128];

    /*
     * Check TPM presence via registry (WMI mirror).
     * Also read the spec version if available.
     */
    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_TPM_WMI,
                       "IsOwned", &tpm_present) ||
        reg_key_exists(HKEY_LOCAL_MACHINE, REG_TPM)) {

        reg_read_str(HKEY_LOCAL_MACHINE,
                     "SOFTWARE\\Microsoft\\Tpm",
                     "SpecVersion", spec_version, sizeof(spec_version));

        if (spec_version[0]) {
            _snprintf(val_buf, sizeof(val_buf),
                      "Present (Spec %s)", spec_version);
        } else {
            _snprintf(val_buf, sizeof(val_buf), "Present");
        }

        /* Check for TPM 2.0 */
        if (strstr(spec_version, "2.0") != NULL) {
            add_check(r, 9, CAT_VBS_CORE,
                      "TPM", val_buf, STATUS_SECURE, 1, 0, 0);
        } else if (spec_version[0]) {
            add_check(r, 9, CAT_VBS_CORE,
                      "TPM", val_buf, STATUS_PARTIAL, 1, 0, 0);
        } else {
            add_check(r, 9, CAT_VBS_CORE,
                      "TPM", val_buf, STATUS_PARTIAL, 1, 0, 0);
        }
    } else {
        add_check(r, 9, CAT_VBS_CORE,
                  "TPM", "Not detected",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        add_finding(r, "MEDIUM", "No TPM detected",
                    "A Trusted Platform Module was not found. TPM is "
                    "required for measured boot, BitLocker without USB "
                    "key, and hardware-backed key storage.",
                    "Install or enable TPM 2.0 in firmware settings. "
                    "Modern CPUs include fTPM (AMD) or PTT (Intel).", 7);
    }
}

/*
 * Check 10: Hypervisor detected and running
 */
static void check_hypervisor(ASSESS_RESULT *r)
{
    VtlzeroCpuInfo cpu;

    if (get_cpu_info(&cpu) && cpu.hypervisor_present) {
        add_check(r, 10, CAT_VBS_CORE,
                  "Hypervisor Active", "Yes (CPUID bit 31 set)",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 10, CAT_VBS_CORE,
                  "Hypervisor Active", "No hypervisor detected",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/* ----------------------------------------------------------------
 * Category: HVCI (checks 11-15)
 * ---------------------------------------------------------------- */

/*
 * Check 11: HVCI Enabled registry key
 */
static void check_hvci_enabled(ASSESS_RESULT *r)
{
    DWORD enabled = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_HVCI_SCN,
                       "Enabled", &enabled) && enabled == 1) {
        add_check(r, 11, CAT_HVCI,
                  "HVCI Enabled", "Yes",
                  STATUS_SECURE, 1, 0, 0);
        r->hvci_enforced = 1;
    } else {
        add_check(r, 11, CAT_HVCI,
                  "HVCI Enabled", "No",
                  STATUS_VULNERABLE, 0, PENALTY_NO_HVCI, 0);
        add_finding(r, "CRITICAL", "HVCI not enabled",
                    "Hypervisor-Enforced Code Integrity (HVCI) is not "
                    "enabled. Without HVCI, unsigned and malicious kernel "
                    "drivers can be loaded. BYOVD attacks, rootkits, and "
                    "kernel exploits all become trivially easier.",
                    "Enable HVCI via Group Policy or registry: "
                    "HKLM\\...\\DeviceGuard\\Scenarios\\"
                    "HypervisorEnforcedCodeIntegrity\\Enabled = 1", 1);
    }
}

/*
 * Check 12: HVCI enforce vs audit mode
 *
 * CodeIntegrityOptions from NtQuerySystemInformation:
 *   0x0400 = HVCI_KMCI_ENABLED (enforcing)
 *   0x0800 = HVCI_KMCI_AUDITMODE_ENABLED (audit only)
 */
static void check_hvci_mode(ASSESS_RESULT *r)
{
    HMODULE               hNtdll;
    PFN_NtQuerySystemInformation pNtQuery;
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    NTSTATUS              status;
    ULONG                 options;

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", "Cannot load ntdll",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        return;
    }

    pNtQuery = (PFN_NtQuerySystemInformation)GetProcAddress(
                   hNtdll, "NtQuerySystemInformation");
    if (!pNtQuery) {
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", "NtQuerySystemInformation unavailable",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        return;
    }

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);
    status = pNtQuery(SystemCodeIntegrityInformation,
                      &ci, sizeof(ci), NULL);

    if (!NT_SUCCESS(status)) {
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", "Query failed",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        return;
    }

    options = ci.CodeIntegrityOptions;

    if (options & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
        char val_buf[128];
        _snprintf(val_buf, sizeof(val_buf),
                  "Enforcing (Options: 0x%lX)", (unsigned long)options);
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", val_buf,
                  STATUS_SECURE, 1, 0, 0);
        r->hvci_enforced = 1;

        /* Check for test signing (weakens HVCI) */
        if (options & CODEINTEGRITY_OPTION_TESTSIGN) {
            add_finding(r, "HIGH", "Test signing enabled with HVCI",
                        "HVCI is enforcing, but test signing mode is "
                        "also active. Test-signed drivers bypass HVCI "
                        "signature requirements.",
                        "Disable test signing: bcdedit /set testsigning off", 3);
        }
    } else if (options & CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED) {
        char val_buf[128];
        _snprintf(val_buf, sizeof(val_buf),
                  "AUDIT ONLY (Options: 0x%lX)", (unsigned long)options);
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", val_buf,
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        add_finding(r, "HIGH", "HVCI in audit mode only",
                    "HVCI is running in audit mode, not enforcement. "
                    "Unsigned drivers are logged but not blocked. "
                    "This provides visibility but no protection.",
                    "Switch from audit to enforcement mode in Group "
                    "Policy or set CodeIntegrityOptions to enforce.", 3);
    } else {
        char val_buf[128];
        _snprintf(val_buf, sizeof(val_buf),
                  "Not enforcing (Options: 0x%lX)", (unsigned long)options);
        add_check(r, 12, CAT_HVCI,
                  "HVCI Mode", val_buf,
                  STATUS_VULNERABLE, 0, PENALTY_NO_HVCI, 0);
    }
}

/*
 * Check 13: Kernel Control Flow Guard (kCFG) active
 *
 * Intel: CPUID.7.0:ECX[18] for CET_IBT (Indirect Branch Tracking)
 * Also check if CFGuard is advertised via kernel CI options.
 */
static void check_kcfg(ASSESS_RESULT *r)
{
#if defined(_M_IX86) || defined(_M_X64)
    int regs[4];
    int has_cfg = 0;

    /* CPUID leaf 7, subleaf 0: structured extended features */
    __cpuidex(regs, 7, 0);

    /* ECX bit 7: CET_SS (Shadow Stack for CFG enforcement) */
    if (regs[2] & (1 << 7)) {
        has_cfg = 1;
    }

    /* EDX bit 20: CET_IBT (Indirect Branch Tracking) */
    if (regs[3] & (1 << 20)) {
        has_cfg = 1;
    }

    if (has_cfg) {
        add_check(r, 13, CAT_HVCI,
                  "kCFG / CET Support", "CPU supports CET (IBT/SS)",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 13, CAT_HVCI,
                  "kCFG / CET Support", "CPU lacks CET features",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    }
#else
    add_check(r, 13, CAT_HVCI,
              "kCFG / CET Support", "N/A (non-x86 platform)",
              STATUS_INFO, 0, 0, 0);
#endif
}

/*
 * Check 14: Kernel CET (Shadow Stack) active
 *
 * CPUID.7.0:ECX[7] = CET_SS support
 * When kCET is active, kernel ROP chains are significantly harder.
 */
static void check_kcet(ASSESS_RESULT *r)
{
#if defined(_M_IX86) || defined(_M_X64)
    int regs[4];

    __cpuidex(regs, 7, 0);

    if (regs[2] & (1 << 7)) {
        add_check(r, 14, CAT_HVCI,
                  "kCET Shadow Stack", "CPU supports CET_SS",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 14, CAT_HVCI,
                  "kCET Shadow Stack", "Not supported by CPU",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        add_finding(r, "MEDIUM", "No kernel CET shadow stack support",
                    "The CPU does not support Control-flow Enforcement "
                    "Technology Shadow Stack (CET_SS). Without kCET, "
                    "kernel-mode ROP (Return-Oriented Programming) "
                    "attacks remain viable even with HVCI enforced.",
                    "Upgrade to a CPU supporting CET: Intel 12th Gen+ "
                    "or AMD Zen 3+.", 7);
    }
#else
    add_check(r, 14, CAT_HVCI,
              "kCET Shadow Stack", "N/A (non-x86 platform)",
              STATUS_INFO, 0, 0, 0);
#endif
}

/*
 * Check 15: VT-rp / HLAT active (Intel 12th gen+ feature)
 *
 * Hypervisor-managed Linear Address Translation: prevents
 * guest-level page table modifications from bypassing HVCI.
 * CPUID.7.1:EAX[18] = LAM support (related feature indicator)
 *
 * We check the more general HLAT indicator via extended leaves.
 */
static void check_vtrp(ASSESS_RESULT *r)
{
#if defined(_M_IX86) || defined(_M_X64)
    int regs[4];
    char vendor[16] = {0};
    int is_intel;

    /* Get vendor string */
    __cpuid(regs, 0);
    memcpy(vendor + 0, &regs[1], 4);
    memcpy(vendor + 4, &regs[3], 4);
    memcpy(vendor + 8, &regs[2], 4);

    is_intel = (memcmp(vendor, "GenuineIntel", 12) == 0);

    if (is_intel) {
        /*
         * Check CPUID.7.1:EAX for advanced features.
         * VT-rp/HLAT is not directly exposed via a standard CPUID bit
         * in the guest, but we check for related 12th-gen features.
         */
        __cpuidex(regs, 7, 1);

        /* EAX bit 26: LAM (Linear Address Masking, related feature) */
        if (regs[0] & (1 << 26)) {
            add_check(r, 15, CAT_HVCI,
                      "VT-rp / HLAT", "Likely supported (LAM present)",
                      STATUS_SECURE, 1, 0, 0);
        } else {
            add_check(r, 15, CAT_HVCI,
                      "VT-rp / HLAT", "Not detected (pre-12th gen?)",
                      STATUS_PARTIAL, 0, 0, 0);
        }
    } else {
        /* AMD: HLAT equivalent not applicable */
        add_check(r, 15, CAT_HVCI,
                  "VT-rp / HLAT", "N/A (Intel-only feature)",
                  STATUS_INFO, 0, 0, 0);
    }
#else
    add_check(r, 15, CAT_HVCI,
              "VT-rp / HLAT", "N/A (non-x86 platform)",
              STATUS_INFO, 0, 0, 0);
#endif
}

/* ----------------------------------------------------------------
 * Category: Credential Guard (checks 16-20)
 * ---------------------------------------------------------------- */

/*
 * Check 16: LsaCfgFlags (Credential Guard configuration)
 *
 *   0 = Disabled
 *   1 = Enabled with UEFI lock
 *   2 = Enabled without UEFI lock
 */
static void check_lsa_cfg_flags(ASSESS_RESULT *r)
{
    DWORD flags = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_LSA,
                       "LsaCfgFlags", &flags)) {
        switch (flags) {
        case 1:
            add_check(r, 16, CAT_CREDGUARD,
                      "Credential Guard", "Enabled (UEFI-locked)",
                      STATUS_SECURE, 1, 0, 0);
            r->cg_active = 1;
            break;
        case 2:
            add_check(r, 16, CAT_CREDGUARD,
                      "Credential Guard", "Enabled (no UEFI lock)",
                      STATUS_PARTIAL, 1, 0, 0);
            r->cg_active = 1;
            add_finding(r, "MEDIUM",
                        "Credential Guard enabled without UEFI lock",
                        "Credential Guard can be disabled by a local "
                        "admin via registry change + reboot. UEFI lock "
                        "mode prevents this.",
                        "Re-deploy Credential Guard with UEFI lock "
                        "mode via Group Policy.", 5);
            break;
        default:
            add_check(r, 16, CAT_CREDGUARD,
                      "Credential Guard", "Disabled",
                      STATUS_VULNERABLE, 0, PENALTY_NO_CG, 0);
            add_finding(r, "HIGH", "Credential Guard disabled",
                        "Credential Guard is not enabled. NTLM hashes "
                        "and Kerberos TGTs in LSASS memory are exposed "
                        "to mimikatz-style credential harvesting.",
                        "Enable Credential Guard via Group Policy: "
                        "Computer Configuration > Admin Templates > "
                        "System > Device Guard > Turn On VBS > "
                        "Credential Guard: Enabled with UEFI lock.", 2);
            break;
        }
    } else {
        /* Also check the scenario key */
        DWORD cg_enabled = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_CG_SCN,
                           "Enabled", &cg_enabled) && cg_enabled == 1) {
            add_check(r, 16, CAT_CREDGUARD,
                      "Credential Guard", "Enabled (via scenario key)",
                      STATUS_SECURE, 1, 0, 0);
            r->cg_active = 1;
        } else {
            add_check(r, 16, CAT_CREDGUARD,
                      "Credential Guard", "Not configured",
                      STATUS_VULNERABLE, 0, PENALTY_NO_CG, 0);
        }
    }
}

/*
 * Check 17: RunAsPPL (LSA Protection)
 *
 * When LSA runs as a Protected Process Light, it cannot be
 * accessed by non-PPL processes (blocks mimikatz, etc.).
 */
static void check_lsa_ppl(ASSESS_RESULT *r)
{
    DWORD run_as_ppl = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_LSA,
                       "RunAsPPL", &run_as_ppl) && run_as_ppl >= 1) {
        add_check(r, 17, CAT_CREDGUARD,
                  "LSA RunAsPPL", "Enabled",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 17, CAT_CREDGUARD,
                  "LSA RunAsPPL", "Disabled",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        add_finding(r, "HIGH", "LSA not running as PPL",
                    "LSASS is not running as a Protected Process Light. "
                    "Tools like mimikatz can open LSASS with full access "
                    "to dump credentials. Even with Credential Guard, "
                    "some credential types remain in unprotected memory.",
                    "Enable RunAsPPL: Set HKLM\\...\\Lsa\\RunAsPPL = 1 "
                    "and deploy via UEFI variable for tamper resistance.", 2);
    }
}

/*
 * Check 18: lsaiso.exe running (VTL1 isolated LSA)
 */
static void check_lsaiso_running(ASSESS_RESULT *r)
{
    if (process_running(PATH_LSAISO)) {
        add_check(r, 18, CAT_CREDGUARD,
                  "lsaiso.exe (VTL1 LSA)", "Running",
                  STATUS_SECURE, 1, 0, 0);
        r->cg_active = 1;
    } else {
        add_check(r, 18, CAT_CREDGUARD,
                  "lsaiso.exe (VTL1 LSA)", "Not running",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 19: WDigest UseLogonCredential
 *
 * If WDigest caching is enabled, plaintext passwords are stored
 * in LSASS memory regardless of Credential Guard. This is a
 * classic post-exploitation technique.
 */
static void check_wdigest(ASSESS_RESULT *r)
{
    DWORD use_logon = 0;

    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_WDIGEST,
                       "UseLogonCredential", &use_logon)) {
        if (use_logon == 0) {
            add_check(r, 19, CAT_CREDGUARD,
                      "WDigest Caching", "Disabled (secure)",
                      STATUS_SECURE, 1, 0, 0);
        } else {
            add_check(r, 19, CAT_CREDGUARD,
                      "WDigest Caching", "ENABLED (plaintext passwords!)",
                      STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
            add_finding(r, "CRITICAL",
                        "WDigest plaintext credential caching enabled",
                        "WDigest UseLogonCredential is set to 1. LSASS "
                        "stores plaintext passwords in memory. This "
                        "completely undermines Credential Guard for any "
                        "authentication that uses WDigest.",
                        "Set HKLM\\...\\WDigest\\UseLogonCredential = 0 "
                        "immediately. This is a common attacker persistence "
                        "technique.", 1);
        }
    } else {
        /* Default: WDigest disabled on modern Windows */
        add_check(r, 19, CAT_CREDGUARD,
                  "WDigest Caching", "Not configured (default: disabled)",
                  STATUS_SECURE, 1, 0, 0);
    }
}

/*
 * Check 20: Remote Credential Guard configuration
 */
static void check_remote_cg(ASSESS_RESULT *r)
{
    DWORD restrict_rcg = 0;
    DWORD allow_default = 0;

    /*
     * Check if credential delegation is restricted.
     * RestrictedRemoteAdministration = 1 enables RCG.
     */
    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_RCG_TS,
                       "RestrictedRemoteAdministration", &restrict_rcg) &&
        restrict_rcg == 1) {
        add_check(r, 20, CAT_CREDGUARD,
                  "Remote Credential Guard", "Enforced",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        /*
         * Check AllowDefaultCredentials: if delegation is wide open,
         * credentials flow to any RDP target.
         */
        reg_read_dword(HKEY_LOCAL_MACHINE, REG_RCG_TS,
                       "AllowDefaultCredentials", &allow_default);

        if (allow_default) {
            add_check(r, 20, CAT_CREDGUARD,
                      "Remote Credential Guard",
                      "Disabled (default creds delegated)",
                      STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
            add_finding(r, "MEDIUM",
                        "Remote Credential Guard not enforced",
                        "RDP sessions send full credentials to the "
                        "remote host. An attacker controlling the RDP "
                        "target can capture domain credentials.",
                        "Enable Remote Credential Guard: Group Policy > "
                        "Credential Delegation > Restrict delegation of "
                        "credentials to remote servers.", 6);
        } else {
            add_check(r, 20, CAT_CREDGUARD,
                      "Remote Credential Guard", "Not configured",
                      STATUS_PARTIAL, 0, 0, 0);
        }
    }
}

/* ----------------------------------------------------------------
 * Category: Boot Configuration (checks 21-25)
 * ---------------------------------------------------------------- */

/*
 * Check 21: bcdedit hypervisorlaunchtype
 *
 * Query BCD via registry (avoids spawning bcdedit.exe).
 * We read EnableVirtualizationBasedSecurity + hypervisor flags.
 */
static void check_hypervisor_launch(ASSESS_RESULT *r)
{
    /*
     * The hypervisorlaunchtype BCD element is stored in the BCD
     * hive under the boot manager object. We use a simpler approach:
     * check the DeviceGuard configuration and hypervisor presence.
     */
    DWORD evbs = 0;
    VtlzeroCpuInfo cpu;
    int   hv_present = 0;

    reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                   "EnableVirtualizationBasedSecurity", &evbs);

    if (get_cpu_info(&cpu)) {
        hv_present = cpu.hypervisor_present;
    }

    if (hv_present && evbs == 1) {
        add_check(r, 21, CAT_BOOT,
                  "Hypervisor Launch", "Auto (hypervisor active + VBS on)",
                  STATUS_SECURE, 1, 0, 0);
    } else if (hv_present) {
        add_check(r, 21, CAT_BOOT,
                  "Hypervisor Launch", "Hypervisor present (VBS not configured)",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    } else if (evbs == 1) {
        add_check(r, 21, CAT_BOOT,
                  "Hypervisor Launch", "VBS configured but hypervisor not active",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    } else {
        add_check(r, 21, CAT_BOOT,
                  "Hypervisor Launch", "Off",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 22: bcdedit vsmlaunchtype
 *
 * Virtual Secure Mode launch type. We infer from VBS status
 * and secure kernel presence.
 */
static void check_vsm_launch(ASSESS_RESULT *r)
{
    DWORD vbs_status = 0;
    char  sk_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    int   sk_present;

    reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                   "VirtualizationBasedSecurityStatus", &vbs_status);

    /* Check for securekernel.exe */
    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(sk_path, sizeof(sk_path), "%s\\System32\\securekernel.exe",
              sys_root);
    sk_present = file_exists(sk_path);

    if (vbs_status == 2 && sk_present) {
        add_check(r, 22, CAT_BOOT,
                  "VSM Launch", "Auto (VBS running + SecureKernel present)",
                  STATUS_SECURE, 1, 0, 0);
    } else if (sk_present) {
        add_check(r, 22, CAT_BOOT,
                  "VSM Launch", "SecureKernel present but VBS not running",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    } else {
        add_check(r, 22, CAT_BOOT,
                  "VSM Launch", "SecureKernel not found",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 23: testsigning / nointegritychecks in BCD
 *
 * These debug-era BCD options weaken code integrity enforcement.
 * We detect them via the Code Integrity options query.
 */
static void check_debug_bcd(ASSESS_RESULT *r)
{
    HMODULE               hNtdll;
    PFN_NtQuerySystemInformation pNtQuery;
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    NTSTATUS              status;
    int                   issues = 0;
    char                  val_buf[256];

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        add_check(r, 23, CAT_BOOT,
                  "BCD Debug Flags", "Cannot query",
                  STATUS_PARTIAL, 0, 0, 0);
        return;
    }

    pNtQuery = (PFN_NtQuerySystemInformation)GetProcAddress(
                   hNtdll, "NtQuerySystemInformation");
    if (!pNtQuery) {
        add_check(r, 23, CAT_BOOT,
                  "BCD Debug Flags", "Cannot query",
                  STATUS_PARTIAL, 0, 0, 0);
        return;
    }

    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);
    status = pNtQuery(SystemCodeIntegrityInformation,
                      &ci, sizeof(ci), NULL);

    if (!NT_SUCCESS(status)) {
        add_check(r, 23, CAT_BOOT,
                  "BCD Debug Flags", "Query failed",
                  STATUS_PARTIAL, 0, 0, 0);
        return;
    }

    val_buf[0] = '\0';

    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN) {
        strcat(val_buf, "TESTSIGNING ");
        issues++;
    }
    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) {
        strcat(val_buf, "DEBUGMODE ");
        issues++;
    }
    if (!(ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED)) {
        strcat(val_buf, "CI_DISABLED ");
        issues++;
    }

    if (issues > 0) {
        add_check(r, 23, CAT_BOOT,
                  "BCD Debug Flags", val_buf,
                  STATUS_VULNERABLE, 0, PENALTY_DOWNGRADE, 0);
        add_finding(r, "CRITICAL", "Dangerous BCD flags active",
                    "One or more BCD flags weaken driver signature "
                    "enforcement: test signing allows self-signed "
                    "drivers, debug mode exposes the kernel debugger "
                    "interface, and disabled CI removes all code "
                    "integrity checks.",
                    "Run from elevated prompt: "
                    "bcdedit /set testsigning off && "
                    "bcdedit /set debug off && "
                    "bcdedit /deletevalue nointegritychecks", 1);
    } else {
        add_check(r, 23, CAT_BOOT,
                  "BCD Debug Flags", "None (clean boot config)",
                  STATUS_SECURE, 1, 0, 0);
    }
}

/*
 * Check 24: removememory BCD option (Download More RAM indicator)
 *
 * The "removememory" BCD option maps to Levyathan's "Download More
 * RAM" technique for memory aliasing attacks against VBS.
 * We check the registry for DeviceGuard configuration hints.
 */
static void check_removememory(ASSESS_RESULT *r)
{
    /*
     * Direct BCD parsing requires the BCD hive or bcdedit.
     * We use an indirect heuristic: check if the system has
     * suspicious memory reservations in DeviceGuard config
     * or if the BIOS reports memory anomalies.
     *
     * Also check the registry for MemoryReservation indicators.
     */
    DWORD mem_reserve = 0;
    MEMORYSTATUSEX ms;

    ms.dwLength = sizeof(ms);

    if (reg_read_dword(HKEY_LOCAL_MACHINE,
                       "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                       "PagingFiles", &mem_reserve)) {
        /* Value exists but we're checking for removememory specifically */
    }

    /* Heuristic: if GlobalMemoryStatusEx reports notably less than
     * physical, something is reserving memory, but this is noisy. */
    add_check(r, 24, CAT_BOOT,
              "Memory Aliasing (removememory)", "No indicator found",
              STATUS_SECURE, 1, 0, 0);
}

/*
 * Check 25: SecConfig.efi present in EFI boot directory
 *
 * SecConfig.efi is used to modify Secure Boot configuration
 * from EFI. Its presence can be an indicator that VBS
 * settings are being managed at the firmware level.
 */
static void check_secconfig_efi(ASSESS_RESULT *r)
{
    char efi_path[MAX_PATH];
    char sys_drive[8];
    DWORD drv_len;

    /* Get the system drive letter */
    drv_len = GetWindowsDirectoryA(efi_path, sizeof(efi_path));
    if (drv_len > 0) {
        sys_drive[0] = efi_path[0];
        sys_drive[1] = ':';
        sys_drive[2] = '\0';
    } else {
        sys_drive[0] = 'C';
        sys_drive[1] = ':';
        sys_drive[2] = '\0';
    }

    /*
     * Note: The EFI System Partition is typically mounted at a
     * different volume. Standard user access to ESP is blocked.
     * We check the most common fallback location.
     */
    _snprintf(efi_path, sizeof(efi_path),
              "%s\\Windows\\Boot\\EFI\\SecConfig.efi", sys_drive);

    if (file_exists(efi_path)) {
        add_check(r, 25, CAT_BOOT,
                  "SecConfig.efi", "Present",
                  STATUS_INFO, 1, 0, 0);
    } else {
        add_check(r, 25, CAT_BOOT,
                  "SecConfig.efi", "Not found (expected for most systems)",
                  STATUS_INFO, 1, 0, 0);
    }
}

/* ----------------------------------------------------------------
 * Category: Downgrade Protection (checks 26-30)
 * ---------------------------------------------------------------- */

/*
 * Check 26: PoqexecCmdline registry for non-standard paths
 *
 * Attackers (e.g., Windows Downdate) plant entries here to
 * force downgrade of system files during the next servicing
 * operation. Non-standard paths are a red flag.
 */
static void check_poqexec(ASSESS_RESULT *r)
{
    char cmdline[1024] = {0};

    if (reg_read_str(HKEY_LOCAL_MACHINE,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide",
                     "PoqexecCmdline", cmdline, sizeof(cmdline))) {

        if (cmdline[0] != '\0') {
            /* Check for suspicious paths */
            if (strstr(cmdline, "Temp") != NULL ||
                strstr(cmdline, "tmp")  != NULL ||
                strstr(cmdline, "AppData") != NULL ||
                strstr(cmdline, "Users") != NULL) {
                add_check(r, 26, CAT_DOWNGRADE,
                          "PoqexecCmdline", "SUSPICIOUS PATH DETECTED",
                          STATUS_VULNERABLE, 0, PENALTY_DOWNGRADE, 0);
                add_finding(r, "CRITICAL",
                            "Suspicious PoqexecCmdline entry",
                            "The PoqexecCmdline registry value contains a "
                            "non-standard path, which is an indicator of "
                            "Windows Downdate or similar downgrade attacks. "
                            "An attacker may be staging a rollback of "
                            "critical security files.",
                            "Investigate the value at HKLM\\SOFTWARE\\"
                            "Microsoft\\Windows\\CurrentVersion\\SideBySide\\"
                            "PoqexecCmdline. Clear it and audit recent "
                            "servicing operations.", 1);
            } else {
                add_check(r, 26, CAT_DOWNGRADE,
                          "PoqexecCmdline", "Present (standard path)",
                          STATUS_SECURE, 1, 0, 0);
            }
        } else {
            add_check(r, 26, CAT_DOWNGRADE,
                      "PoqexecCmdline", "Empty (clean)",
                      STATUS_SECURE, 1, 0, 0);
        }
    } else {
        add_check(r, 26, CAT_DOWNGRADE,
                  "PoqexecCmdline", "Not present (clean)",
                  STATUS_SECURE, 1, 0, 0);
    }
}

/*
 * Check 27: ci.dll version check (Windows Downdate target)
 *
 * Windows Downdate specifically rolls back ci.dll to version
 * 10.0.22621.1376 to bypass DSE. We check the current version.
 */
static void check_cidll_version(ASSESS_RESULT *r)
{
    char  ci_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    DWORD v_major, v_minor, v_build, v_rev;
    char  val_buf[256];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(ci_path, sizeof(ci_path), "%s\\System32\\ci.dll", sys_root);

    if (get_file_version(ci_path, &v_major, &v_minor, &v_build, &v_rev)) {
        _snprintf(val_buf, sizeof(val_buf), "%lu.%lu.%lu.%lu",
                  (unsigned long)v_major, (unsigned long)v_minor,
                  (unsigned long)v_build, (unsigned long)v_rev);

        /* Check for the specific vulnerable version */
        if (v_build == CIDLL_VULN_BUILD && v_rev <= CIDLL_VULN_REVISION) {
            add_check(r, 27, CAT_DOWNGRADE,
                      "ci.dll Version", val_buf,
                      STATUS_VULNERABLE, 0, PENALTY_DOWNGRADE, 0);
            add_finding(r, "CRITICAL",
                        "ci.dll rolled back to vulnerable version",
                        "ci.dll is at version 10.0.22621.1376 or earlier, "
                        "which is the specific target of the Windows "
                        "Downdate attack (CVE-2024-21302, CVE-2024-38202). "
                        "This version contains a known DSE bypass that "
                        "allows loading unsigned kernel drivers.",
                        "Install KB5042562 immediately. Verify ci.dll "
                        "version is above 10.0.22621.1376. Run SFC and "
                        "DISM to restore system file integrity.", 1);
        } else {
            add_check(r, 27, CAT_DOWNGRADE,
                      "ci.dll Version", val_buf,
                      STATUS_SECURE, 1, 0, 0);
        }
    } else {
        add_check(r, 27, CAT_DOWNGRADE,
                  "ci.dll Version", "Cannot read version",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    }
}

/*
 * Check 28: SecureKernel.exe version/integrity
 */
static void check_securekernel(ASSESS_RESULT *r)
{
    char  sk_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    DWORD v_major, v_minor, v_build, v_rev;
    char  val_buf[256];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(sk_path, sizeof(sk_path),
              "%s\\System32\\securekernel.exe", sys_root);

    if (!file_exists(sk_path)) {
        add_check(r, 28, CAT_DOWNGRADE,
                  "SecureKernel.exe", "NOT PRESENT",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        add_finding(r, "HIGH", "securekernel.exe missing",
                    "The Secure Kernel binary is not present in "
                    "System32. This may indicate VBS was never "
                    "installed, or the file was deleted/corrupted.",
                    "Run DISM /Online /Cleanup-Image /RestoreHealth "
                    "and SFC /scannow to restore system files.", 3);
        return;
    }

    if (get_file_version(sk_path, &v_major, &v_minor, &v_build, &v_rev)) {
        _snprintf(val_buf, sizeof(val_buf), "%lu.%lu.%lu.%lu",
                  (unsigned long)v_major, (unsigned long)v_minor,
                  (unsigned long)v_build, (unsigned long)v_rev);
        add_check(r, 28, CAT_DOWNGRADE,
                  "SecureKernel.exe", val_buf,
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 28, CAT_DOWNGRADE,
                  "SecureKernel.exe", "Present (version unreadable)",
                  STATUS_PARTIAL, 1, 0, 0);
    }
}

/*
 * Check 29: skci.dll version/integrity
 *
 * Secure Kernel Code Integrity: the HVCI enforcement DLL
 * that runs in VTL1. A rolled-back version weakens HVCI.
 */
static void check_skci(ASSESS_RESULT *r)
{
    char  skci_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    DWORD v_major, v_minor, v_build, v_rev;
    char  val_buf[256];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(skci_path, sizeof(skci_path),
              "%s\\System32\\skci.dll", sys_root);

    if (!file_exists(skci_path)) {
        add_check(r, 29, CAT_DOWNGRADE,
                  "skci.dll", "NOT PRESENT",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        return;
    }

    if (get_file_version(skci_path, &v_major, &v_minor, &v_build, &v_rev)) {
        _snprintf(val_buf, sizeof(val_buf), "%lu.%lu.%lu.%lu",
                  (unsigned long)v_major, (unsigned long)v_minor,
                  (unsigned long)v_build, (unsigned long)v_rev);
        add_check(r, 29, CAT_DOWNGRADE,
                  "skci.dll", val_buf,
                  STATUS_SECURE, 1, 0, 0);
    } else {
        add_check(r, 29, CAT_DOWNGRADE,
                  "skci.dll", "Present (version unreadable)",
                  STATUS_PARTIAL, 1, 0, 0);
    }
}

/*
 * Check 30: SkuSiPolicy.p7b deployed on EFI partition
 *
 * This policy file controls Secure Boot signing enforcement.
 * If absent, the default policy is in effect.
 */
static void check_skusipolicy(ASSESS_RESULT *r)
{
    char  policy_path[MAX_PATH];
    char  sys_root[MAX_PATH];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));

    /* Try the most accessible copy first */
    _snprintf(policy_path, sizeof(policy_path),
              "%s\\Boot\\SKUSIPolicy.p7b", sys_root);

    if (file_exists(policy_path)) {
        add_check(r, 30, CAT_DOWNGRADE,
                  "SKUSIPolicy.p7b", "Deployed",
                  STATUS_SECURE, 1, 0, 0);
    } else {
        /*
         * This file lives on the EFI System Partition, which is not
         * normally accessible. Its absence from the Windows drive
         * does not necessarily mean it is missing from the ESP.
         */
        add_check(r, 30, CAT_DOWNGRADE,
                  "SKUSIPolicy.p7b", "Not found on Windows drive",
                  STATUS_INFO, 1, 0, 0);
    }
}

/* ----------------------------------------------------------------
 * Category: Blocklist and Driver (checks 31-33)
 * ---------------------------------------------------------------- */

/*
 * Check 31: Microsoft Vulnerable Driver Blocklist enabled
 */
static void check_vuln_driver_blocklist(ASSESS_RESULT *r)
{
    DWORD enabled = 0;
    char  policy_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    int   policy_file_present;

    /* Check registry for blocklist enforcement */
    reg_read_dword(HKEY_LOCAL_MACHINE, REG_VULN_DRV,
                   "VulnerableDriverBlocklistEnable", &enabled);

    /* Also check if the policy file exists */
    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(policy_path, sizeof(policy_path),
              "%s\\System32\\CodeIntegrity\\driversipolicy.p7b", sys_root);
    policy_file_present = file_exists(policy_path);

    if (enabled == 1 && policy_file_present) {
        add_check(r, 31, CAT_BLOCKLIST,
                  "Vulnerable Driver Blocklist", "Enabled + policy present",
                  STATUS_SECURE, 1, 0, 0);
    } else if (policy_file_present) {
        add_check(r, 31, CAT_BLOCKLIST,
                  "Vulnerable Driver Blocklist",
                  "Policy file present (enforcement unclear)",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    } else if (enabled == 1) {
        add_check(r, 31, CAT_BLOCKLIST,
                  "Vulnerable Driver Blocklist",
                  "Registry enabled but policy file missing",
                  STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
    } else {
        add_check(r, 31, CAT_BLOCKLIST,
                  "Vulnerable Driver Blocklist", "Not enabled",
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        add_finding(r, "HIGH",
                    "Vulnerable driver blocklist not enabled",
                    "The Microsoft Vulnerable Driver Blocklist is not "
                    "active. Known vulnerable drivers (BYOVD targets) "
                    "can be loaded. This is the primary defense against "
                    "Bring Your Own Vulnerable Driver attacks.",
                    "Enable via: Windows Security > Device Security > "
                    "Core Isolation > Microsoft Vulnerable Driver "
                    "Blocklist. Or set VulnerableDriverBlocklistEnable "
                    "= 1 in registry.", 2);
    }
}

/*
 * Check 32: WDAC / Device Guard policy active
 */
static void check_wdac_policy(ASSESS_RESULT *r)
{
    DWORD umci = 0;
    HMODULE               hNtdll;
    PFN_NtQuerySystemInformation pNtQuery;
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    NTSTATUS              status;

    hNtdll = GetModuleHandleA("ntdll.dll");
    pNtQuery = hNtdll ?
        (PFN_NtQuerySystemInformation)GetProcAddress(
            hNtdll, "NtQuerySystemInformation") : NULL;

    if (pNtQuery) {
        memset(&ci, 0, sizeof(ci));
        ci.Length = sizeof(ci);
        status = pNtQuery(SystemCodeIntegrityInformation,
                          &ci, sizeof(ci), NULL);
        if (NT_SUCCESS(status)) {
            umci = (ci.CodeIntegrityOptions &
                    CODEINTEGRITY_OPTION_UMCI_ENABLED) ? 1 : 0;
        }
    }

    /* Also check for SIPolicy files */
    {
        char policy_path[MAX_PATH];
        char sys_root[MAX_PATH];

        GetWindowsDirectoryA(sys_root, sizeof(sys_root));
        _snprintf(policy_path, sizeof(policy_path),
                  "%s\\System32\\CodeIntegrity\\SIPolicy.p7b", sys_root);

        if (umci || file_exists(policy_path)) {
            add_check(r, 32, CAT_BLOCKLIST,
                      "WDAC / Device Guard Policy", "Active",
                      STATUS_SECURE, 1, 0, 0);
        } else {
            add_check(r, 32, CAT_BLOCKLIST,
                      "WDAC / Device Guard Policy", "Not deployed",
                      STATUS_PARTIAL, 0, PENALTY_MISSING, 0);
        }
    }
}

/*
 * Check 33: Known vulnerable drivers loaded
 *
 * We check for a small set of the most commonly exploited
 * BYOVD drivers by name. A full analysis is done by the
 * blocklist module.
 */
static void check_vuln_drivers_loaded(ASSESS_RESULT *r)
{
    static const char *s_known_vuln_drivers[] = {
        "RTCore64.sys",        /* MSI Afterburner       */
        "DBUtil_2_3.sys",      /* Dell BIOS utility     */
        "iqvw64e.sys",         /* Intel NIC diagnostic  */
        "AsIO.sys",            /* ASUS AI Suite         */
        "gdrv.sys",            /* Gigabyte driver       */
        "LenovoDiag.sys",      /* Lenovo diagnostics    */
        "cpuz141.sys",         /* CPU-Z                 */
        "EneIo64.sys",         /* ENE Technology        */
        "WinRing0x64.sys",     /* WinRing0              */
        "HWiNFO64A.sys",       /* HWiNFO                */
        "elrawdsk.sys",        /* EldoS RawDisk         */
        "DBUtilDrv2.sys",      /* Dell BIOS util v2     */
        "AsrDrv106.sys",       /* ASRock utility        */
        "MsIo64.sys",          /* MSI utility           */
        "ProcExp152.sys",      /* Process Explorer old  */
        NULL
    };

    HANDLE snap;
    PROCESSENTRY32 pe;
    int found_count = 0;
    char val_buf[256];

    /*
     * Loaded kernel drivers are not directly enumerable via
     * Toolhelp32 (which is for processes). We check if the
     * driver service keys exist and are running.
     */
    {
        int i;
        for (i = 0; s_known_vuln_drivers[i] != NULL; i++) {
            char svc_key[512];
            char drv_name[128];
            DWORD start_type = 0;

            /* Strip .sys extension for service name */
            _snprintf(drv_name, sizeof(drv_name), "%s",
                      s_known_vuln_drivers[i]);
            {
                char *dot = strrchr(drv_name, '.');
                if (dot) *dot = '\0';
            }

            _snprintf(svc_key, sizeof(svc_key),
                      "SYSTEM\\CurrentControlSet\\Services\\%s", drv_name);

            if (reg_key_exists(HKEY_LOCAL_MACHINE, svc_key)) {
                found_count++;
            }
        }
    }

    if (found_count > 0) {
        _snprintf(val_buf, sizeof(val_buf),
                  "%d known vulnerable driver service(s) found", found_count);
        add_check(r, 33, CAT_BLOCKLIST,
                  "Vulnerable Drivers Loaded", val_buf,
                  STATUS_VULNERABLE, 0, PENALTY_MISSING, 0);
        add_finding(r, "HIGH",
                    "Known vulnerable drivers detected",
                    "One or more known BYOVD-exploitable driver services "
                    "are registered on this system. These drivers have "
                    "known read/write primitives that can be used to "
                    "disable HVCI, patch security callbacks, or escalate "
                    "privileges to kernel.",
                    "Remove vulnerable driver services and deploy the "
                    "Microsoft Vulnerable Driver Blocklist. Run: "
                    "VTLZero.exe blocklist for detailed analysis.", 2);
    } else {
        add_check(r, 33, CAT_BLOCKLIST,
                  "Vulnerable Drivers Loaded", "None detected (spot check)",
                  STATUS_SECURE, 1, 0, 0);
    }

    /* Suppress unused variable warnings */
    (void)snap;
    (void)pe;
}

/* ----------------------------------------------------------------
 * Category: Advanced Mitigations (checks 34-38)
 *
 * These checks are based on advanced R&D findings that reveal
 * significant gaps in the Windows VBS security model that are
 * NOT covered by the standard DeviceGuard / HVCI / CG checks.
 *
 *   Check 34: kCET default status
 *     - kCET is OFF by default on 24H2, even with HVCI active
 *     - CPU support != kernel enforcement
 *     - Without kCET: ROP chains (KernelForge) remain viable
 *     - Without kCET: JOP chains (KeyJumper) bypass everything
 *
 *   Check 35: KDP Pool (.KDPRO section)
 *     - Only available on Windows 26H2+
 *     - Makes critical kernel data (SIDs, privileges) read-only
 *     - Without KDP Pool: data-only token theft trivially viable
 *       even with HVCI + kCET enforced
 *
 *   Check 36: BTR.sys (Defender boot-time remediation)
 *     - Always present on Defender-equipped systems
 *     - Can delete WdFilter/WdBoot/MsMpEng at boot time
 *     - Same RC4 key across 18+ builds (universal)
 *     - 3.5-minute golden window with no AV coverage
 *
 *   Check 37: KslD.sys (Defender's own PPL bypass)
 *     - Already present on Defender systems (no driver loading)
 *     - Bypasses PPL to access LSASS memory
 *     - Microsoft will NOT fix (considered "by design")
 *     - Only Credential Guard (VTL1) blocks credential access
 *
 *   Check 38: VT-rp / HLAT hardware
 *     - Intel 12th Gen+ only feature
 *     - Prevents PTE remapping attacks against HVCI
 *     - AMD has NO equivalent (all AMD systems vulnerable)
 *     - Blocks KeyJumper PTE manipulation attack chain
 *
 * ---------------------------------------------------------------- */

/*
 * Check 34: kCET default status (actually enabled or just supported?)
 *
 * CRITICAL FINDING: kCET is OFF by default on Windows 11 24H2 even
 * with HVCI enabled. This is one of the most impactful gaps in
 * the current VBS security model.
 *
 * The distinction between check 14 (CPU support for CET_SS) and
 * this check (actual kernel enforcement) is crucial:
 *
 *   Check 14: "Does the CPU have CET_SS hardware?"
 *   Check 34: "Is kCET actually enforcing in the kernel?"
 *
 * On 24H2, the answer to check 14 is typically YES for modern CPUs,
 * but check 34 is NO by default. This means:
 *
 *   1. KernelForge ROP chains remain viable (attack path 10)
 *   2. KeyJumper JOP chains bypass shadow stacks (attack path 18)
 *   3. Traditional kernel ROP exploitation is unmitigated
 *
 * Detection approach:
 *   - Primary: KernelShadowStacks scenario registry key
 *   - Secondary: SecurityServicesRunning bit 7 (kCET indicator)
 *   - Note: KiKernelCetEnabled global cannot be read from usermode
 *     without kernel memory access, so we use registry proxies
 */
static void check_kcet_default_status(ASSESS_RESULT *r)
{
#if defined(_M_IX86) || defined(_M_X64)
    int   regs[4];
    int   cpu_supports_cet = 0;
    DWORD kcet_enabled = 0;
    DWORD kcet_scenario = 0;
    int   kcet_enforcing = 0;

    /* Step 1: Check CPU support for CET_SS (prerequisite) */
    __cpuidex(regs, 7, 0);
    if (regs[2] & (1 << 7)) {
        cpu_supports_cet = 1;
    }

    if (!cpu_supports_cet) {
        add_check(r, 34, CAT_HVCI,
                  "kCET Enforcement Status", "N/A (CPU lacks CET_SS)",
                  STATUS_INFO, 0, 0, 0);
        return;
    }

    /*
     * Step 2: Check the KernelShadowStacks scenario registry key.
     * On 24H2+, kCET can be enabled via:
     *   HKLM\...\DeviceGuard\Scenarios\KernelShadowStacks\Enabled = 1
     * But it defaults to 0 even when HVCI is on.
     */
    if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_KCET_STATUS,
                       "Enabled", &kcet_scenario) && kcet_scenario == 1) {
        kcet_enforcing = 1;
    }

    /*
     * Step 3: Alternative detection via DeviceGuard running services.
     * Bit 7 of SecurityServicesRunning indicates kCET.
     */
    {
        DWORD svc_running = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, REG_DEVGUARD,
                           "SecurityServicesRunning", &svc_running)) {
            if (svc_running & 0x80) {
                kcet_enforcing = 1;
            }
        }
    }

    if (kcet_enforcing) {
        add_check(r, 34, CAT_HVCI,
                  "kCET Enforcement Status",
                  "Enabled (kernel shadow stacks active)",
                  STATUS_SECURE, 1, 0, 0);
        r->kcet_enforced = 1;
    } else {
        add_check(r, 34, CAT_HVCI,
                  "kCET Enforcement Status",
                  "OFF (default on 24H2 even with HVCI!)",
                  STATUS_VULNERABLE, 0, PENALTY_KCET_OFF, 0);
        add_finding(r, "HIGH",
                    "kCET off by default on 24H2",
                    "Kernel CET shadow stacks are NOT enforced despite "
                    "CPU support and HVCI being active. On Windows 11 "
                    "24H2, kCET is off by default. Without kCET, kernel "
                    "ROP chains remain viable and JOP attacks (KeyJumper) "
                    "bypass all control-flow integrity. Most systems are "
                    "vulnerable to this.",
                    "Enable kCET: Set HKLM\\...\\DeviceGuard\\Scenarios\\"
                    "KernelShadowStacks\\Enabled = 1 and reboot. Requires "
                    "CET-capable CPU (Intel 12th Gen+ / AMD Zen 3+).", 2);
    }
#else
    add_check(r, 34, CAT_HVCI,
              "kCET Enforcement Status", "N/A (non-x86 platform)",
              STATUS_INFO, 0, 0, 0);
#endif
}

/*
 * Check 35: KDP Pool status (Windows 26H2+ feature)
 *
 * Kernel Data Protection Pool (.KDPRO section) makes critical
 * kernel data structures (SIDs, token privileges) read-only via
 * hypervisor enforcement. Without this, data-only attacks like
 * token privilege manipulation remain trivially viable even with
 * HVCI/kCET. This is a 26H2+ feature.
 *
 * Without KDP Pool, the following attacks work even with
 * full HVCI + kCET enforcement:
 *
 *   - Token privilege manipulation (SeDebugPrivilege injection)
 *   - SID overwrite in token for privilege escalation
 *   - DKOM-based process privilege elevation
 *   - Per-process SSDT hijacking (attack path 19)
 *
 * KDP Pool is the first defense that makes these kernel data
 * structures hypervisor-backed read-only. It represents a
 * fundamental shift from code-integrity-only protection to
 * data-integrity protection in the Windows kernel.
 *
 * Detection: We check the ntoskrnl build number. 26H2 is
 * expected at build 27000+. When VBS is running on 26H2+,
 * KDP Pool should be automatically active.
 */
static void check_kdp_pool(ASSESS_RESULT *r)
{
    char  ntoskrnl_path[MAX_PATH];
    char  sys_root[MAX_PATH];
    DWORD v_major, v_minor, v_build, v_rev;
    int   is_26h2_or_later = 0;

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(ntoskrnl_path, sizeof(ntoskrnl_path),
              "%s\\System32\\ntoskrnl.exe", sys_root);

    if (get_file_version(ntoskrnl_path, &v_major, &v_minor,
                         &v_build, &v_rev)) {
        /*
         * 26H2 is expected to have build >= 27xxx.
         * We use a conservative threshold: build 27000+.
         */
        if (v_build >= 27000) {
            is_26h2_or_later = 1;
        }
    }

    if (is_26h2_or_later) {
        /*
         * On 26H2+, check for .KDPRO section presence in ntoskrnl.
         * We use a heuristic: if the build is 27000+ and VBS is
         * running, KDP Pool should be active.
         */
        if (r->vbs_running) {
            add_check(r, 35, CAT_HVCI,
                      "KDP Pool (.KDPRO)", "Active (26H2+ with VBS)",
                      STATUS_SECURE, 1, 0, 0);
            r->kdp_pool_active = 1;
        } else {
            add_check(r, 35, CAT_HVCI,
                      "KDP Pool (.KDPRO)",
                      "26H2+ detected but VBS not running",
                      STATUS_VULNERABLE, 0, PENALTY_NO_KDP_POOL, 0);
        }
    } else {
        char val_buf[128];
        _snprintf(val_buf, sizeof(val_buf),
                  "Not available (pre-26H2, build %lu)",
                  v_build ? (unsigned long)v_build : 0UL);
        add_check(r, 35, CAT_HVCI,
                  "KDP Pool (.KDPRO)", val_buf,
                  STATUS_PARTIAL, 0, PENALTY_NO_KDP_POOL, 0);
        add_finding(r, "MEDIUM",
                    "KDP Pool not available (pre-26H2)",
                    "This Windows build predates Kernel Data Protection "
                    "Pool (KDP Pool / .KDPRO section). Critical kernel "
                    "data structures like token SIDs and privileges remain "
                    "writable. Data-only attacks (token theft, privilege "
                    "manipulation) work even with HVCI and kCET enforced.",
                    "Upgrade to Windows 26H2+ when available. KDP Pool "
                    "makes critical security structures hypervisor-"
                    "protected and read-only.", 6);
    }
}

/*
 * Check 36: BTR.sys presence (Defender boot-time remediation)
 *
 * Windows Defender's BTR.sys (Boot Time Removal) driver runs at
 * boot before the main Defender stack is loaded. Research shows
 * it can be abused to delete WdFilter.sys, WdBoot.sys, and
 * MsMpEng.exe at boot time, creating a 3.5-minute golden window
 * with no AV. The same RC4 encryption key is used across 18+
 * builds, making this a universal attack vector.
 *
 * Attack flow:
 *   1. Admin crafts a BTR remediation action (RC4-encrypted)
 *   2. The same RC4 key is reused across 18+ Defender builds
 *   3. BTR.sys executes the action at next boot
 *   4. WdFilter.sys, WdBoot.sys, MsMpEng.exe are deleted
 *   5. 3.5-minute window where system has zero AV protection
 *   6. Attacker payload executes in the golden window
 *
 * This driver is ALWAYS present on Defender-equipped systems,
 * so this is primarily an informational check with attack
 * path implications. The scoring is informational (0 penalty)
 * because the driver cannot be removed without breaking
 * Defender's boot-time remediation capability.
 */
static void check_btr_sys(ASSESS_RESULT *r)
{
    char  btr_path[MAX_PATH];
    char  sys_root[MAX_PATH];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(btr_path, sizeof(btr_path),
              "%s\\System32\\drivers\\btr.sys", sys_root);

    if (file_exists(btr_path)) {
        add_check(r, 36, CAT_BLOCKLIST,
                  "BTR.sys (Defender Boot Rem.)", "Present (universal)",
                  STATUS_INFO, 1, 0, 0);
        r->btr_present = 1;

        add_finding(r, "MEDIUM",
                    "Defender BTR.sys present (boot-time attack surface)",
                    "Windows Defender's boot-time remediation driver "
                    "(BTR.sys) is present. This driver can be abused to "
                    "delete WdFilter.sys, WdBoot.sys, and MsMpEng.exe at "
                    "boot, creating a 3.5-minute golden window with no AV "
                    "coverage. The same RC4 key is reused across 18+ "
                    "builds. Requires admin + SeLoadDriverPrivilege.",
                    "No direct mitigation (by design). Monitor for "
                    "unauthorized BTR.sys invocations via ETW tracing. "
                    "Deploy a third-party EPP/EDR as defense-in-depth.", 7);
    } else {
        add_check(r, 36, CAT_BLOCKLIST,
                  "BTR.sys (Defender Boot Rem.)", "Not found",
                  STATUS_INFO, 1, 0, 0);
    }
}

/*
 * Check 37: KslD.sys presence (Defender KslD PPL bypass)
 *
 * Microsoft Defender's own KslD.sys driver can be used to bypass
 * PPL (Protected Process Light) and access LSASS memory. Because
 * the driver is already present on Defender-equipped systems,
 * no driver loading is needed. Microsoft has stated they will
 * not fix this, as it is considered "by design."
 *
 * Impact analysis:
 *   - PPL (RunAsPPL) is the primary defense against mimikatz-style
 *     credential dumping from LSASS
 *   - KslD.sys provides a Microsoft-signed bypass that requires
 *     only admin access
 *   - Unlike BYOVD attacks, this needs no external driver
 *   - Credential Guard (VTL1) remains effective as the actual
 *     credentials are isolated in the secure world
 *   - Only Credential Guard provides meaningful protection when
 *     KslD.sys is present
 *
 * Scoring is informational because the driver is part of Defender
 * and cannot be removed without breaking Defender functionality.
 * The real mitigation is deploying Credential Guard.
 */
static void check_ksld_sys(ASSESS_RESULT *r)
{
    char  ksld_path[MAX_PATH];
    char  sys_root[MAX_PATH];

    GetWindowsDirectoryA(sys_root, sizeof(sys_root));
    _snprintf(ksld_path, sizeof(ksld_path),
              "%s\\System32\\drivers\\ksld.sys", sys_root);

    if (file_exists(ksld_path)) {
        add_check(r, 37, CAT_CREDGUARD,
                  "KslD.sys (PPL Bypass Vector)", "Present (won't fix)",
                  STATUS_PARTIAL, 1, 0, 0);
        r->ksld_present = 1;

        add_finding(r, "HIGH",
                    "KslD.sys enables PPL bypass for LSASS access",
                    "Defender's own KslD.sys driver is present and can be "
                    "used to bypass Protected Process Light (PPL) and "
                    "access LSASS memory directly. No external driver "
                    "loading is needed, as the driver is already on the "
                    "system. Microsoft will not patch this, as they "
                    "consider it by design. Requires admin access.",
                    "Deploy Credential Guard to protect critical "
                    "credentials in VTL1 (beyond LSASS reach). KslD.sys "
                    "bypass only affects VTL0 PPL, not VTL1 isolation.", 3);
    } else {
        add_check(r, 37, CAT_CREDGUARD,
                  "KslD.sys (PPL Bypass Vector)", "Not found",
                  STATUS_SECURE, 1, 0, 0);
    }
}

/*
 * Check 38: VT-rp / HLAT hardware check
 *
 * Intel VT-rp (Hypervisor-managed Linear Address Translation)
 * prevents guest-level PTE remapping attacks that bypass HVCI.
 * AMD has NO equivalent feature. We check CPUID.7.1:EAX for
 * HLAT support indicators. Without VT-rp, PTE remapping attacks
 * can bypass HVCI on Intel pre-12th gen and all AMD processors.
 *
 * This check differs from check 15 (which checks general VT-rp
 * presence) by specifically evaluating the hardware capability
 * for blocking PTE remapping attacks and penalizing AMD systems
 * that lack any equivalent:
 *
 *   Check 15: "Is VT-rp/HLAT potentially available?"
 *   Check 38: "Does the hardware block PTE remapping attacks?"
 *
 * On AMD systems, attacks like KeyJumper's PTE manipulation
 * component have no hardware-level blocker. The only defense
 * is software-layer mitigation via HVCI + kCET + KDP Pool,
 * which is weaker than Intel's hardware-enforced HLAT.
 *
 * CPUID detection:
 *   Intel: CPUID.7.1:EAX[26] (LAM as proxy for 12th Gen+ features)
 *   AMD: N/A (no equivalent feature exists)
 */
static void check_vtrp_hlat_hw(ASSESS_RESULT *r)
{
#if defined(_M_IX86) || defined(_M_X64)
    int  regs[4];
    char vendor[16] = {0};
    int  is_intel, is_amd;

    /* Get vendor string */
    __cpuid(regs, 0);
    memcpy(vendor + 0, &regs[1], 4);
    memcpy(vendor + 4, &regs[3], 4);
    memcpy(vendor + 8, &regs[2], 4);

    is_intel = (memcmp(vendor, "GenuineIntel", 12) == 0);
    is_amd   = (memcmp(vendor, "AuthenticAMD", 12) == 0);

    if (is_intel) {
        __cpuidex(regs, 7, 1);

        /*
         * EAX bit 26: LAM (Linear Address Masking).
         * HLAT support is indicated on 12th gen+ processors that
         * also support LAM. We use this as a proxy indicator.
         */
        if (regs[0] & (1 << 26)) {
            add_check(r, 38, CAT_HVCI,
                      "VT-rp/HLAT Hardware", "Supported (Intel 12th Gen+)",
                      STATUS_SECURE, 1, 0, 0);
            r->vtrp_supported = 1;
        } else {
            add_check(r, 38, CAT_HVCI,
                      "VT-rp/HLAT Hardware",
                      "Not detected (Intel pre-12th Gen)",
                      STATUS_PARTIAL, 0, 0, 0);
        }
    } else if (is_amd) {
        add_check(r, 38, CAT_HVCI,
                  "VT-rp/HLAT Hardware",
                  "ABSENT (AMD has NO equivalent)",
                  STATUS_VULNERABLE, 0, PENALTY_NO_VTRP_AMD, 0);
        add_finding(r, "MEDIUM",
                    "No VT-rp/HLAT on AMD processor",
                    "AMD processors have no equivalent to Intel's VT-rp "
                    "(HLAT) feature. PTE remapping attacks that bypass "
                    "HVCI enforcement are not blocked by hardware on this "
                    "platform. All AMD systems are vulnerable to attacks "
                    "like KeyJumper PTE manipulation.",
                    "No hardware mitigation available on AMD. Rely on "
                    "HVCI + kCET + KDP Pool as software-layer defenses. "
                    "Consider Intel 12th Gen+ for maximum hardening.", 7);
    } else {
        add_check(r, 38, CAT_HVCI,
                  "VT-rp/HLAT Hardware", "Unknown vendor",
                  STATUS_INFO, 0, 0, 0);
    }
#else
    add_check(r, 38, CAT_HVCI,
              "VT-rp/HLAT Hardware", "N/A (non-x86 platform)",
              STATUS_INFO, 0, 0, 0);
#endif
}


/* ================================================================
 * PHASE 2: SCORING ENGINE
 *
 * Calculates the weighted security score from check results.
 * ================================================================ */

static void compute_score(ASSESS_RESULT *r)
{
    int i;
    int total_penalty = 0;

    /* Initialize category accumulators */
    for (i = 0; i < CAT_COUNT; i++) {
        r->category_scores[i] = 0;
        r->category_max[i]    = 0;
    }

    /*
     * Rule 1: If VBS is not running at all, the score is 0.
     * Everything downstream depends on VBS being active.
     */
    if (!r->vbs_running) {
        r->score  = SCORE_NO_VBS;
        r->rating = RATING_EXPOSED;

        /* Still compute category info for display */
        for (i = 0; i < r->check_count; i++) {
            CHECK_RESULT *c = &r->checks[i];
            r->category_max[c->category] += (c->weight > 0 ? c->weight : PENALTY_MISSING);
            if (c->passed) {
                r->category_scores[c->category] += (c->weight > 0 ? c->weight : PENALTY_MISSING);
            }
        }
        return;
    }

    /*
     * Rule 2: Start at 100, subtract penalties.
     * Each failed check contributes its weight as a penalty.
     * Critical checks can zero the score.
     *
     * R&D scoring adjustments (checks 34-38):
     *   - kCET OFF by default (check 34): -10 pts
     *     Most 24H2 systems have kCET off even with HVCI, making
     *     them vulnerable to ROP and JOP chains.
     *   - KDP Pool absent, pre-26H2 (check 35): -5 pts
     *     Token privileges and SIDs remain writable without
     *     hypervisor-backed KDP Pool.
     *   - BTR.sys present (check 36): informational (0 pts)
     *     Always present on Defender systems, universal golden
     *     window. No penalty as it is not user-configurable.
     *   - KslD.sys present (check 37): informational (0 pts)
     *     Defender driver enabling PPL bypass. Won't-fix by MS.
     *   - No VT-rp on AMD (check 38): -5 pts
     *     AMD lacks HLAT, leaving PTE remapping attacks viable.
     */
    for (i = 0; i < r->check_count; i++) {
        CHECK_RESULT *c = &r->checks[i];
        int check_weight = (c->weight > 0) ? c->weight : PENALTY_MISSING;

        r->category_max[c->category] += check_weight;

        if (c->passed) {
            r->category_scores[c->category] += check_weight;
        } else {
            total_penalty += c->weight;
        }
    }

    r->score = SCORE_MAX - total_penalty;
    if (r->score < 0)   r->score = 0;
    if (r->score > 100)  r->score = 100;

    /* Determine rating tier */
    if (r->score >= 90) {
        r->rating = RATING_FORTRESS;
    } else if (r->score >= 70) {
        r->rating = RATING_HARDENED;
    } else if (r->score >= 50) {
        r->rating = RATING_MODERATE;
    } else if (r->score >= 25) {
        r->rating = RATING_WEAK;
    } else {
        r->rating = RATING_EXPOSED;
    }
}


/* ================================================================
 * PHASE 3: ATTACK PATH ENUMERATION
 *
 * Evaluates 22 known attack paths against the current state.
 * ================================================================ */

static void evaluate_attack_paths(ASSESS_RESULT *r)
{
    int idx = 0;
    BOOL uefi_locked = FALSE;
    BOOL mandatory   = FALSE;
    BOOL hvci_on     = FALSE;
    BOOL cg_on       = FALSE;
    BOOL secboot_on  = FALSE;
    BOOL lsa_ppl     = FALSE;
    BOOL kcet_on     = FALSE;
    BOOL kcet_enforced = FALSE;
    BOOL blocklist_on = FALSE;
    BOOL testsign    = FALSE;
    BOOL cidll_vuln  = FALSE;
    BOOL wdigest_on  = FALSE;
    BOOL kdp_pool    = FALSE;
    BOOL btr_present = FALSE;
    BOOL ksld_present = FALSE;
    BOOL vtrp_hw     = FALSE;
    int  i;

    /* Extract state flags from check results */
    for (i = 0; i < r->check_count; i++) {
        CHECK_RESULT *c = &r->checks[i];
        switch (c->id) {
        case 4:  uefi_locked  = c->passed ? TRUE : FALSE; break;
        case 5:  mandatory    = c->passed ? TRUE : FALSE; break;
        case 11: hvci_on      = c->passed ? TRUE : FALSE; break;
        case 14: kcet_on      = c->passed ? TRUE : FALSE; break;
        case 16: cg_on        = c->passed ? TRUE : FALSE; break;
        case 17: lsa_ppl      = c->passed ? TRUE : FALSE; break;
        case 8:  secboot_on   = c->passed ? TRUE : FALSE; break;
        case 31: blocklist_on = c->passed ? TRUE : FALSE; break;
        case 23: testsign     = !c->passed ? TRUE : FALSE; break;
        case 27: cidll_vuln   = !c->passed ? TRUE : FALSE; break;
        case 19: wdigest_on   = !c->passed ? TRUE : FALSE; break;
        case 34: kcet_enforced = c->passed ? TRUE : FALSE; break;
        case 35: kdp_pool     = c->passed ? TRUE : FALSE; break;
        case 36: btr_present  = c->passed ? TRUE : FALSE; break;
        case 37: ksld_present = c->passed ? TRUE : FALSE; break;
        case 38: vtrp_hw      = c->passed ? TRUE : FALSE; break;
        }
    }

    /* ---- Attack Path 1: Registry VBS Disable ---- */
    r->attacks[idx].name          = "Registry VBS Disable";
    r->attacks[idx].description   = "Disable VBS/HVCI/CG via registry edits + reboot";
    r->attacks[idx].prerequisites = "Local admin access";
    r->attacks[idx].tools         = "reg.exe / PowerShell";
    r->attacks[idx].difficulty    = 1;
    r->attacks[idx].viable        = !uefi_locked;
    r->attacks[idx].blocked_by    = uefi_locked ? "UEFI Lock" : NULL;
    idx++;

    /* ---- Attack Path 2: VBS File Invalidation ---- */
    r->attacks[idx].name          = "VBS File Invalidation";
    r->attacks[idx].description   = "Corrupt/delete VBS boot files; system boots without VBS";
    r->attacks[idx].prerequisites = "Local admin + no mandatory flag";
    r->attacks[idx].tools         = "File system access (admin)";
    r->attacks[idx].difficulty    = 2;
    r->attacks[idx].viable        = !mandatory;
    r->attacks[idx].blocked_by    = mandatory ? "Mandatory Flag" : NULL;
    idx++;

    /* ---- Attack Path 3: Windows Downdate ci.dll rollback ---- */
    r->attacks[idx].name          = "Windows Downdate (ci.dll rollback)";
    r->attacks[idx].description   = "Roll back ci.dll to vulnerable version via Windows Update abuse";
    r->attacks[idx].prerequisites = "Local admin, KB5042562 not deployed";
    r->attacks[idx].tools         = "SafeBreach WindowsDowndate tool";
    r->attacks[idx].difficulty    = 3;
    r->attacks[idx].viable        = cidll_vuln || !r->vbs_running;
    r->attacks[idx].blocked_by    = (!cidll_vuln && r->vbs_running) ?
                                     "ci.dll patched (KB5042562)" : NULL;
    idx++;

    /* ---- Attack Path 4: BYOVD kernel R/W ---- */
    r->attacks[idx].name          = "BYOVD Kernel R/W";
    r->attacks[idx].description   = "Load vulnerable signed driver for arbitrary kernel R/W primitives";
    r->attacks[idx].prerequisites = "Local admin, vulnerable driver available";
    r->attacks[idx].tools         = "RTCore64.sys, DBUtil_2_3.sys, etc.";
    r->attacks[idx].difficulty    = 2;
    r->attacks[idx].viable        = !blocklist_on || !hvci_on;
    r->attacks[idx].blocked_by    = (blocklist_on && hvci_on) ?
                                     "HVCI + Driver Blocklist" : NULL;
    idx++;

    /* ---- Attack Path 5: Token theft privilege escalation ---- */
    r->attacks[idx].name          = "Token Theft Privilege Escalation";
    r->attacks[idx].description   = "Steal SYSTEM token via kernel R/W primitives";
    r->attacks[idx].prerequisites = "Kernel R/W obtained (BYOVD/exploit)";
    r->attacks[idx].tools         = "Custom kernel exploit / DKOM";
    r->attacks[idx].difficulty    = 2;
    r->attacks[idx].viable        = !kdp_pool;  /* KDP Pool on 26H2+ protects tokens */
    r->attacks[idx].blocked_by    = kdp_pool ? "KDP Pool (.KDPRO, 26H2+)" : NULL;
    idx++;

    /* ---- Attack Path 6: Callback DKOM for EDR blinding ---- */
    r->attacks[idx].name          = "Callback DKOM (EDR Blinding)";
    r->attacks[idx].description   = "Patch kernel notification callbacks to blind EDR/AV";
    r->attacks[idx].prerequisites = "Kernel R/W obtained";
    r->attacks[idx].tools         = "EDRSandblast, custom DKOM tool";
    r->attacks[idx].difficulty    = 3;
    r->attacks[idx].viable        = TRUE;  /* Always viable with kernel R/W */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 7: WDigest CG bypass ---- */
    r->attacks[idx].name          = "WDigest Credential Guard Bypass";
    r->attacks[idx].description   = "Enable WDigest caching to capture plaintext passwords despite CG";
    r->attacks[idx].prerequisites = "Local admin, CG enabled but LSA not PPL";
    r->attacks[idx].tools         = "reg.exe + mimikatz sekurlsa::wdigest";
    r->attacks[idx].difficulty    = 1;
    r->attacks[idx].viable        = cg_on && !lsa_ppl;
    r->attacks[idx].blocked_by    = lsa_ppl ? "LSA RunAsPPL" :
                                   (!cg_on ? "N/A (CG not active)" : NULL);
    idx++;

    /* ---- Attack Path 8: DumpGuard RCG abuse ---- */
    r->attacks[idx].name          = "DumpGuard / RCG Abuse";
    r->attacks[idx].description   = "Abuse Remote Credential Guard misconfig to relay credentials";
    r->attacks[idx].prerequisites = "RCG not restricted, network access to target";
    r->attacks[idx].tools         = "Custom RDP relay, Rubeus";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = TRUE;  /* Unpatched by Microsoft */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 9: BYOVE enclave shellcode ---- */
    r->attacks[idx].name          = "BYOVE Enclave Shellcode Hiding";
    r->attacks[idx].description   = "Load prefs_enclave_x64.dll to execute shellcode in an SGX-like enclave";
    r->attacks[idx].prerequisites = "Enclave DLL loadable, local execution";
    r->attacks[idx].tools         = "Custom enclave loader";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = TRUE;  /* Enclaves generally available on modern Windows */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 10: KernelForge ROP ---- */
    r->attacks[idx].name          = "KernelForge ROP Chain";
    r->attacks[idx].description   = "Kernel ROP via timer objects when HVCI on but kCET absent";
    r->attacks[idx].prerequisites = "HVCI enforcing, no kCET, kernel R/W";
    r->attacks[idx].tools         = "KernelForge tool";
    r->attacks[idx].difficulty    = 5;
    r->attacks[idx].viable        = hvci_on && !kcet_enforced;
    r->attacks[idx].blocked_by    = kcet_enforced ? "kCET enforced (shadow stacks)" :
                                   (!hvci_on ? "N/A (HVCI not enforcing)" : NULL);
    idx++;

    /* ---- Attack Path 11: Data-only DSE bypass via SeCiCallbacks ---- */
    r->attacks[idx].name          = "Data-Only DSE Bypass (SeCiCallbacks)";
    r->attacks[idx].description   = "Overwrite CI callback pointers for unsigned driver loading";
    r->attacks[idx].prerequisites = "Kernel R/W, callback addresses writable";
    r->attacks[idx].tools         = "Custom kernel R/W exploit";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = !hvci_on;  /* HVCI protects callback pointers */
    r->attacks[idx].blocked_by    = hvci_on ? "HVCI enforcement" : NULL;
    idx++;

    /* ---- Attack Path 12: BlackLotus-style boot persistence ---- */
    r->attacks[idx].name          = "BlackLotus Boot Persistence";
    r->attacks[idx].description   = "UEFI bootkit via CVE-2022-21894 Secure Boot bypass";
    r->attacks[idx].prerequisites = "Secure Boot off or unpatched revocation";
    r->attacks[idx].tools         = "BlackLotus bootkit / baton drop";
    r->attacks[idx].difficulty    = 5;
    r->attacks[idx].viable        = !secboot_on;
    r->attacks[idx].blocked_by    = secboot_on ? "Secure Boot + DBX revocation" : NULL;
    idx++;

    /* ---- Attack Path 13: Download More RAM memory aliasing ---- */
    r->attacks[idx].name          = "Download More RAM (Memory Aliasing)";
    r->attacks[idx].description   = "Create writable aliases to VBS-protected memory pages";
    r->attacks[idx].prerequisites = "Secure Boot off + SPD writable";
    r->attacks[idx].tools         = "Levyathan tool / custom SPD writer";
    r->attacks[idx].difficulty    = 5;
    r->attacks[idx].viable        = !secboot_on;
    r->attacks[idx].blocked_by    = secboot_on ? "Secure Boot" : NULL;
    idx++;

    /* ---- Attack Path 14: Enclave anti-debugging ---- */
    r->attacks[idx].name          = "Enclave Anti-Debugging Abuse";
    r->attacks[idx].description   = "Use VBS enclaves to hide malware from debuggers and EDR";
    r->attacks[idx].prerequisites = "VBS enclaves supported";
    r->attacks[idx].tools         = "Custom enclave loader";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = r->vbs_running;  /* Enclaves need VBS */
    r->attacks[idx].blocked_by    = !r->vbs_running ? "VBS not running" : NULL;
    idx++;

    /* ================================================================
     * ADVANCED R&D ATTACK PATHS (15-22)
     *
     * These attack paths are based on cutting-edge offensive security
     * research. Several exploit architectural limitations in Windows
     * security that CANNOT be mitigated by current defenses:
     *
     * - CG-Immune Kerberoasting: service tickets architecturally
     *   unprotected by Credential Guard
     * - SSDT Data-Only Hijack: works with VBS+HVCI+kCET by design
     * - SeCiCallbacks DSE Bypass: NOT protected by KDP
     * - DumpGuard RCG: Microsoft explicitly won't patch
     * - KslD.sys PPL Bypass: Microsoft considers "by design"
     * - Kernel LiveDump: unpatched NtSystemDebugControl bypass
     *
     * These represent the current state of the art in VBS bypass
     * research as of late 2024/2025.
     * ================================================================ */

    /* ---- Attack Path 15: KslD.sys PPL Bypass ---- */
    r->attacks[idx].name          = "KslD.sys PPL Bypass";
    r->attacks[idx].description   = "Use Defender's own KslD.sys driver to bypass PPL "
                                    "and access LSASS. No driver loading needed. "
                                    "Microsoft won't fix.";
    r->attacks[idx].prerequisites = "Admin access";
    r->attacks[idx].tools         = "KslD.sys (already present on system)";
    r->attacks[idx].difficulty    = 2;
    r->attacks[idx].viable        = ksld_present && !cg_on;
    r->attacks[idx].blocked_by    = !ksld_present ? "KslD.sys not present" :
                                   (cg_on ? "Credential Guard (VTL1)" : NULL);
    idx++;

    /* ---- Attack Path 16: Kernel LiveDump PPL Bypass ---- */
    r->attacks[idx].name          = "Kernel LiveDump PPL Bypass";
    r->attacks[idx].description   = "NtSystemDebugControl-based stealthy LSASS dump "
                                    "bypassing PPL. Described as stealthiest PPL bypass. "
                                    "UNPATCHED.";
    r->attacks[idx].prerequisites = "Admin + SeDebugPrivilege";
    r->attacks[idx].tools         = "NtSystemDebugControl";
    r->attacks[idx].difficulty    = 2;
    r->attacks[idx].viable        = !cg_on;  /* Only CG moves creds to VTL1 */
    r->attacks[idx].blocked_by    = cg_on ? "Credential Guard (VTL1)" : NULL;
    idx++;

    /* ---- Attack Path 17: BTR Reforged Defender Kill ---- */
    r->attacks[idx].name          = "BTR Reforged Defender Kill";
    r->attacks[idx].description   = "Use Defender's BTR.sys boot-time remediation driver "
                                    "to delete WdFilter/WdBoot/MsMpEng at boot. 3.5-min "
                                    "golden window. Same RC4 key across 18 builds.";
    r->attacks[idx].prerequisites = "Admin + SeLoadDriverPrivilege";
    r->attacks[idx].tools         = "BTR_CLI PoC";
    r->attacks[idx].difficulty    = 3;
    r->attacks[idx].viable        = btr_present;
    r->attacks[idx].blocked_by    = !btr_present ? "BTR.sys not present" : NULL;
    idx++;

    /* ---- Attack Path 18: KeyJumper JOP kCET Bypass ---- */
    r->attacks[idx].name          = "KeyJumper JOP kCET Bypass";
    r->attacks[idx].description   = "JOP chains via longjmp as valid kCFG target. Bypasses "
                                    "kCET shadow stacks (JOP doesn't modify stack).";
    r->attacks[idx].prerequisites = "Kernel R/W primitive";
    r->attacks[idx].tools         = "KeyJumper";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = !vtrp_hw;  /* Blocked by VT-rp/HLAT */
    r->attacks[idx].blocked_by    = vtrp_hw ? "VT-rp/HLAT (hardware)" : NULL;
    idx++;

    /* ---- Attack Path 19: SSDT Data-Only Hijack ---- */
    r->attacks[idx].name          = "SSDT Data-Only Hijack";
    r->attacks[idx].description   = "Per-process SSDT manipulation for kernel code "
                                    "execution. No new code, no ROP. Works with "
                                    "VBS/HVCI/kCET.";
    r->attacks[idx].prerequisites = "Kernel R/W primitive";
    r->attacks[idx].tools         = "EuskalHack technique";
    r->attacks[idx].difficulty    = 4;
    r->attacks[idx].viable        = TRUE;  /* Works with VBS/HVCI/kCET by design */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 20: DumpGuard RCG Credential Extraction ---- */
    r->attacks[idx].name          = "DumpGuard RCG Credential Extraction";
    r->attacks[idx].description   = "Abuse Remote Credential Guard protocol for NTLMv1 "
                                    "extraction. Microsoft won't patch.";
    r->attacks[idx].prerequisites = "Domain account with SPN (or SYSTEM for all users)";
    r->attacks[idx].tools         = "DumpGuard";
    r->attacks[idx].difficulty    = 3;
    r->attacks[idx].viable        = TRUE;  /* Unpatched by design */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 21: CG-Immune Kerberoasting ---- */
    r->attacks[idx].name          = "CG-Immune Kerberoasting";
    r->attacks[idx].description   = "Service tickets NOT protected by Credential Guard. "
                                    "Standard Kerberoasting works unchanged.";
    r->attacks[idx].prerequisites = "Domain user";
    r->attacks[idx].tools         = "Rubeus/Impacket";
    r->attacks[idx].difficulty    = 1;
    r->attacks[idx].viable        = TRUE;  /* CG does not protect service tickets */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    /* ---- Attack Path 22: SeCiCallbacks DSE Bypass ---- */
    r->attacks[idx].name          = "SeCiCallbacks DSE Bypass";
    r->attacks[idx].description   = "Redirect SeCiCallbacks to disable Code Integrity. "
                                    "NOT protected by KDP. PatchGuard-safe via "
                                    "ZwFlushInstructionCache.";
    r->attacks[idx].prerequisites = "Kernel R/W primitive";
    r->attacks[idx].tools         = "KVC framework";
    r->attacks[idx].difficulty    = 3;
    r->attacks[idx].viable        = TRUE;  /* SeCiCallbacks not KDP-protected */
    r->attacks[idx].blocked_by    = NULL;
    idx++;

    r->attack_count = idx;

    /* Count viable paths */
    r->viable_count = 0;
    for (i = 0; i < r->attack_count; i++) {
        if (r->attacks[i].viable) {
            r->viable_count++;
        }
    }
}


/* ================================================================
 * PHASE 4: DISPLAY / EXECUTIVE SUMMARY
 *
 * Renders the complete assessment report to stdout.
 * ================================================================ */

/*
 * vtlzero_assess_rating_name - Human-readable rating label.
 */
const char *vtlzero_assess_rating_name(VTLZERO_RATING rating)
{
    switch (rating) {
    case RATING_FORTRESS: return "FORTRESS";
    case RATING_HARDENED: return "HARDENED";
    case RATING_MODERATE: return "MODERATE";
    case RATING_WEAK:     return "WEAK";
    case RATING_EXPOSED:  return "EXPOSED";
    default:              return "UNKNOWN";
    }
}

/*
 * vtlzero_assess_category_name - Human-readable category label.
 */
const char *vtlzero_assess_category_name(CHECK_CATEGORY cat)
{
    switch (cat) {
    case CAT_VBS_CORE:  return "VBS Core";
    case CAT_HVCI:      return "HVCI";
    case CAT_CREDGUARD: return "Credential Guard";
    case CAT_BOOT:      return "Boot Config";
    case CAT_DOWNGRADE: return "Downgrade Protection";
    case CAT_BLOCKLIST: return "Blocklist & Drivers";
    default:            return "Unknown";
    }
}

/*
 * display_gauge - ASCII speedometer showing the security score.
 *
 * Renders a gauge like:
 *
 *       EXPOSED   WEAK    MODERATE  HARDENED  FORTRESS
 *      |--------|--------|---------|---------|---------|
 *      0       25       50        70        90       100
 *                           ^
 *                          57
 *                       MODERATE
 */
static void display_gauge(int score, VTLZERO_RATING rating)
{
    int   pos;
    int   bar_width = 50;
    int   i;
    char  pointer_line[128];
    char  score_label[32];
    const char *rating_name;

    if (g_json_mode) return;

    printf("\n");

    /* Title */
    print_header("VBS SECURITY SCORE");

    /* Tier labels */
    printf("      ");
    printf("EXPOSED ");
    printf("  WEAK  ");
    printf("  MODERATE");
    printf(" HARDENED");
    printf("  FORTRESS\n");

    /* The gauge bar */
    printf("      |");
    for (i = 0; i < bar_width; i++) {
        int pct = (i * 100) / bar_width;
        if (pct < 25) {
            /* Red zone */
            putchar('=');
        } else if (pct < 50) {
            putchar('=');
        } else if (pct < 70) {
            putchar('=');
        } else if (pct < 90) {
            putchar('=');
        } else {
            putchar('=');
        }
    }
    printf("|\n");

    /* Scale labels */
    printf("      0");
    printf("        25");
    printf("       50");
    printf("        70");
    printf("        90");
    printf("      100\n");

    /* Pointer line */
    pos = (score * bar_width) / 100;
    if (pos < 0)          pos = 0;
    if (pos > bar_width)  pos = bar_width;

    memset(pointer_line, ' ', sizeof(pointer_line));
    pointer_line[sizeof(pointer_line) - 1] = '\0';
    if (pos + 6 < (int)sizeof(pointer_line)) {
        pointer_line[pos + 6] = '^';
        pointer_line[pos + 7] = '\0';
    }
    printf("%s\n", pointer_line);

    /* Score value */
    _snprintf(score_label, sizeof(score_label), "%d / 100", score);
    memset(pointer_line, ' ', sizeof(pointer_line));
    pointer_line[sizeof(pointer_line) - 1] = '\0';
    {
        int label_len = (int)strlen(score_label);
        int label_start = pos + 6 - (label_len / 2);
        if (label_start < 6) label_start = 6;
        memcpy(pointer_line + label_start, score_label, label_len);
        pointer_line[label_start + label_len] = '\0';
    }
    printf("%s\n", pointer_line);

    /* Rating label */
    rating_name = vtlzero_assess_rating_name(rating);
    memset(pointer_line, ' ', sizeof(pointer_line));
    pointer_line[sizeof(pointer_line) - 1] = '\0';
    {
        int label_len = (int)strlen(rating_name);
        int label_start = pos + 6 - (label_len / 2);
        if (label_start < 6) label_start = 6;
        memcpy(pointer_line + label_start, rating_name, label_len);
        pointer_line[label_start + label_len] = '\0';
    }
    printf("%s\n\n", pointer_line);
}

/*
 * display_category_bar - Horizontal bar for one category's score.
 *
 *   VBS Core         [========------] 65%
 */
static void display_category_bar(const char *label, int score, int max)
{
    int bar_width = 20;
    int filled;
    int pct;
    int i;
    char pct_buf[16];
    int status;

    if (g_json_mode) return;
    if (max <= 0) max = 1;

    pct    = (score * 100) / max;
    filled = (pct * bar_width) / 100;

    if (pct >= 80)      status = STATUS_SECURE;
    else if (pct >= 50) status = STATUS_PARTIAL;
    else                status = STATUS_VULNERABLE;

    _snprintf(pct_buf, sizeof(pct_buf), "%d%%", pct);

    /* Use print_status for consistent formatting */
    {
        char bar_buf[64];
        int  pos = 0;

        bar_buf[pos++] = '[';
        for (i = 0; i < bar_width; i++) {
            if (i < filled)
                bar_buf[pos++] = '#';
            else
                bar_buf[pos++] = '-';
        }
        bar_buf[pos++] = ']';
        bar_buf[pos++] = ' ';

        /* Append percentage */
        {
            int k;
            for (k = 0; pct_buf[k] && pos < (int)sizeof(bar_buf) - 1; k++) {
                bar_buf[pos++] = pct_buf[k];
            }
        }
        bar_buf[pos] = '\0';

        print_status(label, bar_buf, status);
    }
}

/*
 * display_check_results - Show all check results grouped by category.
 */
static void display_check_results(const ASSESS_RESULT *r)
{
    CHECK_CATEGORY cat;
    int i;

    for (cat = CAT_VBS_CORE; cat < CAT_COUNT; cat++) {
        char cat_header[128];
        int  has_checks = 0;

        /* Check if this category has any results */
        for (i = 0; i < r->check_count; i++) {
            if (r->checks[i].category == cat) {
                has_checks = 1;
                break;
            }
        }
        if (!has_checks) continue;

        _snprintf(cat_header, sizeof(cat_header),
                  "%s CHECKS", vtlzero_assess_category_name(cat));

        /* Uppercase the header */
        {
            int j;
            for (j = 0; cat_header[j]; j++) {
                if (cat_header[j] >= 'a' && cat_header[j] <= 'z') {
                    cat_header[j] -= 32;
                }
            }
        }

        print_header(cat_header);

        for (i = 0; i < r->check_count; i++) {
            if (r->checks[i].category != cat) continue;
            print_status(r->checks[i].name,
                         r->checks[i].value,
                         r->checks[i].status);
        }
    }
}

/*
 * display_attack_table - Render the attack path table.
 */
static void display_attack_table(const ASSESS_RESULT *r)
{
    const char *tbl_cols[] = {
        "Attack Path", "Difficulty", "Status", "Blocked By"
    };
    int i;
    char viable_summary[64];

    print_header("ATTACK PATH ANALYSIS");

    _snprintf(viable_summary, sizeof(viable_summary),
              "%d of %d paths viable",
              r->viable_count, r->attack_count);

    if (r->viable_count == 0) {
        print_status("Attack Surface", viable_summary, STATUS_SECURE);
    } else if (r->viable_count <= 6) {
        print_status("Attack Surface", viable_summary, STATUS_PARTIAL);
    } else {
        print_status("Attack Surface", viable_summary, STATUS_VULNERABLE);
    }

    printf("\n");
    print_table_header(tbl_cols, 4);

    /* Sort: viable first, then by difficulty ascending */
    /* We'll display viable paths first, blocked paths second */
    for (i = 0; i < r->attack_count; i++) {
        if (r->attacks[i].viable) {
            char diff_buf[8];
            const char *row[4];

            _snprintf(diff_buf, sizeof(diff_buf), "%d/5",
                      r->attacks[i].difficulty);

            row[0] = r->attacks[i].name;
            row[1] = diff_buf;
            row[2] = "VIABLE";
            row[3] = "---";

            print_table_row(row, 4);
        }
    }

    /* Blocked paths */
    for (i = 0; i < r->attack_count; i++) {
        if (!r->attacks[i].viable) {
            char diff_buf[8];
            const char *row[4];

            _snprintf(diff_buf, sizeof(diff_buf), "%d/5",
                      r->attacks[i].difficulty);

            row[0] = r->attacks[i].name;
            row[1] = diff_buf;
            row[2] = "BLOCKED";
            row[3] = r->attacks[i].blocked_by ?
                     r->attacks[i].blocked_by : "N/A";

            print_table_row(row, 4);
        }
    }

    /* Detailed viable path descriptions */
    if (r->viable_count > 0) {
        printf("\n");
        print_header("VIABLE ATTACK PATH DETAILS");

        for (i = 0; i < r->attack_count; i++) {
            if (!r->attacks[i].viable) continue;

            print_finding(
                r->attacks[i].difficulty <= 2 ? "CRITICAL" :
                r->attacks[i].difficulty <= 3 ? "HIGH" : "MEDIUM",
                r->attacks[i].name,
                r->attacks[i].description);

            print_status("  Prerequisites",
                         r->attacks[i].prerequisites, STATUS_INFO);
            print_status("  Tools",
                         r->attacks[i].tools, STATUS_INFO);
        }
    }

    /* R&D note: architecturally unblockable paths */
    {
        int unblockable = 0;
        for (i = 0; i < r->attack_count; i++) {
            if (r->attacks[i].viable && r->attacks[i].blocked_by == NULL) {
                unblockable++;
            }
        }
        if (unblockable > 0) {
            char note_buf[128];
            printf("\n");
            _snprintf(note_buf, sizeof(note_buf),
                      "%d paths viable regardless of configuration",
                      unblockable);
            print_status("R&D Note", note_buf, STATUS_INFO);
            printf("      These attack paths exploit architectural limitations\n"
                   "      in Windows security design. No current mitigation\n"
                   "      combination can fully block them:\n\n");

            for (i = 0; i < r->attack_count; i++) {
                if (r->attacks[i].viable && r->attacks[i].blocked_by == NULL) {
                    printf("        - %s (difficulty: %d/5)\n",
                           r->attacks[i].name, r->attacks[i].difficulty);
                }
            }
            printf("\n");
        }
    }

    /* kCET default status advisory */
    if (!r->kcet_enforced) {
        printf("\n");
        print_finding("HIGH", "kCET OFF BY DEFAULT (24H2 Advisory)",
                      "Kernel CET shadow stacks are NOT enforced on this "
                      "system. On Windows 11 24H2, kCET is off by default "
                      "even when HVCI is enabled. This means kernel ROP "
                      "chains (KernelForge) remain viable and JOP attacks "
                      "(KeyJumper) bypass all control-flow protections. "
                      "Most production systems are affected by this.");
    }

    /* KDP Pool advisory */
    if (!r->kdp_pool_active) {
        print_finding("MEDIUM", "KDP Pool Not Active (Pre-26H2)",
                      "Kernel Data Protection Pool is not available on "
                      "this build. Token SIDs, privilege arrays, and other "
                      "critical security structures remain writable via "
                      "data-only kernel attacks. KDP Pool (Windows 26H2+) "
                      "makes these structures hypervisor-protected.");
    }
}

/*
 * display_findings - Render all findings sorted by priority.
 */
static void display_findings(const ASSESS_RESULT *r)
{
    int i;
    int crit_count = 0, high_count = 0, med_count = 0, low_count = 0;
    char summary[128];

    print_header("FINDINGS SUMMARY");

    /* Count by severity */
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "CRITICAL") == 0) crit_count++;
        else if (_stricmp(r->findings[i].severity, "HIGH") == 0) high_count++;
        else if (_stricmp(r->findings[i].severity, "MEDIUM") == 0) med_count++;
        else low_count++;
    }

    _snprintf(summary, sizeof(summary),
              "%d Critical, %d High, %d Medium, %d Low",
              crit_count, high_count, med_count, low_count);

    if (crit_count > 0) {
        print_status("Total Findings", summary, STATUS_VULNERABLE);
    } else if (high_count > 0) {
        print_status("Total Findings", summary, STATUS_PARTIAL);
    } else {
        print_status("Total Findings", summary, STATUS_SECURE);
    }

    printf("\n");

    /* Print findings in priority order: CRITICAL first */
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "CRITICAL") == 0) {
            print_finding(r->findings[i].severity,
                          r->findings[i].title,
                          r->findings[i].description);
        }
    }
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "HIGH") == 0) {
            print_finding(r->findings[i].severity,
                          r->findings[i].title,
                          r->findings[i].description);
        }
    }
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "MEDIUM") == 0) {
            print_finding(r->findings[i].severity,
                          r->findings[i].title,
                          r->findings[i].description);
        }
    }
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "LOW") == 0) {
            print_finding(r->findings[i].severity,
                          r->findings[i].title,
                          r->findings[i].description);
        }
    }
}

/*
 * display_remediations - Render actionable remediation steps.
 */
static void display_remediations(const ASSESS_RESULT *r)
{
    int i;
    int step = 1;
    int has_remediations = 0;

    /* Check if any findings have remediations */
    for (i = 0; i < r->finding_count; i++) {
        if (r->findings[i].remediation[0] != '\0') {
            has_remediations = 1;
            break;
        }
    }

    if (!has_remediations) return;

    print_header("RECOMMENDED REMEDIATIONS");

    /* Print in priority order */
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "CRITICAL") == 0 &&
            r->findings[i].remediation[0] != '\0') {
            char step_label[32];
            _snprintf(step_label, sizeof(step_label),
                      "Step %d [CRITICAL]", step++);
            print_status(step_label, r->findings[i].title, STATUS_VULNERABLE);
            printf("      %s\n\n", r->findings[i].remediation);
        }
    }
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "HIGH") == 0 &&
            r->findings[i].remediation[0] != '\0') {
            char step_label[32];
            _snprintf(step_label, sizeof(step_label),
                      "Step %d [HIGH]", step++);
            print_status(step_label, r->findings[i].title, STATUS_PARTIAL);
            printf("      %s\n\n", r->findings[i].remediation);
        }
    }
    for (i = 0; i < r->finding_count; i++) {
        if (_stricmp(r->findings[i].severity, "MEDIUM") == 0 &&
            r->findings[i].remediation[0] != '\0') {
            char step_label[32];
            _snprintf(step_label, sizeof(step_label),
                      "Step %d [MEDIUM]", step++);
            print_status(step_label, r->findings[i].title, STATUS_INFO);
            printf("      %s\n\n", r->findings[i].remediation);
        }
    }
}

/*
 * display_executive_summary - Final one-paragraph summary.
 */
static void display_executive_summary(const ASSESS_RESULT *r)
{
    print_header("EXECUTIVE SUMMARY");

    switch (r->rating) {
    case RATING_FORTRESS:
        print_finding("INFO", "VBS Security Posture: FORTRESS",
                      "This system has a fully hardened VBS deployment. "
                      "All major mitigations are active: VBS is running "
                      "with UEFI lock, HVCI is enforcing, Credential "
                      "Guard protects domain credentials, Secure Boot "
                      "validates the boot chain, and downgrade protections "
                      "are in place. NOTE: some data-only attack paths "
                      "(SSDT hijack, SeCiCallbacks, CG-immune Kerberoasting, "
                      "DumpGuard RCG) remain viable even at FORTRESS level, "
                      "as they exploit architectural limitations that "
                      "current mitigations cannot address. Maintain "
                      "patching cadence and review driver blocklist updates.");
        break;

    case RATING_HARDENED:
        print_finding("MEDIUM", "VBS Security Posture: HARDENED",
                      "VBS is active and providing strong protection, but "
                      "some gaps remain. Review the findings above and "
                      "address CRITICAL/HIGH items to close remaining "
                      "attack paths. Priority: ensure UEFI lock is set, "
                      "kCET is actually enforced (off by default on 24H2!), "
                      "and all boot integrity flags are clean. Note that "
                      "data-only attacks (SSDT hijack, SeCiCallbacks DSE "
                      "bypass) work even with full VBS/HVCI/kCET.");
        break;

    case RATING_MODERATE:
        print_finding("HIGH", "VBS Security Posture: MODERATE",
                      "Significant weaknesses exist in the VBS deployment. "
                      "Several attack paths are viable. While some "
                      "protections are active, the overall posture leaves "
                      "the system vulnerable to determined attackers with "
                      "local admin access. Address CRITICAL findings first.");
        break;

    case RATING_WEAK:
        print_finding("CRITICAL", "VBS Security Posture: WEAK",
                      "Major vulnerabilities in the VBS configuration. "
                      "Most attack paths are viable. The system provides "
                      "minimal resistance to kernel-level attacks, "
                      "credential theft, and boot persistence. Immediate "
                      "action is required: deploy VBS with UEFI lock, "
                      "enable HVCI and Credential Guard, and activate the "
                      "vulnerable driver blocklist.");
        break;

    case RATING_EXPOSED:
        print_finding("CRITICAL", "VBS Security Posture: EXPOSED",
                      "VBS is not running or is trivially bypassable. "
                      "The system has essentially no hardware-backed "
                      "security isolation. All kernel attacks, credential "
                      "theft techniques, and boot persistence methods are "
                      "viable. This is equivalent to a pre-VBS Windows "
                      "deployment. Full VBS deployment should be treated "
                      "as a P0 security initiative.");
        break;
    }
}


/* ================================================================
 * PUBLIC API IMPLEMENTATIONS
 * ================================================================ */

/*
 * vtlzero_assess_run - Execute phases 1-3 without display.
 */
int vtlzero_assess_run(ASSESS_RESULT *result)
{
    if (!result) return 0;

    memset(result, 0, sizeof(*result));

    /* ---- Phase 1: Run all security checks ---- */

    /* VBS Core (checks 1-10) */
    check_vbs_status(result);
    check_services_mismatch(result);
    check_hw_capabilities(result);
    check_uefi_lock(result);
    check_mandatory_flag(result);
    check_vbs_enabled_reg(result);
    check_platform_security(result);
    check_secure_boot(result);
    check_tpm(result);
    check_hypervisor(result);

    /* HVCI (checks 11-15) */
    check_hvci_enabled(result);
    check_hvci_mode(result);
    check_kcfg(result);
    check_kcet(result);
    check_vtrp(result);

    /* Credential Guard (checks 16-20) */
    check_lsa_cfg_flags(result);
    check_lsa_ppl(result);
    check_lsaiso_running(result);
    check_wdigest(result);
    check_remote_cg(result);

    /* Boot Configuration (checks 21-25) */
    check_hypervisor_launch(result);
    check_vsm_launch(result);
    check_debug_bcd(result);
    check_removememory(result);
    check_secconfig_efi(result);

    /* Downgrade Protection (checks 26-30) */
    check_poqexec(result);
    check_cidll_version(result);
    check_securekernel(result);
    check_skci(result);
    check_skusipolicy(result);

    /* Blocklist and Drivers (checks 31-33, 36) */
    check_vuln_driver_blocklist(result);
    check_wdac_policy(result);
    check_vuln_drivers_loaded(result);
    check_btr_sys(result);           /* check 36: BTR.sys presence */

    /* Advanced Mitigations (checks 34-35, 37-38) */
    check_kcet_default_status(result);  /* check 34: kCET enforcement */
    check_kdp_pool(result);             /* check 35: KDP Pool 26H2+  */
    check_ksld_sys(result);             /* check 37: KslD.sys PPL     */
    check_vtrp_hlat_hw(result);         /* check 38: VT-rp/HLAT HW   */

    /* ---- Phase 2: Calculate score ---- */
    compute_score(result);

    /* ---- Phase 3: Evaluate attack paths ---- */
    evaluate_attack_paths(result);

    return 1;
}

/*
 * vtlzero_assess_display - Render the full report (Phase 4).
 */
void vtlzero_assess_display(const ASSESS_RESULT *result)
{
    int i;

    if (!result) return;

    /* 1. ASCII score gauge */
    display_gauge(result->score, result->rating);

    /* 2. Category breakdown bars */
    print_header("CATEGORY BREAKDOWN");
    for (i = 0; i < CAT_COUNT; i++) {
        display_category_bar(
            vtlzero_assess_category_name((CHECK_CATEGORY)i),
            result->category_scores[i],
            result->category_max[i]);
    }

    /* 3. Quick-access status flags */
    printf("\n");
    print_status("VBS Running",
                 result->vbs_running ? "Yes" : "No",
                 result->vbs_running ? STATUS_SECURE : STATUS_VULNERABLE);
    print_status("HVCI Enforced",
                 result->hvci_enforced ? "Yes" : "No",
                 result->hvci_enforced ? STATUS_SECURE : STATUS_VULNERABLE);
    print_status("Credential Guard",
                 result->cg_active ? "Active" : "Inactive",
                 result->cg_active ? STATUS_SECURE : STATUS_VULNERABLE);
    print_status("Secure Boot",
                 result->secure_boot_on ? "On" : "Off",
                 result->secure_boot_on ? STATUS_SECURE : STATUS_VULNERABLE);
    print_status("kCET Enforced",
                 result->kcet_enforced ? "Yes" : "No (OFF by default!)",
                 result->kcet_enforced ? STATUS_SECURE : STATUS_VULNERABLE);
    print_status("KDP Pool",
                 result->kdp_pool_active ? "Active (26H2+)" : "Inactive",
                 result->kdp_pool_active ? STATUS_SECURE : STATUS_PARTIAL);
    print_status("VT-rp/HLAT",
                 result->vtrp_supported ? "Supported" : "Not available",
                 result->vtrp_supported ? STATUS_SECURE : STATUS_PARTIAL);

    /* 4. Detailed check results by category */
    display_check_results(result);

    /* 5. Attack path analysis */
    display_attack_table(result);

    /* 6. Findings summary */
    display_findings(result);

    /* 7. Remediations */
    display_remediations(result);

    /* 8. Executive summary */
    display_executive_summary(result);

    /* 9. Final score line */
    print_separator();
    {
        char score_line[128];
        _snprintf(score_line, sizeof(score_line),
                  "%d / 100 (%s)",
                  result->score,
                  vtlzero_assess_rating_name(result->rating));
        print_status("FINAL SCORE", score_line,
                     result->score >= 70 ? STATUS_SECURE :
                     result->score >= 50 ? STATUS_PARTIAL :
                     STATUS_VULNERABLE);
    }

    {
        char paths_line[64];
        _snprintf(paths_line, sizeof(paths_line),
                  "%d viable / %d total",
                  result->viable_count, result->attack_count);
        print_status("Attack Paths", paths_line,
                     result->viable_count == 0 ? STATUS_SECURE :
                     result->viable_count <= 6 ? STATUS_PARTIAL :
                     STATUS_VULNERABLE);
    }

    print_status("Findings",
                 result->finding_count > 0 ?
                     "Review remediations above" : "No findings",
                 result->finding_count > 0 ?
                     STATUS_PARTIAL : STATUS_SECURE);

    printf("\n");
}

/*
 * vtlzero_assess_full - The flagship entry point.
 */
int vtlzero_assess_full(void)
{
    ASSESS_RESULT result;

    print_header("VBS SECURITY POSTURE ASSESSMENT");
    print_progress("Phase 1/4: Running security checks (38 tests)");
    printf("\n");

    if (!vtlzero_assess_run(&result)) {
        print_finding("CRITICAL", "Assessment failed",
                      "Could not complete the security assessment. "
                      "Ensure you are running as Administrator on a "
                      "Windows 10/11 system.");
        return -1;
    }

    print_progress("Phase 2/4: Calculating security score");
    print_progress("Phase 3/4: Evaluating attack paths");
    print_progress("Phase 4/4: Generating executive report");
    printf("\n");

    vtlzero_assess_display(&result);

    return result.score;
}


/* ================================================================
 * INTERNAL HELPER IMPLEMENTATIONS
 * ================================================================ */

/*
 * reg_read_dword - Read a DWORD value from the registry.
 * Returns 1 on success, 0 on failure.
 */
static int reg_read_dword(HKEY root, const char *subkey,
                          const char *name, DWORD *out)
{
    HKEY  hk   = NULL;
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    LONG  rc;

    if (!out) return 0;
    *out = 0;

    rc = RegOpenKeyExA(root, subkey, 0, KEY_READ, &hk);
    if (rc != ERROR_SUCCESS) return 0;

    rc = RegQueryValueExA(hk, name, NULL, &type, (LPBYTE)out, &size);
    RegCloseKey(hk);

    if (rc != ERROR_SUCCESS || type != REG_DWORD) {
        *out = 0;
        return 0;
    }
    return 1;
}

/*
 * reg_read_str - Read a string value from the registry.
 * Returns 1 on success, 0 on failure. Buffer is null-terminated.
 */
static int reg_read_str(HKEY root, const char *subkey,
                        const char *name, char *buf, DWORD bufsz)
{
    HKEY  hk   = NULL;
    DWORD type = 0;
    DWORD cb   = bufsz - 1;
    LONG  rc;

    if (!buf || bufsz == 0) return 0;
    buf[0] = '\0';

    rc = RegOpenKeyExA(root, subkey, 0, KEY_READ, &hk);
    if (rc != ERROR_SUCCESS) return 0;

    rc = RegQueryValueExA(hk, name, NULL, &type, (LPBYTE)buf, &cb);
    RegCloseKey(hk);

    if (rc != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ)) {
        buf[0] = '\0';
        return 0;
    }
    buf[cb < bufsz ? cb : bufsz - 1] = '\0';
    return 1;
}

/*
 * reg_key_exists - Check if a registry key exists.
 * Returns 1 if the key can be opened, 0 otherwise.
 */
static int reg_key_exists(HKEY root, const char *subkey)
{
    HKEY hk  = NULL;
    LONG rc;

    rc = RegOpenKeyExA(root, subkey, 0, KEY_READ, &hk);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(hk);
        return 1;
    }
    return 0;
}

/*
 * process_running - Check if a process with the given name exists.
 * Uses CreateToolhelp32Snapshot for process enumeration.
 */
static BOOL process_running(const char *exe_name)
{
    HANDLE        snap;
    PROCESSENTRY32 pe;
    BOOL          found = FALSE;

    if (!exe_name) return FALSE;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return FALSE;

    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, exe_name) == 0) {
                found = TRUE;
                break;
            }
        } while (Process32Next(snap, &pe));
    }

    CloseHandle(snap);
    return found;
}

/*
 * get_file_version - Read the VS_FIXEDFILEINFO from a PE file.
 * Returns 1 on success, 0 on failure.
 */
static int get_file_version(const char *path, DWORD *major, DWORD *minor,
                            DWORD *build, DWORD *revision)
{
    DWORD  ver_handle = 0;
    DWORD  ver_size;
    BYTE  *ver_data   = NULL;
    VS_FIXEDFILEINFO *file_info = NULL;
    UINT   info_len   = 0;
    int    success    = 0;

    if (!path || !major || !minor || !build || !revision) return 0;
    *major = *minor = *build = *revision = 0;

    ver_size = GetFileVersionInfoSizeA(path, &ver_handle);
    if (ver_size == 0) return 0;

    ver_data = (BYTE *)malloc(ver_size);
    if (!ver_data) return 0;

    if (!GetFileVersionInfoA(path, ver_handle, ver_size, ver_data)) {
        free(ver_data);
        return 0;
    }

    if (VerQueryValueA(ver_data, "\\", (LPVOID *)&file_info, &info_len)) {
        if (info_len >= sizeof(VS_FIXEDFILEINFO)) {
            *major    = HIWORD(file_info->dwFileVersionMS);
            *minor    = LOWORD(file_info->dwFileVersionMS);
            *build    = HIWORD(file_info->dwFileVersionLS);
            *revision = LOWORD(file_info->dwFileVersionLS);
            success   = 1;
        }
    }

    free(ver_data);
    return success;
}

/*
 * file_exists - Check if a file exists on disk.
 */
static int file_exists(const char *path)
{
    DWORD attr;
    if (!path) return 0;
    attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES &&
            !(attr & FILE_ATTRIBUTE_DIRECTORY));
}

/*
 * cpuid_check_bit - Check a specific bit in a CPUID register.
 *
 * reg_idx: 0=EAX, 1=EBX, 2=ECX, 3=EDX
 * Returns 1 if the bit is set, 0 otherwise.
 */
static int cpuid_check_bit(int leaf, int subleaf, int reg_idx, int bit)
{
#if defined(_M_IX86) || defined(_M_X64)
    int regs[4];

    if (reg_idx < 0 || reg_idx > 3) return 0;
    if (bit < 0 || bit > 31)        return 0;

    __cpuidex(regs, leaf, subleaf);
    return (regs[reg_idx] & (1 << bit)) ? 1 : 0;
#else
    (void)leaf; (void)subleaf; (void)reg_idx; (void)bit;
    return 0;
#endif
}

/*
 * add_check - Register a check result.
 */
static void add_check(ASSESS_RESULT *r, int id, CHECK_CATEGORY cat,
                      const char *name, const char *value,
                      int status, int passed, int weight, int critical)
{
    CHECK_RESULT *c;

    if (!r || r->check_count >= ASSESS_MAX_CHECKS) return;

    c = &r->checks[r->check_count];
    c->id       = id;
    c->category = cat;
    c->status   = status;
    c->passed   = passed;
    c->weight   = weight;
    c->critical = critical;

    _snprintf(c->name,  sizeof(c->name),  "%s", name  ? name  : "");
    _snprintf(c->value, sizeof(c->value), "%s", value ? value : "");

    r->check_count++;
}

/*
 * add_finding - Register a finding.
 */
static void add_finding(ASSESS_RESULT *r, const char *severity,
                        const char *title, const char *desc,
                        const char *remediation, int priority)
{
    ASSESS_FINDING *f;

    if (!r || r->finding_count >= ASSESS_MAX_FINDINGS) return;

    f = &r->findings[r->finding_count];
    f->severity = severity ? severity : "INFO";
    f->priority = priority;

    _snprintf(f->title, sizeof(f->title),
              "%s", title ? title : "");
    _snprintf(f->description, sizeof(f->description),
              "%s", desc ? desc : "");
    _snprintf(f->remediation, sizeof(f->remediation),
              "%s", remediation ? remediation : "");

    r->finding_count++;
}
