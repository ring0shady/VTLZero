/*
 * dataonly.c - Data-Only Kernel Attack Technique Catalog & Assessment
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Catalogs data-only kernel attacks that remain viable even with
 * HVCI + kCFG + kCET fully enforced. These techniques manipulate
 * kernel data structures (tokens, callbacks, linked lists, flags)
 * without injecting or modifying executable code.
 *
 * Five-phase assessment:
 *   1. Active mitigation detection (HVCI, kCFG, kCET, VT-rp)
 *   2. Data-only attack catalog with per-system feasibility
 *   3. Required primitives assessment and BYOVD cross-reference
 *   4. HVCI-compatible code execution techniques
 *   5. Attack decision matrix
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 dataonly.c output.c /link advapi32.lib kernel32.lib
 *
 * For standalone test binary, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE dataonly.c output.c
 *          /link advapi32.lib kernel32.lib
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ntapi.h"
#include "dataonly.h"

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
 * OUTPUT MACROS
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

/* Table formatting macros */
#define TABLE_COL_W  12
#define TABLE_BORDER_W 110

/* ================================================================
 * CPUID CONSTANTS
 *
 * Leaf and bit definitions for CET and VT-rp detection.
 * ================================================================ */

/* CPUID Leaf 7, Sub-leaf 0, ECX bit 7: CET_SS (Shadow Stack) */
#define CPUID_LEAF_EXT_FEATURES    7
#define CPUID_CET_SS_BIT           (1 << 7)

/* CPUID Leaf 7, Sub-leaf 0, EDX bit 20: CET_IBT (Indirect Branch Tracking) */
#define CPUID_CET_IBT_BIT         (1 << 20)

/* CPUID Leaf 7, Sub-leaf 1, EAX bit 26: HRESET / HLAT proxy indicator
 * Note: VT-rp/HLAT detection is best done via MSR or hypervisor query,
 * but CPUID.7.1:EAX can indicate the generation (12th gen+). */
#define CPUID_VTRP_HLAT_BIT       (1 << 26)

/* ================================================================
 * MITIGATION STATE STRUCTURE
 *
 * Captures the complete state of kernel-level mitigations on this
 * system. Filled by Phase 1 and consumed by all subsequent phases.
 * ================================================================ */

typedef struct _DO_MITIGATION_STATE {
    /* HVCI state */
    BOOL    hvci_enabled;           /* KMCI enforcing */
    BOOL    hvci_audit;             /* KMCI audit mode only */
    BOOL    hvci_strict;            /* Strict mode (0x1000) */
    ULONG   ci_options;             /* Raw CodeIntegrityOptions */

    /* Kernel CFG */
    BOOL    kcfg_enabled;           /* Kernel Control Flow Guard active */

    /* Intel CET */
    BOOL    cpu_cet_ss;             /* CPU supports CET Shadow Stacks */
    BOOL    cpu_cet_ibt;            /* CPU supports CET IBT */
    BOOL    kcet_enforced;          /* Kernel CET actually enforced */

    /* VT-rp / HLAT */
    BOOL    cpu_vtrp_capable;       /* CPU gen supports VT-rp */
    BOOL    vtrp_active;            /* VT-rp / HLAT in use by hypervisor */

    /* OS version context */
    DWORD   build_number;           /* Windows build number */
    DWORD   major_version;          /* OS major version */
    DWORD   minor_version;          /* OS minor version */

    /* Additional state */
    BOOL    secure_boot;            /* Secure Boot enabled */
    BOOL    test_signing;           /* Test signing enabled */
    BOOL    debug_mode;             /* Kernel debug mode */
    BOOL    is_elevated;            /* Running as admin */
} DO_MITIGATION_STATE;

/* ================================================================
 * DATA-ONLY ATTACK TECHNIQUE CATALOG
 *
 * Each entry describes one data-only attack, its mitigation
 * compatibility, required primitives, and detection surfaces.
 * ================================================================ */

/* Attack technique identifiers */
typedef enum _DO_TECHNIQUE_ID {
    DO_TECH_TOKEN_THEFT         = 0,
    DO_TECH_CALLBACK_DKOM       = 1,
    DO_TECH_ETW_BLINDING        = 2,
    DO_TECH_MINIFILTER_DKOM     = 3,
    DO_TECH_SECI_CALLBACKS      = 4,
    DO_TECH_OBJTYPE_CALLBACK    = 5,
    DO_TECH_PPL_CLEARING        = 6,
    DO_TECH_WDIGEST_BYPASS      = 7,
    DO_TECH_MAX                 = 8
} DO_TECHNIQUE_ID;

/* Mitigation compatibility rating */
typedef enum _DO_COMPAT {
    DO_COMPAT_YES       = 0,    /* Fully works despite mitigation */
    DO_COMPAT_PARTIAL   = 1,    /* Partially works / conditional */
    DO_COMPAT_NO        = 2,    /* Blocked by mitigation */
    DO_COMPAT_NA        = 3     /* Not applicable */
} DO_COMPAT;

/* Required kernel primitive type */
typedef enum _DO_PRIMITIVE {
    DO_PRIM_ARB_READ        = 0x01,     /* Arbitrary kernel read */
    DO_PRIM_ARB_WRITE       = 0x02,     /* Arbitrary kernel write */
    DO_PRIM_ARB_RW          = 0x03,     /* Both read and write */
    DO_PRIM_PROC_HANDLE     = 0x04,     /* Process handle with VM access */
    DO_PRIM_OFFSET_KNOWLEDGE = 0x08,    /* Structure offset knowledge */
    DO_PRIM_POOL_ADDR        = 0x10,    /* Pool address leak */
} DO_PRIMITIVE;

/* EDR impact severity */
typedef enum _DO_EDR_IMPACT {
    DO_EDR_NONE     = 0,
    DO_EDR_LOW      = 1,
    DO_EDR_MEDIUM   = 2,
    DO_EDR_HIGH     = 3,
    DO_EDR_CRITICAL = 4
} DO_EDR_IMPACT;

/* Feasibility on the assessed system */
typedef enum _DO_FEASIBILITY {
    DO_FEASIBLE_YES         = 0,    /* Technique is viable */
    DO_FEASIBLE_CONDITIONAL = 1,    /* Viable if primitive obtained */
    DO_FEASIBLE_UNLIKELY    = 2,    /* Mitigations reduce viability */
    DO_FEASIBLE_NO          = 3     /* Blocked on this system */
} DO_FEASIBILITY;

/* Full technique descriptor */
typedef struct _DO_TECHNIQUE {
    DO_TECHNIQUE_ID     id;
    const char         *name;
    const char         *short_name;
    const char         *description;
    const char         *mechanism;
    const char         *target_structure;

    /* Mitigation compatibility */
    DO_COMPAT           compat_hvci;
    DO_COMPAT           compat_kcfg;
    DO_COMPAT           compat_kcet;
    DO_COMPAT           compat_vtrp;

    /* Required primitives (bitmask of DO_PRIMITIVE) */
    DWORD               required_primitives;
    const char         *primitive_detail;

    /* Detection surface */
    const char         *detection_method;
    DO_EDR_IMPACT       edr_impact;

    /* Minimum Windows build (0 = all) */
    DWORD               min_build;

    /* Assessed feasibility (filled at runtime) */
    DO_FEASIBILITY      feasibility;
    const char         *feasibility_reason;
} DO_TECHNIQUE;

/* ================================================================
 * HVCI-COMPATIBLE CODE EXECUTION TECHNIQUES
 *
 * These achieve kernel code execution even with HVCI enforced,
 * using legitimate code gadgets rather than injected shellcode.
 * ================================================================ */

typedef struct _DO_CODEXEC_TECHNIQUE {
    const char         *name;
    const char         *author;
    const char         *description;
    const char         *mechanism;
    const char         *requirements;
    const char         *limitations;
    DO_COMPAT           compat_hvci;
    DO_COMPAT           compat_kcfg;
    DO_COMPAT           compat_kcet;
    DO_COMPAT           compat_vtrp;
    DO_FEASIBILITY      feasibility;
    const char         *feasibility_reason;
} DO_CODEXEC_TECHNIQUE;

/* Number of HVCI-compatible code execution techniques */
#define DO_CODEXEC_COUNT 4

/* ================================================================
 * KNOWN BYOVD DRIVERS WITH PRIMITIVES
 *
 * Catalog of well-known vulnerable drivers and the primitives
 * they provide. Used for cross-referencing in Phase 3.
 * ================================================================ */

typedef struct _DO_BYOVD_DRIVER {
    const char     *name;
    const char     *filename;
    const char     *vendor;
    DWORD           primitives;         /* Bitmask of DO_PRIMITIVE */
    const char     *primitive_detail;
    BOOL            on_blocklist;       /* Known to be on MS blocklist */
    const char     *cve;               /* Associated CVE if known */
} DO_BYOVD_DRIVER;

#define DO_BYOVD_MAX 24

/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void do_phase1_mitigations(DO_MITIGATION_STATE *state);
static void do_phase2_catalog(DO_TECHNIQUE *techs, const DO_MITIGATION_STATE *state);
static void do_phase3_primitives(const DO_TECHNIQUE *techs, const DO_MITIGATION_STATE *state);
static void do_phase4_codexec(DO_CODEXEC_TECHNIQUE *cxt, const DO_MITIGATION_STATE *state);
static void do_phase5_matrix(const DO_TECHNIQUE *techs, const DO_CODEXEC_TECHNIQUE *cxt,
                             const DO_MITIGATION_STATE *state);

/* Mitigation detection helpers */
static void do_detect_hvci(DO_MITIGATION_STATE *state);
static void do_detect_kcfg(DO_MITIGATION_STATE *state);
static void do_detect_cet(DO_MITIGATION_STATE *state);
static void do_detect_vtrp(DO_MITIGATION_STATE *state);
static void do_detect_os_version(DO_MITIGATION_STATE *state);
static void do_detect_additional(DO_MITIGATION_STATE *state);

/* Catalog initialization */
static void do_init_techniques(DO_TECHNIQUE *techs);
static void do_init_codexec(DO_CODEXEC_TECHNIQUE *cxt);
static void do_init_byovd_db(DO_BYOVD_DRIVER *db, int *count);

/* Feasibility assessment */
static DO_FEASIBILITY do_assess_feasibility(const DO_TECHNIQUE *tech,
                                            const DO_MITIGATION_STATE *state,
                                            const char **reason);

/* Display helpers */
static const char *do_compat_str(DO_COMPAT c);
static const char *do_compat_clr(DO_COMPAT c);
static const char *do_feasibility_str(DO_FEASIBILITY f);
static const char *do_feasibility_clr(DO_FEASIBILITY f);
static const char *do_edr_impact_str(DO_EDR_IMPACT e);
static const char *do_primitive_str(DWORD prim);
static void do_print_table_divider(int width);
static BOOL do_check_elevation(void);

/* CPUID wrapper */
static void do_cpuid(int leaf, int subleaf, int regs[4]);


/* ================================================================
 *
 *  PHASE 1: MITIGATION DETECTION
 *
 * ================================================================ */

/*
 * do_detect_hvci
 *
 * Queries NtQuerySystemInformation(SystemCodeIntegrityInformation)
 * to determine HVCI state: enabled, audit-only, or strict mode.
 */
static void do_detect_hvci(DO_MITIGATION_STATE *state)
{
    HMODULE ntdll;
    PFN_NtQuerySystemInformation pNtQuerySysInfo;
    SYSTEM_CODEINTEGRITY_INFORMATION ci_info;
    NTSTATUS status;
    ULONG ret_len = 0;

    state->hvci_enabled = FALSE;
    state->hvci_audit   = FALSE;
    state->hvci_strict  = FALSE;
    state->ci_options   = 0;

    ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;

    pNtQuerySysInfo = (PFN_NtQuerySystemInformation)
        GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (!pNtQuerySysInfo) return;

    ZeroMemory(&ci_info, sizeof(ci_info));
    ci_info.Length = sizeof(ci_info);

    status = pNtQuerySysInfo(SystemCodeIntegrityInformation,
                             &ci_info, sizeof(ci_info), &ret_len);

    if (!NT_SUCCESS(status)) return;

    state->ci_options = ci_info.CodeIntegrityOptions;

    /* HVCI enforcement */
    if (ci_info.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
        state->hvci_enabled = TRUE;
    }

    /* HVCI audit mode (enforcement not active, just logging) */
    if (ci_info.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED) {
        state->hvci_audit = TRUE;
        /*
         * If audit mode is on but enforce is not, HVCI is effectively
         * not protecting, only logging. This is a common misconfiguration.
         */
        if (!state->hvci_enabled) {
            state->hvci_enabled = FALSE;
        }
    }

    /* HVCI strict mode (additional .data section protections in some builds) */
    if (ci_info.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED) {
        state->hvci_strict = TRUE;
    }
}

/*
 * do_detect_kcfg
 *
 * Detects kernel Control Flow Guard by checking the system registry
 * and querying process mitigation policy information as a proxy.
 * Full kCFG detection normally requires examining ntoskrnl's load
 * config directory, which needs a kernel driver. We use heuristics:
 *   - Windows 10 1703+ with HVCI enabled implies kCFG
 *   - Check HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard
 */
static void do_detect_kcfg(DO_MITIGATION_STATE *state)
{
    HKEY hkey;
    DWORD val, val_size;
    LONG reg_ret;

    state->kcfg_enabled = FALSE;

    /*
     * kCFG is tightly coupled with HVCI on Windows 10 1703+.
     * When HVCI is enforced, kCFG is automatically active for
     * kernel-mode binaries compiled with /guard:cf.
     */
    if (state->hvci_enabled && state->build_number >= 15063) {
        state->kcfg_enabled = TRUE;
    }

    /*
     * Additional check: DeviceGuard\EnableVirtualizationBasedSecurity
     * and Scenarios\HypervisorEnforcedCodeIntegrity\Enabled
     */
    reg_ret = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
        "\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        0, KEY_READ, &hkey);

    if (reg_ret == ERROR_SUCCESS) {
        val_size = sizeof(val);
        reg_ret = RegQueryValueExA(hkey, "Enabled", NULL, NULL,
                                   (LPBYTE)&val, &val_size);
        if (reg_ret == ERROR_SUCCESS && val == 1) {
            /*
             * Registry confirms HVCI is configured. Combined with
             * a modern build, kCFG is active. Even if HVCI is in
             * audit mode, kCFG may still be loaded (but not enforcing
             * on indirect calls).
             */
            if (state->build_number >= 15063) {
                state->kcfg_enabled = TRUE;
            }
        }
        RegCloseKey(hkey);
    }
}

/*
 * do_cpuid
 *
 * Portable CPUID wrapper for MSVC.
 * Uses __cpuidex intrinsic (or inline asm fallback).
 */
static void do_cpuid(int leaf, int subleaf, int regs[4])
{
#if defined(_MSC_VER)
    __cpuidex(regs, leaf, subleaf);
#elif defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__(
        "cpuid"
        : "=a"(regs[0]), "=b"(regs[1]), "=c"(regs[2]), "=d"(regs[3])
        : "a"(leaf), "c"(subleaf)
    );
#else
    /* Fallback: zero out */
    regs[0] = regs[1] = regs[2] = regs[3] = 0;
#endif
}

/*
 * do_detect_cet
 *
 * Detects Intel CET (Control-flow Enforcement Technology) support
 * at both the CPU and OS kernel levels.
 *
 * CPU detection:
 *   CPUID.7.0:ECX[7]  = CET_SS  (Shadow Stack support)
 *   CPUID.7.0:EDX[20] = CET_IBT (Indirect Branch Tracking)
 *
 * Kernel CET (kCET) enforcement:
 *   Windows 11 22H2+ (build 22621+) with compatible Intel CPUs
 *   (11th gen Tiger Lake or newer). kCET places shadow stacks on
 *   kernel threads to detect ROP/JOP attacks on return addresses.
 */
static void do_detect_cet(DO_MITIGATION_STATE *state)
{
    int regs[4] = {0};

    state->cpu_cet_ss   = FALSE;
    state->cpu_cet_ibt  = FALSE;
    state->kcet_enforced = FALSE;

    /* Query CPUID leaf 7, sub-leaf 0 for structured extended features */
    do_cpuid(CPUID_LEAF_EXT_FEATURES, 0, regs);

    /* ECX[7]: CET Shadow Stack support */
    if (regs[2] & CPUID_CET_SS_BIT) {
        state->cpu_cet_ss = TRUE;
    }

    /* EDX[20]: CET Indirect Branch Tracking */
    if (regs[3] & CPUID_CET_IBT_BIT) {
        state->cpu_cet_ibt = TRUE;
    }

    /*
     * Kernel CET enforcement determination:
     *
     * kCET requires:
     *   1. CPU with CET_SS support (Intel 11th gen+)
     *   2. Windows 11 22H2 or later (build >= 22621)
     *   3. HVCI enabled (kCET is enforced by the hypervisor)
     *
     * Without kernel-mode access, we infer kCET from these conditions.
     * A definitive check would read MSR_IA32_S_CET (0x6A2) for the
     * SH_STK_EN and ENDBR_EN bits, but that requires ring 0.
     */
    if (state->cpu_cet_ss && state->hvci_enabled &&
        state->build_number >= 22621) {
        state->kcet_enforced = TRUE;
    }

    /*
     * Windows 11 24H2 (build 26100+) further expanded kCET to
     * cover more kernel components. Note the enforcement difference.
     */
}

/*
 * do_detect_vtrp
 *
 * Detects VT-rp (Virtual Technology for Redirect Protection) / HLAT
 * (Hypervisor Linear Address Translation) support.
 *
 * VT-rp is an Intel 12th gen+ feature that allows the hypervisor to
 * enforce page-table permissions from VTL1, preventing even ring-0
 * code from remapping its own page tables to bypass HVCI.
 *
 * Detection heuristic:
 *   CPUID.7.1:EAX[26] indicates HRESET, which correlates with the
 *   generation that introduced HLAT (Alder Lake, 12th gen).
 *   True HLAT detection requires VMX capability MSR reads.
 */
static void do_detect_vtrp(DO_MITIGATION_STATE *state)
{
    int regs[4] = {0};

    state->cpu_vtrp_capable = FALSE;
    state->vtrp_active = FALSE;

    /* Check CPUID.7.1 for 12th gen+ features */
    do_cpuid(CPUID_LEAF_EXT_FEATURES, 1, regs);

    if (regs[0] & CPUID_VTRP_HLAT_BIT) {
        state->cpu_vtrp_capable = TRUE;
    }

    /*
     * VT-rp / HLAT activation by the hypervisor:
     *
     * If the CPU supports it AND HVCI is in strict mode on a
     * Windows 11 23H2+ system (build >= 22631), the hypervisor
     * may activate HLAT to protect guest page tables.
     *
     * Without a hypervisor query (which requires the VTLZero driver),
     * we use this conservative heuristic.
     */
    if (state->cpu_vtrp_capable && state->hvci_enabled &&
        state->hvci_strict && state->build_number >= 22631) {
        state->vtrp_active = TRUE;
    }
}

/*
 * do_detect_os_version
 *
 * Reads the Windows build number via RtlGetVersion to determine
 * which mitigations are available on this OS version.
 */
static void do_detect_os_version(DO_MITIGATION_STATE *state)
{
    HMODULE ntdll;
    PFN_RtlGetVersion pRtlGetVersion;
    RTL_OSVERSIONINFOW ver_info;

    state->build_number  = 0;
    state->major_version = 0;
    state->minor_version = 0;

    ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;

    pRtlGetVersion = (PFN_RtlGetVersion)
        GetProcAddress(ntdll, "RtlGetVersion");
    if (!pRtlGetVersion) return;

    ZeroMemory(&ver_info, sizeof(ver_info));
    ver_info.dwOSVersionInfoSize = sizeof(ver_info);

    if (NT_SUCCESS(pRtlGetVersion(&ver_info))) {
        state->build_number  = ver_info.dwBuildNumber;
        state->major_version = ver_info.dwMajorVersion;
        state->minor_version = ver_info.dwMinorVersion;
    }
}

/*
 * do_detect_additional
 *
 * Detects supplementary security state: Secure Boot, test signing,
 * debug mode, and elevation status.
 */
static void do_detect_additional(DO_MITIGATION_STATE *state)
{
    HMODULE ntdll;
    PFN_NtQuerySystemInformation pNtQuerySysInfo;

    state->secure_boot  = FALSE;
    state->test_signing = FALSE;
    state->debug_mode   = FALSE;
    state->is_elevated  = do_check_elevation();

    ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;

    pNtQuerySysInfo = (PFN_NtQuerySystemInformation)
        GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (!pNtQuerySysInfo) return;

    /* Secure Boot */
    {
        SYSTEM_SECUREBOOT_INFORMATION sb_info;
        ULONG ret_len = 0;
        NTSTATUS status;

        ZeroMemory(&sb_info, sizeof(sb_info));
        status = pNtQuerySysInfo(SystemSecureBootInformation,
                                 &sb_info, sizeof(sb_info), &ret_len);
        if (NT_SUCCESS(status)) {
            state->secure_boot = sb_info.SecureBootEnabled;
        }
    }

    /* Test signing (from CI options already queried) */
    if (state->ci_options & CODEINTEGRITY_OPTION_TESTSIGN) {
        state->test_signing = TRUE;
    }

    /* Debug mode */
    if (state->ci_options & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) {
        state->debug_mode = TRUE;
    }
}

/*
 * do_check_elevation
 *
 * Returns TRUE if the current process is running elevated (admin).
 */
static BOOL do_check_elevation(void)
{
    HANDLE token;
    TOKEN_ELEVATION elev;
    DWORD size;
    BOOL elevated = FALSE;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        size = sizeof(elev);
        if (GetTokenInformation(token, TokenElevation, &elev,
                                sizeof(elev), &size)) {
            elevated = elev.TokenIsElevated;
        }
        CloseHandle(token);
    }

    return elevated;
}

/*
 * do_phase1_mitigations
 *
 * Master function for Phase 1. Runs all mitigation detection
 * routines and displays the results.
 */
static void do_phase1_mitigations(DO_MITIGATION_STATE *state)
{
    PRINT_BANNER("PHASE 1: KERNEL MITIGATION DETECTION");

    /* Detection order matters: OS version first (used by later checks) */
    do_detect_os_version(state);
    do_detect_hvci(state);
    do_detect_kcfg(state);
    do_detect_cet(state);
    do_detect_vtrp(state);
    do_detect_additional(state);

    /* --- Display Results --- */

    PRINT_SECTION("Operating System");
    PRINT_INFO("Windows %lu.%lu Build %lu",
               state->major_version, state->minor_version,
               state->build_number);
    PRINT_LABEL("Elevation:", "%s",
                state->is_elevated ? CLR_OK "Yes (Admin)" CLR_RESET
                                   : CLR_WARN "No (Standard User)" CLR_RESET);

    PRINT_SECTION("HVCI (Hypervisor Code Integrity)");

    if (state->hvci_enabled && !state->hvci_audit) {
        PRINT_OK("HVCI is ENFORCING (KMCI enabled)");
        PRINT_DETAIL("Code Integrity Options: 0x%08lX", state->ci_options);
        PRINT_DETAIL("Kernel-mode code pages are hypervisor-protected");
        PRINT_DETAIL("Unsigned/tampered kernel drivers will not load");
    } else if (state->hvci_audit) {
        PRINT_WARN("HVCI is in AUDIT MODE only");
        PRINT_DETAIL("Code Integrity Options: 0x%08lX", state->ci_options);
        PRINT_DETAIL("Violations are logged but NOT blocked");
        PRINT_DETAIL("All data-only attacks work, plus direct code modification");
    } else {
        PRINT_BAD("HVCI is DISABLED");
        PRINT_DETAIL("Code Integrity Options: 0x%08lX", state->ci_options);
        PRINT_DETAIL("No hypervisor protection on kernel code pages");
        PRINT_DETAIL("Direct kernel code patching is possible (no data-only needed)");
    }

    if (state->hvci_strict) {
        PRINT_OK("HVCI Strict Mode: ENABLED (0x1000)");
        PRINT_DETAIL("Additional data section protections may apply");
    } else if (state->hvci_enabled) {
        PRINT_INFO("HVCI Strict Mode: Not enabled");
        PRINT_DETAIL("Standard HVCI without strict mode restrictions");
    }

    PRINT_SECTION("kCFG (Kernel Control Flow Guard)");

    if (state->kcfg_enabled) {
        PRINT_OK("kCFG is ACTIVE");
        PRINT_DETAIL("Indirect call targets validated against bitmap");
        PRINT_DETAIL("Requires kernel binaries compiled with /guard:cf");
        PRINT_DETAIL("Data-only attacks bypass kCFG (no indirect calls modified)");
    } else {
        PRINT_BAD("kCFG is NOT ACTIVE");
        PRINT_DETAIL("No kernel indirect call validation");
        if (state->build_number < 15063) {
            PRINT_DETAIL("Windows build predates kCFG support (requires 1703+)");
        }
    }

    PRINT_SECTION("kCET (Kernel CET / Shadow Stacks)");

    PRINT_SUBSECTION("CPU CET Capability");
    if (state->cpu_cet_ss) {
        PRINT_OK("CET Shadow Stack: Supported (CPUID.7.0:ECX[7])");
    } else {
        PRINT_BAD("CET Shadow Stack: NOT supported by CPU");
        PRINT_DETAIL("Intel 11th gen (Tiger Lake) or newer required");
    }

    if (state->cpu_cet_ibt) {
        PRINT_OK("CET IBT: Supported (CPUID.7.0:EDX[20])");
    } else {
        PRINT_INFO("CET IBT: Not supported by CPU");
    }

    PRINT_SUBSECTION("Kernel CET Enforcement");
    if (state->kcet_enforced) {
        PRINT_OK("kCET is ENFORCED");
        PRINT_DETAIL("Shadow stacks protect kernel return addresses");
        PRINT_DETAIL("ROP chains on kernel stacks will trigger #CP exceptions");
        PRINT_DETAIL("Data-only attacks remain fully viable (no ROP needed)");
    } else {
        PRINT_BAD("kCET is NOT enforced");
        if (!state->cpu_cet_ss) {
            PRINT_DETAIL("CPU lacks CET support");
        } else if (state->build_number < 22621) {
            PRINT_DETAIL("Windows build predates kCET (requires 22H2, build 22621+)");
        } else if (!state->hvci_enabled) {
            PRINT_DETAIL("kCET requires HVCI to be enabled");
        }
    }

    PRINT_SECTION("VT-rp / HLAT (Redirect Protection)");

    if (state->cpu_vtrp_capable) {
        PRINT_OK("CPU supports VT-rp / HLAT generation features");
        PRINT_DETAIL("Intel 12th gen (Alder Lake) or newer detected");
    } else {
        PRINT_BAD("CPU does NOT support VT-rp / HLAT");
        PRINT_DETAIL("12th gen Intel or newer required for page table protection");
    }

    if (state->vtrp_active) {
        PRINT_OK("VT-rp / HLAT appears ACTIVE");
        PRINT_DETAIL("Hypervisor protects guest page table translations");
        PRINT_DETAIL("Prevents ring-0 page table remapping to bypass HVCI");
        PRINT_DETAIL("IAT/SSDT per-process manipulation (malk) is blocked");
    } else {
        PRINT_INFO("VT-rp / HLAT: Not active");
        if (state->cpu_vtrp_capable && !state->hvci_strict) {
            PRINT_DETAIL("Enable HVCI strict mode on 23H2+ to activate");
        }
    }

    PRINT_SECTION("Additional Security State");

    PRINT_LABEL("Secure Boot:", "%s",
                state->secure_boot ? CLR_OK "Enabled" CLR_RESET
                                   : CLR_WARN "Disabled" CLR_RESET);
    PRINT_LABEL("Test Signing:", "%s",
                state->test_signing ? CLR_BAD "ENABLED (weakens CI)" CLR_RESET
                                    : CLR_OK "Disabled" CLR_RESET);
    PRINT_LABEL("Debug Mode:", "%s",
                state->debug_mode ? CLR_BAD "ENABLED" CLR_RESET
                                  : CLR_OK "Disabled" CLR_RESET);

    /* Summary assessment */
    PRINT_SECTION("Mitigation Summary");
    {
        int score = 0;
        if (state->hvci_enabled && !state->hvci_audit) score += 2;
        if (state->hvci_strict)   score += 1;
        if (state->kcfg_enabled)  score += 1;
        if (state->kcet_enforced) score += 2;
        if (state->vtrp_active)   score += 2;
        if (state->secure_boot)   score += 1;
        if (state->test_signing)  score -= 2;
        if (state->debug_mode)    score -= 2;

        if (score >= 8) {
            PRINT_OK("Mitigation Posture: HARDENED (%d/9)", score);
            PRINT_DETAIL("All major kernel mitigations active");
            PRINT_DETAIL("Data-only attacks are the ONLY viable kernel attack class");
        } else if (score >= 5) {
            PRINT_WARN("Mitigation Posture: MODERATE (%d/9)", score);
            PRINT_DETAIL("Core mitigations present but gaps exist");
            PRINT_DETAIL("Data-only and some code-reuse attacks may work");
        } else if (score >= 2) {
            PRINT_WARN("Mitigation Posture: WEAK (%d/9)", score);
            PRINT_DETAIL("Significant mitigation gaps");
            PRINT_DETAIL("Broader attack surface beyond data-only techniques");
        } else {
            PRINT_BAD("Mitigation Posture: MINIMAL (%d/9)", score);
            PRINT_DETAIL("Few or no kernel mitigations active");
            PRINT_DETAIL("Direct code injection attacks are likely viable");
        }
    }
}


/* ================================================================
 *
 *  PHASE 2: DATA-ONLY ATTACK TECHNIQUE CATALOG
 *
 * ================================================================ */

/*
 * do_init_techniques
 *
 * Populates the technique catalog with all known data-only
 * kernel attack techniques and their properties.
 */
static void do_init_techniques(DO_TECHNIQUE *techs)
{
    /* ---- 1. Token Theft (Privilege Escalation) ---- */
    techs[DO_TECH_TOKEN_THEFT].id               = DO_TECH_TOKEN_THEFT;
    techs[DO_TECH_TOKEN_THEFT].name             = "Token Theft (Privilege Escalation)";
    techs[DO_TECH_TOKEN_THEFT].short_name       = "TokenTheft";
    techs[DO_TECH_TOKEN_THEFT].description      =
        "Copies the SYSTEM process token pointer to the attacker's "
        "EPROCESS.Token field, granting NT AUTHORITY\\SYSTEM privileges. "
        "This is the most fundamental data-only kernel attack and has "
        "been used in every major kernel exploit since Windows 7.";
    techs[DO_TECH_TOKEN_THEFT].mechanism        =
        "1. Read EPROCESS of System (PID 4) to get Token value\n"
        "        2. Read EPROCESS of target process to locate Token field\n"
        "        3. Write System token value to target EPROCESS.Token\n"
        "        4. Target process now runs as SYSTEM";
    techs[DO_TECH_TOKEN_THEFT].target_structure = "EPROCESS.Token (+0x4B8 on 22H2)";
    techs[DO_TECH_TOKEN_THEFT].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_TOKEN_THEFT].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_TOKEN_THEFT].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_TOKEN_THEFT].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_TOKEN_THEFT].required_primitives = DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_TOKEN_THEFT].primitive_detail  =
        "Arbitrary kernel R/W to read System EPROCESS and write target Token. "
        "Requires EPROCESS.Token offset for the running kernel build.";
    techs[DO_TECH_TOKEN_THEFT].detection_method  =
        "Token integrity checks, ETW process token change events, "
        "kernel object auditing, EPROCESS.Token comparison against "
        "original assignment";
    techs[DO_TECH_TOKEN_THEFT].edr_impact        = DO_EDR_NONE;
    techs[DO_TECH_TOKEN_THEFT].min_build         = 0;

    /* ---- 2. Callback DKOM (EDR Blinding) ---- */
    techs[DO_TECH_CALLBACK_DKOM].id               = DO_TECH_CALLBACK_DKOM;
    techs[DO_TECH_CALLBACK_DKOM].name             = "Callback DKOM (EDR Blinding)";
    techs[DO_TECH_CALLBACK_DKOM].short_name       = "CallbackDKOM";
    techs[DO_TECH_CALLBACK_DKOM].description      =
        "Unlinks entries from kernel notification callback arrays to "
        "blind EDR drivers. Targets PsSetCreateProcessNotifyRoutine, "
        "PsSetCreateThreadNotifyRoutine, PsSetLoadImageNotifyRoutine "
        "callback arrays, and ObRegisterCallbacks linked list heads.";
    techs[DO_TECH_CALLBACK_DKOM].mechanism        =
        "1. Locate PspCreateProcessNotifyRoutine array in ntoskrnl\n"
        "        2. Walk array entries (each is an EX_CALLBACK_ROUTINE_BLOCK)\n"
        "        3. Zero or swap the callback function pointer\n"
        "        4. EDR no longer receives process/thread/image notifications";
    techs[DO_TECH_CALLBACK_DKOM].target_structure =
        "PspCreateProcessNotifyRoutine[], PspCreateThreadNotifyRoutine[], "
        "PspLoadImageNotifyRoutine[], ObCallbackListHead";
    techs[DO_TECH_CALLBACK_DKOM].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_CALLBACK_DKOM].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_CALLBACK_DKOM].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_CALLBACK_DKOM].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_CALLBACK_DKOM].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_CALLBACK_DKOM].primitive_detail  =
        "Arbitrary kernel R/W to traverse and modify callback arrays. "
        "Requires ntoskrnl base address and symbol offsets for the "
        "notification routine arrays.";
    techs[DO_TECH_CALLBACK_DKOM].detection_method  =
        "Periodic callback list integrity verification by a secondary "
        "monitoring agent, PatchGuard (KPP) callback array checks, "
        "kernel object hash validation";
    techs[DO_TECH_CALLBACK_DKOM].edr_impact        = DO_EDR_CRITICAL;
    techs[DO_TECH_CALLBACK_DKOM].min_build         = 0;

    /* ---- 3. ETW Provider Blinding ---- */
    techs[DO_TECH_ETW_BLINDING].id               = DO_TECH_ETW_BLINDING;
    techs[DO_TECH_ETW_BLINDING].name             = "ETW Provider Blinding";
    techs[DO_TECH_ETW_BLINDING].short_name       = "ETWBlind";
    techs[DO_TECH_ETW_BLINDING].description      =
        "Patches ETW registration structures to disable threat intelligence "
        "and audit providers. Targets _ETW_GUID_ENTRY.ProviderEnableInfo "
        "and _ETW_REG_ENTRY fields to silently disable event generation "
        "without unregistering the provider.";
    techs[DO_TECH_ETW_BLINDING].mechanism        =
        "1. Locate EtwpRegistrationTable or walk EtwGuidEntry list\n"
        "        2. Find target provider GUID entry (e.g., TI provider)\n"
        "        3. Zero ProviderEnableInfo.IsEnabled or patch EnableMask\n"
        "        4. Provider stops generating events silently";
    techs[DO_TECH_ETW_BLINDING].target_structure =
        "_ETW_GUID_ENTRY.ProviderEnableInfo, _ETW_REG_ENTRY.EnableMask, "
        "_ETW_SILODRIVERSTATE (for container-aware providers)";
    techs[DO_TECH_ETW_BLINDING].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_ETW_BLINDING].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_ETW_BLINDING].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_ETW_BLINDING].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_ETW_BLINDING].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_ETW_BLINDING].primitive_detail  =
        "Arbitrary kernel R/W to locate and patch ETW provider structures. "
        "Target GUIDs: {f4e1897c-bb5d-5668-f1d8-040f4d8dd344} "
        "(Microsoft-Windows-Threat-Intelligence), "
        "{707f933e-4998-5e28-6a7f-d80d4e246697} "
        "(Microsoft-Windows-Kernel-Audit-API-Calls)";
    techs[DO_TECH_ETW_BLINDING].detection_method  =
        "ETW provider registration monitoring, periodic provider "
        "enable-state verification, Threat Intelligence ETW heartbeat "
        "checks, canary events";
    techs[DO_TECH_ETW_BLINDING].edr_impact        = DO_EDR_CRITICAL;
    techs[DO_TECH_ETW_BLINDING].min_build         = 0;

    /* ---- 4. Minifilter DKOM ---- */
    techs[DO_TECH_MINIFILTER_DKOM].id               = DO_TECH_MINIFILTER_DKOM;
    techs[DO_TECH_MINIFILTER_DKOM].name             = "Minifilter DKOM (Filesystem Unhooking)";
    techs[DO_TECH_MINIFILTER_DKOM].short_name       = "MinifilterDKOM";
    techs[DO_TECH_MINIFILTER_DKOM].description      =
        "Manipulates FLT_FILTER and FLT_INSTANCE linked lists managed by "
        "fltmgr.sys to unlink EDR filesystem minifilter drivers. Prevents "
        "the EDR from monitoring file I/O operations (create, write, "
        "delete, rename).";
    techs[DO_TECH_MINIFILTER_DKOM].mechanism        =
        "1. Locate FltGlobals.FrameList in fltmgr.sys\n"
        "        2. Walk FLTP_FRAME -> AttachedVolumes -> FLT_VOLUME list\n"
        "        3. For each volume, traverse FLT_INSTANCE linked list\n"
        "        4. Unlink target EDR's FLT_INSTANCE by patching Flink/Blink";
    techs[DO_TECH_MINIFILTER_DKOM].target_structure =
        "FLT_FILTER.InstanceList, FLT_INSTANCE (LIST_ENTRY links), "
        "FLT_VOLUME.Callbacks, FLTP_FRAME.AttachedVolumes";
    techs[DO_TECH_MINIFILTER_DKOM].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_MINIFILTER_DKOM].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_MINIFILTER_DKOM].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_MINIFILTER_DKOM].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_MINIFILTER_DKOM].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_MINIFILTER_DKOM].primitive_detail  =
        "Arbitrary kernel R/W to traverse and modify minifilter linked "
        "lists. Requires fltmgr.sys base address and FltGlobals offset. "
        "Structure offsets vary significantly across Windows builds.";
    techs[DO_TECH_MINIFILTER_DKOM].detection_method  =
        "Periodic minifilter stack integrity checks (FltEnumerateFilters), "
        "altitude gap detection, fltmgr callback verification";
    techs[DO_TECH_MINIFILTER_DKOM].edr_impact        = DO_EDR_HIGH;
    techs[DO_TECH_MINIFILTER_DKOM].min_build         = 0;

    /* ---- 5. SeCiCallbacks Pointer Swap (DSE Bypass) ---- */
    techs[DO_TECH_SECI_CALLBACKS].id               = DO_TECH_SECI_CALLBACKS;
    techs[DO_TECH_SECI_CALLBACKS].name             = "SeCiCallbacks Pointer Swap (DSE Bypass)";
    techs[DO_TECH_SECI_CALLBACKS].short_name       = "SeCiSwap";
    techs[DO_TECH_SECI_CALLBACKS].description      =
        "Replaces the SeCiCallbacks function pointer table in ci.dll's "
        ".data section to bypass Driver Signature Enforcement. Because "
        "the pointer table resides in a writable data section (not code), "
        "HVCI does not protect it, as HVCI only enforces W^X on code pages.";
    techs[DO_TECH_SECI_CALLBACKS].mechanism        =
        "1. Locate ci.dll's SeCiCallbacks in the .data section\n"
        "        2. Read current function pointer values\n"
        "        3. Replace CiValidateImageHeader pointer with a\n"
        "           function that always returns STATUS_SUCCESS\n"
        "        4. Unsigned drivers now pass signature verification";
    techs[DO_TECH_SECI_CALLBACKS].target_structure =
        "ci!g_CiCallbacks (SeCiCallbacks structure in ci.dll .data section)";
    techs[DO_TECH_SECI_CALLBACKS].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_SECI_CALLBACKS].compat_kcfg      = DO_COMPAT_PARTIAL;
    techs[DO_TECH_SECI_CALLBACKS].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_SECI_CALLBACKS].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_SECI_CALLBACKS].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_SECI_CALLBACKS].primitive_detail  =
        "Arbitrary kernel R/W to locate and overwrite the SeCiCallbacks "
        "table. kCFG is PARTIAL because the replacement pointer must pass "
        "CFG bitmap validation (must point to a valid call target). "
        "Requires ci.dll base address and g_CiCallbacks offset.";
    techs[DO_TECH_SECI_CALLBACKS].detection_method  =
        "SeCiCallbacks integrity monitoring, CI.dll .data section "
        "hash verification, PatchGuard CI callback checks, "
        "driver load auditing";
    techs[DO_TECH_SECI_CALLBACKS].edr_impact        = DO_EDR_MEDIUM;
    techs[DO_TECH_SECI_CALLBACKS].min_build         = 0;

    /* ---- 6. Object Type Callback Manipulation ---- */
    techs[DO_TECH_OBJTYPE_CALLBACK].id               = DO_TECH_OBJTYPE_CALLBACK;
    techs[DO_TECH_OBJTYPE_CALLBACK].name             = "Object Type Callback Manipulation";
    techs[DO_TECH_OBJTYPE_CALLBACK].short_name       = "ObjTypeCB";
    techs[DO_TECH_OBJTYPE_CALLBACK].description      =
        "Modifies the _OBJECT_TYPE.CallbackList for Process and Thread "
        "object types to remove ObRegisterCallbacks protections installed "
        "by EDR drivers. This disables handle-based access control that "
        "prevents tools like Mimikatz from opening protected processes.";
    techs[DO_TECH_OBJTYPE_CALLBACK].mechanism        =
        "1. Locate ObTypeIndexTable in ntoskrnl\n"
        "        2. Find *PsProcessType and *PsThreadType OBJECT_TYPE entries\n"
        "        3. Walk _OBJECT_TYPE.CallbackList (LIST_ENTRY)\n"
        "        4. Unlink EDR's OB_CALLBACK_REGISTRATION entries\n"
        "        5. EDR's pre/post-operation callbacks no longer fire";
    techs[DO_TECH_OBJTYPE_CALLBACK].target_structure =
        "_OBJECT_TYPE.CallbackList, OB_CALLBACK_REGISTRATION, "
        "OB_OPERATION_REGISTRATION entries";
    techs[DO_TECH_OBJTYPE_CALLBACK].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_OBJTYPE_CALLBACK].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_OBJTYPE_CALLBACK].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_OBJTYPE_CALLBACK].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_OBJTYPE_CALLBACK].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_OBJTYPE_CALLBACK].primitive_detail  =
        "Arbitrary kernel R/W to traverse and modify OBJECT_TYPE callback "
        "lists. Requires ntoskrnl base address and ObTypeIndexTable offset. "
        "Process/Thread type indices are typically 7/8 but vary by build.";
    techs[DO_TECH_OBJTYPE_CALLBACK].detection_method  =
        "OBJECT_TYPE callback list integrity checks, ObRegisterCallbacks "
        "re-registration monitoring, periodic callback enumeration";
    techs[DO_TECH_OBJTYPE_CALLBACK].edr_impact        = DO_EDR_HIGH;
    techs[DO_TECH_OBJTYPE_CALLBACK].min_build         = 0;

    /* ---- 7. PPL Flag Clearing ---- */
    techs[DO_TECH_PPL_CLEARING].id               = DO_TECH_PPL_CLEARING;
    techs[DO_TECH_PPL_CLEARING].name             = "PPL Flag Clearing (Protected Process Downgrade)";
    techs[DO_TECH_PPL_CLEARING].short_name       = "PPLClear";
    techs[DO_TECH_PPL_CLEARING].description      =
        "Clears the EPROCESS.Protection (PS_PROTECTION) field to remove "
        "Protected Process Light status from processes like LSASS, "
        "csrss.exe, or EDR service processes. Once PPL is cleared, "
        "standard process access is restored, enabling credential dumping "
        "or EDR process manipulation.";
    techs[DO_TECH_PPL_CLEARING].mechanism        =
        "1. Locate target process EPROCESS (e.g., lsass.exe PID)\n"
        "        2. Read EPROCESS.Protection.Level byte\n"
        "        3. Write 0x00 to EPROCESS.Protection.Level\n"
        "        4. Process is no longer PPL-protected\n"
        "        5. OpenProcess with PROCESS_ALL_ACCESS now succeeds";
    techs[DO_TECH_PPL_CLEARING].target_structure =
        "EPROCESS.Protection (+0x87A on 22H2), PS_PROTECTION.Level, "
        "PS_PROTECTION.Type (PsProtectedTypeProtectedLight)";
    techs[DO_TECH_PPL_CLEARING].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_PPL_CLEARING].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_PPL_CLEARING].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_PPL_CLEARING].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_PPL_CLEARING].required_primitives =
        DO_PRIM_ARB_RW | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_PPL_CLEARING].primitive_detail  =
        "Arbitrary kernel R/W to locate and clear the Protection field. "
        "Only a single byte write is required. EPROCESS.Protection offset "
        "varies by build: +0x87A (22H2), +0x878 (21H2), +0x6CA (1909).";
    techs[DO_TECH_PPL_CLEARING].detection_method  =
        "PPL integrity monitoring, EPROCESS.Protection field auditing, "
        "ETW process protection change events (EtwTi), "
        "RunAsPPL status verification for LSASS";
    techs[DO_TECH_PPL_CLEARING].edr_impact        = DO_EDR_HIGH;
    techs[DO_TECH_PPL_CLEARING].min_build         = 0;

    /* ---- 8. WDigest Credential Guard Bypass ---- */
    techs[DO_TECH_WDIGEST_BYPASS].id               = DO_TECH_WDIGEST_BYPASS;
    techs[DO_TECH_WDIGEST_BYPASS].name             = "WDigest Credential Guard Bypass";
    techs[DO_TECH_WDIGEST_BYPASS].short_name       = "WDigestCG";
    techs[DO_TECH_WDIGEST_BYPASS].description      =
        "Patches global variables in wdigest.dll within the LSASS process "
        "address space: g_IsCredGuardEnabled (set to 0) and "
        "g_fParameter_UseLogonCredential (set to 1). This forces WDigest "
        "to cache plaintext credentials in memory despite Credential Guard "
        "being enabled, re-enabling Mimikatz-style credential harvesting.";
    techs[DO_TECH_WDIGEST_BYPASS].mechanism        =
        "1. Locate wdigest.dll base in LSASS address space\n"
        "        2. Find g_IsCredGuardEnabled global variable\n"
        "        3. Write 0 to g_IsCredGuardEnabled\n"
        "        4. Find g_fParameter_UseLogonCredential\n"
        "        5. Write 1 to g_fParameter_UseLogonCredential\n"
        "        6. Wait for next interactive logon to cache credentials";
    techs[DO_TECH_WDIGEST_BYPASS].target_structure =
        "wdigest!g_IsCredGuardEnabled, wdigest!g_fParameter_UseLogonCredential "
        "(user-mode globals in LSASS, not kernel structures)";
    techs[DO_TECH_WDIGEST_BYPASS].compat_hvci      = DO_COMPAT_YES;
    techs[DO_TECH_WDIGEST_BYPASS].compat_kcfg      = DO_COMPAT_YES;
    techs[DO_TECH_WDIGEST_BYPASS].compat_kcet      = DO_COMPAT_YES;
    techs[DO_TECH_WDIGEST_BYPASS].compat_vtrp      = DO_COMPAT_YES;
    techs[DO_TECH_WDIGEST_BYPASS].required_primitives =
        DO_PRIM_PROC_HANDLE | DO_PRIM_OFFSET_KNOWLEDGE;
    techs[DO_TECH_WDIGEST_BYPASS].primitive_detail  =
        "LSASS process handle with PROCESS_VM_WRITE + PROCESS_VM_READ, "
        "or arbitrary kernel R/W to write user-mode pages via "
        "KeStackAttachProcess. If LSASS runs as PPL, combine with "
        "PPL Flag Clearing first.";
    techs[DO_TECH_WDIGEST_BYPASS].detection_method  =
        "Memory integrity monitoring on LSASS, wdigest.dll global "
        "variable hash checks, Credential Guard health monitoring, "
        "EtwTi memory write events on LSASS";
    techs[DO_TECH_WDIGEST_BYPASS].edr_impact        = DO_EDR_LOW;
    techs[DO_TECH_WDIGEST_BYPASS].min_build         = 0;
}

/*
 * do_assess_feasibility
 *
 * Determines feasibility of a technique on this specific system
 * based on the detected mitigation state.
 */
static DO_FEASIBILITY do_assess_feasibility(const DO_TECHNIQUE *tech,
                                            const DO_MITIGATION_STATE *state,
                                            const char **reason)
{
    /*
     * Data-only attacks fundamentally bypass code integrity mitigations
     * (HVCI, kCFG, kCET). Their feasibility depends primarily on:
     *   1. Whether a kernel R/W primitive can be obtained
     *   2. Whether the target structures exist on this OS version
     *   3. Whether additional defenses block the specific technique
     */

    /* Check OS version requirements */
    if (tech->min_build > 0 && state->build_number < tech->min_build) {
        *reason = "Windows build predates this technique's target structures";
        return DO_FEASIBLE_NO;
    }

    /* SeCiCallbacks: partially blocked by kCFG */
    if (tech->id == DO_TECH_SECI_CALLBACKS) {
        if (state->kcfg_enabled) {
            *reason = "kCFG validates indirect call targets. Replacement pointer "
                      "must be a valid CFG target (e.g., existing function). "
                      "Feasible but requires CFG-valid target selection.";
            return DO_FEASIBLE_CONDITIONAL;
        }
        *reason = "No kCFG, SeCiCallbacks swap is straightforward";
        return DO_FEASIBLE_YES;
    }

    /* WDigest: requires LSASS access, may need PPL bypass */
    if (tech->id == DO_TECH_WDIGEST_BYPASS) {
        /*
         * On modern Windows with RunAsPPL, LSASS is PPL-protected.
         * WDigest bypass then requires chaining with PPL clearing.
         */
        if (state->build_number >= 22621) {
            *reason = "LSASS likely runs as PPL on this build. Chain with "
                      "PPL Flag Clearing for full feasibility. "
                      "User-mode data, so HVCI/kCFG/kCET are irrelevant.";
            return DO_FEASIBLE_CONDITIONAL;
        }
        *reason = "LSASS may not be PPL-protected on this build. "
                  "Direct process handle access may suffice.";
        return DO_FEASIBLE_YES;
    }

    /* PPL Clearing: always feasible with arb R/W, enhanced on modern builds */
    if (tech->id == DO_TECH_PPL_CLEARING) {
        if (state->build_number >= 22621) {
            *reason = "EPROCESS.Protection field is a single byte at a "
                      "known offset. Pure data modification, all code "
                      "integrity mitigations bypassed. High-value target "
                      "as LSASS runs as PPL by default on this build.";
        } else {
            *reason = "EPROCESS.Protection field writable with arb R/W. "
                      "LSASS may not be PPL on older builds, reducing utility.";
        }
        return DO_FEASIBLE_YES;
    }

    /* All other data-only techniques: feasible with appropriate primitive */
    if (!state->hvci_enabled) {
        *reason = "HVCI disabled: both data-only and code modification "
                  "attacks are viable. Data-only is unnecessary but works.";
        return DO_FEASIBLE_YES;
    }

    *reason = "Pure data manipulation, unaffected by HVCI/kCFG/kCET. "
              "Feasible with an arbitrary kernel R/W primitive.";
    return DO_FEASIBLE_YES;
}

/*
 * do_phase2_catalog
 *
 * Displays the full data-only attack technique catalog with
 * per-system feasibility assessment.
 */
static void do_phase2_catalog(DO_TECHNIQUE *techs, const DO_MITIGATION_STATE *state)
{
    int i;

    PRINT_BANNER("PHASE 2: DATA-ONLY ATTACK TECHNIQUE CATALOG");

    printf(CLR_INFO
           "    Data-only attacks manipulate kernel data structures without\n"
           "    modifying or injecting code. They bypass HVCI, kCFG, and kCET\n"
           "    because these mitigations only protect code integrity.\n"
           CLR_RESET "\n");

    /* Initialize technique catalog */
    do_init_techniques(techs);

    /* Assess feasibility for each technique */
    for (i = 0; i < DO_TECH_MAX; i++) {
        techs[i].feasibility = do_assess_feasibility(
            &techs[i], state, &techs[i].feasibility_reason);
    }

    /* Display each technique */
    for (i = 0; i < DO_TECH_MAX; i++) {
        const DO_TECHNIQUE *t = &techs[i];

        printf(CLR_CYAN "\n  ===[ %d. %s ]===" CLR_RESET "\n\n",
               i + 1, t->name);

        /* Description */
        PRINT_SUBSECTION("Description");
        printf(CLR_DIM "        %s" CLR_RESET "\n\n", t->description);

        /* Mechanism */
        PRINT_SUBSECTION("Attack Mechanism");
        printf(CLR_DIM "        %s" CLR_RESET "\n\n", t->mechanism);

        /* Target structure */
        PRINT_LABEL("Target Structure:", " %s", t->target_structure);

        /* Mitigation compatibility */
        PRINT_SUBSECTION("Mitigation Compatibility");
        printf("        HVCI:  %s%-10s" CLR_RESET
               "   kCFG:  %s%-10s" CLR_RESET
               "   kCET:  %s%-10s" CLR_RESET
               "   VT-rp: %s%-10s" CLR_RESET "\n",
               do_compat_clr(t->compat_hvci), do_compat_str(t->compat_hvci),
               do_compat_clr(t->compat_kcfg), do_compat_str(t->compat_kcfg),
               do_compat_clr(t->compat_kcet), do_compat_str(t->compat_kcet),
               do_compat_clr(t->compat_vtrp), do_compat_str(t->compat_vtrp));

        /* Required primitives */
        PRINT_LABEL("Required Primitives:", " %s",
                    do_primitive_str(t->required_primitives));
        printf(CLR_DIM "        %s" CLR_RESET "\n", t->primitive_detail);

        /* Detection surface */
        PRINT_LABEL("Detection:", "");
        printf(CLR_DIM "        %s" CLR_RESET "\n", t->detection_method);

        /* EDR impact */
        PRINT_LABEL("EDR Impact:", " %s%s" CLR_RESET,
                    t->edr_impact >= DO_EDR_HIGH ? CLR_BAD :
                    t->edr_impact >= DO_EDR_MEDIUM ? CLR_WARN : CLR_OK,
                    do_edr_impact_str(t->edr_impact));

        /* Feasibility on THIS system */
        printf("\n");
        PRINT_SUBSECTION("Feasibility on THIS System");
        printf("        Status: %s%s" CLR_RESET "\n",
               do_feasibility_clr(t->feasibility),
               do_feasibility_str(t->feasibility));
        printf(CLR_DIM "        %s" CLR_RESET "\n", t->feasibility_reason);
    }
}


/* ================================================================
 *
 *  PHASE 3: REQUIRED PRIMITIVES ASSESSMENT
 *
 * ================================================================ */

/*
 * do_init_byovd_db
 *
 * Populates the known BYOVD driver database with drivers that
 * provide useful kernel primitives.
 */
static void do_init_byovd_db(DO_BYOVD_DRIVER *db, int *count)
{
    int n = 0;

    /* -- RTCore64.sys (MSI Afterburner) -- */
    db[n].name            = "MSI Afterburner RTCore64";
    db[n].filename        = "RTCore64.sys";
    db[n].vendor          = "Micro-Star International";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "MmMapIoSpace-based arbitrary physical memory R/W, "
                             "port I/O, MSR read/write";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2019-16098";
    n++;

    /* -- DBUtil_2_3.sys (Dell BIOS Utility) -- */
    db[n].name            = "Dell DBUtil";
    db[n].filename        = "DBUtil_2_3.sys";
    db[n].vendor          = "Dell Technologies";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Arbitrary physical and virtual memory R/W via "
                             "IOCTL handlers";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2021-21551";
    n++;

    /* -- GIGABYTE gdrv.sys -- */
    db[n].name            = "GIGABYTE gdrv";
    db[n].filename        = "gdrv.sys";
    db[n].vendor          = "GIGA-BYTE Technology";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "MmMapIoSpace-based arbitrary physical memory R/W";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2018-19320";
    n++;

    /* -- AsIO.sys (ASUS) -- */
    db[n].name            = "ASUS AsIO";
    db[n].filename        = "AsIO64.sys";
    db[n].vendor          = "ASUSTeK Computer";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory mapping via IOCTL, port I/O access";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- WinRing0x64.sys (CPUID HWMonitor) -- */
    db[n].name            = "WinRing0";
    db[n].filename        = "WinRing0x64.sys";
    db[n].vendor          = "OpenLibSys";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W, MSR R/W, port I/O";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2020-14979";
    n++;

    /* -- Capcom.sys -- */
    db[n].name            = "Capcom";
    db[n].filename        = "Capcom.sys";
    db[n].vendor          = "Capcom Co.";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Disables SMEP and executes user-mode callback at "
                             "kernel privilege. Effectively arbitrary code exec.";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- ProcExp152.sys (Sysinternals Process Explorer) -- */
    db[n].name            = "Process Explorer";
    db[n].filename        = "ProcExp152.sys";
    db[n].vendor          = "Microsoft (Sysinternals)";
    db[n].primitives      = DO_PRIM_PROC_HANDLE;
    db[n].primitive_detail = "Opens process handles with elevated access, "
                             "bypasses process protection checks";
    db[n].on_blocklist    = FALSE;
    db[n].cve             = "N/A";
    n++;

    /* -- ene.sys / ENE Technology -- */
    db[n].name            = "ENE Technology";
    db[n].filename        = "ene.sys";
    db[n].vendor          = "ENE Technology";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W via IOCTL";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- HWiNFO64A.SYS -- */
    db[n].name            = "HWiNFO";
    db[n].filename        = "HWiNFO64A.SYS";
    db[n].vendor          = "REALiX";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory mapping, MSR R/W, port I/O";
    db[n].on_blocklist    = FALSE;
    db[n].cve             = "N/A";
    n++;

    /* -- IQVW64E.SYS (Intel iQVM64.sys / Network Adapter Diagnostic) -- */
    db[n].name            = "Intel NAD / iQVW64E";
    db[n].filename        = "IQVW64E.SYS";
    db[n].vendor          = "Intel Corporation";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "MmMapIoSpace arbitrary physical memory R/W, "
                             "MmCopyVirtualMemory for kernel virtual R/W";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2015-2291";
    n++;

    /* -- AswArPot.sys (Avast Anti-Rootkit) -- */
    db[n].name            = "Avast Anti-Rootkit";
    db[n].filename        = "aswArPot.sys";
    db[n].vendor          = "Avast/NortonLifeLock";
    db[n].primitives      = DO_PRIM_PROC_HANDLE;
    db[n].primitive_detail = "Arbitrary process termination via IOCTL, "
                             "can kill EDR processes";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- zemana AntiMalware driver -- */
    db[n].name            = "Zemana AM";
    db[n].filename        = "zam64.sys";
    db[n].vendor          = "Zemana Ltd.";
    db[n].primitives      = DO_PRIM_ARB_RW | DO_PRIM_PROC_HANDLE;
    db[n].primitive_detail = "Process handle operations, arbitrary R/W via "
                             "ZwMapViewOfSection IOCTL";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- CPU-Z cpuz141.sys -- */
    db[n].name            = "CPU-Z";
    db[n].filename        = "cpuz141.sys";
    db[n].vendor          = "CPUID S.A.S.";
    db[n].primitives      = DO_PRIM_ARB_READ;
    db[n].primitive_detail = "Physical memory read via IOCTL (read-only)";
    db[n].on_blocklist    = FALSE;
    db[n].cve             = "N/A";
    n++;

    /* -- ATSZIO64.sys (ASRock) -- */
    db[n].name            = "ASRock ATSZIO";
    db[n].filename        = "ATSZIO64.sys";
    db[n].vendor          = "ASRock";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W, port I/O access";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- Vulnerable AMD Ryzen Master driver -- */
    db[n].name            = "AMD Ryzen Master";
    db[n].filename        = "AMDRyzenMasterDriver.sys";
    db[n].vendor          = "Advanced Micro Devices";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "MmMapIoSpace-based arbitrary physical memory R/W";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2020-12928";
    n++;

    /* -- Micro-Star ntiosci_r.sys -- */
    db[n].name            = "MSI ntiosci_r";
    db[n].filename        = "ntiosci_r.sys";
    db[n].vendor          = "Micro-Star International";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W via IOCTL";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    /* -- Vulnerable NVFlash nvflash64.sys -- */
    db[n].name            = "NVFlash";
    db[n].filename        = "nvflash64.sys";
    db[n].vendor          = "NVIDIA";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W for firmware flashing";
    db[n].on_blocklist    = FALSE;
    db[n].cve             = "N/A";
    n++;

    /* -- EchoDrv.sys (zamguard) -- */
    db[n].name            = "Echo AntiCheat";
    db[n].filename        = "echo_driver.sys";
    db[n].vendor          = "Echo Solutions";
    db[n].primitives      = DO_PRIM_ARB_RW | DO_PRIM_PROC_HANDLE;
    db[n].primitive_detail = "MmCopyVirtualMemory-based kernel virtual R/W, "
                             "arbitrary process handle operations";
    db[n].on_blocklist    = FALSE;
    db[n].cve             = "N/A";
    n++;

    /* -- Vulnerable Lenovo driver -- */
    db[n].name            = "Lenovo Diagnostics";
    db[n].filename        = "LenovoDiagnosticsDriver.sys";
    db[n].vendor          = "Lenovo";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "MmMapIoSpace-based physical memory R/W";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "CVE-2022-3699";
    n++;

    /* -- BS_DEF64.sys (Bring Your Own Vulnerable Driver) -- */
    db[n].name            = "BSDEF Biostar";
    db[n].filename        = "BS_DEF64.sys";
    db[n].vendor          = "BIOSTAR Group";
    db[n].primitives      = DO_PRIM_ARB_RW;
    db[n].primitive_detail = "Physical memory R/W via IOCTL";
    db[n].on_blocklist    = TRUE;
    db[n].cve             = "N/A";
    n++;

    *count = n;
}

/*
 * do_phase3_primitives
 *
 * Assesses the kernel primitives required for each data-only
 * technique and cross-references with known BYOVD drivers.
 */
static void do_phase3_primitives(const DO_TECHNIQUE *techs,
                                 const DO_MITIGATION_STATE *state)
{
    DO_BYOVD_DRIVER byovd_db[DO_BYOVD_MAX];
    int byovd_count = 0;
    int i, j;
    int blocklisted_count = 0;
    int available_count = 0;
    int arb_rw_blocked = 0;
    int arb_rw_available = 0;

    PRINT_BANNER("PHASE 3: REQUIRED PRIMITIVES ASSESSMENT");

    /* Initialize BYOVD database */
    do_init_byovd_db(byovd_db, &byovd_count);

    /* --- Primitive Requirements Summary --- */
    PRINT_SECTION("Primitive Requirements by Technique");

    for (i = 0; i < DO_TECH_MAX; i++) {
        PRINT_LABEL(techs[i].short_name,
                    " %s", do_primitive_str(techs[i].required_primitives));
    }

    /* --- BYOVD Driver Catalog --- */
    PRINT_SECTION("Known BYOVD Drivers and Primitives");

    printf(CLR_INFO
           "    Vulnerable signed drivers that can provide kernel primitives.\n"
           "    Blocklist status indicates if the Microsoft Vulnerable Driver\n"
           "    Blocklist would prevent loading when HVCI is enforced.\n"
           CLR_RESET "\n");

    /* Table header */
    printf(CLR_CYAN
           "    %-24s %-24s %-14s %-10s %s"
           CLR_RESET "\n",
           "Driver", "Filename", "Primitives", "Blocked?", "CVE");
    do_print_table_divider(TABLE_BORDER_W);

    for (i = 0; i < byovd_count; i++) {
        const DO_BYOVD_DRIVER *d = &byovd_db[i];

        printf("    %-24s %-24s %-14s %s%-10s" CLR_RESET " %s\n",
               d->name,
               d->filename,
               do_primitive_str(d->primitives),
               d->on_blocklist ? CLR_OK : CLR_BAD,
               d->on_blocklist ? "Yes" : "No",
               d->cve);

        if (d->on_blocklist) {
            blocklisted_count++;
            if (d->primitives & DO_PRIM_ARB_RW)
                arb_rw_blocked++;
        } else {
            available_count++;
            if (d->primitives & DO_PRIM_ARB_RW)
                arb_rw_available++;
        }
    }

    /* --- BYOVD vs. Blocklist Analysis --- */
    PRINT_SECTION("BYOVD Blocklist Coverage Analysis");

    PRINT_INFO("Total BYOVD drivers cataloged: %d", byovd_count);
    PRINT_LABEL("On Microsoft Blocklist:",
                " %s%d" CLR_RESET, CLR_OK, blocklisted_count);
    PRINT_LABEL("NOT on Blocklist:",
                " %s%d" CLR_RESET, CLR_BAD, available_count);
    PRINT_LABEL("Arb R/W drivers blocked:",
                " %d", arb_rw_blocked);
    PRINT_LABEL("Arb R/W drivers available:",
                " %s%d" CLR_RESET,
                arb_rw_available > 0 ? CLR_BAD : CLR_OK,
                arb_rw_available);

    if (available_count > 0) {
        printf("\n");
        PRINT_WARN("BYOVD Opportunity: %d driver(s) NOT on blocklist", available_count);
        PRINT_DETAIL("These drivers can potentially be loaded even with HVCI enforced");
        PRINT_DETAIL("if they carry a valid Authenticode signature and are not revoked.");

        printf("\n");
        PRINT_SUBSECTION("Available (Not Blocklisted) Drivers");
        for (i = 0; i < byovd_count; i++) {
            if (!byovd_db[i].on_blocklist) {
                printf(CLR_BAD "        [-] %s" CLR_RESET " (%s)\n",
                       byovd_db[i].name, byovd_db[i].filename);
                printf(CLR_DIM "            Provides: %s"
                       CLR_RESET "\n", byovd_db[i].primitive_detail);
            }
        }
    } else {
        printf("\n");
        PRINT_OK("All cataloged BYOVD drivers are on the blocklist");
        PRINT_DETAIL("Note: The LOLDrivers project catalogs 500+ additional drivers");
        PRINT_DETAIL("that may not be covered here. Run 'vtlzero blocklist' for");
        PRINT_DETAIL("comprehensive loaded driver analysis.");
    }

    /* --- Technique-to-Driver Mapping --- */
    PRINT_SECTION("Technique to Primitive to Driver Mapping");

    for (i = 0; i < DO_TECH_MAX; i++) {
        const DO_TECHNIQUE *t = &techs[i];
        int driver_matches = 0;

        printf(CLR_CYAN "    %s" CLR_RESET " -> needs %s\n",
               t->short_name, do_primitive_str(t->required_primitives));

        printf(CLR_DIM "        Compatible BYOVD drivers: " CLR_RESET);

        for (j = 0; j < byovd_count; j++) {
            /* Check if driver provides the needed primitives */
            if ((byovd_db[j].primitives & t->required_primitives) ==
                t->required_primitives) {
                if (driver_matches > 0) printf(", ");
                printf("%s%s" CLR_RESET,
                       byovd_db[j].on_blocklist ? CLR_DIM : CLR_BAD,
                       byovd_db[j].filename);
                driver_matches++;
            }
        }

        if (driver_matches == 0) {
            printf(CLR_DIM "none in catalog (check LOLDrivers)" CLR_RESET);
        }
        printf("\n");
    }

    /* --- Alternative Primitive Sources --- */
    PRINT_SECTION("Alternative Primitive Sources (Beyond BYOVD)");

    PRINT_SUBSECTION("Kernel Exploits");
    PRINT_DETAIL("CVE-based kernel exploits in win32kfull.sys, CLFS.sys,");
    PRINT_DETAIL("AFD.sys, or other kernel-mode components can provide");
    PRINT_DETAIL("arbitrary R/W primitives without requiring a BYOVD driver.");

    PRINT_SUBSECTION("WDAC Policy Bypass");
    PRINT_DETAIL("If WDAC/HVCI policy has exceptions (e.g., allow-listed paths),");
    PRINT_DETAIL("a vulnerable driver placed in an excepted path may load.");

    PRINT_SUBSECTION("Attestation-Signed Drivers");
    PRINT_DETAIL("Drivers with valid attestation signatures (not EV) may load");
    PRINT_DETAIL("on systems without strict WHQL enforcement. Some vulnerable");
    PRINT_DETAIL("drivers carry attestation signatures from the WHQL portal.");

    PRINT_SUBSECTION("Admin-to-Kernel via Existing Drivers");
    PRINT_DETAIL("Already-loaded legitimate drivers with IOCTL interfaces may");
    PRINT_DETAIL("provide sufficient primitives (e.g., minifilter communication");
    PRINT_DETAIL("ports, WDF device interfaces).");

    (void)state; /* state used indirectly via technique feasibility */
}


/* ================================================================
 *
 *  PHASE 4: HVCI-COMPATIBLE CODE EXECUTION TECHNIQUES
 *
 * ================================================================ */

/*
 * do_init_codexec
 *
 * Populates the HVCI-compatible code execution technique catalog.
 * These techniques achieve kernel code execution even with HVCI
 * enforced by reusing existing legitimate code.
 */
static void do_init_codexec(DO_CODEXEC_TECHNIQUE *cxt)
{
    /* ---- 1. KernelForge ROP (Cr4sh) ---- */
    cxt[0].name         = "KernelForge ROP";
    cxt[0].author       = "Cr4sh (Dmytro Oleksiuk)";
    cxt[0].description  =
        "Creates a dummy kernel thread and constructs a ROP chain on its "
        "kernel stack. The chain executes by hijacking the thread's return "
        "path, achieving arbitrary kernel function calls without injecting "
        "code. Each ROP gadget is a legitimate instruction sequence in "
        "ntoskrnl or other signed kernel modules.";
    cxt[0].mechanism    =
        "1. Create suspended kernel thread via NtCreateThreadEx\n"
        "        2. Locate thread's kernel stack via ETHREAD.InitialStack\n"
        "        3. Build ROP chain: gadgets -> target function call -> cleanup\n"
        "        4. Set thread context to start at first gadget\n"
        "        5. Resume thread, ROP chain executes at PASSIVE_LEVEL";
    cxt[0].requirements =
        "Arbitrary kernel R/W primitive, ntoskrnl symbol resolution "
        "for gadget addresses, ETHREAD structure offsets";
    cxt[0].limitations  =
        "Executes at PASSIVE_LEVEL IRQL only. Cannot call "
        "KeStackAttachProcess or raise IRQL. Limited to function calls "
        "that work at passive level. Stack must be valid for PatchGuard.";
    cxt[0].compat_hvci  = DO_COMPAT_YES;
    cxt[0].compat_kcfg  = DO_COMPAT_PARTIAL;
    cxt[0].compat_kcet  = DO_COMPAT_NO;
    cxt[0].compat_vtrp  = DO_COMPAT_YES;
    cxt[0].feasibility  = DO_FEASIBLE_YES;

    /* ---- 2. JOP via longjmp ---- */
    cxt[1].name         = "JOP via longjmp";
    cxt[1].author       = "Various researchers";
    cxt[1].description  =
        "Uses Jump-Oriented Programming with longjmp as a dispatcher "
        "gadget. longjmp is a legitimate indirect branch target that "
        "restores a full register context from a jmp_buf, allowing "
        "control flow redirection. Because longjmp is an architecturally "
        "valid indirect branch, it passes CET IBT ENDBR validation.";
    cxt[1].mechanism    =
        "1. Construct a fake jmp_buf structure in kernel memory\n"
        "        2. Set RSP, RIP, and callee-saved registers in jmp_buf\n"
        "        3. Trigger longjmp with the crafted jmp_buf\n"
        "        4. Control transfers to attacker-chosen RIP with controlled\n"
        "           register state, chaining to functional gadgets";
    cxt[1].requirements =
        "Arbitrary kernel R/W to place fake jmp_buf, ntoskrnl symbol "
        "resolution for longjmp and functional gadgets";
    cxt[1].limitations  =
        "Requires carefully crafted jmp_buf. Shadow stack (CET_SS) "
        "validates return addresses, so pure longjmp JOP avoids returns. "
        "Gadget availability depends on compiler output.";
    cxt[1].compat_hvci  = DO_COMPAT_YES;
    cxt[1].compat_kcfg  = DO_COMPAT_YES;
    cxt[1].compat_kcet  = DO_COMPAT_PARTIAL;
    cxt[1].compat_vtrp  = DO_COMPAT_YES;
    cxt[1].feasibility  = DO_FEASIBLE_CONDITIONAL;

    /* ---- 3. IAT/SSDT Manipulation (malk technique) ---- */
    cxt[2].name         = "IAT/SSDT Per-Process Manipulation";
    cxt[2].author       = "malk (researcher pseudonym)";
    cxt[2].description  =
        "Duplicates the target process's page table structure and modifies "
        "the SSDT (System Service Descriptor Table) or IAT (Import Address "
        "Table) entries in the copy. The modified mappings are only visible "
        "to the target process, making them invisible to PatchGuard which "
        "monitors the global SSDT.";
    cxt[2].mechanism    =
        "1. Duplicate target process page directory entries (PML4/PTE)\n"
        "        2. Create shadow pages for SSDT or target module IAT\n"
        "        3. Modify SSDT entries to redirect syscalls in the shadow copy\n"
        "        4. Point process's CR3/DirectoryTableBase to modified PML4\n"
        "        5. Per-process syscall redirection is now active";
    cxt[2].requirements =
        "Arbitrary kernel R/W for page table manipulation, understanding "
        "of x64 paging structures, ntoskrnl symbols for SSDT";
    cxt[2].limitations  =
        "BLOCKED by VT-rp/HLAT on Intel 12th gen+. The hypervisor "
        "validates guest page table translations, preventing unauthorized "
        "remapping. Also detectable by hypervisor-level page table auditing.";
    cxt[2].compat_hvci  = DO_COMPAT_YES;
    cxt[2].compat_kcfg  = DO_COMPAT_YES;
    cxt[2].compat_kcet  = DO_COMPAT_YES;
    cxt[2].compat_vtrp  = DO_COMPAT_NO;
    cxt[2].feasibility  = DO_FEASIBLE_YES;

    /* ---- 4. Signed Driver Code Reuse ---- */
    cxt[3].name         = "Signed Driver Code Reuse";
    cxt[3].author       = "Multiple (industry technique)";
    cxt[3].description  =
        "Chains existing functionality from legitimately signed and loaded "
        "drivers to achieve the desired effect. For example, using Process "
        "Monitor's minifilter communication port for file operations, or "
        "combining a signed driver's SEH handler manipulation with its "
        "IAT to redirect functionality within the driver's own code.";
    cxt[3].mechanism    =
        "1. Identify loaded signed drivers with useful IOCTL interfaces\n"
        "        2. Map driver's IAT to understand callable functions\n"
        "        3. Chain IOCTL calls that together achieve the goal\n"
        "        4. Optionally corrupt driver's exception handler chain\n"
        "           to redirect error paths to useful code sequences";
    cxt[3].requirements =
        "Knowledge of loaded drivers and their IOCTL interfaces, "
        "ability to trigger specific code paths in target drivers";
    cxt[3].limitations  =
        "Highly dependent on specific drivers being loaded. Each driver "
        "provides a limited primitive. Requires significant reverse "
        "engineering of target driver to identify useful code paths.";
    cxt[3].compat_hvci  = DO_COMPAT_YES;
    cxt[3].compat_kcfg  = DO_COMPAT_PARTIAL;
    cxt[3].compat_kcet  = DO_COMPAT_PARTIAL;
    cxt[3].compat_vtrp  = DO_COMPAT_YES;
    cxt[3].feasibility  = DO_FEASIBLE_CONDITIONAL;
}

/*
 * do_phase4_codexec
 *
 * Displays HVCI-compatible code execution techniques and their
 * feasibility on the assessed system.
 */
static void do_phase4_codexec(DO_CODEXEC_TECHNIQUE *cxt,
                              const DO_MITIGATION_STATE *state)
{
    int i;

    PRINT_BANNER("PHASE 4: HVCI-COMPATIBLE CODE EXECUTION TECHNIQUES");

    printf(CLR_INFO
           "    These techniques achieve kernel code execution even with HVCI\n"
           "    enforced. They reuse existing legitimate code (ROP/JOP gadgets,\n"
           "    signed driver functionality) rather than injecting new code.\n"
           CLR_RESET "\n");

    printf(CLR_WARN
           "    NOTE: Data-only attacks (Phase 2) are generally preferred over\n"
           "    code execution techniques because they are simpler, more reliable,\n"
           "    and less likely to trigger behavioral detections.\n"
           CLR_RESET "\n");

    /* Initialize technique catalog */
    do_init_codexec(cxt);

    /* Assess feasibility based on system mitigations */
    for (i = 0; i < DO_CODEXEC_COUNT; i++) {
        /* KernelForge ROP: blocked by kCET shadow stacks */
        if (i == 0) {
            if (state->kcet_enforced) {
                cxt[i].feasibility = DO_FEASIBLE_NO;
                cxt[i].feasibility_reason =
                    "kCET shadow stacks detect ROP chain execution via #CP "
                    "exception on return address mismatch. ROP is not viable "
                    "on this system.";
            } else {
                cxt[i].feasibility = DO_FEASIBLE_YES;
                cxt[i].feasibility_reason =
                    "No kCET enforcement. ROP chains on dummy thread stacks "
                    "are viable for arbitrary kernel function calls.";
            }
        }

        /* JOP via longjmp: partially affected by kCET */
        if (i == 1) {
            if (state->kcet_enforced) {
                cxt[i].feasibility = DO_FEASIBLE_CONDITIONAL;
                cxt[i].feasibility_reason =
                    "kCET IBT validates ENDBR at indirect branch targets. "
                    "longjmp itself is a valid target, but subsequent jumps "
                    "must land on ENDBR instructions. Feasible with careful "
                    "gadget selection.";
            } else {
                cxt[i].feasibility = DO_FEASIBLE_YES;
                cxt[i].feasibility_reason =
                    "No kCET enforcement. longjmp-based JOP chains work "
                    "without indirect branch tracking constraints.";
            }
        }

        /* IAT/SSDT: blocked by VT-rp */
        if (i == 2) {
            if (state->vtrp_active) {
                cxt[i].feasibility = DO_FEASIBLE_NO;
                cxt[i].feasibility_reason =
                    "VT-rp/HLAT is active. The hypervisor validates page table "
                    "translations, preventing per-process SSDT/IAT remapping "
                    "via duplicated page tables.";
            } else if (state->cpu_vtrp_capable && !state->vtrp_active) {
                cxt[i].feasibility = DO_FEASIBLE_YES;
                cxt[i].feasibility_reason =
                    "CPU supports VT-rp but it is NOT active. Per-process "
                    "page table manipulation is currently viable. This may "
                    "change if HVCI strict mode is enabled.";
            } else {
                cxt[i].feasibility = DO_FEASIBLE_YES;
                cxt[i].feasibility_reason =
                    "No VT-rp/HLAT support. Per-process SSDT/IAT manipulation "
                    "via page table duplication is fully viable.";
            }
        }

        /* Signed driver code reuse: always conditional */
        if (i == 3) {
            if (state->kcfg_enabled || state->kcet_enforced) {
                cxt[i].feasibility = DO_FEASIBLE_CONDITIONAL;
                cxt[i].feasibility_reason =
                    "kCFG/kCET restrict indirect call/jump targets. Code reuse "
                    "must follow valid CFG edges and land on ENDBR instructions. "
                    "Feasible but requires careful chain construction.";
            } else {
                cxt[i].feasibility = DO_FEASIBLE_CONDITIONAL;
                cxt[i].feasibility_reason =
                    "No CFI enforcement, but technique is inherently conditional "
                    "on specific signed drivers being loaded. Requires significant "
                    "reverse engineering effort.";
            }
        }
    }

    /* Display each technique */
    for (i = 0; i < DO_CODEXEC_COUNT; i++) {
        const DO_CODEXEC_TECHNIQUE *c = &cxt[i];

        printf(CLR_CYAN "\n  ===[ %d. %s ]===" CLR_RESET "\n",
               i + 1, c->name);
        printf(CLR_DIM "  Author/Origin: %s" CLR_RESET "\n\n", c->author);

        PRINT_SUBSECTION("Description");
        printf(CLR_DIM "        %s" CLR_RESET "\n\n", c->description);

        PRINT_SUBSECTION("Mechanism");
        printf(CLR_DIM "        %s" CLR_RESET "\n\n", c->mechanism);

        /* Mitigation compatibility */
        PRINT_SUBSECTION("Mitigation Compatibility");
        printf("        HVCI:  %s%-10s" CLR_RESET
               "   kCFG:  %s%-10s" CLR_RESET
               "   kCET:  %s%-10s" CLR_RESET
               "   VT-rp: %s%-10s" CLR_RESET "\n",
               do_compat_clr(c->compat_hvci), do_compat_str(c->compat_hvci),
               do_compat_clr(c->compat_kcfg), do_compat_str(c->compat_kcfg),
               do_compat_clr(c->compat_kcet), do_compat_str(c->compat_kcet),
               do_compat_clr(c->compat_vtrp), do_compat_str(c->compat_vtrp));

        PRINT_LABEL("Requirements:", "");
        printf(CLR_DIM "        %s" CLR_RESET "\n", c->requirements);

        PRINT_LABEL("Limitations:", "");
        printf(CLR_DIM "        %s" CLR_RESET "\n", c->limitations);

        /* Feasibility */
        printf("\n");
        PRINT_SUBSECTION("Feasibility on THIS System");
        printf("        Status: %s%s" CLR_RESET "\n",
               do_feasibility_clr(c->feasibility),
               do_feasibility_str(c->feasibility));
        printf(CLR_DIM "        %s" CLR_RESET "\n", c->feasibility_reason);
    }

    /* Comparative note */
    PRINT_SECTION("Code Execution vs. Data-Only: When to Choose");

    PRINT_SUBSECTION("Prefer Data-Only Attacks When:");
    PRINT_DETAIL("- Goal is privilege escalation (token theft)");
    PRINT_DETAIL("- Goal is EDR evasion (callback/ETW/minifilter DKOM)");
    PRINT_DETAIL("- Goal is accessing protected processes (PPL clearing)");
    PRINT_DETAIL("- Stealth is paramount (data modifications are quieter)");
    PRINT_DETAIL("- System has kCET enabled (ROP is blocked)");

    PRINT_SUBSECTION("Code Execution May Be Required When:");
    PRINT_DETAIL("- Need to call arbitrary kernel functions (ExAllocatePool, etc.)");
    PRINT_DETAIL("- Need to interact with kernel objects via API (not raw data)");
    PRINT_DETAIL("- Need to register callbacks or create kernel objects");
    PRINT_DETAIL("- Need to execute at elevated IRQL (DISPATCH_LEVEL)");
}


/* ================================================================
 *
 *  PHASE 5: ATTACK DECISION MATRIX
 *
 * ================================================================ */

/*
 * do_phase5_matrix
 *
 * Outputs the comprehensive attack decision matrix: a table of all
 * techniques vs. mitigations, plus per-system feasibility and EDR
 * impact ratings.
 */
static void do_phase5_matrix(const DO_TECHNIQUE *techs,
                             const DO_CODEXEC_TECHNIQUE *cxt,
                             const DO_MITIGATION_STATE *state)
{
    int i;
    int feasible_count = 0;
    int conditional_count = 0;
    int blocked_count = 0;

    PRINT_BANNER("PHASE 5: ATTACK DECISION MATRIX");

    /* ---- Data-Only Attacks Matrix ---- */
    PRINT_SECTION("Data-Only Attack Techniques");

    printf(CLR_INFO
           "    Legend: YES = works despite mitigation, "
           "PARTIAL = conditional, NO = blocked\n"
           CLR_RESET "\n");

    /* Table header */
    printf(CLR_CYAN
           "    %-16s %-8s %-8s %-8s %-8s %-16s %-12s %-14s"
           CLR_RESET "\n",
           "Attack", "HVCI", "kCFG", "kCET", "VT-rp",
           "Primitive", "EDR Impact", "Feasibility");
    do_print_table_divider(TABLE_BORDER_W);

    for (i = 0; i < DO_TECH_MAX; i++) {
        const DO_TECHNIQUE *t = &techs[i];

        printf("    %-16s %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %-16s %-12s %s%-14s" CLR_RESET "\n",
               t->short_name,
               do_compat_clr(t->compat_hvci), do_compat_str(t->compat_hvci),
               do_compat_clr(t->compat_kcfg), do_compat_str(t->compat_kcfg),
               do_compat_clr(t->compat_kcet), do_compat_str(t->compat_kcet),
               do_compat_clr(t->compat_vtrp), do_compat_str(t->compat_vtrp),
               do_primitive_str(t->required_primitives),
               do_edr_impact_str(t->edr_impact),
               do_feasibility_clr(t->feasibility),
               do_feasibility_str(t->feasibility));

        /* Count feasibility */
        switch (t->feasibility) {
        case DO_FEASIBLE_YES:         feasible_count++; break;
        case DO_FEASIBLE_CONDITIONAL: conditional_count++; break;
        case DO_FEASIBLE_UNLIKELY:
        case DO_FEASIBLE_NO:          blocked_count++; break;
        }
    }

    /* ---- Code Execution Techniques Matrix ---- */
    printf("\n");
    PRINT_SECTION("HVCI-Compatible Code Execution Techniques");

    printf(CLR_CYAN
           "    %-16s %-8s %-8s %-8s %-8s %-14s"
           CLR_RESET "\n",
           "Technique", "HVCI", "kCFG", "kCET", "VT-rp", "Feasibility");
    do_print_table_divider(80);

    for (i = 0; i < DO_CODEXEC_COUNT; i++) {
        const DO_CODEXEC_TECHNIQUE *c = &cxt[i];

        /* Truncate name for table display */
        char short_name[17];
        strncpy(short_name, c->name, 16);
        short_name[16] = '\0';

        printf("    %-16s %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %s%-8s" CLR_RESET
               " %s%-14s" CLR_RESET "\n",
               short_name,
               do_compat_clr(c->compat_hvci), do_compat_str(c->compat_hvci),
               do_compat_clr(c->compat_kcfg), do_compat_str(c->compat_kcfg),
               do_compat_clr(c->compat_kcet), do_compat_str(c->compat_kcet),
               do_compat_clr(c->compat_vtrp), do_compat_str(c->compat_vtrp),
               do_feasibility_clr(c->feasibility),
               do_feasibility_str(c->feasibility));

        switch (c->feasibility) {
        case DO_FEASIBLE_YES:         feasible_count++; break;
        case DO_FEASIBLE_CONDITIONAL: conditional_count++; break;
        case DO_FEASIBLE_UNLIKELY:
        case DO_FEASIBLE_NO:          blocked_count++; break;
        }
    }

    /* ---- System-Specific Assessment Summary ---- */
    PRINT_SECTION("System-Specific Assessment Summary");

    PRINT_LABEL("Windows Build:", " %lu", state->build_number);
    PRINT_LABEL("HVCI:", " %s",
                state->hvci_enabled ?
                    (state->hvci_audit ? "Audit Mode" : "Enforcing") :
                    "Disabled");
    PRINT_LABEL("kCFG:", " %s", state->kcfg_enabled ? "Active" : "Inactive");
    PRINT_LABEL("kCET:", " %s", state->kcet_enforced ? "Enforced" : "Not Enforced");
    PRINT_LABEL("VT-rp/HLAT:", " %s", state->vtrp_active ? "Active" : "Inactive");

    printf("\n");
    PRINT_LABEL("Techniques Fully Viable:",
                " %s%d" CLR_RESET, CLR_BAD, feasible_count);
    PRINT_LABEL("Techniques Conditionally Viable:",
                " %s%d" CLR_RESET, CLR_WARN, conditional_count);
    PRINT_LABEL("Techniques Blocked:",
                " %s%d" CLR_RESET, CLR_OK, blocked_count);

    /* ---- Recommended Attack Chains ---- */
    PRINT_SECTION("Recommended Attack Chains (by Objective)");

    PRINT_SUBSECTION("Objective: SYSTEM Privileges");
    if (state->hvci_enabled) {
        PRINT_DETAIL("1. Obtain arb R/W via BYOVD or kernel exploit");
        PRINT_DETAIL("2. Token Theft: copy SYSTEM token to attacker EPROCESS");
        PRINT_DETAIL("   (Pure data, bypasses all code integrity mitigations)");
    } else {
        PRINT_DETAIL("1. Load unsigned driver (HVCI disabled) for arb R/W");
        PRINT_DETAIL("2. Token Theft or direct shellcode execution");
    }

    PRINT_SUBSECTION("Objective: Blind EDR Completely");
    PRINT_DETAIL("1. Obtain arb R/W primitive");
    PRINT_DETAIL("2. Callback DKOM: unlink Ps*NotifyRoutine entries");
    PRINT_DETAIL("3. ETW Blinding: patch TI and Audit providers");
    PRINT_DETAIL("4. Minifilter DKOM: unlink filesystem minifilter instances");
    PRINT_DETAIL("5. Object Type CB: remove ObRegisterCallbacks protections");
    PRINT_DETAIL("   (All data-only, all bypass HVCI/kCFG/kCET)");

    PRINT_SUBSECTION("Objective: Credential Access");
    PRINT_DETAIL("1. Obtain arb R/W primitive");
    PRINT_DETAIL("2. PPL Clearing: remove LSASS PPL protection");
    PRINT_DETAIL("3. WDigest Bypass: enable plaintext credential caching");
    PRINT_DETAIL("4. Dump credentials with standard tools");

    PRINT_SUBSECTION("Objective: Load Unsigned Driver (Persistence)");
    if (state->kcfg_enabled) {
        PRINT_DETAIL("1. Obtain arb R/W primitive");
        PRINT_DETAIL("2. SeCiCallbacks swap: replace with CFG-valid target");
        PRINT_DETAIL("   (Must select a function in the CFG bitmap)");
        PRINT_DETAIL("3. Load unsigned driver through bypassed DSE");
    } else {
        PRINT_DETAIL("1. Obtain arb R/W primitive");
        PRINT_DETAIL("2. SeCiCallbacks swap: replace CiValidateImageHeader");
        PRINT_DETAIL("3. Load unsigned driver through bypassed DSE");
    }

    /* ---- Key Findings ---- */
    PRINT_SECTION("Key Findings");

    if (state->hvci_enabled && state->kcfg_enabled && state->kcet_enforced) {
        PRINT_WARN("MAXIMUM MITIGATION CONFIGURATION DETECTED");
        printf("\n");
        PRINT_DETAIL("Despite HVCI + kCFG + kCET all being enforced,");
        PRINT_DETAIL("%d data-only attack techniques remain fully viable.", feasible_count);
        PRINT_DETAIL("These techniques manipulate kernel data structures");
        PRINT_DETAIL("without any code modification or injection.");
        printf("\n");
        PRINT_DETAIL("The fundamental limitation: code integrity mitigations");
        PRINT_DETAIL("cannot protect kernel data structures. As long as an");
        PRINT_DETAIL("arbitrary R/W primitive exists (via BYOVD, kernel");
        PRINT_DETAIL("exploit, or other means), data-only attacks persist.");
    } else if (state->hvci_enabled) {
        PRINT_WARN("PARTIAL MITIGATION CONFIGURATION");
        printf("\n");
        PRINT_DETAIL("HVCI is enforcing but kCFG/kCET gaps exist.");
        PRINT_DETAIL("Both data-only and some code-reuse attacks are viable.");
        PRINT_DETAIL("Enable kCET (requires CET-capable CPU + Windows 11 22H2+)");
        PRINT_DETAIL("and VT-rp (12th gen Intel+) for maximum protection.");
    } else {
        PRINT_BAD("HVCI IS NOT ENFORCING");
        printf("\n");
        PRINT_DETAIL("Without HVCI, direct kernel code modification is possible.");
        PRINT_DETAIL("Data-only techniques are unnecessary but still work.");
        PRINT_DETAIL("Enable VBS and HVCI for meaningful kernel protection.");
    }

    printf("\n");
    PRINT_INFO("Assessment complete. %d data-only techniques and %d "
               "code execution techniques evaluated.",
               DO_TECH_MAX, DO_CODEXEC_COUNT);
    printf("\n");
}


/* ================================================================
 * DISPLAY HELPER IMPLEMENTATIONS
 * ================================================================ */

static const char *do_compat_str(DO_COMPAT c)
{
    switch (c) {
    case DO_COMPAT_YES:     return "YES";
    case DO_COMPAT_PARTIAL: return "PARTIAL";
    case DO_COMPAT_NO:      return "NO";
    case DO_COMPAT_NA:      return "N/A";
    default:                return "?";
    }
}

static const char *do_compat_clr(DO_COMPAT c)
{
    switch (c) {
    case DO_COMPAT_YES:     return CLR_BAD;     /* Red = bad for defender */
    case DO_COMPAT_PARTIAL: return CLR_WARN;
    case DO_COMPAT_NO:      return CLR_OK;      /* Green = good for defender */
    case DO_COMPAT_NA:      return CLR_DIM;
    default:                return CLR_RESET;
    }
}

static const char *do_feasibility_str(DO_FEASIBILITY f)
{
    switch (f) {
    case DO_FEASIBLE_YES:         return "VIABLE";
    case DO_FEASIBLE_CONDITIONAL: return "CONDITIONAL";
    case DO_FEASIBLE_UNLIKELY:    return "UNLIKELY";
    case DO_FEASIBLE_NO:          return "BLOCKED";
    default:                      return "?";
    }
}

static const char *do_feasibility_clr(DO_FEASIBILITY f)
{
    switch (f) {
    case DO_FEASIBLE_YES:         return CLR_BAD;
    case DO_FEASIBLE_CONDITIONAL: return CLR_WARN;
    case DO_FEASIBLE_UNLIKELY:    return CLR_OK;
    case DO_FEASIBLE_NO:          return CLR_OK;
    default:                      return CLR_RESET;
    }
}

static const char *do_edr_impact_str(DO_EDR_IMPACT e)
{
    switch (e) {
    case DO_EDR_NONE:     return "NONE";
    case DO_EDR_LOW:      return "LOW";
    case DO_EDR_MEDIUM:   return "MEDIUM";
    case DO_EDR_HIGH:     return "HIGH";
    case DO_EDR_CRITICAL: return "CRITICAL";
    default:              return "?";
    }
}

static const char *do_primitive_str(DWORD prim)
{
    /* Returns a human-readable string for the primitive bitmask.
     * Uses a static buffer, so not thread-safe (acceptable for
     * single-threaded console output). */
    static char buf[128];
    int pos = 0;

    buf[0] = '\0';

    if (prim & DO_PRIM_ARB_READ) {
        if (prim & DO_PRIM_ARB_WRITE) {
            pos += _snprintf(buf + pos, sizeof(buf) - pos, "Arb R/W");
        } else {
            pos += _snprintf(buf + pos, sizeof(buf) - pos, "Arb Read");
        }
    } else if (prim & DO_PRIM_ARB_WRITE) {
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "Arb Write");
    }

    if (prim & DO_PRIM_PROC_HANDLE) {
        if (pos > 0) pos += _snprintf(buf + pos, sizeof(buf) - pos, " + ");
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "ProcHandle");
    }

    if (prim & DO_PRIM_OFFSET_KNOWLEDGE) {
        if (pos > 0) pos += _snprintf(buf + pos, sizeof(buf) - pos, " + ");
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "Offsets");
    }

    if (prim & DO_PRIM_POOL_ADDR) {
        if (pos > 0) pos += _snprintf(buf + pos, sizeof(buf) - pos, " + ");
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "PoolLeak");
    }

    if (pos == 0) {
        _snprintf(buf, sizeof(buf), "None");
    }

    return buf;
}

static void do_print_table_divider(int width)
{
    int i;
    printf("    ");
    for (i = 0; i < width; i++) {
        printf("-");
    }
    printf("\n");
}


/* ================================================================
 *
 *  PUBLIC API: vtlzero_dataonly_assess
 *
 * ================================================================ */

/*
 * vtlzero_dataonly_assess
 *
 * Main entry point. Runs all five phases of the data-only attack
 * assessment and outputs results to the console.
 */
void vtlzero_dataonly_assess(void)
{
    DO_MITIGATION_STATE state;
    DO_TECHNIQUE        techs[DO_TECH_MAX];
    DO_CODEXEC_TECHNIQUE codexec[DO_CODEXEC_COUNT];

    ZeroMemory(&state, sizeof(state));
    ZeroMemory(techs, sizeof(techs));
    ZeroMemory(codexec, sizeof(codexec));

    printf("\n");
    printf(CLR_MAGENTA
           "  ##########################################################\n"
           "  #                                                        #\n"
           "  #    VTLZero - Data-Only Kernel Attack Assessment        #\n"
           "  #                                                        #\n"
           "  #    Cataloging attacks that bypass HVCI + kCFG + kCET   #\n"
           "  #    through pure kernel data structure manipulation     #\n"
           "  #                                                        #\n"
           "  ##########################################################"
           CLR_RESET "\n\n");

    /* Phase 1: Detect active kernel mitigations */
    do_phase1_mitigations(&state);

    /* Phase 2: Catalog data-only techniques with feasibility */
    do_phase2_catalog(techs, &state);

    /* Phase 3: Assess required primitives and BYOVD options */
    do_phase3_primitives(techs, &state);

    /* Phase 4: HVCI-compatible code execution alternatives */
    do_phase4_codexec(codexec, &state);

    /* Phase 5: Comprehensive attack decision matrix */
    do_phase5_matrix(techs, codexec, &state);
}


/* ================================================================
 * STANDALONE TEST HARNESS
 *
 * When built with /DVTLZERO_STANDALONE, this provides a main()
 * that runs the assessment directly.
 * ================================================================ */

#ifdef VTLZERO_STANDALONE

#include "output.h"

int main(int argc, char *argv[])
{
    HANDLE hOut;
    DWORD dwMode;

    (void)argc;
    (void)argv;

    /* Enable ANSI escape processing on Windows 10+ */
    hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        if (GetConsoleMode(hOut, &dwMode)) {
            dwMode |= 0x0004; /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
            SetConsoleMode(hOut, dwMode);
        }
    }

    output_init();

    printf(CLR_CYAN
           "  VTLZero v" VTLZERO_VERSION " | Data-Only Attack Assessment (Standalone)\n"
           CLR_RESET "\n");

    vtlzero_dataonly_assess();

    output_cleanup();

    return 0;
}

#endif /* VTLZERO_STANDALONE */
