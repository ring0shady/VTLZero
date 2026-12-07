/*
 * main.c - CLI Entry Point for VTLZero
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Provides the top-level command-line interface:
 *
 *   VTLZero.exe enum         Full VBS/HVCI/CG/SecureBoot enumeration
 *   VTLZero.exe probe        Probe VTL boundaries and Credential Guard
 *   VTLZero.exe hypercall    Explore Hyper-V hypercall interface
 *   VTLZero.exe blocklist    Analyze HVCI driver blocklist coverage
 *   VTLZero.exe credguard    Credential Guard isolation analysis
 *   VTLZero.exe enclave      VBS Enclave enumeration and BYOVE assessment
 *   VTLZero.exe downgrade    VBS downgrade detection and assessment
 *   VTLZero.exe dataonly     Data-only kernel attack feasibility
 *   VTLZero.exe securekernel Secure Kernel attack surface analysis
 *   VTLZero.exe trustlet     IUM trustlet enumeration and analysis
 *   VTLZero.exe sscn_audit   SSCN vulnerability pattern auditor
 *   VTLZero.exe enclave_audit Deep enclave DLL vulnerability auditor
 *   VTLZero.exe clfs_audit   CLFS log file zero-day pattern scanner
 *   VTLZero.exe clfs_fuzz    CLFS BLF mutational fuzzer
 *   VTLZero.exe patchdiff    Patch Tuesday binary diffing pipeline
 *   VTLZero.exe assess       Full security posture assessment (flagship)
 *   VTLZero.exe all          Run every module sequentially
 *   VTLZero.exe --help       Show help
 *   VTLZero.exe --version    Show version
 *
 * Build modes:
 *   Minimal (CLI + sysinfo only):
 *     cl /W4 /O2 main.c output.c sysinfo.c /link advapi32.lib
 *
 *   Full (all modules):
 *     cl /W4 /O2 /DVTLZERO_FULL_BUILD main.c output.c sysinfo.c
 *        vbs_state.c credguard.c blocklist.c hypercall.c
 *        enclave.c downgrade.c dataonly.c securekernel.c
 *        trustlet.c assess.c sscn_auditor.c enclave_auditor.c
 *        clfs_parser.c clfs_auditor.c patchdiff.c
 *        /link advapi32.lib bcrypt.lib crypt32.lib ntdll.lib
 *              setupapi.lib wbemuuid.lib ole32.lib oleaut32.lib
 *              version.lib psapi.lib shell32.lib shlwapi.lib
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "output.h"
#include "sysinfo.h"

/*
 * When VTLZERO_FULL_BUILD is defined, the CLI dispatches to the
 * real module functions. Otherwise, skeleton placeholders run so
 * the CLI infrastructure can be tested standalone.
 */
#ifdef VTLZERO_FULL_BUILD
#include "vbs_state.h"
#include "credguard.h"
#include "blocklist.h"
#include "hypercall.h"
#include "enclave.h"
#include "downgrade.h"
#include "dataonly.h"
#include "securekernel.h"
#include "trustlet.h"
#include "assess.h"
#include "sscn_auditor.h"
#include "enclave_auditor.h"
#include "clfs_auditor.h"
#include "clfs_fuzz.h"
#include "patchdiff.h"
#endif

/* Global argc/argv for modules that need subcommand args (patchdiff) */
static int    g_argc = 0;
static char **g_argv = NULL;

/* ----------------------------------------------------------------
 * Forward declarations for command handlers.
 *
 * Each handler returns 0 on success, nonzero on failure.
 * ---------------------------------------------------------------- */

/* Existing modules */
static int cmd_enum(void);
static int cmd_probe(void);
static int cmd_hypercall(void);
static int cmd_blocklist(void);
static int cmd_credguard(void);

/* New modules (Round 2) */
static int cmd_enclave(void);
static int cmd_downgrade(void);
static int cmd_dataonly(void);
static int cmd_securekernel(void);
static int cmd_trustlet(void);

/* Zero-day hunting modules (Round 3) */
static int cmd_sscn_audit(void);
static int cmd_enclave_audit(void);
static int cmd_clfs_audit(void);
static int cmd_clfs_fuzz(void);
static int cmd_patchdiff(void);

/* Meta-commands */
static int cmd_assess(void);
static int cmd_all(void);

/* ----------------------------------------------------------------
 * Module timing helper
 *
 * Times the execution of a single module within multi-module
 * commands (assess, all). Reports elapsed time per phase.
 * ---------------------------------------------------------------- */

typedef int (*module_fn)(void);

static int run_timed_module(const char *label, module_fn fn,
                            int phase, int total)
{
    LARGE_INTEGER freq, t0, t1;
    double ms;
    int result;
    char phase_buf[128];

    SAFE_SNPRINTF(phase_buf, "Phase %d/%d: %s", phase, total, label);
    print_progress(phase_buf);

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    result = fn();

    QueryPerformanceCounter(&t1);
    ms = (double)(t1.QuadPart - t0.QuadPart)
       / (double)freq.QuadPart * 1000.0;

    if (!g_json_mode) {
        char time_buf[128];
        SAFE_SNPRINTF(time_buf, "%s (%.1f ms)",
                      result == 0 ? "Done" : "Done with warnings", ms);
        print_status(label, time_buf,
                     result == 0 ? STATUS_SECURE : STATUS_PARTIAL);
    }

    return result;
}

/* ----------------------------------------------------------------
 * Usage / help text
 * ---------------------------------------------------------------- */

static void print_usage(void)
{
    printf("Usage: VTLZero.exe <command> [options]\n");
    printf("\n");

    printf("Enumeration Commands:\n");
    printf("  enum           Full VBS/HVCI/CG/SecureBoot enumeration\n");
    printf("  credguard      Credential Guard isolation analysis\n");
    printf("  enclave        VBS Enclave enumeration and BYOVE assessment\n");
    printf("  trustlet       IUM trustlet enumeration and analysis\n");
    printf("\n");

    printf("Analysis Commands:\n");
    printf("  probe          Probe VTL boundaries and Credential Guard isolation\n");
    printf("  hypercall      Explore Hyper-V hypercall interface (requires driver)\n");
    printf("  blocklist      Analyze HVCI driver blocklist coverage and gaps\n");
    printf("  downgrade      Detect VBS downgrade and disablement vectors\n");
    printf("  dataonly       Assess data-only kernel attack feasibility\n");
    printf("  securekernel   Analyze Secure Kernel SSCN attack surface\n");
    printf("\n");

    printf("Zero-Day Hunting:\n");
    printf("  sscn_audit     SSCN vulnerability pattern auditor\n");
    printf("  enclave_audit  Deep enclave DLL vulnerability auditor\n");
    printf("  clfs_audit     CLFS log file zero-day pattern scanner\n");
    printf("  clfs_fuzz      CLFS BLF mutational fuzzer (10 strategies)\n");
    printf("  patchdiff      Patch Tuesday binary diffing pipeline\n");
    printf("\n");

    printf("Assessment Commands:\n");
    printf("  assess         Full security posture assessment with scoring\n");
    printf("  all            Run every module sequentially\n");
    printf("\n");

    printf("Options:\n");
    printf("  --no-color     Disable colored output\n");
    printf("  --json         Output results in JSON format\n");
    printf("  --help, -h     Show this help message\n");
    printf("  --version      Show version information\n");
    printf("\n");

    printf("Examples:\n");
    printf("  VTLZero.exe assess              Full security posture assessment\n");
    printf("  VTLZero.exe assess --json       Assessment with JSON output\n");
    printf("  VTLZero.exe enum                Enumerate VBS configuration\n");
    printf("  VTLZero.exe blocklist           Analyze driver blocklist gaps\n");
    printf("  VTLZero.exe enclave             Enumerate VBS Enclaves\n");
    printf("  VTLZero.exe securekernel        Secure Kernel attack surface\n");
    printf("  VTLZero.exe all --json          Run all modules, JSON output\n");
    printf("\n");

    printf("Note: Most commands require Administrator privileges.\n");
    printf("Run from an elevated command prompt for full results.\n");
    printf("\n");
}

/* ----------------------------------------------------------------
 * Command dispatch table
 * ---------------------------------------------------------------- */

typedef struct {
    const char *name;
    int       (*handler)(void);
    const char *description;
} Command;

static const Command s_commands[] = {
    /* Enumeration */
    { "enum",         cmd_enum,         "VBS/HVCI/CG/SecureBoot enumeration"       },
    { "credguard",    cmd_credguard,    "Credential Guard isolation analysis"       },
    { "enclave",      cmd_enclave,      "VBS Enclave enumeration and BYOVE"        },
    { "trustlet",     cmd_trustlet,     "IUM trustlet enumeration and analysis"    },

    /* Analysis */
    { "probe",        cmd_probe,        "VTL boundary and Credential Guard probing" },
    { "hypercall",    cmd_hypercall,    "Hyper-V hypercall interface exploration"   },
    { "blocklist",    cmd_blocklist,    "HVCI driver blocklist analysis"            },
    { "downgrade",    cmd_downgrade,    "VBS downgrade detection and assessment"    },
    { "dataonly",     cmd_dataonly,     "Data-only kernel attack feasibility"       },
    { "securekernel", cmd_securekernel, "Secure Kernel attack surface analysis"    },

    /* Zero-day hunting */
    { "sscn_audit",    cmd_sscn_audit,    "SSCN vulnerability pattern auditor"     },
    { "enclave_audit", cmd_enclave_audit, "Deep enclave DLL vulnerability auditor" },
    { "clfs_audit",    cmd_clfs_audit,    "CLFS log file zero-day pattern scanner" },
    { "clfs_fuzz",     cmd_clfs_fuzz,     "CLFS BLF mutational fuzzer"            },
    { "patchdiff",     cmd_patchdiff,     "Patch Tuesday binary diffing pipeline"  },

    /* Assessment */
    { "assess",       cmd_assess,       "Full security posture assessment"          },
    { "all",          cmd_all,          "Run all modules sequentially"              },

    { NULL,           NULL,              NULL }
};

/*
 * find_command - Look up a command by name.
 * Returns a pointer to the matching Command entry, or NULL.
 */
static const Command *find_command(const char *name)
{
    const Command *cmd;
    if (!name) return NULL;
    for (cmd = s_commands; cmd->name != NULL; cmd++) {
        if (_stricmp(cmd->name, name) == 0) {
            return cmd;
        }
    }
    return NULL;
}

/* ----------------------------------------------------------------
 * Argument parsing
 * ---------------------------------------------------------------- */

typedef struct {
    const char *command;      /* first non-flag argument           */
    int         show_help;
    int         show_version;
} ParsedArgs;

static ParsedArgs parse_args(int argc, char *argv[])
{
    ParsedArgs args;
    int i;

    memset(&args, 0, sizeof(args));

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-color") == 0) {
            g_no_color = 1;
        }
        else if (strcmp(argv[i], "--json") == 0) {
            g_json_mode = 1;
            g_no_color  = 1;   /* JSON implies no color */
        }
        else if (strcmp(argv[i], "--help") == 0 ||
                 strcmp(argv[i], "-h")     == 0) {
            args.show_help = 1;
        }
        else if (strcmp(argv[i], "--version") == 0) {
            args.show_version = 1;
        }
        else if (argv[i][0] != '-' && args.command == NULL) {
            args.command = argv[i];
        }
        else if (argv[i][0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            fprintf(stderr, "Run VTLZero.exe --help for usage.\n");
        }
    }

    return args;
}

/* ----------------------------------------------------------------
 * main
 * ---------------------------------------------------------------- */

int main(int argc, char *argv[])
{
    ParsedArgs      args;
    const Command  *cmd;
    LARGE_INTEGER   freq, t_start, t_end;
    double          elapsed_ms;
    int             result = 0;

    /* Store argc/argv globally for modules that need subcommands */
    g_argc = argc;
    g_argv = argv;

    /* Parse command-line arguments (sets g_no_color, g_json_mode) */
    args = parse_args(argc, argv);

    /* Initialize the output subsystem */
    output_init();

    /* --version: minimal output */
    if (args.show_version) {
        printf("VTLZero v%s\n", VTLZERO_VERSION);
        output_cleanup();
        return 0;
    }

    /* --help or no command: show banner + usage */
    if (args.show_help || args.command == NULL) {
        print_banner();
        print_usage();
        output_cleanup();
        return 0;
    }

    /* Look up the command */
    cmd = find_command(args.command);
    if (!cmd) {
        print_banner();
        fprintf(stderr, "Error: unknown command '%s'\n\n", args.command);
        print_usage();
        output_cleanup();
        return 1;
    }

    /* Start the execution timer */
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    /* Banner and system info (suppressed in JSON mode) */
    print_banner();
    print_system_info_header();

    /* JSON envelope open */
    if (g_json_mode) {
        json_begin(cmd->name);
    }

    /* Dispatch */
    print_progress(cmd->description);
    printf("\n");
    result = cmd->handler();

    /* Stop the timer */
    QueryPerformanceCounter(&t_end);
    elapsed_ms = (double)(t_end.QuadPart - t_start.QuadPart)
               / (double)freq.QuadPart * 1000.0;

    /* JSON envelope close */
    if (g_json_mode) {
        json_end(elapsed_ms);
    } else {
        /* Completion summary */
        print_separator();
        printf("\n");
        {
            char time_buf[64];
            SAFE_SNPRINTF(time_buf, "%.1f ms", elapsed_ms);
            if (result == 0) {
                print_status("Status", "Completed successfully", STATUS_SECURE);
            } else {
                print_status("Status", "Completed with warnings", STATUS_PARTIAL);
            }
            print_status("Elapsed", time_buf, STATUS_INFO);
        }
        printf("\n");
    }

    output_cleanup();
    return result;
}

/* ================================================================
 * Command handlers
 *
 * When VTLZERO_FULL_BUILD is defined, these dispatch to the real
 * module implementations. Otherwise, they display skeleton
 * placeholders so the CLI infrastructure can be exercised
 * independently.
 *
 * NOTE: The existing modules (vbs_state.c, credguard.c, etc.)
 * currently contain their own ANSI-based output formatting.
 * Their output will render alongside the main CLI's Console API
 * output. A future refactor will unify all modules behind the
 * centralized output module (output.c).
 * ================================================================ */

/* ----------------------------------------------------------------
 * cmd_enum - VBS / HVCI / Credential Guard / Secure Boot enumeration
 * ---------------------------------------------------------------- */
static int cmd_enum(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_enumerate();
    return 0;
#else
    print_header("VBS ENUMERATION");

    print_status("Module", "vbs_state (enumeration)", STATUS_INFO);
    print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

    print_finding("INFO", "Enumeration module not linked",
                  "Rebuild with VTLZERO_FULL_BUILD defined to "
                  "enable the full VBS enumeration module. "
                  "The module queries NtQuerySystemInformation "
                  "for Code Integrity flags, Device Guard policy, "
                  "Credential Guard registry keys, HVCI enforcement "
                  "mode, VTL configuration, Secure Kernel presence, "
                  "UEFI lock status, and driver signature enforcement.");

    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_probe - VTL boundary and Credential Guard isolation probing
 * ---------------------------------------------------------------- */
static int cmd_probe(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_credguard_probe();
    return 0;
#else
    print_header("VTL BOUNDARY PROBE");

    print_status("Module", "credguard (VTL boundaries)", STATUS_INFO);
    print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

    print_finding("INFO", "Probe module not linked",
                  "Rebuild with VTLZERO_FULL_BUILD defined to "
                  "enable the Credential Guard analysis module. "
                  "The module performs five-phase analysis: state "
                  "detection, attack surface analysis, VTL1 "
                  "isolation boundary probing, bypass indicator "
                  "checks, and scored security assessment.");

    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_hypercall - Hyper-V hypercall interface exploration
 * ---------------------------------------------------------------- */
static int cmd_hypercall(void)
{
#ifdef VTLZERO_FULL_BUILD
    HANDLE hDriver = INVALID_HANDLE_VALUE;

    print_header("HYPERCALL INTERFACE");
    print_status("Requirement", "Kernel driver (optional)", STATUS_INFO);
    print_progress("Attempting to open VTLZero kernel driver");

    hDriver = CreateFileW(
        L"\\\\.\\VTLZero",
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);

    if (hDriver == INVALID_HANDLE_VALUE) {
        print_status("Driver", "Not available, CPUID-only mode",
                     STATUS_PARTIAL);
    } else {
        print_status("Driver", "Connected", STATUS_SECURE);
    }

    printf("\n");
    vtlzero_hypercall_explore(hDriver);

    if (hDriver != INVALID_HANDLE_VALUE) {
        CloseHandle(hDriver);
    }
    return 0;
#else
    print_header("HYPERCALL INTERFACE");

    print_status("Module", "hypercall (Hyper-V interface)", STATUS_INFO);
    print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);
    print_status("Requirement", "Kernel driver required", STATUS_PARTIAL);

    print_finding("INFO", "Hypercall module not linked",
                  "Rebuild with VTLZERO_FULL_BUILD defined to "
                  "enable the hypercall exploration module. "
                  "The module enumerates Hyper-V hypercalls, probes "
                  "the hypercall page, identifies partition "
                  "privileges, and characterizes the hypervisor "
                  "version. Requires vtlzero_drv.sys for ring-0 "
                  "hypercall invocation.");

    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_blocklist - HVCI driver blocklist analysis
 * ---------------------------------------------------------------- */
static int cmd_blocklist(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_blocklist_analyze();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Category", "Count", "Status" };
        const char *row1[]     = { "Microsoft blocklist",  "---", "Pending" };
        const char *row2[]     = { "Known BYOVD drivers",  "---", "Pending" };
        const char *row3[]     = { "Blocklist version",    "---", "Pending" };

        print_header("HVCI DRIVER BLOCKLIST ANALYSIS");

        print_status("Module", "blocklist (HVCI coverage)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);

        printf("\n");

        print_finding("INFO", "Blocklist module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the blocklist analyzer. The module "
                      "parses driversipolicy.p7b, computes PE "
                      "Authenticode hashes of loaded drivers, and "
                      "identifies enforcement failures, LOLDrivers "
                      "coverage gaps, and BYOVD candidates.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_credguard - Credential Guard isolation analysis
 *
 * Dedicated command for Credential Guard assessment. Uses the same
 * underlying credguard module as cmd_probe, but provides a direct
 * entry point for users who want specifically Credential Guard
 * analysis without the broader VTL boundary probing context.
 * ---------------------------------------------------------------- */
static int cmd_credguard(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_credguard_probe();
    return 0;
#else
    print_header("CREDENTIAL GUARD ANALYSIS");

    print_status("Module", "credguard (isolation analysis)", STATUS_INFO);
    print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

    print_finding("INFO", "Credential Guard module not linked",
                  "Rebuild with VTLZERO_FULL_BUILD defined to "
                  "enable the Credential Guard analysis module. "
                  "The module detects Credential Guard state, "
                  "analyzes the LsaIso.exe isolation boundary, "
                  "checks for the SpecterOps RCG NTLMv1 exposure, "
                  "and scores the deployment's effectiveness "
                  "against known bypass techniques.");

    return 0;
#endif
}

/* ================================================================
 * New module command handlers (Round 2)
 *
 * These modules are built by parallel agents and integrate
 * findings from the Round 2 R&D phase. Each follows the same
 * VTLZERO_FULL_BUILD guard pattern as the original modules.
 * ================================================================ */

/* ----------------------------------------------------------------
 * cmd_enclave - VBS Enclave enumeration and BYOVE assessment
 *
 * Enumerates VBS Enclaves on the target system, identifies loaded
 * enclave DLLs, and assesses the Bring Your Own Vulnerable Enclave
 * (BYOVE) attack surface per Akamai's DEF CON 33 research.
 * ---------------------------------------------------------------- */
static int cmd_enclave(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_enclave_enumerate();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Check", "Target", "Status" };
        const char *row1[]     = { "Enclave support",   "CPU + OS", "Pending" };
        const char *row2[]     = { "Loaded enclaves",   "System",   "Pending" };
        const char *row3[]     = { "BYOVE candidates",  "Drivers",  "Pending" };
        const char *row4[]     = { "Enclave policies",  "WDAC",     "Pending" };

        print_header("VBS ENCLAVE ENUMERATION");

        print_status("Module", "enclave (VBS Enclave / BYOVE)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "Enclave module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the VBS Enclave enumeration module. "
                      "The module enumerates VBS Enclave support, "
                      "loaded enclave images, enclave signer policies, "
                      "and assesses the BYOVE (Bring Your Own Vulnerable "
                      "Enclave) attack surface. Based on Akamai research "
                      "presented at DEF CON 33.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_downgrade - VBS downgrade detection and disablement assessment
 *
 * Detects conditions that allow VBS to be downgraded, disabled, or
 * placed into audit mode. Checks for missing UEFI locks, registry
 * persistence vectors, boot configuration weaknesses, and
 * downgrade attack chains.
 * ---------------------------------------------------------------- */
static int cmd_downgrade(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_downgrade_assess();
    return 0;
#else
    print_header("VBS DOWNGRADE DETECTION");

    print_status("Module", "downgrade (VBS downgrade/disable)", STATUS_INFO);
    print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

    print_finding("INFO", "Downgrade module not linked",
                  "Rebuild with VTLZERO_FULL_BUILD defined to "
                  "enable the VBS downgrade detection module. "
                  "The module checks for UEFI lock absence, registry "
                  "persistence opportunities, BCD manipulation vectors, "
                  "Group Policy override paths, Secure Boot policy gaps, "
                  "and known VBS disablement techniques. Outputs a "
                  "downgrade risk score with specific attack chains.");

    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_dataonly - Data-only kernel attack feasibility assessment
 *
 * Catalogs data-only kernel attack techniques that bypass HVCI's
 * code integrity enforcement by modifying kernel data structures
 * rather than injecting code. Checks which mitigations are active
 * and which attack primitives remain viable.
 * ---------------------------------------------------------------- */
static int cmd_dataonly(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_dataonly_assess();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Attack Class", "Primitive", "Status" };
        const char *row1[]     = { "Token swap",        "EPROCESS.Token",      "Pending" };
        const char *row2[]     = { "Callback overwrite", "PsCallback*",        "Pending" };
        const char *row3[]     = { "Object abuse",      "TYPE_INDEX",          "Pending" };
        const char *row4[]     = { "PTE manipulation",  "Self-ref PML4",       "Pending" };
        const char *row5[]     = { "DKOM",              "ActiveProcessLinks",  "Pending" };

        print_header("DATA-ONLY ATTACK ASSESSMENT");

        print_status("Module", "dataonly (HVCI bypass catalog)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);
        print_table_row(row5, 3);

        printf("\n");

        print_finding("INFO", "Data-only attack module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the data-only attack assessment module. "
                      "The module catalogs kernel data-only attack "
                      "primitives that bypass HVCI W^X enforcement, "
                      "checks active mitigations (KDP, KCET, KVA Shadow), "
                      "and identifies which attack chains remain viable "
                      "on the target system.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_securekernel - Secure Kernel SSCN catalog and attack surface
 *
 * Enumerates the Secure Kernel (securekernel.exe) attack surface,
 * catalogs Secure System Call Numbers (SSCNs), and identifies
 * reachable VTL1 entry points from VTL0.
 * ---------------------------------------------------------------- */
static int cmd_securekernel(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_securekernel_enumerate();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Surface", "Entry Points", "Status" };
        const char *row1[]     = { "Secure syscalls (SSCN)",  "---", "Pending" };
        const char *row2[]     = { "Secure service table",    "---", "Pending" };
        const char *row3[]     = { "SKCI callbacks",          "---", "Pending" };
        const char *row4[]     = { "VTL0 reachable surface",  "---", "Pending" };

        print_header("SECURE KERNEL ATTACK SURFACE");

        print_status("Module", "securekernel (SK/SSCN analysis)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "Secure Kernel module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the Secure Kernel analysis module. "
                      "The module enumerates securekernel.exe's "
                      "Secure System Call Number (SSCN) table, maps "
                      "the VTL0-to-VTL1 call surface, identifies "
                      "SKCI callback hooks, and cross-references "
                      "known vulnerability patterns from published "
                      "Secure Kernel research.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_trustlet - IUM trustlet enumeration and analysis
 *
 * Enumerates Isolated User Mode (IUM) trustlets running in VTL1,
 * identifies their signer levels, and maps the trustlet attack
 * surface visible from VTL0.
 * ---------------------------------------------------------------- */
static int cmd_trustlet(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_trustlet_enumerate();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Trustlet", "Signer", "Status" };
        const char *row1[]     = { "lsaiso.exe",    "Microsoft", "Pending" };
        const char *row2[]     = { "bioiso.exe",     "Microsoft", "Pending" };
        const char *row3[]     = { "vmsp.exe",       "Microsoft", "Pending" };
        const char *row4[]     = { "Third-party IUM", "Various",  "Pending" };

        print_header("IUM TRUSTLET ENUMERATION");

        print_status("Module", "trustlet (IUM analysis)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "Trustlet module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the IUM trustlet enumeration module. "
                      "The module enumerates running IUM trustlets, "
                      "identifies their signer levels and policy "
                      "requirements, maps the ALPC communication "
                      "channels between VTL0 and VTL1 trustlets, "
                      "and assesses the trustlet attack surface per "
                      "Ionescu's SKM/IUM architecture research.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_sscn_audit - SSCN vulnerability pattern auditor
 *
 * Systematically audits Secure System Call Numbers (SSCNs) in
 * securekernel.exe for vulnerability research prioritization.
 * Identifies double-fetch candidates, unaudited SSCNs, and
 * generates fuzzing harness templates.
 * ---------------------------------------------------------------- */
static int cmd_sscn_audit(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_sscn_audit();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Analysis", "Target", "Status" };
        const char *row1[]     = { "SSCN reachability",   "272 SSCNs",    "Pending" };
        const char *row2[]     = { "Vuln patterns",       "10 classes",   "Pending" };
        const char *row3[]     = { "Double-fetch scan",   "29 candidates","Pending" };
        const char *row4[]     = { "Fuzzing templates",   "17 harnesses", "Pending" };

        print_header("SSCN VULNERABILITY AUDITOR");

        print_status("Module", "sscn_auditor (zero-day hunting)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "SSCN Auditor module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the SSCN auditor. The module audits all "
                      "272 Secure System Call Numbers for vulnerability "
                      "patterns including TOCTOU double-fetch, MDL trust, "
                      "integer overflow, and type confusion. Generates "
                      "fuzzing harness templates and research priorities.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_enclave_audit - Deep enclave DLL vulnerability auditor
 *
 * Performs deep analysis of VBS enclave DLLs to identify zero-day
 * vulnerability patterns, unaudited attack surface, and research
 * priorities. Extends basic enclave enumeration with export-level
 * analysis and pattern matching.
 * ---------------------------------------------------------------- */
static int cmd_enclave_audit(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_enclave_audit();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Analysis", "Target", "Status" };
        const char *row1[]     = { "Deep DLL discovery", "8 locations",  "Pending" };
        const char *row2[]     = { "Export risk scoring", "All exports", "Pending" };
        const char *row3[]     = { "Vuln pattern match",  "6 classes",  "Pending" };
        const char *row4[]     = { "BYOVE version hunt",  "6 paths",    "Pending" };

        print_header("ENCLAVE DLL VULNERABILITY AUDITOR");

        print_status("Module", "enclave_auditor (zero-day hunting)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "Enclave Auditor module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the enclave auditor. The module performs "
                      "deep PE analysis of enclave DLLs, scores export "
                      "risk, matches against 6 vulnerability patterns, "
                      "hunts for old BYOVE-viable versions, and generates "
                      "research priority rankings.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_patchdiff - Patch Tuesday binary diffing pipeline
 *
 * Analyzes Windows binary changes between builds to identify
 * security-relevant patches and variant hunting opportunities.
 * Supports subcommands: --snapshot, --diff, --history.
 * ---------------------------------------------------------------- */
static int cmd_patchdiff(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_patchdiff(g_argc, g_argv);
    return 0;
#else
    {
        const char *tbl_cols[] = { "Analysis", "Target", "Status" };
        const char *row1[]     = { "Binary inventory",   "24 binaries",  "Pending" };
        const char *row2[]     = { "Change detection",   "Cross-build",  "Pending" };
        const char *row3[]     = { "SSCN delta",         "securekernel", "Pending" };
        const char *row4[]     = { "CVE cross-ref",      "30 CVEs",      "Pending" };

        print_header("PATCH TUESDAY BINARY DIFFING");

        print_status("Module", "patchdiff (binary diffing)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "Patch diffing module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD to enable. "
                      "Takes snapshots of VBS/kernel binary versions, "
                      "detects changes after Windows Updates, identifies "
                      "security-relevant patches, tracks SSCN dispatch "
                      "table changes, and cross-references 30 CVEs.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_clfs_audit - CLFS log file zero-day pattern scanner
 *
 * Scans the system for CLFS .blf log files, parses their binary
 * format, and checks for the 7 known vulnerability patterns from
 * CVE-2022-24521 through CVE-2025-29824. CLFS has been the most
 * productive Windows kernel zero-day source (7+ in-the-wild).
 * ---------------------------------------------------------------- */
static int cmd_clfs_audit(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_clfs_audit();
    return 0;
#else
    {
        const char *tbl_cols[] = { "Analysis", "Target", "Status" };
        const char *row1[]     = { "CLFS driver enum",    "clfs.sys",     "Pending" };
        const char *row2[]     = { "BLF file scan",       "System-wide",  "Pending" };
        const char *row3[]     = { "Vuln pattern scan",   "7 patterns",   "Pending" };
        const char *row4[]     = { "CVE database",        "10 CVEs",      "Pending" };

        print_header("CLFS ZERO-DAY PATTERN SCANNER");

        print_status("Module", "clfs_auditor (zero-day hunting)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "CLFS Auditor module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the CLFS auditor. The module scans for "
                      ".blf log files, parses CLFS binary format, "
                      "and checks for 7 known vulnerability patterns "
                      "from the most productive Windows kernel zero-day "
                      "source (7+ in-the-wild exploits 2022-2026).");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_clfs_fuzz - CLFS BLF mutational fuzzer
 *
 * Structure-aware fuzzer for CLFS .BLF files. Generates mutated BLFs
 * targeting 10 vulnerability patterns from real CVEs (2022-2026),
 * then optionally tests them against the Windows CLFS API.
 * ---------------------------------------------------------------- */
static int cmd_clfs_fuzz(void)
{
#ifdef VTLZERO_FULL_BUILD
    vtlzero_clfs_fuzz(g_argc, g_argv);
    return 0;
#else
    {
        const char *tbl_cols[] = { "Strategy", "CVE Class", "Status" };
        const char *row1[]     = { "Offset OOB",       "CVE-2022-24521", "Pending" };
        const char *row2[]     = { "Context Overlap",   "CVE-2022-24521", "Pending" };
        const char *row3[]     = { "Count Mismatch",    "CVE-2023-28252", "Pending" };
        const char *row4[]     = { "Multi-Field Combo", "CVE-2025-29824", "Pending" };

        print_header("CLFS BLF MUTATIONAL FUZZER");

        print_status("Module", "clfs_fuzz (10 mutation strategies)", STATUS_INFO);
        print_status("Implementation", "Skeleton ready", STATUS_PARTIAL);

        print_table_header(tbl_cols, 3);
        print_table_row(row1, 3);
        print_table_row(row2, 3);
        print_table_row(row3, 3);
        print_table_row(row4, 3);

        printf("\n");

        print_finding("INFO", "CLFS Fuzzer module not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the CLFS mutational fuzzer. 10 strategies "
                      "targeting real CVE root causes, synthetic BLF "
                      "generation, CLFS API testing with SEH crash "
                      "catching, crash dedup, and campaign management.");
    }
    return 0;
#endif
}

/* ----------------------------------------------------------------
 * cmd_assess - Full security posture assessment with scoring
 *
 * Flagship command. Runs the comprehensive security posture
 * assessment engine that exercises all modules, correlates
 * findings across attack surfaces, and produces a scored report
 * with prioritized recommendations.
 *
 * In full build mode, delegates to vtlzero_assess_full() which
 * orchestrates all checks internally. In skeleton mode, runs the
 * individual module stubs sequentially with per-phase timing.
 * ---------------------------------------------------------------- */
static int cmd_assess(void)
{
#ifdef VTLZERO_FULL_BUILD
    {
        int score = vtlzero_assess_full();
        return (score < 0) ? 1 : 0;
    }
#else
    {
        int warnings = 0;
        int total_phases = 13;

        print_header("FULL SECURITY POSTURE ASSESSMENT");
        print_progress("Running comprehensive assessment across all modules");
        printf("\n");

        /* Run each module with per-phase timing */
        if (run_timed_module("VBS Enumeration",
                cmd_enum, 1, total_phases) != 0)
            warnings++;

        if (run_timed_module("Credential Guard",
                cmd_credguard, 2, total_phases) != 0)
            warnings++;

        if (run_timed_module("Hypercall Interface",
                cmd_hypercall, 3, total_phases) != 0)
            warnings++;

        if (run_timed_module("Driver Blocklist",
                cmd_blocklist, 4, total_phases) != 0)
            warnings++;

        if (run_timed_module("VBS Enclaves",
                cmd_enclave, 5, total_phases) != 0)
            warnings++;

        if (run_timed_module("Downgrade Detection",
                cmd_downgrade, 6, total_phases) != 0)
            warnings++;

        if (run_timed_module("Data-Only Attacks",
                cmd_dataonly, 7, total_phases) != 0)
            warnings++;

        if (run_timed_module("Secure Kernel",
                cmd_securekernel, 8, total_phases) != 0)
            warnings++;

        if (run_timed_module("IUM Trustlets",
                cmd_trustlet, 9, total_phases) != 0)
            warnings++;

        if (run_timed_module("SSCN Auditor",
                cmd_sscn_audit, 10, total_phases) != 0)
            warnings++;

        if (run_timed_module("Enclave Auditor",
                cmd_enclave_audit, 11, total_phases) != 0)
            warnings++;

        if (run_timed_module("CLFS Auditor",
                cmd_clfs_audit, 12, total_phases) != 0)
            warnings++;

        if (run_timed_module("Patch Diffing",
                cmd_patchdiff, 13, total_phases) != 0)
            warnings++;

        /* Summary (skeleton mode: no scoring engine) */
        print_header("ASSESSMENT SUMMARY");
        print_status("Modules executed", "13 / 13", STATUS_INFO);
        print_status("Scoring engine", "Not linked (skeleton mode)",
                     STATUS_PARTIAL);
        print_status("Assessment result",
                     warnings == 0
                         ? "All modules completed"
                         : "Some modules reported warnings",
                     warnings == 0 ? STATUS_SECURE : STATUS_PARTIAL);

        print_finding("INFO", "Scoring engine not linked",
                      "Rebuild with VTLZERO_FULL_BUILD defined to "
                      "enable the full assessment engine. The assess "
                      "module correlates findings across all attack "
                      "surfaces, applies CVSSv3 scoring, and produces "
                      "a prioritized risk report with category scores "
                      "for VBS configuration, HVCI enforcement, "
                      "Credential Guard isolation, driver blocklist "
                      "coverage, Secure Boot chain integrity, enclave "
                      "security, downgrade resistance, and Secure "
                      "Kernel exposure.");

        return warnings > 0 ? 1 : 0;
    }
#endif
}

/* ----------------------------------------------------------------
 * cmd_all - Run every module sequentially
 *
 * Executes all individual modules in sequence without the
 * cross-module correlation and scoring that cmd_assess provides.
 * Useful for collecting raw output from every module.
 * ---------------------------------------------------------------- */
static int cmd_all(void)
{
    int warnings = 0;
    int total_phases = 13;

    print_header("SEQUENTIAL MODULE EXECUTION");
    print_progress("Running all 13 assessment modules");
    printf("\n");

    /*
     * Run each distinct module once. The credguard module covers
     * both the "probe" and "credguard" commands, so we run it
     * once here under the Credential Guard label.
     */

    if (run_timed_module("VBS Enumeration",
            cmd_enum, 1, total_phases) != 0)
        warnings++;

    if (run_timed_module("Credential Guard",
            cmd_credguard, 2, total_phases) != 0)
        warnings++;

    if (run_timed_module("Hypercall Interface",
            cmd_hypercall, 3, total_phases) != 0)
        warnings++;

    if (run_timed_module("Driver Blocklist",
            cmd_blocklist, 4, total_phases) != 0)
        warnings++;

    if (run_timed_module("VBS Enclaves",
            cmd_enclave, 5, total_phases) != 0)
        warnings++;

    if (run_timed_module("Downgrade Detection",
            cmd_downgrade, 6, total_phases) != 0)
        warnings++;

    if (run_timed_module("Data-Only Attacks",
            cmd_dataonly, 7, total_phases) != 0)
        warnings++;

    if (run_timed_module("Secure Kernel",
            cmd_securekernel, 8, total_phases) != 0)
        warnings++;

    if (run_timed_module("IUM Trustlets",
            cmd_trustlet, 9, total_phases) != 0)
        warnings++;

    if (run_timed_module("SSCN Auditor",
            cmd_sscn_audit, 10, total_phases) != 0)
        warnings++;

    if (run_timed_module("Enclave Auditor",
            cmd_enclave_audit, 11, total_phases) != 0)
        warnings++;

    if (run_timed_module("CLFS Auditor",
            cmd_clfs_audit, 12, total_phases) != 0)
        warnings++;

    if (run_timed_module("Patch Diffing",
            cmd_patchdiff, 13, total_phases) != 0)
        warnings++;

    /* Summary */
    print_header("EXECUTION SUMMARY");
    {
        char count_buf[32];
        SAFE_SNPRINTF(count_buf, "%d / %d",
                      total_phases - warnings, total_phases);
        print_status("Modules executed", "13 / 13", STATUS_INFO);
        print_status("Completed cleanly", count_buf,
                     warnings == 0 ? STATUS_SECURE : STATUS_PARTIAL);
    }

    if (warnings > 0) {
        char warn_buf[32];
        SAFE_SNPRINTF(warn_buf, "%d module(s)", warnings);
        print_status("Warnings from", warn_buf, STATUS_PARTIAL);
    }

    printf("\n");
    print_finding("INFO", "Use 'assess' for scored analysis",
                  "The 'all' command runs every module sequentially "
                  "and collects raw output. For cross-module finding "
                  "correlation, CVSSv3 scoring, and a prioritized "
                  "risk report, use 'VTLZero.exe assess' instead.");

    return warnings > 0 ? 1 : 0;
}
