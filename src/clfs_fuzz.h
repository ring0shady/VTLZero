/*
 * clfs_fuzz.h - Structure-Aware CLFS BLF Mutational Fuzzer
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Module 2: A structure-aware fuzzer for Windows Common Log File System
 * (CLFS) .BLF metadata files. Generates mutated BLF files targeting
 * specific vulnerability classes observed in CLFS CVEs (2022-2026),
 * then optionally tests them against the Windows CLFS API to detect
 * crashes, hangs, and kernel bugchecks.
 *
 * Ten mutation strategies mapped to real CVE root causes:
 *   Strategy 1: OFFSET_OOB        (CVE-2022-24521 class)
 *   Strategy 2: CONTEXT_OVERLAP   (CVE-2022-24521 class)
 *   Strategy 3: COUNT_MISMATCH    (CVE-2023-28252 class)
 *   Strategy 4: INTEGER_OVERFLOW  (CVE-2025-32706 class)
 *   Strategy 5: CRC_BYPASS        (CVE-2026-2636 class)
 *   Strategy 6: SYMBOL_TABLE_CORRUPT (CVE-2023-23376 class)
 *   Strategy 7: BLOCK_TYPE_CONFUSION (novel pattern)
 *   Strategy 8: SHADOW_RECORD_DESYNC (CVE-2025-32701 class)
 *   Strategy 9: CONTAINER_STATE_ABUSE (CVE-2024-49138 class)
 *   Strategy 10: MULTI_FIELD_COMBO (chain mutations)
 *
 * Ten-phase architecture:
 *   Phase 1:  Seed Corpus Management
 *   Phase 2:  Mutation Engine (structure-aware strategies)
 *   Phase 3:  Synthetic BLF Generator
 *   Phase 4:  Mutation Execution Loop
 *   Phase 5:  CLFS API Test Harness (SEH-guarded)
 *   Phase 6:  Crash Triage and Deduplication
 *   Phase 7:  Crash Input Minimization
 *   Phase 8:  Statistics and Reporting
 *   Phase 9:  Coverage-Guided Feedback (optional)
 *   Phase 10: Campaign Management (save/resume)
 *
 * CLI interface:
 *   vtlzero clfs_fuzz                           Default (1000 iterations)
 *   vtlzero clfs_fuzz --seed-dir C:\seeds       Load seed BLFs from dir
 *   vtlzero clfs_fuzz --iterations 50000        Custom iteration count
 *   vtlzero clfs_fuzz --output-dir C:\crashes   Crash output directory
 *   vtlzero clfs_fuzz --strategy all            All mutation strategies
 *   vtlzero clfs_fuzz --strategy offset         Single strategy
 *   vtlzero clfs_fuzz --dry-run                 Generate without executing
 *   vtlzero clfs_fuzz --api-test                Test mutants via CLFS API
 *   vtlzero clfs_fuzz --resume                  Resume previous campaign
 *
 * Build (MSVC, integrated into VTLZero):
 *   cl /W4 /O2 clfs_fuzz.c clfs_parser.c /link kernel32.lib
 *
 * For standalone build:
 *   cl /W4 /O2 /DCF_STANDALONE clfs_fuzz.c clfs_parser.c
 *      /link kernel32.lib advapi32.lib
 *
 * Data sources:
 *   - CLFS CVE root cause analysis (2022-2026)
 *   - Kaspersky, Nokoyawa ransomware CLFS exploitation (CVE-2023-28252)
 *   - MSRC advisories for CLFS privilege escalation
 *   - Google Project Zero CLFS analysis
 *   - Pixel Security, CLFS BLF file format internals
 *
 * This is a SECURITY RESEARCH tool for authorized testing only.
 *
 * Usage:
 *     #include "clfs_fuzz.h"
 *     vtlzero_clfs_fuzz(argc, argv);
 */

#ifndef VTLZERO_CLFS_FUZZ_H
#define VTLZERO_CLFS_FUZZ_H

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Platform headers
 * ================================================================ */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* ================================================================
 * Fuzzer constants (CF_ prefix to avoid collision)
 * ================================================================ */

/* Default fuzzing parameters */
#define CF_DEFAULT_ITERATIONS       1000
#define CF_DEFAULT_MAX_SEEDS        256
#define CF_DEFAULT_MAX_MUTATIONS    3
#define CF_DEFAULT_CRC_RECOMPUTE_PCT 50

/* Seed limits */
#define CF_MAX_SEEDS                512
#define CF_MAX_SEED_SIZE            (16 * 1024 * 1024)  /* 16 MB max seed */
#define CF_MIN_SEED_SIZE            0x70                 /* Block header   */

/* Synthetic BLF generation */
#define CF_SYNTH_BLOCK_SECTORS      16
#define CF_SYNTH_SYMBOL_TABLE_SIZE  256
#define CF_SYNTH_CONTAINER_NAME_LEN 64   /* bytes, UTF-16 */

/* Crash management */
#define CF_MAX_UNIQUE_CRASHES       1024
#define CF_CRASH_HASH_SIZE          32    /* SHA-like crash identity hash  */
#define CF_MAX_CRASH_MSG            256

/* API test harness */
#define CF_API_TIMEOUT_MS           5000  /* 5 second hang detection      */
#define CF_API_MAX_LOG_PATH         520

/* Campaign file */
#define CF_CAMPAIGN_MAGIC           0x435A4655  /* "CFZU" */
#define CF_CAMPAIGN_VERSION         1

/* Path limits */
#define CF_MAX_PATH_LEN             520
#define CF_MAX_LABEL_LEN            128

/* CSV log */
#define CF_CSV_HEADER               "iteration,seed_index,strategy,mutations,crc_recomputed,crash,exception_code,crash_hash,filename\n"

/* CLFS bugcheck codes */
#define CF_BUGCHECK_CLFS_19C        0x0000019C
#define CF_BUGCHECK_CLFS_0F         0x0000000F

/* ================================================================
 * Mutation strategy enumeration
 *
 * Each strategy targets a specific CVE root cause pattern.
 * MULTI_FIELD_COMBO chains 2-3 strategies in one mutant.
 * ================================================================ */

typedef enum _CF_MUTATION_STRATEGY {
    CF_STRATEGY_OFFSET_OOB          = 0,    /* CVE-2022-24521 class      */
    CF_STRATEGY_CONTEXT_OVERLAP     = 1,    /* CVE-2022-24521 class      */
    CF_STRATEGY_COUNT_MISMATCH      = 2,    /* CVE-2023-28252 class      */
    CF_STRATEGY_INTEGER_OVERFLOW    = 3,    /* CVE-2025-32706 class      */
    CF_STRATEGY_CRC_BYPASS          = 4,    /* CVE-2026-2636 class       */
    CF_STRATEGY_SYMBOL_TABLE_CORRUPT= 5,    /* CVE-2023-23376 class      */
    CF_STRATEGY_BLOCK_TYPE_CONFUSION= 6,    /* Novel pattern             */
    CF_STRATEGY_SHADOW_RECORD_DESYNC= 7,    /* CVE-2025-32701 class      */
    CF_STRATEGY_CONTAINER_STATE_ABUSE=8,    /* CVE-2024-49138 class      */
    CF_STRATEGY_MULTI_FIELD_COMBO   = 9,    /* Chain mutations           */
    CF_STRATEGY_COUNT               = 10,   /* Total strategy count      */
    CF_STRATEGY_ALL                 = 0xFF  /* Run all strategies        */
} CF_MUTATION_STRATEGY;

/* ================================================================
 * CVE reference database entry
 *
 * Maps each known CLFS CVE to its root cause strategy.
 * ================================================================ */

typedef struct _CF_CVE_ENTRY {
    const char             *cve_id;         /* CVE identifier            */
    const char             *description;    /* Short description         */
    CF_MUTATION_STRATEGY    strategy;       /* Mapped mutation strategy  */
    double                  cvss;           /* CVSS base score           */
    BOOL                    exploited_itw;  /* Exploited in the wild     */
    const char             *root_cause;     /* Root cause class          */
    const char             *affected_func;  /* Affected kernel function  */
    const char             *patch_month;    /* Patch month (YYYY-MM)     */
} CF_CVE_ENTRY;

/* ================================================================
 * Seed corpus entry
 * ================================================================ */

typedef struct _CF_SEED_ENTRY {
    BYTE       *data;               /* Raw seed data                     */
    DWORD       size;               /* Seed size in bytes                */
    char        source[CF_MAX_PATH_LEN]; /* Source file or "synthetic"   */
    BOOL        validated;          /* Passed clfs_parse_file()          */
    int         hit_count;          /* Number of crashes from this seed  */
    int         use_count;          /* Times selected for mutation       */
} CF_SEED_ENTRY;

/* ================================================================
 * Mutation record
 *
 * Describes a single field mutation applied to a seed.
 * ================================================================ */

typedef struct _CF_MUTATION_RECORD {
    CF_MUTATION_STRATEGY    strategy;       /* Which strategy            */
    DWORD                   offset;         /* Byte offset mutated       */
    DWORD                   original_value; /* Value before mutation     */
    DWORD                   mutated_value;  /* Value after mutation      */
    DWORD                   field_size;     /* Size of mutated field     */
    char                    field_name[64]; /* Human-readable field name */
} CF_MUTATION_RECORD;

/* ================================================================
 * Crash record
 * ================================================================ */

typedef struct _CF_CRASH_RECORD {
    DWORD       exception_code;     /* Exception code (AV, etc.)         */
    DWORD_PTR   faulting_address;   /* Faulting instruction address      */
    DWORD_PTR   access_address;     /* Memory address accessed (for AV)  */
    BOOL        is_write;           /* TRUE if write AV                  */
    BOOL        is_hang;            /* TRUE if timeout / hang            */
    BYTE        crash_hash[CF_CRASH_HASH_SIZE]; /* Dedup identity hash   */
    char        hash_hex[CF_CRASH_HASH_SIZE * 2 + 1]; /* Hex string     */
    int         seed_index;         /* Which seed produced this          */
    CF_MUTATION_STRATEGY strategy;  /* Which strategy triggered it       */
    int         mutation_count;     /* How many mutations applied        */
    CF_MUTATION_RECORD mutations[CF_DEFAULT_MAX_MUTATIONS]; /* Details   */
    char        filename[CF_MAX_PATH_LEN]; /* Saved mutant file path    */
    int         iteration;          /* Iteration number                  */
} CF_CRASH_RECORD;

/* ================================================================
 * Fuzzer statistics
 * ================================================================ */

typedef struct _CF_STATISTICS {
    /* Overall */
    DWORD       total_iterations;
    DWORD       completed_iterations;
    DWORD       total_crashes;
    DWORD       unique_crashes;
    double      iterations_per_sec;
    double      elapsed_seconds;

    /* Per-strategy */
    DWORD       strategy_iterations[CF_STRATEGY_COUNT];
    DWORD       strategy_crashes[CF_STRATEGY_COUNT];

    /* Crash classification */
    DWORD       access_violation_read;
    DWORD       access_violation_write;
    DWORD       stack_overflow;
    DWORD       heap_corruption;
    DWORD       hang_count;
    DWORD       other_exceptions;

    /* Timing */
    LARGE_INTEGER start_time;
    LARGE_INTEGER freq;
} CF_STATISTICS;

/* ================================================================
 * Campaign state (for save/resume)
 * ================================================================ */

typedef struct _CF_CAMPAIGN_STATE {
    DWORD       magic;              /* CF_CAMPAIGN_MAGIC                 */
    DWORD       version;            /* CF_CAMPAIGN_VERSION               */
    DWORD       total_iterations;   /* Target iteration count            */
    DWORD       completed;          /* Iterations completed so far       */
    DWORD       seed_count;         /* Number of seeds in corpus         */
    DWORD       unique_crash_count; /* Unique crashes found              */
    DWORD       rng_state;          /* PRNG state for reproducibility    */
    CF_STATISTICS stats;            /* Accumulated statistics            */
} CF_CAMPAIGN_STATE;

/* ================================================================
 * Fuzzer configuration
 * ================================================================ */

typedef struct _CF_CONFIG {
    /* Paths */
    char        seed_dir[CF_MAX_PATH_LEN];
    char        output_dir[CF_MAX_PATH_LEN];
    char        campaign_file[CF_MAX_PATH_LEN];
    char        csv_log_file[CF_MAX_PATH_LEN];

    /* Parameters */
    DWORD       iterations;
    CF_MUTATION_STRATEGY strategy_filter; /* CF_STRATEGY_ALL or specific */
    BOOL        dry_run;            /* Generate without executing        */
    BOOL        api_test;           /* Test mutants against CLFS API     */
    BOOL        resume;             /* Resume previous campaign          */
    BOOL        coverage;           /* Coverage-guided feedback          */
    int         max_mutations;      /* Max mutations per iteration       */
    int         crc_recompute_pct;  /* Chance to fix CRC (0-100)         */

    /* Seed corpus */
    int         seed_count;
    CF_SEED_ENTRY seeds[CF_MAX_SEEDS];

    /* Results */
    int         crash_count;
    CF_CRASH_RECORD crashes[CF_MAX_UNIQUE_CRASHES];

    /* Statistics */
    CF_STATISTICS stats;

    /* PRNG state */
    DWORD       rng_state;

    /* Campaign */
    CF_CAMPAIGN_STATE campaign;
} CF_CONFIG;

/* ================================================================
 * Public API
 * ================================================================ */

/*
 * vtlzero_clfs_fuzz
 *
 * Entry point for the CLFS BLF mutational fuzzer. Parses CLI arguments
 * from argc/argv and runs the fuzzing campaign.
 *
 * Parameters:
 *     argc - Argument count (from main or subcommand dispatch)
 *     argv - Argument vector
 *
 * CLI options:
 *     --seed-dir <path>       Directory containing seed .blf files
 *     --iterations <count>    Number of fuzzing iterations
 *     --output-dir <path>     Output directory for crashes/mutants
 *     --strategy <name|all>   Mutation strategy filter
 *     --dry-run               Generate mutants without API testing
 *     --api-test              Test mutants against CLFS API
 *     --resume                Resume a previous fuzzing campaign
 *     --coverage              Enable coverage-guided feedback
 */
void vtlzero_clfs_fuzz(int argc, char *argv[]);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_CLFS_FUZZ_H */
