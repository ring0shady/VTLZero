/*
 * assess.h - Comprehensive VBS Security Posture Assessment Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "assess.h"
 *     int score = vtlzero_assess_full();
 *
 * Performs 38 security checks across six categories, calculates
 * a weighted security score (0-100), enumerates viable attack
 * paths based on the system's current state, and renders an
 * executive summary with prioritized findings and remediations.
 */

#ifndef VTLZERO_ASSESS_H
#define VTLZERO_ASSESS_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------- */
#define ASSESS_MAX_CHECKS       48
#define ASSESS_MAX_ATTACKS      24
#define ASSESS_MAX_FINDINGS     64
#define ASSESS_CHECK_NAME_LEN   128
#define ASSESS_CHECK_VALUE_LEN  256
#define ASSESS_ATTACK_STR_LEN   512

/* ----------------------------------------------------------------
 * Overall security rating tiers
 *
 * Derived from the weighted score (0-100). The rating drives
 * the ASCII gauge rendering and the executive summary tone.
 * ---------------------------------------------------------------- */
typedef enum _VTLZERO_RATING {
    RATING_FORTRESS = 0,    /* 90-100: VBS fully hardened, all mitigations active */
    RATING_HARDENED = 1,    /* 70-89:  Strong but some gaps                       */
    RATING_MODERATE = 2,    /* 50-69:  Significant weaknesses                     */
    RATING_WEAK     = 3,    /* 25-49:  Major vulnerabilities                      */
    RATING_EXPOSED  = 4,    /* 0-24:   VBS absent or trivially bypassable         */
} VTLZERO_RATING;

/* ----------------------------------------------------------------
 * Check categories
 *
 * Each individual check belongs to exactly one category.
 * Categories carry different scoring weights.
 * ---------------------------------------------------------------- */
typedef enum _CHECK_CATEGORY {
    CAT_VBS_CORE    = 0,    /* VBS core configuration (10 checks)    */
    CAT_HVCI        = 1,    /* HVCI and code integrity (8 checks)    */
    CAT_CREDGUARD   = 2,    /* Credential Guard (6 checks)           */
    CAT_BOOT        = 3,    /* Boot configuration (5 checks)         */
    CAT_DOWNGRADE   = 4,    /* Downgrade protection (5 checks)       */
    CAT_BLOCKLIST   = 5,    /* Blocklist and driver (4 checks)       */
    CAT_COUNT       = 6
} CHECK_CATEGORY;

/* ----------------------------------------------------------------
 * Individual check result
 *
 * Every check produces one of these. The status field maps to
 * the output module's STATUS_* codes for display coloring.
 * ---------------------------------------------------------------- */
typedef struct _CHECK_RESULT {
    int             id;                             /* 1-38          */
    CHECK_CATEGORY  category;
    char            name[ASSESS_CHECK_NAME_LEN];    /* short label   */
    char            value[ASSESS_CHECK_VALUE_LEN];  /* detail text   */
    int             status;                         /* STATUS_*      */
    int             passed;                         /* 1=ok, 0=fail  */
    int             weight;                         /* score impact  */
    int             critical;                       /* 1=zero-score  */
} CHECK_RESULT;

/* ----------------------------------------------------------------
 * Attack path descriptor
 *
 * Each known attack path is evaluated against the current check
 * results. Viable paths are displayed sorted by difficulty.
 * ---------------------------------------------------------------- */
typedef struct _ATTACK_PATH {
    const char *name;
    const char *description;
    const char *prerequisites;
    const char *tools;
    int         difficulty;         /* 1-5 (1=trivial, 5=expert)   */
    BOOL        viable;             /* based on current state       */
    const char *blocked_by;         /* what prevents this path      */
} ATTACK_PATH;

/* ----------------------------------------------------------------
 * Finding record
 *
 * Findings are generated from failed checks and ordered by
 * severity for the executive summary.
 * ---------------------------------------------------------------- */
typedef struct _ASSESS_FINDING {
    const char *severity;           /* CRITICAL/HIGH/MEDIUM/LOW    */
    char        title[256];
    char        description[1024];
    char        remediation[512];
    int         priority;           /* 1=highest                   */
} ASSESS_FINDING;

/* ----------------------------------------------------------------
 * Full assessment result
 *
 * Returned by vtlzero_assess_run(). Contains every check,
 * the computed score, all evaluated attack paths, and the
 * generated findings list.
 * ---------------------------------------------------------------- */
typedef struct _ASSESS_RESULT {
    /* Check results */
    CHECK_RESULT    checks[ASSESS_MAX_CHECKS];
    int             check_count;

    /* Scoring */
    int             score;              /* 0-100                   */
    VTLZERO_RATING  rating;
    int             category_scores[CAT_COUNT];
    int             category_max[CAT_COUNT];

    /* Attack paths */
    ATTACK_PATH     attacks[ASSESS_MAX_ATTACKS];
    int             attack_count;
    int             viable_count;

    /* Findings */
    ASSESS_FINDING  findings[ASSESS_MAX_FINDINGS];
    int             finding_count;

    /* Metadata */
    int             vbs_running;        /* quick-access flag       */
    int             hvci_enforced;      /* quick-access flag       */
    int             cg_active;          /* quick-access flag       */
    int             secure_boot_on;     /* quick-access flag       */

    /* Extended metadata (R&D checks 34-38) */
    int             kcet_enforced;      /* kCET actually active    */
    int             kdp_pool_active;    /* KDP Pool on 26H2+       */
    int             btr_present;        /* BTR.sys on disk          */
    int             ksld_present;       /* KslD.sys on disk         */
    int             vtrp_supported;     /* VT-rp/HLAT in hardware  */
} ASSESS_RESULT;

/* ----------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------- */

/*
 * vtlzero_assess_full
 *
 * The flagship entry point. Runs all four assessment phases and
 * renders the complete executive report to stdout:
 *
 *   Phase 1: Execute 38 security checks across 6 categories
 *   Phase 2: Calculate weighted security score (0-100)
 *   Phase 3: Enumerate viable attack paths (22 known paths)
 *   Phase 4: Render executive summary with ASCII gauge,
 *            color-coded findings, and remediations
 *
 * Returns the overall security score (0-100).
 * Returns -1 on fatal error (e.g., cannot load ntdll).
 *
 * Output is written to stdout using the output.h display API.
 * Requires Administrator privileges for complete results.
 * Degrades gracefully for unprivileged execution.
 */
int vtlzero_assess_full(void);

/*
 * vtlzero_assess_run
 *
 * Runs phases 1-3 (checks, scoring, attack paths) without
 * rendering output. Populates the ASSESS_RESULT structure
 * for programmatic consumption.
 *
 * Returns 1 on success, 0 on failure.
 */
int vtlzero_assess_run(ASSESS_RESULT *result);

/*
 * vtlzero_assess_display
 *
 * Renders a completed ASSESS_RESULT to stdout (Phase 4).
 * Call after vtlzero_assess_run() to separate collection
 * from display, or use vtlzero_assess_full() for both.
 */
void vtlzero_assess_display(const ASSESS_RESULT *result);

/*
 * vtlzero_assess_rating_name
 *
 * Returns the human-readable label for a rating tier.
 */
const char *vtlzero_assess_rating_name(VTLZERO_RATING rating);

/*
 * vtlzero_assess_category_name
 *
 * Returns the human-readable label for a check category.
 */
const char *vtlzero_assess_category_name(CHECK_CATEGORY cat);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_ASSESS_H */
