/*
 * output.h - Colored Console Output Utility
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Provides colored console output using the Windows Console API
 * (SetConsoleTextAttribute), with support for --no-color plain text
 * and --json machine-readable output modes.
 */

#ifndef VTLZERO_OUTPUT_H
#define VTLZERO_OUTPUT_H

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------
 * Version and branding
 * ---------------------------------------------------------------- */
#define VTLZERO_VERSION   "3.0.0"
#define VTLZERO_COPYRIGHT "Copyright (c) 2024-2026 VTLZero Project"
#define VTLZERO_TAGLINE   "VTLZero v" VTLZERO_VERSION " | VBS Security Assessment Framework"

/* ----------------------------------------------------------------
 * Status indicator codes for print_status()
 * ---------------------------------------------------------------- */
#define STATUS_SECURE      0   /* Green  [+]  secure / enabled      */
#define STATUS_VULNERABLE  1   /* Red    [-]  vulnerable / disabled  */
#define STATUS_PARTIAL     2   /* Yellow [!]  partial / degraded     */
#define STATUS_INFO        3   /* Blue   [*]  informational          */

/* ----------------------------------------------------------------
 * Safe string formatting
 *
 * MSVC's _snprintf does NOT null-terminate on truncation.
 * Use SAFE_SNPRINTF everywhere instead to guarantee termination.
 * ---------------------------------------------------------------- */
#define SAFE_SNPRINTF(buf, fmt, ...) \
    do { \
        _snprintf((buf), sizeof(buf) - 1, (fmt), ##__VA_ARGS__); \
        (buf)[sizeof(buf) - 1] = '\0'; \
    } while (0)

/* ----------------------------------------------------------------
 * Global output mode flags
 *
 * Set these BEFORE calling output_init(). They are declared here
 * and defined in output.c.
 * ---------------------------------------------------------------- */
extern int g_no_color;    /* 1 = plain text, no color escapes      */
extern int g_json_mode;   /* 1 = JSON output for automation        */

/* ----------------------------------------------------------------
 * Lifecycle
 * ---------------------------------------------------------------- */

/*
 * output_init - Initialize the output subsystem.
 * Captures the console handle and saves the original text attributes
 * so they can be restored on cleanup.
 */
void output_init(void);

/*
 * output_cleanup - Restore original console attributes.
 * Call once before program exit.
 */
void output_cleanup(void);

/* ----------------------------------------------------------------
 * Display functions
 * ---------------------------------------------------------------- */

/*
 * print_banner - Render the VTLZero ASCII art banner, version line,
 * and copyright. Suppressed in JSON mode.
 */
void print_banner(void);

/*
 * print_header - Section header with decorative border.
 *
 *   ===[ SECTION TITLE ]===========================
 */
void print_header(const char *title);

/*
 * print_status - Single status line with a colored indicator.
 *
 *   [+] Label .......................... Value   (STATUS_SECURE)
 *   [-] Label .......................... Value   (STATUS_VULNERABLE)
 *   [!] Label .......................... Value   (STATUS_PARTIAL)
 *   [*] Label .......................... Value   (STATUS_INFO)
 *
 * In JSON mode, emits a JSON object on a single line.
 */
void print_status(const char *label, const char *value, int status);

/*
 * print_finding - Finding card with severity, title, description.
 *
 *   [CRITICAL] HVCI not enforced
 *              Hypervisor Code Integrity is disabled, allowing
 *              unsigned kernel drivers to load.
 *
 * severity: "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
 */
void print_finding(const char *severity, const char *title,
                   const char *description);

/*
 * print_separator - Horizontal divider line.
 */
void print_separator(void);

/*
 * print_progress - Progress indicator for long-running tasks.
 *
 *   [*] Running VBS enumeration...
 */
void print_progress(const char *task);

/*
 * print_table_header - Render column headers for a data table.
 * columns:  array of header strings
 * count:    number of columns
 */
void print_table_header(const char **columns, int count);

/*
 * print_table_row - Render one data row aligned to the table header.
 * values:  array of cell strings
 * count:   number of cells (should match the header count)
 */
void print_table_row(const char **values, int count);

/* ----------------------------------------------------------------
 * JSON helpers (used by main.c to wrap output)
 * ---------------------------------------------------------------- */

/*
 * json_begin - Print the opening JSON envelope.
 * Call once before any print_status / print_finding calls.
 */
void json_begin(const char *command);

/*
 * json_end - Print the closing JSON envelope.
 * elapsed_ms: total execution time in milliseconds.
 */
void json_end(double elapsed_ms);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_OUTPUT_H */
