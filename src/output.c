/*
 * output.c - Colored Console Output Utility
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * All colored output is performed through the Windows Console API
 * (SetConsoleTextAttribute). ANSI escape sequences are avoided for
 * maximum compatibility with older Windows builds and terminals
 * that have not enabled virtual-terminal processing.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "output.h"

/* ----------------------------------------------------------------
 * Global mode flags (declared extern in output.h)
 * ---------------------------------------------------------------- */
int g_no_color  = 0;
int g_json_mode = 0;

/* ----------------------------------------------------------------
 * Console color constants (Windows Console attributes)
 * ---------------------------------------------------------------- */
#define CLR_DEFAULT  (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE)
#define CLR_RED      (FOREGROUND_RED | FOREGROUND_INTENSITY)
#define CLR_GREEN    (FOREGROUND_GREEN | FOREGROUND_INTENSITY)
#define CLR_YELLOW   (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY)
#define CLR_BLUE     (FOREGROUND_BLUE | FOREGROUND_INTENSITY)
#define CLR_CYAN     (FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY)
#define CLR_WHITE    (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY)
#define CLR_GRAY     (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE)
#define CLR_MAGENTA  (FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY)

#define CLR_BG_RED   (BACKGROUND_RED | FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY)

/* ----------------------------------------------------------------
 * Internal state
 * ---------------------------------------------------------------- */
static HANDLE s_console       = INVALID_HANDLE_VALUE;
static WORD   s_original_attr = CLR_DEFAULT;
static int    s_json_first    = 1;   /* comma guard for JSON array */

/* ----------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------- */

static void set_color(WORD attr)
{
    if (!g_no_color && s_console != INVALID_HANDLE_VALUE) {
        SetConsoleTextAttribute(s_console, attr);
    }
}

static void reset_color(void)
{
    if (!g_no_color && s_console != INVALID_HANDLE_VALUE) {
        SetConsoleTextAttribute(s_console, s_original_attr);
    }
}

static int get_console_width(void)
{
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (s_console != INVALID_HANDLE_VALUE &&
        GetConsoleScreenBufferInfo(s_console, &csbi)) {
        int w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        return (w > 20) ? w : 80;
    }
    return 80;
}

/*
 * json_escape - Escape a string for safe embedding in a JSON value.
 * Handles: " \ \n \r \t
 */
static void json_escape(const char *in, char *out, size_t outsz)
{
    size_t j = 0;
    size_t i;
    if (!in || !out || outsz == 0) return;

    for (i = 0; in[i] != '\0' && j < outsz - 1; i++) {
        switch (in[i]) {
        case '"':
            if (j + 2 < outsz) { out[j++] = '\\'; out[j++] = '"'; }
            break;
        case '\\':
            if (j + 2 < outsz) { out[j++] = '\\'; out[j++] = '\\'; }
            break;
        case '\n':
            if (j + 2 < outsz) { out[j++] = '\\'; out[j++] = 'n'; }
            break;
        case '\r':
            if (j + 2 < outsz) { out[j++] = '\\'; out[j++] = 'r'; }
            break;
        case '\t':
            if (j + 2 < outsz) { out[j++] = '\\'; out[j++] = 't'; }
            break;
        default:
            out[j++] = in[i];
            break;
        }
    }
    out[j] = '\0';
}

/*
 * json_comma - Print a comma separator between JSON array elements.
 * Handles the first-element case (no leading comma).
 */
static void json_comma(void)
{
    if (!s_json_first) {
        printf(",\n");
    }
    s_json_first = 0;
}

/*
 * status_to_indicator - Map a status code to its text indicator.
 */
static const char *status_indicator(int status)
{
    switch (status) {
    case STATUS_SECURE:     return "[+]";
    case STATUS_VULNERABLE: return "[-]";
    case STATUS_PARTIAL:    return "[!]";
    case STATUS_INFO:       return "[*]";
    default:                return "[?]";
    }
}

/*
 * status_to_color - Map a status code to its console color.
 */
static WORD status_color(int status)
{
    switch (status) {
    case STATUS_SECURE:     return CLR_GREEN;
    case STATUS_VULNERABLE: return CLR_RED;
    case STATUS_PARTIAL:    return CLR_YELLOW;
    case STATUS_INFO:       return CLR_CYAN;
    default:                return CLR_GRAY;
    }
}

/*
 * status_to_string - Map a status code to a JSON-friendly string.
 */
static const char *status_string(int status)
{
    switch (status) {
    case STATUS_SECURE:     return "secure";
    case STATUS_VULNERABLE: return "vulnerable";
    case STATUS_PARTIAL:    return "partial";
    case STATUS_INFO:       return "info";
    default:                return "unknown";
    }
}

/*
 * severity_color - Map a severity label to its console color.
 */
static WORD severity_color(const char *severity)
{
    if (!severity) return CLR_GRAY;
    if (_stricmp(severity, "CRITICAL") == 0) return CLR_BG_RED;
    if (_stricmp(severity, "HIGH")     == 0) return CLR_RED;
    if (_stricmp(severity, "MEDIUM")   == 0) return CLR_YELLOW;
    if (_stricmp(severity, "LOW")      == 0) return CLR_CYAN;
    return CLR_GRAY;
}

/* ----------------------------------------------------------------
 * Public API: lifecycle
 * ---------------------------------------------------------------- */

void output_init(void)
{
    CONSOLE_SCREEN_BUFFER_INFO csbi;

    s_console = GetStdHandle(STD_OUTPUT_HANDLE);
    if (s_console != INVALID_HANDLE_VALUE) {
        if (GetConsoleScreenBufferInfo(s_console, &csbi)) {
            s_original_attr = csbi.wAttributes;
        }
    }
}

void output_cleanup(void)
{
    reset_color();
}

/* ----------------------------------------------------------------
 * Public API: display functions
 * ---------------------------------------------------------------- */

void print_banner(void)
{
    if (g_json_mode) return;

    set_color(CLR_CYAN);
    printf("\n");
    printf("  __     _______ _      _____                      \n");
    printf("  \\ \\   / /_   _| |    |__  /  ___  _ __  ___      \n");
    printf("   \\ \\ / /  | | | |      / /  / _ \\| '__|/ _ \\    \n");
    printf("    \\ V /   | | | |___  / /_ |  __/| |  | (_) |   \n");
    printf("     \\_/    |_| |_____|/____|\\___| |_|   \\___/    \n");
    printf("\n");
    reset_color();

    set_color(CLR_GRAY);
    printf("  %s\n", VTLZERO_TAGLINE);
    printf("  %s\n", VTLZERO_COPYRIGHT);
    reset_color();
    printf("\n");
}

void print_header(const char *title)
{
    int width, bar_len, i;
    int title_len;

    if (g_json_mode) return;
    if (!title) return;

    width     = get_console_width();
    title_len = (int)strlen(title);

    /* ===[ TITLE ]======= */
    bar_len = width - title_len - 8;  /* 4 for "===[" + "]" + padding */
    if (bar_len < 4) bar_len = 4;
    if (bar_len > 60) bar_len = 60;

    printf("\n");
    set_color(CLR_WHITE);
    printf("  ===[ ");
    set_color(CLR_CYAN);
    printf("%s", title);
    set_color(CLR_WHITE);
    printf(" ]");
    for (i = 0; i < bar_len; i++) {
        putchar('=');
    }
    reset_color();
    printf("\n\n");
}

void print_status(const char *label, const char *value, int status)
{
    if (!label) label = "";
    if (!value) value = "";

    /* JSON mode: emit a JSON object */
    if (g_json_mode) {
        char j_label[512], j_value[512];
        json_escape(label, j_label, sizeof(j_label));
        json_escape(value, j_value, sizeof(j_value));
        json_comma();
        printf("    {\"type\":\"status\","
               "\"label\":\"%s\","
               "\"value\":\"%s\","
               "\"status\":\"%s\"}",
               j_label, j_value, status_string(status));
        return;
    }

    /* Colored console output */
    {
        int label_len   = (int)strlen(label);
        int value_len   = (int)strlen(value);
        int width       = get_console_width();
        int dot_count;
        int i;

        /* indicator + padding:  "  [+] Label ... Value" */
        printf("  ");
        set_color(status_color(status));
        printf("%s", status_indicator(status));
        reset_color();
        printf(" %s ", label);

        /* dot leaders */
        dot_count = width - label_len - value_len - 10;
        if (dot_count < 3)  dot_count = 3;
        if (dot_count > 50) dot_count = 50;

        set_color(CLR_GRAY);
        for (i = 0; i < dot_count; i++) {
            putchar('.');
        }
        reset_color();

        printf(" ");
        set_color(status_color(status));
        printf("%s", value);
        reset_color();
        printf("\n");
    }
}

void print_finding(const char *severity, const char *title,
                   const char *description)
{
    if (!severity)    severity    = "INFO";
    if (!title)       title       = "";
    if (!description) description = "";

    /* JSON mode */
    if (g_json_mode) {
        char j_sev[64], j_title[512], j_desc[2048];
        json_escape(severity,    j_sev,   sizeof(j_sev));
        json_escape(title,       j_title, sizeof(j_title));
        json_escape(description, j_desc,  sizeof(j_desc));
        json_comma();
        printf("    {\"type\":\"finding\","
               "\"severity\":\"%s\","
               "\"title\":\"%s\","
               "\"description\":\"%s\"}",
               j_sev, j_title, j_desc);
        return;
    }

    /* Colored console output */
    printf("\n");
    printf("  ");
    set_color(severity_color(severity));
    printf("[%s]", severity);
    reset_color();
    printf(" ");
    set_color(CLR_WHITE);
    printf("%s\n", title);
    reset_color();

    /* Word-wrap the description to fit the console width */
    if (description[0] != '\0') {
        int indent = (int)strlen(severity) + 5;  /* align under title */
        int width  = get_console_width();
        int max_line = width - indent - 2;
        const char *p = description;
        int col;

        if (max_line < 20) max_line = 20;
        if (indent > 20)   indent   = 12;

        while (*p != '\0') {
            int i;

            /* print indent */
            for (i = 0; i < indent; i++) putchar(' ');

            set_color(CLR_GRAY);
            col = 0;
            while (*p != '\0' && col < max_line) {
                if (*p == '\n') {
                    p++;
                    break;
                }
                /* word boundary: don't break mid-word if possible */
                if (col > 0 && col >= max_line - 1 && *p != ' ') {
                    /* scan back for space */
                    break;
                }
                putchar(*p);
                p++;
                col++;
            }
            /* skip leading space on next line */
            while (*p == ' ') p++;
            reset_color();
            printf("\n");
        }
    }
    printf("\n");
}

void print_separator(void)
{
    int width, i, bar;

    if (g_json_mode) return;

    width = get_console_width();
    bar   = width - 4;
    if (bar < 10) bar = 10;
    if (bar > 72) bar = 72;

    printf("  ");
    set_color(CLR_GRAY);
    for (i = 0; i < bar; i++) {
        putchar('-');
    }
    reset_color();
    printf("\n");
}

void print_progress(const char *task)
{
    if (!task) task = "";

    if (g_json_mode) {
        char j_task[512];
        json_escape(task, j_task, sizeof(j_task));
        json_comma();
        printf("    {\"type\":\"progress\",\"task\":\"%s\"}", j_task);
        return;
    }

    printf("  ");
    set_color(CLR_CYAN);
    printf("[*]");
    reset_color();
    printf(" %s...\n", task);
}

void print_table_header(const char **columns, int count)
{
    int width, col_width, i, j;

    if (!columns || count <= 0) return;
    if (g_json_mode) return;

    width     = get_console_width();
    col_width = (width - 4) / count;
    if (col_width < 8)  col_width = 8;
    if (col_width > 30) col_width = 30;

    /* Column names */
    printf("  ");
    set_color(CLR_WHITE);
    for (i = 0; i < count; i++) {
        int len = (int)strlen(columns[i]);
        int pad = col_width - len;
        if (pad < 1) pad = 1;
        printf("%s", columns[i]);
        for (j = 0; j < pad; j++) putchar(' ');
    }
    reset_color();
    printf("\n");

    /* Underline */
    printf("  ");
    set_color(CLR_GRAY);
    for (i = 0; i < count; i++) {
        int bar = col_width - 2;
        if (bar < 4) bar = 4;
        for (j = 0; j < bar; j++) putchar('-');
        printf("  ");
    }
    reset_color();
    printf("\n");
}

void print_table_row(const char **values, int count)
{
    int width, col_width, i, j;

    if (!values || count <= 0) return;

    if (g_json_mode) {
        json_comma();
        printf("    {\"type\":\"table_row\",\"cells\":[");
        for (i = 0; i < count; i++) {
            char j_val[512];
            json_escape(values[i] ? values[i] : "", j_val, sizeof(j_val));
            if (i > 0) printf(",");
            printf("\"%s\"", j_val);
        }
        printf("]}");
        return;
    }

    width     = get_console_width();
    col_width = (width - 4) / count;
    if (col_width < 8)  col_width = 8;
    if (col_width > 30) col_width = 30;

    printf("  ");
    for (i = 0; i < count; i++) {
        const char *val = values[i] ? values[i] : "";
        int len = (int)strlen(val);
        int pad = col_width - len;
        if (pad < 1) pad = 1;

        set_color(CLR_GRAY);
        printf("%s", val);
        for (j = 0; j < pad; j++) putchar(' ');
        reset_color();
    }
    printf("\n");
}

/* ----------------------------------------------------------------
 * Public API: JSON envelope
 * ---------------------------------------------------------------- */

void json_begin(const char *command)
{
    char j_cmd[128];
    if (!g_json_mode) return;
    if (!command) command = "unknown";
    json_escape(command, j_cmd, sizeof(j_cmd));
    printf("{\"vtlzero\":{\"version\":\"%s\",\"command\":\"%s\",\"results\":[\n",
           VTLZERO_VERSION, j_cmd);
    s_json_first = 1;
}

void json_end(double elapsed_ms)
{
    if (!g_json_mode) return;
    printf("\n  ],\"elapsed_ms\":%.1f}}\n", elapsed_ms);
}
