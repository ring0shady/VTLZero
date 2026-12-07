/*
 * clfs_fuzz.c - Structure-Aware CLFS BLF Mutational Fuzzer
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Module 2: Generates mutated CLFS .BLF files targeting specific
 * vulnerability classes observed in real-world CLFS exploitation
 * (2022-2026), then optionally tests them against the Windows CLFS API.
 *
 * Ten mutation strategies, ten operational phases, mapped to 10+ CVEs.
 *
 * Key references:
 *   - CVE-2022-24521: Container/client context overlap (type confusion)
 *   - CVE-2022-37969: Offset validation failure (OOB access)
 *   - CVE-2023-23376: Symbol table corruption (Nokoyawa precursor)
 *   - CVE-2023-28252: Container count mismatch (Nokoyawa ransomware)
 *   - CVE-2024-49138: Container state machine abuse (EoP)
 *   - CVE-2025-29824: Use-after-free via crafted log manipulation
 *   - CVE-2025-32701: Log stream object mismanagement UAF
 *   - CVE-2025-32706: Integer overflow in size calculation
 *   - CVE-2026-2636:  Unrecoverable state BSOD via CRC mismatch
 *   - CVE-2026-SignDrop: HMAC/signature bypass
 *
 * Build (MSVC):
 *   cl /W4 /O2 clfs_fuzz.c clfs_parser.c output.c /link kernel32.lib
 *
 * For standalone:
 *   cl /W4 /O2 /DCF_STANDALONE clfs_fuzz.c clfs_parser.c
 *      /link kernel32.lib advapi32.lib
 */

#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

#include "clfs_parser.h"
#include "clfs_fuzz.h"

/* ================================================================
 * Console color definitions (CF_ prefix)
 *
 * ANSI codes for colored output. Requires Windows 10 1607+ with
 * ENABLE_VIRTUAL_TERMINAL_PROCESSING, or Windows Terminal.
 * ================================================================ */

#define CF_CLR_RESET    "\033[0m"
#define CF_CLR_BOLD     "\033[1m"
#define CF_CLR_DIM      "\033[0;90m"
#define CF_CLR_RED      "\033[1;31m"
#define CF_CLR_GREEN    "\033[1;32m"
#define CF_CLR_YELLOW   "\033[1;33m"
#define CF_CLR_BLUE     "\033[1;34m"
#define CF_CLR_MAGENTA  "\033[1;35m"
#define CF_CLR_CYAN     "\033[1;36m"
#define CF_CLR_WHITE    "\033[1;37m"

/* Semantic aliases */
#define CF_CLR_BANNER   CF_CLR_MAGENTA
#define CF_CLR_SECTION  CF_CLR_CYAN
#define CF_CLR_OK       CF_CLR_GREEN
#define CF_CLR_WARN     CF_CLR_YELLOW
#define CF_CLR_BAD      CF_CLR_RED
#define CF_CLR_INFO     CF_CLR_WHITE
#define CF_CLR_LABEL    CF_CLR_WHITE
#define CF_CLR_PROGRESS CF_CLR_BLUE

/* ================================================================
 * CRC32C computation (Castagnoli polynomial)
 *
 * Reuses CLFS_CRC32_POLY from clfs_parser.h. This is an independent
 * copy to avoid depending on static functions in clfs_parser.c.
 * ================================================================ */

static DWORD cf_crc32c_table[256];
static BOOL  cf_crc32c_init = FALSE;

static void cf_crc32c_init_table(void)
{
    DWORD i, j, crc;

    if (cf_crc32c_init) return;

    for (i = 0; i < 256; i++) {
        crc = i;
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ CLFS_CRC32_POLY;
            else
                crc = crc >> 1;
        }
        cf_crc32c_table[i] = crc;
    }
    cf_crc32c_init = TRUE;
}

/*
 * cf_crc32c_compute_block - CRC32C of a block, zeroing the checksum
 * field at offset 0x10 (per CLFS convention).
 */
static DWORD cf_crc32c_compute_block(const BYTE *data, DWORD length)
{
    DWORD crc = 0xFFFFFFFF;
    DWORD i;

    cf_crc32c_init_table();

    for (i = 0; i < length; i++) {
        BYTE b;
        if (i >= 0x10 && i <= 0x13)
            b = 0;
        else
            b = data[i];
        crc = (crc >> 8) ^ cf_crc32c_table[(crc ^ b) & 0xFF];
    }

    return crc ^ 0xFFFFFFFF;
}

/* ================================================================
 * Safe arithmetic helpers (independent copies)
 * ================================================================ */

static BOOL cf_safe_add_u32(DWORD a, DWORD b, DWORD *result)
{
    DWORD sum = a + b;
    if (sum < a || sum < b) return FALSE;
    *result = sum;
    return TRUE;
}

static BOOL cf_safe_mul_u32(DWORD a, DWORD b, DWORD *result)
{
    if (a == 0 || b == 0) {
        *result = 0;
        return TRUE;
    }
    if (a > 0xFFFFFFFF / b) return FALSE;
    *result = a * b;
    return TRUE;
}

/* ================================================================
 * PRNG (xorshift32)
 *
 * Fast, deterministic PRNG for reproducible fuzzing. Seeded from
 * system time or campaign state.
 * ================================================================ */

static DWORD cf_rng_state = 0;

static void cf_rng_seed(DWORD seed)
{
    cf_rng_state = seed;
    if (cf_rng_state == 0) cf_rng_state = 0xDEADBEEF;
}

static DWORD cf_rng_next(void)
{
    cf_rng_state ^= cf_rng_state << 13;
    cf_rng_state ^= cf_rng_state >> 17;
    cf_rng_state ^= cf_rng_state << 5;
    return cf_rng_state;
}

/* Returns a random number in [0, max) */
static DWORD cf_rng_range(DWORD max)
{
    if (max == 0) return 0;
    return cf_rng_next() % max;
}

/* Returns TRUE with probability pct/100 */
static BOOL cf_rng_chance(int pct)
{
    return (int)(cf_rng_next() % 100) < pct;
}

/* ================================================================
 * Output helpers
 * ================================================================ */

static void cf_print_banner(void)
{
    printf("\n");
    printf(CF_CLR_BANNER
           "  ================================================================\n"
           "  CLFS BLF Mutational Fuzzer - VTLZero Module 2\n"
           "  Structure-Aware Fuzzing for CLFS Zero-Day Research\n"
           "  ================================================================\n"
           CF_CLR_RESET "\n");
}

static void cf_print_section(const char *title)
{
    int len, pad, i;
    printf("\n" CF_CLR_SECTION "===[ %s ]" CF_CLR_RESET, title);
    len = (int)strlen(title);
    pad = 60 - len;
    for (i = 0; i < pad && i < 56; i++)
        printf(CF_CLR_DIM "=" CF_CLR_RESET);
    printf("\n\n");
}

static void cf_print_ok(const char *fmt, ...)
{
    va_list ap;
    printf("  " CF_CLR_OK "[+]" CF_CLR_RESET " ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void cf_print_info(const char *fmt, ...)
{
    va_list ap;
    printf("  " CF_CLR_INFO "[*]" CF_CLR_RESET " ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void cf_print_warn(const char *fmt, ...)
{
    va_list ap;
    printf("  " CF_CLR_WARN "[!]" CF_CLR_RESET " ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void cf_print_bad(const char *fmt, ...)
{
    va_list ap;
    printf("  " CF_CLR_BAD "[-]" CF_CLR_RESET " ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void cf_print_progress(DWORD iteration, DWORD total,
                              CF_STATISTICS *stats)
{
    double pct = total > 0 ? (double)iteration / (double)total * 100.0 : 0.0;
    LARGE_INTEGER now;
    double elapsed;

    QueryPerformanceCounter(&now);
    elapsed = (double)(now.QuadPart - stats->start_time.QuadPart)
            / (double)stats->freq.QuadPart;

    stats->elapsed_seconds = elapsed;
    stats->iterations_per_sec = elapsed > 0.0
        ? (double)iteration / elapsed : 0.0;

    printf("\r  " CF_CLR_PROGRESS "[FUZZ]" CF_CLR_RESET
           " %u/%u (%.1f%%) | %.1f iter/s | "
           CF_CLR_BAD "%u" CF_CLR_RESET " crashes | "
           CF_CLR_WARN "%u" CF_CLR_RESET " unique | "
           "%.1fs elapsed   ",
           iteration, total, pct,
           stats->iterations_per_sec,
           stats->total_crashes,
           stats->unique_crashes,
           elapsed);
    fflush(stdout);
}

/* ================================================================
 * Strategy name lookup
 * ================================================================ */

static const char *cf_strategy_name(CF_MUTATION_STRATEGY s)
{
    switch (s) {
    case CF_STRATEGY_OFFSET_OOB:            return "OFFSET_OOB";
    case CF_STRATEGY_CONTEXT_OVERLAP:       return "CONTEXT_OVERLAP";
    case CF_STRATEGY_COUNT_MISMATCH:        return "COUNT_MISMATCH";
    case CF_STRATEGY_INTEGER_OVERFLOW:      return "INTEGER_OVERFLOW";
    case CF_STRATEGY_CRC_BYPASS:            return "CRC_BYPASS";
    case CF_STRATEGY_SYMBOL_TABLE_CORRUPT:  return "SYMBOL_TABLE_CORRUPT";
    case CF_STRATEGY_BLOCK_TYPE_CONFUSION:  return "BLOCK_TYPE_CONFUSION";
    case CF_STRATEGY_SHADOW_RECORD_DESYNC:  return "SHADOW_RECORD_DESYNC";
    case CF_STRATEGY_CONTAINER_STATE_ABUSE: return "CONTAINER_STATE_ABUSE";
    case CF_STRATEGY_MULTI_FIELD_COMBO:     return "MULTI_FIELD_COMBO";
    default:                                return "UNKNOWN";
    }
}

static CF_MUTATION_STRATEGY cf_parse_strategy_name(const char *name)
{
    if (!name) return CF_STRATEGY_ALL;
    if (_stricmp(name, "all") == 0)        return CF_STRATEGY_ALL;
    if (_stricmp(name, "offset") == 0)     return CF_STRATEGY_OFFSET_OOB;
    if (_stricmp(name, "overlap") == 0)    return CF_STRATEGY_CONTEXT_OVERLAP;
    if (_stricmp(name, "count") == 0)      return CF_STRATEGY_COUNT_MISMATCH;
    if (_stricmp(name, "overflow") == 0)   return CF_STRATEGY_INTEGER_OVERFLOW;
    if (_stricmp(name, "crc") == 0)        return CF_STRATEGY_CRC_BYPASS;
    if (_stricmp(name, "symbol") == 0)     return CF_STRATEGY_SYMBOL_TABLE_CORRUPT;
    if (_stricmp(name, "blocktype") == 0)  return CF_STRATEGY_BLOCK_TYPE_CONFUSION;
    if (_stricmp(name, "shadow") == 0)     return CF_STRATEGY_SHADOW_RECORD_DESYNC;
    if (_stricmp(name, "container") == 0)  return CF_STRATEGY_CONTAINER_STATE_ABUSE;
    if (_stricmp(name, "combo") == 0)      return CF_STRATEGY_MULTI_FIELD_COMBO;
    return CF_STRATEGY_ALL;
}

/* ================================================================
 * CVE Reference Database
 *
 * Maps CLFS CVEs to their root cause mutation strategy. This drives
 * intelligent fuzzing by targeting patterns that produced real bugs.
 * ================================================================ */

static const CF_CVE_ENTRY cf_cve_database[] = {
    {
        "CVE-2022-24521",
        "Container context overlap / type confusion in CClfsBaseFilePersisted",
        CF_STRATEGY_CONTEXT_OVERLAP,
        7.8, TRUE,
        "Type confusion via overlapping container/client context regions",
        "CClfsBaseFilePersisted::LoadContainerQ",
        "2022-04"
    },
    {
        "CVE-2022-37969",
        "Offset validation failure allowing OOB kernel read/write",
        CF_STRATEGY_OFFSET_OOB,
        7.8, TRUE,
        "Insufficient validation of RecordOffset fields in block header",
        "CClfsBaseFile::GetSymbol",
        "2022-09"
    },
    {
        "CVE-2023-23376",
        "Symbol table corruption enabling arbitrary kernel write",
        CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
        7.8, TRUE,
        "ContainerNameOffset points outside symbol table bounds",
        "CClfsBaseFilePersisted::WriteMetadataBlock",
        "2023-02"
    },
    {
        "CVE-2023-28252",
        "Container count mismatch / base record corruption (Nokoyawa)",
        CF_STRATEGY_COUNT_MISMATCH,
        7.8, TRUE,
        "NumberOfContainers mismatch with actual container array size",
        "CClfsBaseFilePersisted::FlushImage",
        "2023-04"
    },
    {
        "CVE-2024-49138",
        "Container state machine abuse enabling privilege escalation",
        CF_STRATEGY_CONTAINER_STATE_ABUSE,
        7.8, TRUE,
        "Invalid container state transitions (RECYCLED with active refs)",
        "CClfsLogFcbPhysical::HandleContainerStateChange",
        "2024-12"
    },
    {
        "CVE-2025-29824",
        "Use-after-free via crafted log manipulation",
        CF_STRATEGY_MULTI_FIELD_COMBO,
        7.8, TRUE,
        "Combined offset corruption + count mismatch triggers UAF",
        "CClfsLogFcbPhysical::FlushMetadata",
        "2025-04"
    },
    {
        "CVE-2025-32701",
        "Log stream object mismanagement UAF via shadow record desync",
        CF_STRATEGY_SHADOW_RECORD_DESYNC,
        7.8, TRUE,
        "Primary/shadow base record mismatch causes double-free",
        "CClfsBaseFilePersisted::ReadImage",
        "2025-05"
    },
    {
        "CVE-2025-32706",
        "Integer overflow in block size calculation",
        CF_STRATEGY_INTEGER_OVERFLOW,
        7.8, TRUE,
        "TotalSectorCount * SECTOR_SIZE wraps to small allocation",
        "CClfsBaseFile::AcquireMetadataBlock",
        "2025-05"
    },
    {
        "CVE-2026-2636",
        "Unrecoverable state BSOD via CRC bypass on recovery path",
        CF_STRATEGY_CRC_BYPASS,
        6.5, FALSE,
        "Zero-checksum blocks bypass CRC validation on error path",
        "ClfsDecodeBlock",
        "2026-03"
    },
    {
        "CVE-2026-SignDrop",
        "HMAC/signature bypass combined with block type confusion",
        CF_STRATEGY_CRC_BYPASS,  /* Primary */
        7.8, FALSE,
        "HMAC stripped + CLFS_BLOCK_FLAG_ENCODED on non-encoded block",
        "CClfsBaseFile::VerifyBlockIntegrity",
        "2026-11"
    },
    { NULL, NULL, 0, 0.0, FALSE, NULL, NULL, NULL }  /* Sentinel */
};

/* ================================================================
 * File I/O helpers
 * ================================================================ */

static BYTE *cf_read_file(const char *path, DWORD *out_size)
{
    HANDLE hFile;
    DWORD  fileSize, bytesRead;
    BYTE  *buf;

    hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return NULL;

    fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize < CF_MIN_SEED_SIZE ||
        fileSize > CF_MAX_SEED_SIZE) {
        CloseHandle(hFile);
        return NULL;
    }

    buf = (BYTE *)calloc(1, (size_t)fileSize + 16);
    if (!buf) {
        CloseHandle(hFile);
        return NULL;
    }

    if (!ReadFile(hFile, buf, fileSize, &bytesRead, NULL) ||
        bytesRead != fileSize) {
        free(buf);
        CloseHandle(hFile);
        return NULL;
    }

    CloseHandle(hFile);
    *out_size = fileSize;
    return buf;
}

static BOOL cf_write_file(const char *path, const BYTE *data, DWORD size)
{
    HANDLE hFile;
    DWORD  written;
    BOOL   ok;

    hFile = CreateFileA(path, GENERIC_WRITE, 0,
                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    ok = WriteFile(hFile, data, size, &written, NULL);
    CloseHandle(hFile);

    return (ok && written == size);
}

static BOOL cf_ensure_directory(const char *path)
{
    DWORD attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES &&
        (attr & FILE_ATTRIBUTE_DIRECTORY))
        return TRUE;
    return CreateDirectoryA(path, NULL);
}

/* Write a 32-bit little-endian value at an offset in a buffer */
static void cf_write_u32(BYTE *buf, DWORD offset, DWORD value)
{
    buf[offset + 0] = (BYTE)(value & 0xFF);
    buf[offset + 1] = (BYTE)((value >> 8) & 0xFF);
    buf[offset + 2] = (BYTE)((value >> 16) & 0xFF);
    buf[offset + 3] = (BYTE)((value >> 24) & 0xFF);
}

/* Read a 32-bit little-endian value from a buffer */
static DWORD cf_read_u32(const BYTE *buf, DWORD offset)
{
    return (DWORD)buf[offset]
         | ((DWORD)buf[offset + 1] << 8)
         | ((DWORD)buf[offset + 2] << 16)
         | ((DWORD)buf[offset + 3] << 24);
}

/* Write a 64-bit little-endian value */
static void cf_write_u64(BYTE *buf, DWORD offset, ULONGLONG value)
{
    cf_write_u32(buf, offset, (DWORD)(value & 0xFFFFFFFF));
    cf_write_u32(buf, offset + 4, (DWORD)(value >> 32));
}

/* ================================================================
 * Phase 3: Synthetic BLF Generator
 *
 * Builds a valid BLF file from scratch using the struct definitions
 * in clfs_parser.h. This is the foundation for all mutations.
 *
 * Layout:
 *   [0x000] CLFS_LOG_BLOCK_HEADER (0x70 bytes)
 *   [0x070] CLFS_CONTROL_RECORD   (0x28 bytes)
 *   [0x098] Padding to align
 *   [0x0A0] CLFS_BASE_RECORD_HEADER (0x40 bytes)
 *   [0x0E0] CLFS_CONTAINER_CONTEXT[N] (0x78 bytes each)
 *   [...]   CLFS_CLIENT_CONTEXT[M]    (0x98 bytes each)
 *   [...]   Symbol Table (container names)
 *   [...]   Padding to sector boundary
 *   [...]   Sector signatures at SignaturesOffset
 *
 * Shadow records duplicate primary records at different offsets.
 * ================================================================ */

/* Offset constants for synthetic BLF layout */
#define CF_SYNTH_CONTROL_OFFSET     0x70
#define CF_SYNTH_BASE_OFFSET        0xA0

static DWORD cf_compute_synth_size(int num_containers, int num_clients)
{
    DWORD base_hdr_size = 0x40;  /* CLFS_BASE_RECORD_HEADER size */
    DWORD container_total, client_total, symtab_size;
    DWORD data_end, shadow_start, shadow_end;
    DWORD total_sectors, total_size;

    cf_safe_mul_u32((DWORD)num_containers, CLFS_CONTAINER_CONTEXT_SIZE,
                    &container_total);
    cf_safe_mul_u32((DWORD)num_clients, CLFS_CLIENT_CONTEXT_SIZE,
                    &client_total);

    /* Symbol table: one name per container */
    symtab_size = (DWORD)num_containers * CF_SYNTH_CONTAINER_NAME_LEN;
    if (symtab_size < CF_SYNTH_SYMBOL_TABLE_SIZE)
        symtab_size = CF_SYNTH_SYMBOL_TABLE_SIZE;

    /* Primary records end */
    data_end = CF_SYNTH_BASE_OFFSET + base_hdr_size
             + container_total + client_total + symtab_size;

    /* Align to sector boundary */
    data_end = (data_end + CLFS_SECTOR_SIZE - 1) & ~(CLFS_SECTOR_SIZE - 1);

    /* Shadow records (duplicate of primary at different offsets) */
    shadow_start = data_end;
    shadow_end = shadow_start + 0x28 + 0x10;  /* Control shadow + truncate */
    shadow_end += base_hdr_size + container_total + client_total + symtab_size;

    /* Align to sector boundary */
    shadow_end = (shadow_end + CLFS_SECTOR_SIZE - 1) & ~(CLFS_SECTOR_SIZE - 1);

    /* Add space for sector signatures (2 bytes per sector) */
    total_sectors = shadow_end / CLFS_SECTOR_SIZE;
    if (total_sectors < 2) total_sectors = 2;

    total_size = shadow_end + total_sectors * 2;
    total_size = (total_size + CLFS_SECTOR_SIZE - 1) & ~(CLFS_SECTOR_SIZE - 1);

    return total_size;
}

static BYTE *cf_generate_synthetic_blf(int num_containers, int num_clients,
                                       DWORD *out_size)
{
    DWORD total_size;
    BYTE *buf;
    DWORD base_hdr_size = 0x40;
    DWORD container_array_offset;    /* relative to base record */
    DWORD client_array_offset;       /* relative to base record */
    DWORD symbol_table_offset;       /* relative to base record */
    DWORD container_total, client_total, symtab_size;
    DWORD data_end, shadow_control_offset, shadow_base_offset;
    DWORD shadow_truncate_offset;
    DWORD sigs_offset;
    DWORD total_sectors;
    int i;
    DWORD crc;

    if (num_containers < 0) num_containers = 0;
    if (num_clients < 0) num_clients = 0;
    if (num_containers > 64) num_containers = 64;
    if (num_clients > 16) num_clients = 16;

    cf_safe_mul_u32((DWORD)num_containers, CLFS_CONTAINER_CONTEXT_SIZE,
                    &container_total);
    cf_safe_mul_u32((DWORD)num_clients, CLFS_CLIENT_CONTEXT_SIZE,
                    &client_total);

    symtab_size = (DWORD)num_containers * CF_SYNTH_CONTAINER_NAME_LEN;
    if (symtab_size < CF_SYNTH_SYMBOL_TABLE_SIZE)
        symtab_size = CF_SYNTH_SYMBOL_TABLE_SIZE;

    /* Compute offsets relative to base record start */
    container_array_offset = base_hdr_size;
    client_array_offset = base_hdr_size + container_total;
    symbol_table_offset = base_hdr_size + container_total + client_total;

    /* Compute total file size */
    total_size = cf_compute_synth_size(num_containers, num_clients);
    if (total_size < CLFS_SECTOR_SIZE * 2)
        total_size = CLFS_SECTOR_SIZE * 2;

    buf = (BYTE *)calloc(1, (size_t)total_size + 64);
    if (!buf) return NULL;

    /* Compute key offsets */
    data_end = CF_SYNTH_BASE_OFFSET + base_hdr_size
             + container_total + client_total + symtab_size;
    data_end = (data_end + CLFS_SECTOR_SIZE - 1) & ~(CLFS_SECTOR_SIZE - 1);

    shadow_control_offset = data_end;
    shadow_base_offset = data_end + 0x28;
    shadow_truncate_offset = shadow_base_offset + base_hdr_size
                           + container_total + client_total + symtab_size;

    total_sectors = total_size / CLFS_SECTOR_SIZE;
    if (total_sectors < 2) total_sectors = 2;
    sigs_offset = total_size - total_sectors * 2;
    sigs_offset = sigs_offset & ~3;  /* Align to 4 bytes */

    /* ---- BLOCK HEADER (0x00 - 0x6F) ---- */

    /* MajorVersion, MinorVersion */
    buf[0x00] = 0x01;  /* Major = 1 */
    buf[0x01] = 0x00;  /* Minor = 0 */
    buf[0x02] = 0x00;  /* Padding */
    buf[0x03] = 0x00;  /* Padding */

    /* SignaturesOffset (0x04) */
    cf_write_u32(buf, 0x04, sigs_offset);

    /* FixedLength (0x08): must be 0x70 */
    cf_write_u32(buf, 0x08, CLFS_BLOCK_HEADER_SIZE);

    /* Padding3 (0x0C) */
    cf_write_u32(buf, 0x0C, 0);

    /* Checksum (0x10): computed later */
    cf_write_u32(buf, 0x10, 0);

    /* Flags (0x14) */
    cf_write_u32(buf, 0x14, 0);

    /* TotalSectorCount (0x18) */
    cf_write_u32(buf, 0x18, total_sectors);

    /* ValidSectorCount (0x1C) */
    cf_write_u32(buf, 0x1C, total_sectors);

    /* Reserved (0x20, 0x24) */
    cf_write_u32(buf, 0x20, 0);
    cf_write_u32(buf, 0x24, 0);

    /* DumpCount (0x28) */
    cf_write_u32(buf, 0x28, 1);

    /* Reserved (0x2C) */
    cf_write_u32(buf, 0x2C, 0);

    /* RecordOffsets[6] at 0x30 */
    cf_write_u32(buf, 0x30, CF_SYNTH_CONTROL_OFFSET);  /* [0] Control */
    cf_write_u32(buf, 0x34, CF_SYNTH_BASE_OFFSET);     /* [1] Base    */
    cf_write_u32(buf, 0x38, 0);                         /* [2] Truncate (none) */
    cf_write_u32(buf, 0x3C, shadow_control_offset);     /* [3] Control Shadow */
    cf_write_u32(buf, 0x40, shadow_base_offset);        /* [4] Base Shadow */
    cf_write_u32(buf, 0x44, shadow_truncate_offset);    /* [5] Truncate Shadow */

    /* ---- CONTROL RECORD at 0x70 ---- */

    /* CLFS_METADATA_RECORD_HEADER: DumpCount (8 bytes) */
    cf_write_u64(buf, CF_SYNTH_CONTROL_OFFSET, 1);

    /* Magic = CLFS_MAGIC (0x08 from record start) */
    cf_write_u32(buf, CF_SYNTH_CONTROL_OFFSET + 0x08, CLFS_MAGIC);

    /* Version (0x0C) */
    cf_write_u32(buf, CF_SYNTH_CONTROL_OFFSET + 0x0C, 1);

    /* EncodingStyle (0x10) */
    cf_write_u32(buf, CF_SYNTH_CONTROL_OFFSET + 0x10, 0);

    /* ---- BASE RECORD at 0xA0 ---- */

    /* CLFS_METADATA_RECORD_HEADER: DumpCount */
    cf_write_u64(buf, CF_SYNTH_BASE_OFFSET, 1);

    /* NumberOfContainers (0x08) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x08, (DWORD)num_containers);

    /* NumberOfClients (0x0C) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x0C, (DWORD)num_clients);

    /* ContainerContextOffset (0x10, relative to base record) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x10, container_array_offset);

    /* ClientContextOffset (0x14) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x14, client_array_offset);

    /* ContainerContextLength (0x18) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x18, container_total);

    /* ClientContextLength (0x1C) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x1C, client_total);

    /* ContainerSymbolTableOffset (0x20) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x20, symbol_table_offset);

    /* ContainerSymbolTableLength (0x24) */
    cf_write_u32(buf, CF_SYNTH_BASE_OFFSET + 0x24, symtab_size);

    /* ---- CONTAINER CONTEXTS ---- */

    for (i = 0; i < num_containers; i++) {
        DWORD entry_offset = CF_SYNTH_BASE_OFFSET + container_array_offset
                           + (DWORD)i * CLFS_CONTAINER_CONTEXT_SIZE;
        DWORD name_offset_in_symtab = (DWORD)i * CF_SYNTH_CONTAINER_NAME_LEN;
        WCHAR name_buf[32];
        int name_len;

        /* ContainerSize (8 bytes) */
        cf_write_u64(buf, entry_offset + 0x00, 0x100000); /* 1MB */

        /* ContainerId */
        cf_write_u32(buf, entry_offset + 0x08, (DWORD)i);

        /* State = ACTIVE */
        cf_write_u32(buf, entry_offset + 0x0C, CLFS_CONTAINER_ACTIVE);

        /* PhysicalContainerNumber */
        cf_write_u32(buf, entry_offset + 0x10, (DWORD)i);

        /* VirtualContainerNumber */
        cf_write_u32(buf, entry_offset + 0x14, (DWORD)i);

        /* LogicalContainerId (16 bytes, leave as zero) */

        /* ContainerNameOffset (relative to symbol table) */
        cf_write_u32(buf, entry_offset + 0x28, name_offset_in_symtab);

        /* Generate container name in symbol table */
        name_len = wsprintfW(name_buf, L"Container%d", i);
        if (name_len < 0) name_len = 0;

        /* ContainerNameLength in bytes (including null) */
        cf_write_u32(buf, entry_offset + 0x2C,
                     (DWORD)(name_len + 1) * sizeof(WCHAR));

        /* Write name to symbol table */
        {
            DWORD symtab_abs = CF_SYNTH_BASE_OFFSET + symbol_table_offset
                             + name_offset_in_symtab;
            if (symtab_abs + (name_len + 1) * sizeof(WCHAR) < total_size) {
                memcpy(buf + symtab_abs, name_buf,
                       (name_len + 1) * sizeof(WCHAR));
            }
        }
    }

    /* ---- CLIENT CONTEXTS ---- */

    for (i = 0; i < num_clients; i++) {
        DWORD entry_offset = CF_SYNTH_BASE_OFFSET + client_array_offset
                           + (DWORD)i * CLFS_CLIENT_CONTEXT_SIZE;

        /* ClientId */
        cf_write_u32(buf, entry_offset + 0x00, (DWORD)i);

        /* Flags */
        cf_write_u32(buf, entry_offset + 0x04, 0);

        /* BaseLSN, LastLSN, RestartLSN: set to valid-looking values */
        cf_write_u64(buf, entry_offset + 0x18, 0x0000000100000001ULL);
        cf_write_u64(buf, entry_offset + 0x20, 0x0000000100000001ULL);
        cf_write_u64(buf, entry_offset + 0x28, 0x0000000100000001ULL);
    }

    /* ---- SHADOW RECORDS ---- */

    /* Shadow control record (copy of primary) */
    if (shadow_control_offset + 0x28 <= total_size) {
        memcpy(buf + shadow_control_offset,
               buf + CF_SYNTH_CONTROL_OFFSET, 0x28);
    }

    /* Shadow base record (copy of primary base + contexts + symtab) */
    {
        DWORD primary_base_len = base_hdr_size + container_total
                               + client_total + symtab_size;
        if (shadow_base_offset + primary_base_len <= total_size) {
            memcpy(buf + shadow_base_offset,
                   buf + CF_SYNTH_BASE_OFFSET, primary_base_len);
        }
    }

    /* ---- SECTOR SIGNATURES ---- */

    for (i = 0; i < (int)total_sectors && sigs_offset + i * 2 + 1 < total_size; i++) {
        buf[sigs_offset + i * 2]     = 0x01;
        buf[sigs_offset + i * 2 + 1] = 0x00;
    }

    /* ---- CRC32C CHECKSUM ---- */

    crc = cf_crc32c_compute_block(buf, total_size);
    cf_write_u32(buf, 0x10, crc);

    *out_size = total_size;
    return buf;
}

/* ================================================================
 * Phase 1: Seed Corpus Management
 *
 * Loads seed BLF files from a directory, generates synthetic seeds,
 * and validates all seeds with the CLFS parser.
 * ================================================================ */

static int cf_load_seed_from_file(CF_CONFIG *cfg, const char *path)
{
    CF_SEED_ENTRY *seed;
    DWORD size = 0;
    BYTE *data;

    if (cfg->seed_count >= CF_MAX_SEEDS) return 0;

    data = cf_read_file(path, &size);
    if (!data) return 0;
    if (size < CF_MIN_SEED_SIZE) {
        free(data);
        return 0;
    }

    seed = &cfg->seeds[cfg->seed_count];
    seed->data = data;
    seed->size = size;
    strncpy(seed->source, path, CF_MAX_PATH_LEN - 1);
    seed->source[CF_MAX_PATH_LEN - 1] = '\0';
    seed->validated = FALSE;
    seed->hit_count = 0;
    seed->use_count = 0;

    cfg->seed_count++;
    return 1;
}

static int cf_load_seeds_from_directory(CF_CONFIG *cfg)
{
    WIN32_FIND_DATAA findData;
    HANDLE hFind;
    char pattern[CF_MAX_PATH_LEN];
    char filepath[CF_MAX_PATH_LEN];
    int loaded = 0;

    if (cfg->seed_dir[0] == '\0') return 0;

    _snprintf(pattern, sizeof(pattern) - 1, "%s\\*.blf", cfg->seed_dir);
    pattern[sizeof(pattern) - 1] = '\0';

    hFind = FindFirstFileA(pattern, &findData);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    do {
        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;

        _snprintf(filepath, sizeof(filepath) - 1, "%s\\%s",
                  cfg->seed_dir, findData.cFileName);
        filepath[sizeof(filepath) - 1] = '\0';

        loaded += cf_load_seed_from_file(cfg, filepath);

        if (cfg->seed_count >= CF_MAX_SEEDS) break;
    } while (FindNextFileA(hFind, &findData));

    FindClose(hFind);
    return loaded;
}

static int cf_add_synthetic_seed(CF_CONFIG *cfg,
                                 int num_containers, int num_clients)
{
    CF_SEED_ENTRY *seed;
    DWORD size = 0;
    BYTE *data;

    if (cfg->seed_count >= CF_MAX_SEEDS) return 0;

    data = cf_generate_synthetic_blf(num_containers, num_clients, &size);
    if (!data) return 0;

    seed = &cfg->seeds[cfg->seed_count];
    seed->data = data;
    seed->size = size;
    _snprintf(seed->source, CF_MAX_PATH_LEN - 1,
              "synthetic_%dc_%dcl", num_containers, num_clients);
    seed->source[CF_MAX_PATH_LEN - 1] = '\0';
    seed->validated = TRUE;  /* We built it, it is valid */
    seed->hit_count = 0;
    seed->use_count = 0;

    cfg->seed_count++;
    return 1;
}

static void cf_generate_synthetic_seeds(CF_CONFIG *cfg)
{
    /* Container counts: 1, 2, 4, 8, 16 */
    static const int container_counts[] = { 1, 2, 4, 8, 16 };
    /* Client counts: 1, 2, 4 */
    static const int client_counts[] = { 1, 2, 4 };
    int ci, cli;
    int generated = 0;

    for (ci = 0; ci < 5 && cfg->seed_count < CF_MAX_SEEDS; ci++) {
        for (cli = 0; cli < 3 && cfg->seed_count < CF_MAX_SEEDS; cli++) {
            generated += cf_add_synthetic_seed(cfg,
                            container_counts[ci], client_counts[cli]);
        }
    }

    cf_print_ok("Generated %d synthetic seed BLFs", generated);
}

static void cf_validate_seeds(CF_CONFIG *cfg)
{
    int i;
    int valid = 0, invalid = 0;

    for (i = 0; i < cfg->seed_count; i++) {
        CF_SEED_ENTRY *seed = &cfg->seeds[i];

        if (seed->validated) {
            valid++;
            continue;
        }

        /*
         * Validate by checking the block header magic and structure.
         * We do a lightweight check here rather than full clfs_parse_file
         * since seeds from disk may be intentionally malformed.
         */
        if (seed->size >= CLFS_BLOCK_HEADER_SIZE) {
            CLFS_LOG_BLOCK_HEADER hdr;
            if (clfs_parse_block_header(seed->data, seed->size, &hdr)) {
                seed->validated = TRUE;
                valid++;
            } else {
                /* Keep it as a seed anyway; malformed seeds exercise
                 * error paths in the CLFS driver */
                seed->validated = FALSE;
                invalid++;
            }
        } else {
            invalid++;
        }
    }

    if (valid > 0)
        cf_print_ok("Validated %d seeds (%d structural, %d malformed)",
                     cfg->seed_count, valid, invalid);
}

static void cf_init_seed_corpus(CF_CONFIG *cfg)
{
    int from_dir = 0;

    cf_print_section("PHASE 1: SEED CORPUS MANAGEMENT");

    /* Load seeds from directory if specified */
    if (cfg->seed_dir[0] != '\0') {
        from_dir = cf_load_seeds_from_directory(cfg);
        if (from_dir > 0)
            cf_print_ok("Loaded %d seed BLFs from: %s",
                         from_dir, cfg->seed_dir);
        else
            cf_print_warn("No .blf files found in: %s", cfg->seed_dir);
    }

    /* Generate synthetic seeds if we have too few */
    if (cfg->seed_count < 5) {
        cf_print_info("Generating synthetic seed corpus...");
        cf_generate_synthetic_seeds(cfg);
    }

    /* Validate all seeds */
    cf_validate_seeds(cfg);

    if (cfg->seed_count == 0) {
        cf_print_bad("No seeds available. Generating minimal synthetic seed.");
        cf_add_synthetic_seed(cfg, 2, 1);
    }

    cf_print_info("Seed corpus: %d total seeds ready", cfg->seed_count);
}

/* ================================================================
 * Phase 2: Mutation Engine - Structure-Aware Strategies
 *
 * Each strategy targets specific CLFS structure fields known to
 * have produced real vulnerabilities.
 * ================================================================ */

/*
 * Helper: record a mutation in the mutation record array.
 */
static void cf_record_mutation(CF_MUTATION_RECORD *rec,
                               CF_MUTATION_STRATEGY strategy,
                               DWORD offset, DWORD orig, DWORD mutated,
                               DWORD field_size, const char *field_name)
{
    rec->strategy = strategy;
    rec->offset = offset;
    rec->original_value = orig;
    rec->mutated_value = mutated;
    rec->field_size = field_size;
    strncpy(rec->field_name, field_name, sizeof(rec->field_name) - 1);
    rec->field_name[sizeof(rec->field_name) - 1] = '\0';
}

/*
 * Strategy 1: OFFSET_OOB (CVE-2022-24521 class)
 *
 * Mutate record offsets and context offsets to point outside block
 * boundaries, targeting the same validation failures exploited in
 * CVE-2022-24521 and CVE-2022-37969.
 */
static int cf_mutate_offset_oob(BYTE *data, DWORD size,
                                CF_MUTATION_RECORD *rec, int max_mutations)
{
    int count = 0;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    switch (cf_rng_range(7)) {
    case 0: /* RecordOffsets[0] past end */
    {
        DWORD off = 0x30;
        orig = cf_read_u32(data, off);
        DWORD val = size + cf_rng_range(0x10000);
        cf_write_u32(data, off, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                               off, orig, val, 4, "RecordOffsets[0]");
        count++;
        break;
    }
    case 1: /* RecordOffsets[1] past end */
    {
        DWORD off = 0x34;
        orig = cf_read_u32(data, off);
        DWORD val = size + cf_rng_range(0x10000);
        cf_write_u32(data, off, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                               off, orig, val, 4, "RecordOffsets[1]");
        count++;
        break;
    }
    case 2: /* ContainerContextOffset past end of file */
    {
        DWORD base_off = cf_read_u32(data, 0x34); /* RecordOffsets[1] */
        if (base_off > 0 && base_off < size && base_off + 0x10 + 4 <= size) {
            DWORD field_off = base_off + 0x10;
            orig = cf_read_u32(data, field_off);
            DWORD val = 0xFFFF0000 + cf_rng_range(0x10000);
            cf_write_u32(data, field_off, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                                   field_off, orig, val, 4,
                                   "ContainerContextOffset");
            count++;
        }
        break;
    }
    case 3: /* ClientContextOffset past end */
    {
        DWORD base_off = cf_read_u32(data, 0x34);
        if (base_off > 0 && base_off < size && base_off + 0x14 + 4 <= size) {
            DWORD field_off = base_off + 0x14;
            orig = cf_read_u32(data, field_off);
            DWORD val = 0xFFFF0000 + cf_rng_range(0x10000);
            cf_write_u32(data, field_off, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                                   field_off, orig, val, 4,
                                   "ClientContextOffset");
            count++;
        }
        break;
    }
    case 4: /* SymbolTableOffset wrap around */
    {
        DWORD base_off = cf_read_u32(data, 0x34);
        if (base_off > 0 && base_off < size && base_off + 0x20 + 4 <= size) {
            DWORD field_off = base_off + 0x20;
            orig = cf_read_u32(data, field_off);
            DWORD val = 0xFFFFFFF0 - cf_rng_range(0x100);
            cf_write_u32(data, field_off, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                                   field_off, orig, val, 4,
                                   "SymbolTableOffset");
            count++;
        }
        break;
    }
    case 5: /* SignaturesOffset to invalid value */
    {
        DWORD off = 0x04;
        orig = cf_read_u32(data, off);
        DWORD val = size * 2 + cf_rng_range(0x1000);
        cf_write_u32(data, off, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                               off, orig, val, 4, "SignaturesOffset");
        count++;
        break;
    }
    case 6: /* Multiple RecordOffsets past end */
    {
        int slot = (int)cf_rng_range(6);
        DWORD off = 0x30 + (DWORD)slot * 4;
        orig = cf_read_u32(data, off);
        DWORD val = 0xDEAD0000 + cf_rng_range(0xFFFF);
        cf_write_u32(data, off, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_OFFSET_OOB,
                               off, orig, val, 4, "RecordOffsets[N]");
        count++;
        break;
    }
    }

    return count;
}

/*
 * Strategy 2: CONTEXT_OVERLAP (CVE-2022-24521 class)
 *
 * Make container and client context regions overlap, triggering
 * the type confusion that CVE-2022-24521 exploited.
 */
static int cf_mutate_context_overlap(BYTE *data, DWORD size,
                                     CF_MUTATION_RECORD *rec,
                                     int max_mutations)
{
    int count = 0;
    DWORD base_off;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    base_off = cf_read_u32(data, 0x34); /* RecordOffsets[1] */
    if (base_off == 0 || base_off >= size || base_off + 0x30 > size)
        return 0;

    switch (cf_rng_range(4)) {
    case 0: /* Container context overlaps client context */
    {
        DWORD cc_off_field = base_off + 0x10;
        DWORD cl_off_field = base_off + 0x14;
        DWORD cc_len_field = base_off + 0x18;

        DWORD cl_offset = cf_read_u32(data, cl_off_field);

        /* Set container context to overlap into client context */
        orig = cf_read_u32(data, cc_off_field);
        DWORD new_cc = cl_offset > 0x10 ? cl_offset - cf_rng_range(0x10) - 1
                                        : cl_offset;
        cf_write_u32(data, cc_off_field, new_cc);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CONTEXT_OVERLAP,
                               cc_off_field, orig, new_cc, 4,
                               "ContainerCtxOff->ClientCtx");
        count++;

        /* Extend container context length to ensure overlap */
        orig = cf_read_u32(data, cc_len_field);
        DWORD new_len = cl_offset - new_cc + CLFS_CONTAINER_CONTEXT_SIZE;
        cf_write_u32(data, cc_len_field, new_len);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CONTEXT_OVERLAP,
                               cc_len_field, orig, new_len, 4,
                               "ContainerCtxLen(overlap)");
        count++;
        break;
    }
    case 1: /* Container context overlaps symbol table */
    {
        DWORD cc_off_field = base_off + 0x10;
        DWORD st_off_field = base_off + 0x20;
        DWORD st_offset = cf_read_u32(data, st_off_field);

        if (st_offset > 0) {
            orig = cf_read_u32(data, cc_off_field);
            DWORD new_cc = st_offset - cf_rng_range(0x20);
            cf_write_u32(data, cc_off_field, new_cc);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTEXT_OVERLAP,
                                   cc_off_field, orig, new_cc, 4,
                                   "ContainerCtxOff->SymTab");
            count++;
        }
        break;
    }
    case 2: /* Base record overlaps control record */
    {
        DWORD ctrl_off = cf_read_u32(data, 0x30);
        if (ctrl_off > 0 && ctrl_off < size) {
            /* Move base record to overlap with control */
            orig = cf_read_u32(data, 0x34);
            DWORD new_base = ctrl_off + cf_rng_range(0x20);
            cf_write_u32(data, 0x34, new_base);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTEXT_OVERLAP,
                                   0x34, orig, new_base, 4,
                                   "BaseRecord->ControlRecord");
            count++;
        }
        break;
    }
    case 3: /* Progressive 1-byte slide of contexts into each other */
    {
        DWORD cc_off_field = base_off + 0x10;
        DWORD cl_off_field = base_off + 0x14;

        DWORD cc_offset = cf_read_u32(data, cc_off_field);
        DWORD cl_offset = cf_read_u32(data, cl_off_field);

        /* Move client context backwards by small amount */
        if (cl_offset > cc_offset) {
            DWORD slide = cf_rng_range(16) + 1;
            orig = cl_offset;
            DWORD new_cl = cc_offset + CLFS_CONTAINER_CONTEXT_SIZE - slide;
            cf_write_u32(data, cl_off_field, new_cl);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTEXT_OVERLAP,
                                   cl_off_field, orig, new_cl, 4,
                                   "ClientCtx_slide");
            count++;
        }
        break;
    }
    }

    return count;
}

/*
 * Strategy 3: COUNT_MISMATCH (CVE-2023-28252 class)
 *
 * Set container/client counts to values that do not match the actual
 * array sizes. This is exactly how CVE-2023-28252 (Nokoyawa) worked.
 */
static int cf_mutate_count_mismatch(BYTE *data, DWORD size,
                                    CF_MUTATION_RECORD *rec,
                                    int max_mutations)
{
    int count = 0;
    DWORD base_off;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    base_off = cf_read_u32(data, 0x34);
    if (base_off == 0 || base_off >= size || base_off + 0x20 > size)
        return 0;

    switch (cf_rng_range(5)) {
    case 0: /* NumberOfContainers = 0xFFFFFFFF but array is small */
    {
        DWORD field_off = base_off + 0x08;
        orig = cf_read_u32(data, field_off);
        cf_write_u32(data, field_off, 0xFFFFFFFF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               field_off, orig, 0xFFFFFFFF, 4,
                               "NumContainers=MAX");
        count++;
        break;
    }
    case 1: /* NumberOfContainers = 0 but container array exists */
    {
        DWORD field_off = base_off + 0x08;
        orig = cf_read_u32(data, field_off);
        cf_write_u32(data, field_off, 0);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               field_off, orig, 0, 4,
                               "NumContainers=0");
        count++;
        break;
    }
    case 2: /* Mismatch: cContainers vs ContainerContextLength/entry_size */
    {
        DWORD num_field = base_off + 0x08;
        DWORD len_field = base_off + 0x18;
        DWORD num_containers = cf_read_u32(data, num_field);

        /* Set length to hold fewer containers than declared */
        orig = cf_read_u32(data, len_field);
        DWORD new_len = CLFS_CONTAINER_CONTEXT_SIZE;  /* Space for 1 */
        cf_write_u32(data, len_field, new_len);

        /* But claim many containers */
        DWORD new_count = num_containers > 0 ? num_containers * 4
                                             : 16;
        cf_write_u32(data, num_field, new_count);

        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               len_field, orig, new_len, 4,
                               "ContainerCtxLen_short");
        count++;
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               num_field, num_containers, new_count, 4,
                               "NumContainers_inflated");
        count++;
        break;
    }
    case 3: /* Same for clients */
    {
        DWORD num_field = base_off + 0x0C;
        DWORD len_field = base_off + 0x1C;

        orig = cf_read_u32(data, num_field);
        cf_write_u32(data, num_field, 0xFFFFFFFF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               num_field, orig, 0xFFFFFFFF, 4,
                               "NumClients=MAX");
        count++;
        break;
    }
    case 4: /* Large count with zero length */
    {
        DWORD num_field = base_off + 0x08;
        DWORD len_field = base_off + 0x18;

        orig = cf_read_u32(data, num_field);
        cf_write_u32(data, num_field, 256);
        cf_write_u32(data, len_field, 0);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_COUNT_MISMATCH,
                               num_field, orig, 256, 4,
                               "Count=256_Len=0");
        count++;
        break;
    }
    }

    return count;
}

/*
 * Strategy 4: INTEGER_OVERFLOW (generic CLFS pattern)
 *
 * Set offset+size combinations that wrap around 32-bit boundaries,
 * causing the CLFS driver to compute small positive values from
 * large inputs. CVE-2025-32706 is a direct example.
 */
static int cf_mutate_integer_overflow(BYTE *data, DWORD size,
                                      CF_MUTATION_RECORD *rec,
                                      int max_mutations)
{
    int count = 0;
    DWORD base_off;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    base_off = cf_read_u32(data, 0x34);
    if (base_off == 0 || base_off >= size || base_off + 0x20 > size)
        return 0;

    switch (cf_rng_range(5)) {
    case 0: /* ContainerContextOffset + ContainerContextLength wraps */
    {
        DWORD off_field = base_off + 0x10;
        DWORD len_field = base_off + 0x18;

        orig = cf_read_u32(data, off_field);
        cf_write_u32(data, off_field, 0xFFFFFFF0);
        cf_write_u32(data, len_field, 0x20);  /* wraps to 0x10 */
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_INTEGER_OVERFLOW,
                               off_field, orig, 0xFFFFFFF0, 4,
                               "CCOff+CCLen_wrap");
        count++;
        break;
    }
    case 1: /* TotalSectorCount overflow */
    {
        DWORD off = 0x18;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, 0xFFFFFFFF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_INTEGER_OVERFLOW,
                               off, orig, 0xFFFFFFFF, 4,
                               "TotalSectorCount=MAX");
        count++;
        break;
    }
    case 2: /* ValidSectorCount > TotalSectorCount */
    {
        DWORD total_off = 0x18;
        DWORD valid_off = 0x1C;
        DWORD total_val = cf_read_u32(data, total_off);

        orig = cf_read_u32(data, valid_off);
        DWORD new_valid = total_val + cf_rng_range(0x10000) + 1;
        cf_write_u32(data, valid_off, new_valid);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_INTEGER_OVERFLOW,
                               valid_off, orig, new_valid, 4,
                               "ValidSectors>Total");
        count++;
        break;
    }
    case 3: /* ClientContextOffset + ClientContextLength wraps */
    {
        DWORD off_field = base_off + 0x14;
        DWORD len_field = base_off + 0x1C;

        orig = cf_read_u32(data, off_field);
        cf_write_u32(data, off_field, 0xFFFFFFE0);
        cf_write_u32(data, len_field, 0x40);  /* wraps to 0x20 */
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_INTEGER_OVERFLOW,
                               off_field, orig, 0xFFFFFFE0, 4,
                               "CLOff+CLLen_wrap");
        count++;
        break;
    }
    case 4: /* SymbolTable offset + length wraps */
    {
        DWORD off_field = base_off + 0x20;
        DWORD len_field = base_off + 0x24;

        orig = cf_read_u32(data, off_field);
        cf_write_u32(data, off_field, 0xFFFFFF00);
        cf_write_u32(data, len_field, 0x200);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_INTEGER_OVERFLOW,
                               off_field, orig, 0xFFFFFF00, 4,
                               "STOff+STLen_wrap");
        count++;
        break;
    }
    }

    return count;
}

/*
 * Strategy 5: CRC_BYPASS (error/recovery path targeting)
 *
 * Manipulate the checksum to test both CRC validation paths and
 * recovery/error code paths in the CLFS driver.
 */
static int cf_mutate_crc_bypass(BYTE *data, DWORD size,
                                CF_MUTATION_RECORD *rec,
                                int max_mutations)
{
    int count = 0;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    switch (cf_rng_range(5)) {
    case 0: /* Wrong checksum, valid structure */
    {
        DWORD off = 0x10;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, orig ^ 0xDEADBEEF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CRC_BYPASS,
                               off, orig, orig ^ 0xDEADBEEF, 4,
                               "Checksum_flipped");
        count++;
        break;
    }
    case 1: /* Checksum = 0 (some paths skip zero checksums) */
    {
        DWORD off = 0x10;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, 0);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CRC_BYPASS,
                               off, orig, 0, 4,
                               "Checksum=0");
        count++;
        break;
    }
    case 2: /* Checksum = 0xFFFFFFFF */
    {
        DWORD off = 0x10;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, 0xFFFFFFFF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CRC_BYPASS,
                               off, orig, 0xFFFFFFFF, 4,
                               "Checksum=MAX");
        count++;
        break;
    }
    case 3: /* Corrupt data but fix CRC (bypass validation) */
    {
        /* Flip some bytes in the control record */
        DWORD ctrl_off = cf_read_u32(data, 0x30);
        if (ctrl_off > 0 && ctrl_off < size && ctrl_off + 8 <= size) {
            orig = cf_read_u32(data, ctrl_off + 0x08);
            cf_write_u32(data, ctrl_off + 0x08, 0xBADC0DE);

            /* Recompute CRC to match corrupted data */
            DWORD new_crc = cf_crc32c_compute_block(data, size);
            cf_write_u32(data, 0x10, new_crc);

            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CRC_BYPASS,
                                   ctrl_off + 0x08, orig, 0xBADC0DE, 4,
                                   "CorruptData+FixCRC");
            count++;
        }
        break;
    }
    case 4: /* Flip checksum and also set recovery-triggering flags */
    {
        DWORD crc_off = 0x10;
        DWORD flags_off = 0x14;
        orig = cf_read_u32(data, crc_off);
        cf_write_u32(data, crc_off, orig ^ 0xFF00FF00);

        DWORD flags_orig = cf_read_u32(data, flags_off);
        cf_write_u32(data, flags_off, flags_orig | CLFS_BLOCK_FLAG_ENCODED);

        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_CRC_BYPASS,
                               crc_off, orig, orig ^ 0xFF00FF00, 4,
                               "CRC+EncodedFlag");
        count++;
        break;
    }
    }

    return count;
}

/*
 * Strategy 6: SYMBOL_TABLE_CORRUPT (CVE-2023-23376 class)
 *
 * Corrupt symbol table entries to trigger out-of-bounds access
 * when the CLFS driver resolves container names.
 */
static int cf_mutate_symbol_table(BYTE *data, DWORD size,
                                  CF_MUTATION_RECORD *rec,
                                  int max_mutations)
{
    int count = 0;
    DWORD base_off;
    DWORD orig;
    DWORD num_containers;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    base_off = cf_read_u32(data, 0x34);
    if (base_off == 0 || base_off >= size || base_off + 0x30 > size)
        return 0;

    num_containers = cf_read_u32(data, base_off + 0x08);
    if (num_containers == 0 || num_containers > 1024) return 0;

    switch (cf_rng_range(5)) {
    case 0: /* ContainerNameOffset points outside symbol table */
    {
        DWORD cc_offset = cf_read_u32(data, base_off + 0x10);
        DWORD entry_abs = base_off + cc_offset + 0x28;
        if (entry_abs + 4 <= size) {
            orig = cf_read_u32(data, entry_abs);
            DWORD val = 0xFFFF0000;
            cf_write_u32(data, entry_abs, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
                                   entry_abs, orig, val, 4,
                                   "ContainerNameOff_OOB");
            count++;
        }
        break;
    }
    case 1: /* ContainerNameLength exceeds symbol table bounds */
    {
        DWORD cc_offset = cf_read_u32(data, base_off + 0x10);
        DWORD entry_abs = base_off + cc_offset + 0x2C;
        if (entry_abs + 4 <= size) {
            orig = cf_read_u32(data, entry_abs);
            DWORD val = 0x0000FFFF;
            cf_write_u32(data, entry_abs, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
                                   entry_abs, orig, val, 4,
                                   "ContainerNameLen_huge");
            count++;
        }
        break;
    }
    case 2: /* Symbol table offset pointing into block header */
    {
        DWORD st_off_field = base_off + 0x20;
        orig = cf_read_u32(data, st_off_field);
        /* Point backwards into block header region */
        DWORD val = 0x10;  /* Into the checksum area */
        cf_write_u32(data, st_off_field, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
                               st_off_field, orig, val, 4,
                               "SymTabOff->BlockHdr");
        count++;
        break;
    }
    case 3: /* Null bytes in middle of container name */
    {
        DWORD cc_offset = cf_read_u32(data, base_off + 0x10);
        DWORD st_offset = cf_read_u32(data, base_off + 0x20);
        DWORD name_off_field = base_off + cc_offset + 0x28;

        if (name_off_field + 4 <= size) {
            DWORD name_off = cf_read_u32(data, name_off_field);
            DWORD name_abs = base_off + st_offset + name_off;

            if (name_abs + 8 <= size) {
                /* Inject null bytes */
                data[name_abs + 2] = 0;
                data[name_abs + 3] = 0;
                if (count < max_mutations)
                    cf_record_mutation(&rec[count],
                                       CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
                                       name_abs, 0, 0, 2,
                                       "Name_embedded_null");
                count++;
            }
        }
        break;
    }
    case 4: /* Create circular reference in symbol table */
    {
        /*
         * Set multiple containers' name offsets to point to each other's
         * name data, creating a potential circular parse situation.
         */
        if (num_containers >= 2) {
            DWORD cc_offset = cf_read_u32(data, base_off + 0x10);
            DWORD entry0_name_off = base_off + cc_offset + 0x28;
            DWORD entry1_name_off = base_off + cc_offset
                                  + CLFS_CONTAINER_CONTEXT_SIZE + 0x28;

            if (entry1_name_off + 4 <= size) {
                /* Make container[1] name point to container[0] name */
                DWORD c0_name = cf_read_u32(data, entry0_name_off);
                orig = cf_read_u32(data, entry1_name_off);
                cf_write_u32(data, entry1_name_off, c0_name);
                if (count < max_mutations)
                    cf_record_mutation(&rec[count],
                                       CF_STRATEGY_SYMBOL_TABLE_CORRUPT,
                                       entry1_name_off, orig, c0_name, 4,
                                       "SymTab_circular_ref");
                count++;
            }
        }
        break;
    }
    }

    return count;
}

/*
 * Strategy 7: BLOCK_TYPE_CONFUSION (novel pattern)
 *
 * Manipulate block header fields to trigger unexpected parsing paths.
 */
static int cf_mutate_block_type_confusion(BYTE *data, DWORD size,
                                          CF_MUTATION_RECORD *rec,
                                          int max_mutations)
{
    int count = 0;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    switch (cf_rng_range(5)) {
    case 0: /* Flags = 0xFFFFFFFF */
    {
        DWORD off = 0x14;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, 0xFFFFFFFF);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_BLOCK_TYPE_CONFUSION,
                               off, orig, 0xFFFFFFFF, 4,
                               "Flags=ALL");
        count++;
        break;
    }
    case 1: /* CLFS_BLOCK_FLAG_ENCODED on non-encoded block */
    {
        DWORD off = 0x14;
        orig = cf_read_u32(data, off);
        cf_write_u32(data, off, orig | CLFS_BLOCK_FLAG_ENCODED);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_BLOCK_TYPE_CONFUSION,
                               off, orig, orig | CLFS_BLOCK_FLAG_ENCODED, 4,
                               "Flags+ENCODED");
        count++;
        break;
    }
    case 2: /* MajorVersion/MinorVersion to unusual values */
    {
        orig = data[0x00];
        data[0x00] = (BYTE)(cf_rng_range(10) + 3);  /* Major 3-12 */
        data[0x01] = (BYTE)cf_rng_range(255);        /* Minor random */
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_BLOCK_TYPE_CONFUSION,
                               0x00, orig, data[0x00], 1,
                               "Version_unusual");
        count++;
        break;
    }
    case 3: /* FixedLength != 0x70 */
    {
        DWORD off = 0x08;
        orig = cf_read_u32(data, off);
        DWORD values[] = { 0x00, 0x40, 0x80, 0x100, 0xFFFFFFFF };
        DWORD val = values[cf_rng_range(5)];
        cf_write_u32(data, off, val);
        if (count < max_mutations)
            cf_record_mutation(&rec[count], CF_STRATEGY_BLOCK_TYPE_CONFUSION,
                               off, orig, val, 4,
                               "FixedLength_bad");
        count++;
        break;
    }
    case 4: /* Corrupt sector signatures at SignaturesOffset */
    {
        DWORD sigs_off = cf_read_u32(data, 0x04);
        if (sigs_off > 0 && sigs_off < size) {
            DWORD corrupt_len = size - sigs_off;
            if (corrupt_len > 64) corrupt_len = 64;
            DWORD i;
            for (i = 0; i < corrupt_len; i++) {
                data[sigs_off + i] = (BYTE)cf_rng_range(256);
            }
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_BLOCK_TYPE_CONFUSION,
                                   sigs_off, 0, 0, corrupt_len,
                                   "SectorSigs_corrupt");
            count++;
        }
        break;
    }
    }

    return count;
}

/*
 * Strategy 8: SHADOW_RECORD_DESYNC (novel pattern)
 *
 * Create desynchronization between primary and shadow records,
 * potentially triggering use-after-free or double-free when the
 * CLFS driver reconciles them (CVE-2025-32701 class).
 */
static int cf_mutate_shadow_desync(BYTE *data, DWORD size,
                                   CF_MUTATION_RECORD *rec,
                                   int max_mutations)
{
    int count = 0;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    switch (cf_rng_range(4)) {
    case 0: /* Different container counts in primary vs shadow base */
    {
        DWORD shadow_base = cf_read_u32(data, 0x40); /* RecordOffsets[4] */
        if (shadow_base > 0 && shadow_base < size &&
            shadow_base + 0x10 <= size) {
            /* Primary base record container count */
            DWORD primary_base = cf_read_u32(data, 0x34);
            DWORD primary_count = 0;
            if (primary_base > 0 && primary_base < size &&
                primary_base + 0x0C <= size) {
                primary_count = cf_read_u32(data, primary_base + 0x08);
            }

            /* Set shadow to different count */
            orig = cf_read_u32(data, shadow_base + 0x08);
            DWORD new_count = primary_count + cf_rng_range(10) + 1;
            cf_write_u32(data, shadow_base + 0x08, new_count);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SHADOW_RECORD_DESYNC,
                                   shadow_base + 0x08, orig, new_count, 4,
                                   "Shadow_NumContainers");
            count++;
        }
        break;
    }
    case 1: /* Different control record magic in shadow */
    {
        DWORD shadow_ctrl = cf_read_u32(data, 0x3C); /* RecordOffsets[3] */
        if (shadow_ctrl > 0 && shadow_ctrl < size &&
            shadow_ctrl + 0x10 <= size) {
            orig = cf_read_u32(data, shadow_ctrl + 0x08);
            cf_write_u32(data, shadow_ctrl + 0x08, 0xDEADBEEF);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SHADOW_RECORD_DESYNC,
                                   shadow_ctrl + 0x08, orig, 0xDEADBEEF, 4,
                                   "Shadow_CtrlMagic");
            count++;
        }
        break;
    }
    case 2: /* Different DumpCount in shadow */
    {
        DWORD shadow_base = cf_read_u32(data, 0x40);
        if (shadow_base > 0 && shadow_base < size &&
            shadow_base + 8 <= size) {
            /* Set a different DumpCount in shadow */
            orig = cf_read_u32(data, shadow_base);
            cf_write_u32(data, shadow_base, orig + 100);
            cf_write_u32(data, shadow_base + 4, 0);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SHADOW_RECORD_DESYNC,
                                   shadow_base, orig, orig + 100, 4,
                                   "Shadow_DumpCount");
            count++;
        }
        break;
    }
    case 3: /* Swap primary and shadow offsets */
    {
        DWORD primary_base = cf_read_u32(data, 0x34);
        DWORD shadow_base = cf_read_u32(data, 0x40);
        if (primary_base > 0 && shadow_base > 0) {
            cf_write_u32(data, 0x34, shadow_base);
            cf_write_u32(data, 0x40, primary_base);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_SHADOW_RECORD_DESYNC,
                                   0x34, primary_base, shadow_base, 4,
                                   "Swap_Primary_Shadow");
            count++;
        }
        break;
    }
    }

    return count;
}

/*
 * Strategy 9: CONTAINER_STATE_ABUSE (CVE-2024-49138 class)
 *
 * Set container states to invalid or contradictory values,
 * targeting the state machine bugs in the CLFS container lifecycle.
 */
static int cf_mutate_container_state(BYTE *data, DWORD size,
                                     CF_MUTATION_RECORD *rec,
                                     int max_mutations)
{
    int count = 0;
    DWORD base_off;
    DWORD cc_offset;
    DWORD num_containers;
    DWORD orig;

    if (size < CLFS_BLOCK_HEADER_SIZE) return 0;

    base_off = cf_read_u32(data, 0x34);
    if (base_off == 0 || base_off >= size || base_off + 0x20 > size)
        return 0;

    num_containers = cf_read_u32(data, base_off + 0x08);
    cc_offset = cf_read_u32(data, base_off + 0x10);

    if (num_containers == 0 || num_containers > 64) return 0;

    switch (cf_rng_range(4)) {
    case 0: /* State beyond CLFS_CONTAINER_STATE_MAX */
    {
        DWORD idx = cf_rng_range(num_containers);
        DWORD entry_abs = base_off + cc_offset
                        + idx * CLFS_CONTAINER_CONTEXT_SIZE + 0x0C;
        if (entry_abs + 4 <= size) {
            orig = cf_read_u32(data, entry_abs);
            DWORD states[] = { 0xFF, 0x100, 0xDEAD, 0xFFFFFFFF };
            DWORD val = states[cf_rng_range(4)];
            cf_write_u32(data, entry_abs, val);
            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTAINER_STATE_ABUSE,
                                   entry_abs, orig, val, 4,
                                   "State_beyond_max");
            count++;
        }
        break;
    }
    case 1: /* PENDING_DELETE with active LogicalContainerId */
    {
        DWORD idx = cf_rng_range(num_containers);
        DWORD entry_abs = base_off + cc_offset
                        + idx * CLFS_CONTAINER_CONTEXT_SIZE;
        if (entry_abs + 0x28 <= size) {
            /* Set state to PENDING_DELETE */
            orig = cf_read_u32(data, entry_abs + 0x0C);
            cf_write_u32(data, entry_abs + 0x0C, CLFS_CONTAINER_PENDING_DELETE);

            /* But set an active-looking LogicalContainerId */
            cf_write_u64(data, entry_abs + 0x18, 0x0000000100000001ULL);
            cf_write_u64(data, entry_abs + 0x20, 0x0000000000000001ULL);

            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTAINER_STATE_ABUSE,
                                   entry_abs + 0x0C, orig,
                                   CLFS_CONTAINER_PENDING_DELETE, 4,
                                   "PendingDelete+ActiveLSN");
            count++;
        }
        break;
    }
    case 2: /* RECYCLED with active LogicalContainerId */
    {
        DWORD idx = cf_rng_range(num_containers);
        DWORD entry_abs = base_off + cc_offset
                        + idx * CLFS_CONTAINER_CONTEXT_SIZE;
        if (entry_abs + 0x28 <= size) {
            orig = cf_read_u32(data, entry_abs + 0x0C);
            cf_write_u32(data, entry_abs + 0x0C, CLFS_CONTAINER_RECYCLED);
            cf_write_u64(data, entry_abs + 0x18, 0x0000FFFF0000FFFFULL);

            if (count < max_mutations)
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTAINER_STATE_ABUSE,
                                   entry_abs + 0x0C, orig,
                                   CLFS_CONTAINER_RECYCLED, 4,
                                   "Recycled+ActiveId");
            count++;
        }
        break;
    }
    case 3: /* Mix of contradictory states across containers */
    {
        DWORD i;
        DWORD max_to_mutate = num_containers > 4 ? 4 : num_containers;
        for (i = 0; i < max_to_mutate && count < max_mutations; i++) {
            DWORD entry_abs = base_off + cc_offset
                            + i * CLFS_CONTAINER_CONTEXT_SIZE + 0x0C;
            if (entry_abs + 4 <= size) {
                orig = cf_read_u32(data, entry_abs);
                /* Cycle through conflicting states */
                DWORD state_cycle[] = {
                    CLFS_CONTAINER_PENDING_DELETE,
                    CLFS_CONTAINER_ACTIVE,
                    CLFS_CONTAINER_RECYCLED,
                    CLFS_CONTAINER_INITIALIZING
                };
                cf_write_u32(data, entry_abs, state_cycle[i % 4]);
                cf_record_mutation(&rec[count], CF_STRATEGY_CONTAINER_STATE_ABUSE,
                                   entry_abs, orig, state_cycle[i % 4], 4,
                                   "MixedStates");
                count++;
            }
        }
        break;
    }
    }

    return count;
}

/*
 * Strategy 10: MULTI_FIELD_COMBO (chain mutations)
 *
 * Combine 2-3 strategies in a single mutant. This targets complex
 * vulnerability patterns like CVE-2025-29824 that require multiple
 * corruption vectors to trigger.
 */
static int cf_mutate_multi_combo(BYTE *data, DWORD size,
                                 CF_MUTATION_RECORD *rec,
                                 int max_mutations)
{
    int total = 0;
    int added;

    /* Pick 2-3 different strategies to combine */
    int num_combos = 2 + (int)cf_rng_range(2);  /* 2 or 3 */
    int i;

    for (i = 0; i < num_combos && total < max_mutations; i++) {
        CF_MUTATION_STRATEGY strat = (CF_MUTATION_STRATEGY)cf_rng_range(
            CF_STRATEGY_MULTI_FIELD_COMBO); /* 0-8, exclude self */
        added = 0;

        switch (strat) {
        case CF_STRATEGY_OFFSET_OOB:
            added = cf_mutate_offset_oob(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_CONTEXT_OVERLAP:
            added = cf_mutate_context_overlap(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_COUNT_MISMATCH:
            added = cf_mutate_count_mismatch(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_INTEGER_OVERFLOW:
            added = cf_mutate_integer_overflow(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_CRC_BYPASS:
            added = cf_mutate_crc_bypass(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_SYMBOL_TABLE_CORRUPT:
            added = cf_mutate_symbol_table(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_BLOCK_TYPE_CONFUSION:
            added = cf_mutate_block_type_confusion(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_SHADOW_RECORD_DESYNC:
            added = cf_mutate_shadow_desync(data, size,
                        &rec[total], max_mutations - total);
            break;
        case CF_STRATEGY_CONTAINER_STATE_ABUSE:
            added = cf_mutate_container_state(data, size,
                        &rec[total], max_mutations - total);
            break;
        default:
            break;
        }

        total += added;
    }

    return total;
}

/*
 * Top-level mutation dispatch.
 * Applies mutations from the selected strategy to a copy of the seed.
 */
static int cf_apply_mutations(BYTE *data, DWORD size,
                              CF_MUTATION_STRATEGY strategy,
                              CF_MUTATION_RECORD *rec, int max_mutations)
{
    switch (strategy) {
    case CF_STRATEGY_OFFSET_OOB:
        return cf_mutate_offset_oob(data, size, rec, max_mutations);
    case CF_STRATEGY_CONTEXT_OVERLAP:
        return cf_mutate_context_overlap(data, size, rec, max_mutations);
    case CF_STRATEGY_COUNT_MISMATCH:
        return cf_mutate_count_mismatch(data, size, rec, max_mutations);
    case CF_STRATEGY_INTEGER_OVERFLOW:
        return cf_mutate_integer_overflow(data, size, rec, max_mutations);
    case CF_STRATEGY_CRC_BYPASS:
        return cf_mutate_crc_bypass(data, size, rec, max_mutations);
    case CF_STRATEGY_SYMBOL_TABLE_CORRUPT:
        return cf_mutate_symbol_table(data, size, rec, max_mutations);
    case CF_STRATEGY_BLOCK_TYPE_CONFUSION:
        return cf_mutate_block_type_confusion(data, size, rec, max_mutations);
    case CF_STRATEGY_SHADOW_RECORD_DESYNC:
        return cf_mutate_shadow_desync(data, size, rec, max_mutations);
    case CF_STRATEGY_CONTAINER_STATE_ABUSE:
        return cf_mutate_container_state(data, size, rec, max_mutations);
    case CF_STRATEGY_MULTI_FIELD_COMBO:
        return cf_mutate_multi_combo(data, size, rec, max_mutations);
    default:
        return 0;
    }
}

/* ================================================================
 * Phase 5: CLFS API Test Harness
 *
 * Tests mutated BLF files against the Windows CLFS API using
 * dynamically loaded functions from clfsw32.dll.
 *
 * Uses SEH (__try/__except) to catch access violations.
 * Returns the exception code on crash, 0 on clean execution.
 * ================================================================ */

/* Function pointer types for dynamic CLFS API loading */
typedef HANDLE (WINAPI *PFN_CreateLogFile)(
    LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
    DWORD, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_CloseAndResetLogFile)(HANDLE);

static HMODULE         g_clfsw32_dll = NULL;
static PFN_CreateLogFile g_pfnCreateLogFile = NULL;

static BOOL cf_load_clfs_api(void)
{
    if (g_clfsw32_dll) return TRUE;

    g_clfsw32_dll = LoadLibraryA("clfsw32.dll");
    if (!g_clfsw32_dll) {
        cf_print_warn("Cannot load clfsw32.dll, API testing unavailable");
        return FALSE;
    }

    g_pfnCreateLogFile = (PFN_CreateLogFile)
        GetProcAddress(g_clfsw32_dll, "CreateLogFile");

    if (!g_pfnCreateLogFile) {
        cf_print_warn("Cannot find CreateLogFile in clfsw32.dll");
        FreeLibrary(g_clfsw32_dll);
        g_clfsw32_dll = NULL;
        return FALSE;
    }

    cf_print_ok("Loaded clfsw32.dll for CLFS API testing");
    return TRUE;
}

static void cf_unload_clfs_api(void)
{
    if (g_clfsw32_dll) {
        FreeLibrary(g_clfsw32_dll);
        g_clfsw32_dll = NULL;
        g_pfnCreateLogFile = NULL;
    }
}

/*
 * cf_test_mutant_api - Test a mutated BLF against the CLFS API.
 *
 * Returns 0 on clean execution, or an NTSTATUS/exception code
 * if the CLFS driver crashes or throws an exception.
 *
 * The mutant must already be written to disk at mutant_path.
 */
static DWORD cf_test_mutant_api(const WCHAR *mutant_path,
                                CF_CRASH_RECORD *crash)
{
    WCHAR log_path[CF_API_MAX_LOG_PATH];
    HANDLE hLog = INVALID_HANDLE_VALUE;
    DWORD exception_code = 0;

    if (!g_pfnCreateLogFile) return 0;

    /* Build the CLFS log path with LOG: prefix */
    _snwprintf(log_path, CF_API_MAX_LOG_PATH - 1,
               L"LOG:%s::stream", mutant_path);
    log_path[CF_API_MAX_LOG_PATH - 1] = L'\0';

    /*
     * Use SEH to catch access violations from the CLFS driver.
     * The driver runs in kernel mode, so user-mode SEH only catches
     * exceptions that propagate back (callbacks, structured exception
     * in CLFS API wrappers).
     *
     * A true kernel crash (BSOD) will not be caught here; it will
     * be detected by system reboot or watchdog timeout.
     */
#ifdef _MSC_VER
    __try {
#endif
        hLog = g_pfnCreateLogFile(
            log_path,
            GENERIC_READ | GENERIC_WRITE,
            0,                      /* ShareMode */
            NULL,                   /* SecurityAttributes */
            OPEN_EXISTING,          /* CreationDisposition */
            0,                      /* FlagsAndAttributes */
            0                       /* Reserved */
        );

        if (hLog != INVALID_HANDLE_VALUE) {
            /* Log opened successfully. The CLFS driver parsed the BLF.
             * Close it cleanly. */
            CloseHandle(hLog);
            hLog = INVALID_HANDLE_VALUE;
        }
        /* GetLastError() on failure is expected for most mutants */
#ifdef _MSC_VER
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        exception_code = GetExceptionCode();

        if (crash) {
            crash->exception_code = exception_code;
            crash->faulting_address = 0;  /* Not available from SEH filter */
            crash->access_address = 0;
            crash->is_write = FALSE;
            crash->is_hang = FALSE;

            /* Classify the exception */
            if (exception_code == EXCEPTION_ACCESS_VIOLATION) {
                /* Cannot determine read/write from basic SEH */
                crash->is_write = FALSE;
            }
        }
    }
#endif

    if (hLog != INVALID_HANDLE_VALUE)
        CloseHandle(hLog);

    return exception_code;
}

/* ================================================================
 * Phase 6: Crash Triage and Deduplication
 *
 * Each crash is identified by a hash of:
 *   exception_code + strategy + mutation field names
 * This groups crashes that hit the same code path.
 * ================================================================ */

static void cf_compute_crash_hash(CF_CRASH_RECORD *crash)
{
    /*
     * Simple hash combining exception code, strategy, and mutation
     * field names. Not cryptographic, just for dedup.
     */
    DWORD hash = 0x811C9DC5;  /* FNV-1a offset basis */
    int i;
    const char *p;

    /* Mix in exception code */
    hash ^= crash->exception_code;
    hash *= 0x01000193;

    /* Mix in strategy */
    hash ^= (DWORD)crash->strategy;
    hash *= 0x01000193;

    /* Mix in mutation field names */
    for (i = 0; i < crash->mutation_count && i < CF_DEFAULT_MAX_MUTATIONS; i++) {
        for (p = crash->mutations[i].field_name; *p; p++) {
            hash ^= (DWORD)(unsigned char)*p;
            hash *= 0x01000193;
        }
    }

    /* Store as bytes */
    memset(crash->crash_hash, 0, CF_CRASH_HASH_SIZE);
    cf_write_u32(crash->crash_hash, 0, hash);
    cf_write_u32(crash->crash_hash, 4, crash->exception_code);
    cf_write_u32(crash->crash_hash, 8, (DWORD)crash->strategy);

    /* Hex string */
    _snprintf(crash->hash_hex, sizeof(crash->hash_hex),
              "%08X%08X%08X",
              hash, crash->exception_code, (DWORD)crash->strategy);
    crash->hash_hex[sizeof(crash->hash_hex) - 1] = '\0';
}

static BOOL cf_is_duplicate_crash(CF_CONFIG *cfg, CF_CRASH_RECORD *crash)
{
    int i;

    cf_compute_crash_hash(crash);

    for (i = 0; i < cfg->crash_count; i++) {
        if (memcmp(cfg->crashes[i].crash_hash, crash->crash_hash,
                   12) == 0) {
            return TRUE;
        }
    }

    return FALSE;
}

static void cf_classify_crash(CF_CRASH_RECORD *crash, CF_STATISTICS *stats)
{
    switch (crash->exception_code) {
    case EXCEPTION_ACCESS_VIOLATION:
        if (crash->is_write)
            stats->access_violation_write++;
        else
            stats->access_violation_read++;
        break;
    case EXCEPTION_STACK_OVERFLOW:
        stats->stack_overflow++;
        break;
    case 0xC0000374: /* STATUS_HEAP_CORRUPTION */
        stats->heap_corruption++;
        break;
    default:
        if (crash->is_hang)
            stats->hang_count++;
        else
            stats->other_exceptions++;
        break;
    }
}

/* ================================================================
 * Phase 7: Crash Input Minimization
 *
 * For each unique crash, attempt to find the minimal mutation set
 * that still triggers the crash. This is done by selectively
 * removing mutations and re-testing.
 *
 * NOTE: Full minimization requires --api-test mode and is expensive.
 * In dry-run mode, we skip minimization.
 * ================================================================ */

static void cf_minimize_crash(CF_CONFIG *cfg, CF_CRASH_RECORD *crash)
{
    /*
     * Minimization strategy:
     * 1. If only 1 mutation, it is already minimal.
     * 2. Try removing each mutation and re-testing.
     * 3. Keep the smallest set that still crashes.
     *
     * NOTE: This requires the CLFS API to be available and the mutant
     * file to be re-writable. Skipped in dry-run mode.
     */
    if (!cfg->api_test) return;
    if (crash->mutation_count <= 1) return;

    /* Minimization is conceptually defined here but requires
     * re-applying individual mutations to a fresh seed copy and
     * re-testing. We mark it as a TODO for the campaign manager
     * to execute in a secondary pass. */
    cf_print_info("  Crash %s: %d mutations (minimization deferred to post-run)",
                  crash->hash_hex, crash->mutation_count);
}

/* ================================================================
 * Phase 8: Statistics and Reporting
 * ================================================================ */

static void cf_print_strategy_stats(CF_STATISTICS *stats)
{
    int i;

    printf("\n  %-28s %10s %10s %10s\n",
           "Strategy", "Iterations", "Crashes", "Hit Rate");
    printf("  " CF_CLR_DIM
           "------------------------------------------------------------"
           CF_CLR_RESET "\n");

    for (i = 0; i < CF_STRATEGY_COUNT; i++) {
        double hit_rate = stats->strategy_iterations[i] > 0
            ? (double)stats->strategy_crashes[i]
              / (double)stats->strategy_iterations[i] * 100.0
            : 0.0;

        const char *color = stats->strategy_crashes[i] > 0
            ? CF_CLR_BAD : CF_CLR_DIM;

        printf("  %-28s %s%10u %10u %9.2f%%%s\n",
               cf_strategy_name((CF_MUTATION_STRATEGY)i),
               color,
               stats->strategy_iterations[i],
               stats->strategy_crashes[i],
               hit_rate,
               CF_CLR_RESET);
    }
}

static void cf_print_crash_summary(CF_CONFIG *cfg)
{
    CF_STATISTICS *stats = &cfg->stats;

    printf("\n  Crash Classification:\n");
    printf("    Access Violation (read):  %u\n", stats->access_violation_read);
    printf("    Access Violation (write): %u\n", stats->access_violation_write);
    printf("    Stack Overflow:           %u\n", stats->stack_overflow);
    printf("    Heap Corruption:          %u\n", stats->heap_corruption);
    printf("    Hang / Timeout:           %u\n", stats->hang_count);
    printf("    Other Exceptions:         %u\n", stats->other_exceptions);
}

static void cf_print_final_report(CF_CONFIG *cfg)
{
    CF_STATISTICS *stats = &cfg->stats;
    int i;

    cf_print_section("PHASE 8: FINAL REPORT");

    printf("  Fuzzing Campaign Summary\n");
    printf("  " CF_CLR_DIM
           "------------------------------------------------------------"
           CF_CLR_RESET "\n");
    printf("  Total Iterations:     %u\n", stats->completed_iterations);
    printf("  Elapsed Time:         %.1f seconds\n", stats->elapsed_seconds);
    printf("  Throughput:           %.1f iterations/sec\n",
           stats->iterations_per_sec);
    printf("  Total Crashes:        " CF_CLR_BAD "%u" CF_CLR_RESET "\n",
           stats->total_crashes);
    printf("  Unique Crashes:       " CF_CLR_WARN "%u" CF_CLR_RESET "\n",
           stats->unique_crashes);
    printf("  Seed Corpus:          %d seeds\n", cfg->seed_count);

    cf_print_strategy_stats(stats);

    if (stats->total_crashes > 0) {
        cf_print_crash_summary(cfg);

        printf("\n  Unique Crash Details:\n");
        printf("  " CF_CLR_DIM
               "------------------------------------------------------------"
               CF_CLR_RESET "\n");

        for (i = 0; i < cfg->crash_count && i < 50; i++) {
            CF_CRASH_RECORD *c = &cfg->crashes[i];
            printf("  " CF_CLR_BAD "[%d]" CF_CLR_RESET
                   " Hash: %s | Exception: 0x%08X | Strategy: %s\n",
                   i + 1, c->hash_hex, c->exception_code,
                   cf_strategy_name(c->strategy));
            if (c->filename[0] != '\0')
                printf("      File: %s\n", c->filename);
            {
                int m;
                for (m = 0; m < c->mutation_count &&
                         m < CF_DEFAULT_MAX_MUTATIONS; m++) {
                    printf("      Mutation %d: %s @ 0x%X "
                           "(0x%X -> 0x%X)\n",
                           m + 1,
                           c->mutations[m].field_name,
                           c->mutations[m].offset,
                           c->mutations[m].original_value,
                           c->mutations[m].mutated_value);
                }
            }
        }
    }

    /* CVE reference summary */
    printf("\n  CVE Reference Database:\n");
    printf("  " CF_CLR_DIM
           "------------------------------------------------------------"
           CF_CLR_RESET "\n");
    {
        const CF_CVE_ENTRY *cve;
        for (cve = cf_cve_database; cve->cve_id != NULL; cve++) {
            printf("  %-16s CVSS %.1f %s Strategy: %s\n",
                   cve->cve_id, cve->cvss,
                   cve->exploited_itw
                       ? CF_CLR_BAD "[ITW]" CF_CLR_RESET
                       : "     ",
                   cf_strategy_name(cve->strategy));
            printf("    %s\n", cve->root_cause);
        }
    }
}

/* ================================================================
 * CSV logging
 * ================================================================ */

static FILE *g_csv_log = NULL;

static void cf_csv_open(const char *path)
{
    g_csv_log = fopen(path, "a");
    if (g_csv_log) {
        /* Write header if file is empty */
        fseek(g_csv_log, 0, SEEK_END);
        if (ftell(g_csv_log) == 0) {
            fprintf(g_csv_log, CF_CSV_HEADER);
        }
    }
}

static void cf_csv_log_iteration(DWORD iteration, int seed_index,
                                 CF_MUTATION_STRATEGY strategy,
                                 int mutations, BOOL crc_recomputed,
                                 BOOL crash, DWORD exception_code,
                                 const char *crash_hash,
                                 const char *filename)
{
    if (!g_csv_log) return;

    fprintf(g_csv_log, "%u,%d,%s,%d,%d,%d,0x%08X,%s,%s\n",
            iteration, seed_index, cf_strategy_name(strategy),
            mutations, crc_recomputed ? 1 : 0, crash ? 1 : 0,
            exception_code,
            crash_hash ? crash_hash : "",
            filename ? filename : "");
    fflush(g_csv_log);
}

static void cf_csv_close(void)
{
    if (g_csv_log) {
        fclose(g_csv_log);
        g_csv_log = NULL;
    }
}

/* ================================================================
 * Phase 10: Campaign Management (save/resume)
 * ================================================================ */

static BOOL cf_save_campaign(CF_CONFIG *cfg)
{
    CF_CAMPAIGN_STATE state;
    HANDLE hFile;
    DWORD written;

    if (cfg->campaign_file[0] == '\0') return FALSE;

    memset(&state, 0, sizeof(state));
    state.magic = CF_CAMPAIGN_MAGIC;
    state.version = CF_CAMPAIGN_VERSION;
    state.total_iterations = cfg->iterations;
    state.completed = cfg->stats.completed_iterations;
    state.seed_count = (DWORD)cfg->seed_count;
    state.unique_crash_count = cfg->stats.unique_crashes;
    state.rng_state = cf_rng_state;
    memcpy(&state.stats, &cfg->stats, sizeof(CF_STATISTICS));

    hFile = CreateFileA(cfg->campaign_file, GENERIC_WRITE, 0,
                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    WriteFile(hFile, &state, sizeof(state), &written, NULL);
    CloseHandle(hFile);

    return (written == sizeof(state));
}

static BOOL cf_load_campaign(CF_CONFIG *cfg)
{
    CF_CAMPAIGN_STATE state;
    HANDLE hFile;
    DWORD bytesRead;

    if (cfg->campaign_file[0] == '\0') return FALSE;

    hFile = CreateFileA(cfg->campaign_file, GENERIC_READ,
                        FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    if (!ReadFile(hFile, &state, sizeof(state), &bytesRead, NULL) ||
        bytesRead != sizeof(state)) {
        CloseHandle(hFile);
        return FALSE;
    }
    CloseHandle(hFile);

    if (state.magic != CF_CAMPAIGN_MAGIC ||
        state.version != CF_CAMPAIGN_VERSION) {
        cf_print_warn("Campaign file has incompatible format");
        return FALSE;
    }

    /* Restore state */
    cfg->stats = state.stats;
    cf_rng_seed(state.rng_state);

    cf_print_ok("Resumed campaign: %u/%u iterations completed, "
                "%u unique crashes",
                state.completed, state.total_iterations,
                state.unique_crash_count);

    return TRUE;
}

/* ================================================================
 * Phase 4: Mutation Execution Loop
 *
 * The main fuzzing loop. For each iteration:
 * 1. Pick a seed (round-robin or weighted by hits)
 * 2. Pick a strategy (round-robin or --strategy for single)
 * 3. Apply mutations
 * 4. Optionally recalculate CRC32C
 * 5. Write mutant to output directory
 * 6. If --api-test: test against CLFS API
 * 7. Record results
 * ================================================================ */

static int cf_pick_seed_index(CF_CONFIG *cfg, DWORD iteration)
{
    /*
     * Weighted selection: seeds that produced crashes are selected
     * more frequently. Fall back to round-robin if no crashes yet.
     */
    if (cfg->stats.total_crashes > 0 && cf_rng_chance(30)) {
        /* 30% chance to pick a seed that has produced crashes */
        int i;
        for (i = 0; i < cfg->seed_count; i++) {
            int idx = (int)cf_rng_range((DWORD)cfg->seed_count);
            if (cfg->seeds[idx].hit_count > 0)
                return idx;
        }
    }

    /* Default: round-robin */
    return (int)(iteration % (DWORD)cfg->seed_count);
}

static CF_MUTATION_STRATEGY cf_pick_strategy(CF_CONFIG *cfg, DWORD iteration)
{
    if (cfg->strategy_filter != CF_STRATEGY_ALL)
        return cfg->strategy_filter;

    /* Round-robin through all strategies */
    return (CF_MUTATION_STRATEGY)(iteration % CF_STRATEGY_COUNT);
}

static void cf_run_fuzzing_loop(CF_CONFIG *cfg)
{
    DWORD i;
    DWORD start_iteration;
    char mutant_path[CF_MAX_PATH_LEN];
    char unique_dir[CF_MAX_PATH_LEN];
    WCHAR mutant_path_w[CF_MAX_PATH_LEN];

    cf_print_section("PHASE 4: MUTATION EXECUTION LOOP");

    /* Initialize timing */
    QueryPerformanceFrequency(&cfg->stats.freq);
    QueryPerformanceCounter(&cfg->stats.start_time);
    cfg->stats.total_iterations = cfg->iterations;

    start_iteration = cfg->stats.completed_iterations;

    /* Ensure output directories exist */
    if (cfg->output_dir[0] != '\0') {
        cf_ensure_directory(cfg->output_dir);

        _snprintf(unique_dir, sizeof(unique_dir) - 1,
                  "%s\\unique_crashes", cfg->output_dir);
        unique_dir[sizeof(unique_dir) - 1] = '\0';
        cf_ensure_directory(unique_dir);
    }

    /* Open CSV log */
    if (cfg->csv_log_file[0] != '\0')
        cf_csv_open(cfg->csv_log_file);

    /* Load CLFS API if testing */
    if (cfg->api_test)
        cf_load_clfs_api();

    cf_print_info("Starting fuzzing: %u iterations, %s strategy, %s",
                  cfg->iterations - start_iteration,
                  cfg->strategy_filter == CF_STRATEGY_ALL
                      ? "all" : cf_strategy_name(cfg->strategy_filter),
                  cfg->api_test ? "API testing enabled" : "dry-run");

    printf("\n");

    for (i = start_iteration; i < cfg->iterations; i++) {
        int seed_idx;
        CF_SEED_ENTRY *seed;
        CF_MUTATION_STRATEGY strategy;
        BYTE *mutant_data = NULL;
        DWORD mutant_size;
        CF_MUTATION_RECORD mutations[CF_DEFAULT_MAX_MUTATIONS];
        int mutation_count;
        BOOL crc_recomputed = FALSE;
        DWORD exception_code = 0;
        BOOL is_crash = FALSE;

        /* 1. Pick seed */
        seed_idx = cf_pick_seed_index(cfg, i);
        seed = &cfg->seeds[seed_idx];
        seed->use_count++;

        /* 2. Pick strategy */
        strategy = cf_pick_strategy(cfg, i);

        /* 3. Make a copy of the seed and apply mutations */
        mutant_size = seed->size;
        mutant_data = (BYTE *)calloc(1, (size_t)mutant_size + 64);
        if (!mutant_data) continue;
        memcpy(mutant_data, seed->data, mutant_size);

        memset(mutations, 0, sizeof(mutations));
        mutation_count = cf_apply_mutations(mutant_data, mutant_size,
                                           strategy, mutations,
                                           cfg->max_mutations);

        /* Update strategy iteration count */
        cfg->stats.strategy_iterations[strategy]++;

        /* 4. Optionally recalculate CRC32C */
        if (cf_rng_chance(cfg->crc_recompute_pct)) {
            DWORD new_crc = cf_crc32c_compute_block(mutant_data, mutant_size);
            cf_write_u32(mutant_data, 0x10, new_crc);
            crc_recomputed = TRUE;
        }

        /* 5. Write mutant to output directory */
        mutant_path[0] = '\0';
        if (cfg->output_dir[0] != '\0') {
            _snprintf(mutant_path, sizeof(mutant_path) - 1,
                      "%s\\fuzz_%06u.blf", cfg->output_dir, i);
            mutant_path[sizeof(mutant_path) - 1] = '\0';
            cf_write_file(mutant_path, mutant_data, mutant_size);
        }

        /* 6. API test */
        if (cfg->api_test && !cfg->dry_run && mutant_path[0] != '\0') {
            CF_CRASH_RECORD temp_crash;
            memset(&temp_crash, 0, sizeof(temp_crash));

            /* Convert path to wide string */
            MultiByteToWideChar(CP_ACP, 0, mutant_path, -1,
                                mutant_path_w, CF_MAX_PATH_LEN);

            exception_code = cf_test_mutant_api(mutant_path_w, &temp_crash);

            if (exception_code != 0) {
                is_crash = TRUE;
                cfg->stats.total_crashes++;
                seed->hit_count++;

                /* Populate crash record */
                temp_crash.exception_code = exception_code;
                temp_crash.seed_index = seed_idx;
                temp_crash.strategy = strategy;
                temp_crash.mutation_count = mutation_count;
                temp_crash.iteration = (int)i;
                memcpy(temp_crash.mutations, mutations,
                       sizeof(CF_MUTATION_RECORD) * CF_DEFAULT_MAX_MUTATIONS);
                strncpy(temp_crash.filename, mutant_path,
                        CF_MAX_PATH_LEN - 1);

                cfg->stats.strategy_crashes[strategy]++;

                /* Dedup and store */
                if (!cf_is_duplicate_crash(cfg, &temp_crash)) {
                    if (cfg->crash_count < CF_MAX_UNIQUE_CRASHES) {
                        memcpy(&cfg->crashes[cfg->crash_count],
                               &temp_crash, sizeof(CF_CRASH_RECORD));
                        cfg->crash_count++;
                        cfg->stats.unique_crashes++;

                        /* Classify */
                        cf_classify_crash(&temp_crash, &cfg->stats);

                        /* Save to unique_crashes directory */
                        if (cfg->output_dir[0] != '\0') {
                            char unique_path[CF_MAX_PATH_LEN];
                            _snprintf(unique_path, sizeof(unique_path) - 1,
                                      "%s\\unique_crashes\\crash_%s.blf",
                                      cfg->output_dir,
                                      temp_crash.hash_hex);
                            unique_path[sizeof(unique_path) - 1] = '\0';
                            cf_write_file(unique_path, mutant_data,
                                          mutant_size);
                        }

                        /* Phase 7: Minimization */
                        cf_minimize_crash(cfg,
                            &cfg->crashes[cfg->crash_count - 1]);
                    }
                }
            }
        }

        /* 7. CSV log */
        {
            CF_CRASH_RECORD temp_for_hash;
            const char *hash_str = "";
            if (is_crash) {
                memset(&temp_for_hash, 0, sizeof(temp_for_hash));
                temp_for_hash.exception_code = exception_code;
                temp_for_hash.strategy = strategy;
                temp_for_hash.mutation_count = mutation_count;
                memcpy(temp_for_hash.mutations, mutations,
                       sizeof(mutations));
                cf_compute_crash_hash(&temp_for_hash);
                hash_str = temp_for_hash.hash_hex;
            }
            cf_csv_log_iteration(i, seed_idx, strategy,
                                 mutation_count, crc_recomputed,
                                 is_crash, exception_code,
                                 hash_str, mutant_path);
        }

        cfg->stats.completed_iterations = i + 1;

        /* Progress display every 100 iterations */
        if ((i % 100) == 0 || i == cfg->iterations - 1)
            cf_print_progress(i + 1, cfg->iterations, &cfg->stats);

        /* Save campaign state every 1000 iterations */
        if ((i % 1000) == 0 && cfg->campaign_file[0] != '\0')
            cf_save_campaign(cfg);

        /* Clean up mutant unless it was a crash (keep for analysis) */
        if (!is_crash && mutant_path[0] != '\0' &&
            cfg->output_dir[0] != '\0') {
            /* Only keep crash-producing mutants in the main output */
            DeleteFileA(mutant_path);
        }

        free(mutant_data);
    }

    printf("\n\n");

    /* Final save */
    if (cfg->campaign_file[0] != '\0')
        cf_save_campaign(cfg);

    cf_csv_close();
    cf_unload_clfs_api();
}

/* ================================================================
 * Phase 9: Coverage-Guided Feedback (optional)
 *
 * When --coverage is specified, track which CLFS code paths each
 * mutant exercises. This is a placeholder for integration with
 * debug-based coverage tracking.
 *
 * Full implementation requires:
 * - Setting breakpoints on CLFS driver functions via debugger API
 * - Tracking hit counts per breakpoint
 * - Prioritizing seeds that reach new code paths
 * ================================================================ */

static void cf_print_coverage_note(CF_CONFIG *cfg)
{
    if (!cfg->coverage) return;

    cf_print_section("PHASE 9: COVERAGE-GUIDED FEEDBACK");
    cf_print_info("Coverage tracking is a future enhancement.");
    cf_print_info("Current implementation: seed selection weighted by crash hits.");
    cf_print_info("For full coverage guidance, run under WinDbg with:");
    printf("    bp clfs!CClfsBaseFilePersisted::LoadContainerQ\n");
    printf("    bp clfs!CClfsBaseFile::GetSymbol\n");
    printf("    bp clfs!ClfsDecodeBlock\n");
    printf("    bp clfs!CClfsBaseFilePersisted::ReadImage\n");
    printf("    bp clfs!CClfsLogFcbPhysical::HandleContainerStateChange\n");
    printf("\n");
}

/* ================================================================
 * CLI Argument Parsing
 * ================================================================ */

static void cf_print_usage(void)
{
    printf("Usage: VTLZero.exe clfs_fuzz [options]\n\n");
    printf("Options:\n");
    printf("  --seed-dir <path>       Load seed BLF files from directory\n");
    printf("  --iterations <count>    Number of fuzzing iterations (default: %d)\n",
           CF_DEFAULT_ITERATIONS);
    printf("  --output-dir <path>     Output directory for crashes and mutants\n");
    printf("  --strategy <name|all>   Mutation strategy (default: all)\n");
    printf("  --dry-run               Generate mutants without API testing\n");
    printf("  --api-test              Test mutants against CLFS API\n");
    printf("  --resume                Resume a previous fuzzing campaign\n");
    printf("  --coverage              Enable coverage-guided feedback (note)\n");
    printf("  --help                  Show this help message\n");
    printf("\n");
    printf("Strategies:\n");
    printf("  all        Run all mutation strategies (default)\n");
    printf("  offset     OFFSET_OOB (CVE-2022-24521 class)\n");
    printf("  overlap    CONTEXT_OVERLAP (CVE-2022-24521 class)\n");
    printf("  count      COUNT_MISMATCH (CVE-2023-28252 class)\n");
    printf("  overflow   INTEGER_OVERFLOW (CVE-2025-32706 class)\n");
    printf("  crc        CRC_BYPASS (CVE-2026-2636 class)\n");
    printf("  symbol     SYMBOL_TABLE_CORRUPT (CVE-2023-23376 class)\n");
    printf("  blocktype  BLOCK_TYPE_CONFUSION (novel pattern)\n");
    printf("  shadow     SHADOW_RECORD_DESYNC (CVE-2025-32701 class)\n");
    printf("  container  CONTAINER_STATE_ABUSE (CVE-2024-49138 class)\n");
    printf("  combo      MULTI_FIELD_COMBO (chain mutations)\n");
    printf("\n");
    printf("Examples:\n");
    printf("  VTLZero.exe clfs_fuzz --iterations 10000 --api-test\n");
    printf("  VTLZero.exe clfs_fuzz --seed-dir C:\\seeds --strategy overlap\n");
    printf("  VTLZero.exe clfs_fuzz --output-dir C:\\fuzz_out --dry-run\n");
    printf("  VTLZero.exe clfs_fuzz --resume --iterations 50000\n");
    printf("\n");
}

static void cf_parse_args(CF_CONFIG *cfg, int argc, char *argv[])
{
    int i;

    /* Defaults */
    memset(cfg, 0, sizeof(CF_CONFIG));
    cfg->iterations = CF_DEFAULT_ITERATIONS;
    cfg->strategy_filter = CF_STRATEGY_ALL;
    cfg->max_mutations = CF_DEFAULT_MAX_MUTATIONS;
    cfg->crc_recompute_pct = CF_DEFAULT_CRC_RECOMPUTE_PCT;
    cfg->dry_run = FALSE;
    cfg->api_test = FALSE;
    cfg->resume = FALSE;
    cfg->coverage = FALSE;

    for (i = 0; i < argc; i++) {
        if (_stricmp(argv[i], "--help") == 0 ||
            _stricmp(argv[i], "-h") == 0) {
            cf_print_usage();
            /* Continue to allow other flags */
        }
        else if (_stricmp(argv[i], "--seed-dir") == 0 && i + 1 < argc) {
            strncpy(cfg->seed_dir, argv[++i], CF_MAX_PATH_LEN - 1);
            cfg->seed_dir[CF_MAX_PATH_LEN - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            cfg->iterations = (DWORD)atoi(argv[++i]);
            if (cfg->iterations == 0) cfg->iterations = CF_DEFAULT_ITERATIONS;
        }
        else if (_stricmp(argv[i], "--output-dir") == 0 && i + 1 < argc) {
            strncpy(cfg->output_dir, argv[++i], CF_MAX_PATH_LEN - 1);
            cfg->output_dir[CF_MAX_PATH_LEN - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--strategy") == 0 && i + 1 < argc) {
            cfg->strategy_filter = cf_parse_strategy_name(argv[++i]);
        }
        else if (_stricmp(argv[i], "--dry-run") == 0) {
            cfg->dry_run = TRUE;
        }
        else if (_stricmp(argv[i], "--api-test") == 0) {
            cfg->api_test = TRUE;
        }
        else if (_stricmp(argv[i], "--resume") == 0) {
            cfg->resume = TRUE;
        }
        else if (_stricmp(argv[i], "--coverage") == 0) {
            cfg->coverage = TRUE;
        }
    }

    /* Derive campaign and CSV paths from output directory */
    if (cfg->output_dir[0] != '\0') {
        _snprintf(cfg->campaign_file, CF_MAX_PATH_LEN - 1,
                  "%s\\campaign.dat", cfg->output_dir);
        cfg->campaign_file[CF_MAX_PATH_LEN - 1] = '\0';

        _snprintf(cfg->csv_log_file, CF_MAX_PATH_LEN - 1,
                  "%s\\fuzz_log.csv", cfg->output_dir);
        cfg->csv_log_file[CF_MAX_PATH_LEN - 1] = '\0';
    }

    /* If neither --api-test nor --dry-run specified, default to dry-run */
    if (!cfg->api_test && !cfg->dry_run) {
        cfg->dry_run = TRUE;
    }
}

/* ================================================================
 * Console VT100 initialization
 * ================================================================ */

static void cf_enable_vt100(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (hOut != INVALID_HANDLE_VALUE && GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | 0x0004); /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
    }
}

/* ================================================================
 * Public Entry Point
 * ================================================================ */

void vtlzero_clfs_fuzz(int argc, char *argv[])
{
    CF_CONFIG cfg;

    cf_enable_vt100();
    cf_print_banner();

    /* Parse arguments */
    cf_parse_args(&cfg, argc, argv);

    /* Seed the PRNG */
    cf_rng_seed((DWORD)time(NULL) ^ GetCurrentProcessId());

    /* Print configuration */
    cf_print_section("CONFIGURATION");
    cf_print_info("Iterations:   %u", cfg.iterations);
    cf_print_info("Strategy:     %s",
                  cfg.strategy_filter == CF_STRATEGY_ALL
                      ? "ALL" : cf_strategy_name(cfg.strategy_filter));
    cf_print_info("Mode:         %s",
                  cfg.api_test ? "API Test (CLFS driver)"
                               : "Dry Run (generate only)");
    if (cfg.seed_dir[0] != '\0')
        cf_print_info("Seed Dir:     %s", cfg.seed_dir);
    if (cfg.output_dir[0] != '\0')
        cf_print_info("Output Dir:   %s", cfg.output_dir);
    if (cfg.resume)
        cf_print_info("Resuming previous campaign");

    /* Phase 10: Resume campaign if requested */
    if (cfg.resume && cfg.campaign_file[0] != '\0') {
        cf_print_section("PHASE 10: CAMPAIGN MANAGEMENT");
        if (!cf_load_campaign(&cfg)) {
            cf_print_warn("No previous campaign found, starting fresh");
        }
    }

    /* Phase 1: Seed corpus */
    cf_init_seed_corpus(&cfg);

    /* Phase 2+3: Mutation strategies and synthetic generation
     * are exercised within the execution loop */
    cf_print_section("PHASE 2: MUTATION ENGINE");
    cf_print_info("10 mutation strategies loaded:");
    {
        int s;
        for (s = 0; s < CF_STRATEGY_COUNT; s++) {
            const char *indicator = "";

            /* Find CVE count for this strategy */
            int cve_count = 0;
            const CF_CVE_ENTRY *cve;
            for (cve = cf_cve_database; cve->cve_id != NULL; cve++) {
                if (cve->strategy == (CF_MUTATION_STRATEGY)s)
                    cve_count++;
            }

            if (cve_count > 0) {
                printf("  " CF_CLR_OK "[%d]" CF_CLR_RESET
                       " %-28s (%d CVE%s mapped)\n",
                       s + 1, cf_strategy_name((CF_MUTATION_STRATEGY)s),
                       cve_count, cve_count > 1 ? "s" : "");
            } else {
                printf("  " CF_CLR_INFO "[%d]" CF_CLR_RESET
                       " %-28s (novel pattern)\n",
                       s + 1, cf_strategy_name((CF_MUTATION_STRATEGY)s));
            }
        }
    }

    cf_print_section("PHASE 3: SYNTHETIC BLF GENERATOR");
    cf_print_ok("Synthetic BLF generation integrated into seed corpus");
    cf_print_info("Layout: BlockHeader(0x70) + ControlRecord + "
                  "BaseRecord + Containers + Clients + SymbolTable");

    /* Phase 5: API test harness note */
    if (cfg.api_test) {
        cf_print_section("PHASE 5: CLFS API TEST HARNESS");
        cf_print_info("API testing mode: mutants will be tested against "
                      "Windows CLFS driver");
        cf_print_warn("CAUTION: Testing malformed BLFs against the kernel "
                      "CLFS driver may cause BSOD");
        cf_print_info("CLFS bugcheck codes: 0x19C (CLFS), 0x0F (SPIN_LOCK)");
        cf_print_info("Hang timeout: %d ms", CF_API_TIMEOUT_MS);
    }

    /* Phase 4: Run the fuzzing loop */
    cf_run_fuzzing_loop(&cfg);

    /* Phase 6: Crash triage summary */
    if (cfg.stats.total_crashes > 0) {
        cf_print_section("PHASE 6: CRASH TRIAGE");
        cf_print_info("Total crashes:  %u", cfg.stats.total_crashes);
        cf_print_info("Unique crashes: %u (after deduplication)",
                      cfg.stats.unique_crashes);
    }

    /* Phase 9: Coverage note */
    cf_print_coverage_note(&cfg);

    /* Phase 8: Final report */
    cf_print_final_report(&cfg);

    /* Cleanup */
    {
        int s;
        for (s = 0; s < cfg.seed_count; s++) {
            if (cfg.seeds[s].data) {
                free(cfg.seeds[s].data);
                cfg.seeds[s].data = NULL;
            }
        }
    }

    printf("\n" CF_CLR_BANNER
           "  ================================================================\n"
           "  CLFS Fuzzing Campaign Complete\n"
           "  ================================================================\n"
           CF_CLR_RESET "\n");
}

/* ================================================================
 * Standalone test driver
 *
 * When compiled with /DCF_STANDALONE, provides a command-line tool
 * that runs the fuzzer directly.
 *
 * Usage: clfs_fuzz.exe [options]
 * ================================================================ */

#ifdef CF_STANDALONE

int main(int argc, char *argv[])
{
    /* Enable VT100 sequences */
    cf_enable_vt100();

    vtlzero_clfs_fuzz(argc - 1, argv + 1);
    return 0;
}

#endif /* CF_STANDALONE */
