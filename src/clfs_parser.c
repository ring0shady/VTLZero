/*
 * clfs_parser.c - CLFS (Common Log File System) BLF Parser
 *
 * Part of VTLZero - Windows VBS Security Assessment Framework
 *
 * Standalone binary parser for CLFS .BLF (Base Log File) metadata files.
 * Performs structural validation, offset bounds checking, overlap detection,
 * integer overflow analysis, CRC32 verification, and known vulnerability
 * pattern matching against CVE-2022-24521 and related CLFS exploitation
 * vectors used in-the-wild by threat actors (Nokoyawa ransomware, etc.).
 *
 * This parser reads .BLF files using raw file I/O (CreateFileW/ReadFile)
 * with no dependency on the Windows CLFS API (clfsw32.dll), enabling
 * analysis of intentionally malformed files that the CLFS driver itself
 * would crash on or misparse.
 *
 * Key references:
 *   - CLFS internals (Alex Ionescu, "CRC in CLFS", 2016)
 *   - Kaspersky, "Nokoyawa ransomware CLFS zero-day" (CVE-2023-28252)
 *   - MSRC CVE-2022-24521 (CLFS EoP via overlapping metadata)
 *   - Zscaler, "Windows CLFS driver privilege escalation analysis"
 *   - Pixel Security, "CLFS BLF file format internals"
 *
 * Build (MSVC):
 *   cl.exe /W4 /O2 clfs_parser.c /link kernel32.lib
 *
 * For standalone test binary, define VTLZERO_STANDALONE:
 *   cl.exe /W4 /O2 /DVTLZERO_STANDALONE clfs_parser.c /link kernel32.lib
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include "clfs_parser.h"

/* ================================================================
 * Console color helpers (matches VTLZero style)
 * ================================================================ */

#define CLR_RESET   "\033[0m"
#define CLR_RED     "\033[1;31m"
#define CLR_GREEN   "\033[1;32m"
#define CLR_YELLOW  "\033[1;33m"
#define CLR_CYAN    "\033[1;36m"
#define CLR_WHITE   "\033[1;37m"
#define CLR_DIM     "\033[0;90m"
#define CLR_MAGENTA "\033[1;35m"
#define CLR_BLUE    "\033[1;34m"

/* ================================================================
 * Internal constants
 * ================================================================ */

/* Known HMAC field offset in post-hardening BLF files (KB5022282+).
 * Microsoft added HMAC validation to mitigate CLFS exploitation.
 * The HMAC field is typically at offset 0x50 in the control record. */
#define CLFS_HMAC_FIELD_OFFSET      0x50
#define CLFS_HMAC_LENGTH            32

/* Minimum base record size to hold the header fields we parse */
#define CLFS_MIN_BASE_RECORD_SIZE   0x40

/* Minimum control record size */
#define CLFS_MIN_CONTROL_RECORD_SIZE 0x28

/* Maximum sane sector count (prevents memory issues) */
#define CLFS_MAX_SECTOR_COUNT       (CLFS_MAX_FILE_SIZE / CLFS_SECTOR_SIZE)

/* ================================================================
 * Binary parser state (bounds-checked reads)
 *
 * Every read through this parser is bounds-checked. No field from
 * the .BLF file is dereferenced without first verifying that the
 * read region falls entirely within the mapped data.
 * ================================================================ */

typedef struct _CLFS_PARSER_CTX {
    const BYTE *data;
    DWORD       size;
    DWORD       pos;
} CLFS_PARSER_CTX;

static void parser_init(CLFS_PARSER_CTX *p, const BYTE *data, DWORD size)
{
    p->data = data;
    p->size = size;
    p->pos  = 0;
}

static BOOL parser_remaining(const CLFS_PARSER_CTX *p, DWORD count)
{
    if (count > p->size) return FALSE;
    return (p->pos <= p->size - count);
}

static BOOL parser_read(CLFS_PARSER_CTX *p, void *dest, DWORD count)
{
    if (!parser_remaining(p, count)) return FALSE;
    memcpy(dest, p->data + p->pos, count);
    p->pos += count;
    return TRUE;
}

static BOOL parser_skip(CLFS_PARSER_CTX *p, DWORD count)
{
    if (!parser_remaining(p, count)) return FALSE;
    p->pos += count;
    return TRUE;
}

static BOOL parser_read_u8(CLFS_PARSER_CTX *p, BYTE *val)
{
    return parser_read(p, val, sizeof(BYTE));
}

static BOOL parser_read_u16(CLFS_PARSER_CTX *p, USHORT *val)
{
    return parser_read(p, val, sizeof(USHORT));
}

static BOOL parser_read_u32(CLFS_PARSER_CTX *p, DWORD *val)
{
    return parser_read(p, val, sizeof(DWORD));
}

static BOOL parser_read_u64(CLFS_PARSER_CTX *p, ULONGLONG *val)
{
    return parser_read(p, val, sizeof(ULONGLONG));
}

static BOOL parser_seek(CLFS_PARSER_CTX *p, DWORD pos)
{
    if (pos > p->size) return FALSE;
    p->pos = pos;
    return TRUE;
}

/* ================================================================
 * Safe arithmetic helpers
 *
 * Integer overflow is a core CLFS exploitation primitive. Every
 * addition of (offset + size) must be checked before use.
 * ================================================================ */

/*
 * safe_add_u32 - Add two ULONG values with overflow check.
 * Returns TRUE if the sum fits in ULONG, FALSE on overflow.
 */
static BOOL safe_add_u32(DWORD a, DWORD b, DWORD *result)
{
    DWORD sum = a + b;
    if (sum < a || sum < b) return FALSE;
    *result = sum;
    return TRUE;
}

/*
 * safe_mul_u32 - Multiply two ULONG values with overflow check.
 * Returns TRUE if the product fits in ULONG, FALSE on overflow.
 */
static BOOL safe_mul_u32(DWORD a, DWORD b, DWORD *result)
{
    if (a == 0 || b == 0) {
        *result = 0;
        return TRUE;
    }
    if (a > 0xFFFFFFFF / b) return FALSE;
    *result = a * b;
    return TRUE;
}

/*
 * safe_region_in_bounds - Check if [offset, offset+length) fits in [0, total).
 * Returns FALSE if the region overflows or exceeds total.
 */
static BOOL safe_region_in_bounds(DWORD offset, DWORD length, DWORD total)
{
    DWORD end;
    if (!safe_add_u32(offset, length, &end)) return FALSE;
    return (end <= total);
}

/*
 * regions_overlap - Check if two regions [a_off, a_off+a_len) and
 * [b_off, b_off+b_len) intersect. Assumes both are individually valid
 * (no overflow). Zero-length regions do not overlap.
 */
static BOOL regions_overlap(DWORD a_off, DWORD a_len,
                            DWORD b_off, DWORD b_len)
{
    DWORD a_end, b_end;

    if (a_len == 0 || b_len == 0) return FALSE;
    a_end = a_off + a_len;
    b_end = b_off + b_len;
    return (a_off < b_end && b_off < a_end);
}

/* ================================================================
 * CRC32C computation (Castagnoli polynomial)
 *
 * CLFS uses CRC32C (iSCSI polynomial 0x1EDC6F41, reflected as
 * 0x82F63B78) for block header checksums. This is a table-driven
 * implementation suitable for the small metadata blocks in .BLF files.
 * ================================================================ */

static DWORD g_crc32c_table[256];
static BOOL  g_crc32c_init = FALSE;

static void crc32c_init_table(void)
{
    DWORD i, j, crc;

    if (g_crc32c_init) return;

    for (i = 0; i < 256; i++) {
        crc = i;
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ CLFS_CRC32_POLY;
            else
                crc = crc >> 1;
        }
        g_crc32c_table[i] = crc;
    }
    g_crc32c_init = TRUE;
}

static DWORD crc32c_compute(const BYTE *data, DWORD length)
{
    DWORD crc = 0xFFFFFFFF;
    DWORD i;

    crc32c_init_table();

    for (i = 0; i < length; i++) {
        crc = (crc >> 8) ^ g_crc32c_table[(crc ^ data[i]) & 0xFF];
    }

    return crc ^ 0xFFFFFFFF;
}

/*
 * crc32c_compute_block - Compute CRC32C of a block, zeroing the
 * checksum field at offset 0x10 during computation (the checksum
 * field itself is excluded from the CRC, per CLFS convention).
 */
static DWORD crc32c_compute_block(const BYTE *data, DWORD length)
{
    DWORD crc = 0xFFFFFFFF;
    DWORD i;

    crc32c_init_table();

    for (i = 0; i < length; i++) {
        BYTE b;
        /* Zero out the 4-byte checksum field at offset 0x10-0x13 */
        if (i >= 0x10 && i <= 0x13)
            b = 0;
        else
            b = data[i];
        crc = (crc >> 8) ^ g_crc32c_table[(crc ^ b) & 0xFF];
    }

    return crc ^ 0xFFFFFFFF;
}

/* ================================================================
 * Check result recording
 *
 * All validation checks are recorded with pass/fail/warn status
 * and a human-readable message, enabling structured output for
 * both interactive and automated analysis.
 * ================================================================ */

static void record_check(CLFS_PARSED_LOG *log, int status,
                         const char *name, const char *fmt, ...)
{
    CLFS_CHECK_RESULT *chk;
    va_list ap;

    if (log->checkCount >= CLFS_MAX_CHECKS)
        return;

    chk = &log->checks[log->checkCount++];
    chk->status = status;

    /* Copy check name (truncate safely) */
    strncpy(chk->name, name, sizeof(chk->name) - 1);
    chk->name[sizeof(chk->name) - 1] = '\0';

    /* Format message */
    va_start(ap, fmt);
    vsnprintf(chk->message, sizeof(chk->message), fmt, ap);
    va_end(ap);
    chk->message[sizeof(chk->message) - 1] = '\0';

    /* Update counters */
    log->totalChecks++;
    switch (status) {
    case CLFS_CHECK_PASS: log->passedChecks++;  break;
    case CLFS_CHECK_FAIL: log->failedChecks++;  break;
    case CLFS_CHECK_WARN: log->warningChecks++; break;
    }
}

/* ================================================================
 * File I/O helpers
 * ================================================================ */

/*
 * read_file_to_buffer - Read entire file into a heap buffer.
 *
 * Returns the buffer on success (caller must free), or NULL on
 * failure. Sets *out_size to the number of bytes read and
 * *out_mtime to the last write time.
 */
static BYTE *read_file_to_buffer(const WCHAR *path, DWORD *out_size,
                                 FILETIME *out_mtime)
{
    HANDLE hFile;
    DWORD  fileSize, bytesRead;
    BYTE  *buf;
    BOOL   ok;

    hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return NULL;

    fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize < CLFS_MIN_FILE_SIZE ||
        fileSize > CLFS_MAX_FILE_SIZE) {
        CloseHandle(hFile);
        return NULL;
    }

    /* Retrieve last modification time */
    if (out_mtime) {
        FILETIME ct, at, wt;
        if (GetFileTime(hFile, &ct, &at, &wt))
            *out_mtime = wt;
        else
            memset(out_mtime, 0, sizeof(FILETIME));
    }

    buf = (BYTE *)calloc(1, (size_t)fileSize + 16);
    if (!buf) {
        CloseHandle(hFile);
        return NULL;
    }

    ok = ReadFile(hFile, buf, fileSize, &bytesRead, NULL);
    CloseHandle(hFile);

    if (!ok || bytesRead != fileSize) {
        free(buf);
        return NULL;
    }

    *out_size = fileSize;
    return buf;
}

/* ================================================================
 * Block header parsing
 * ================================================================ */

BOOL clfs_parse_block_header(const BYTE *data, DWORD size,
                             CLFS_LOG_BLOCK_HEADER *hdr)
{
    CLFS_PARSER_CTX p;

    if (!data || !hdr) return FALSE;
    if (size < CLFS_BLOCK_HEADER_SIZE) return FALSE;

    memset(hdr, 0, sizeof(*hdr));
    parser_init(&p, data, size);

    /* 0x00: MajorVersion */
    if (!parser_read_u8(&p, &hdr->MajorVersion)) return FALSE;
    /* 0x01: MinorVersion */
    if (!parser_read_u8(&p, &hdr->MinorVersion)) return FALSE;
    /* 0x02-0x03: Padding */
    if (!parser_skip(&p, 2)) return FALSE;
    /* 0x04: SignaturesOffset */
    if (!parser_read_u32(&p, &hdr->SignaturesOffset)) return FALSE;
    /* 0x08: FixedLength */
    if (!parser_read_u32(&p, &hdr->FixedLength)) return FALSE;
    /* 0x0C: Padding */
    if (!parser_skip(&p, 4)) return FALSE;
    /* 0x10: Checksum */
    if (!parser_read_u32(&p, &hdr->Checksum)) return FALSE;
    /* 0x14: Flags */
    if (!parser_read_u32(&p, &hdr->Flags)) return FALSE;
    /* 0x18: TotalSectorCount */
    if (!parser_read_u32(&p, &hdr->TotalSectorCount)) return FALSE;
    /* 0x1C: ValidSectorCount */
    if (!parser_read_u32(&p, &hdr->ValidSectorCount)) return FALSE;
    /* 0x20-0x24: Reserved */
    if (!parser_skip(&p, 8)) return FALSE;
    /* 0x28: DumpCount */
    if (!parser_read_u32(&p, &hdr->DumpCount)) return FALSE;
    /* 0x2C: Reserved */
    if (!parser_skip(&p, 4)) return FALSE;

    /* 0x30: RecordOffsets[6] - 24 bytes */
    {
        int i;
        for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++) {
            if (!parser_read_u32(&p, &hdr->RecordOffsets[i]))
                return FALSE;
        }
    }

    /* Remaining fields (0x48 - 0x6F) are reserved/padding */

    return TRUE;
}

/* ================================================================
 * Control record parsing
 * ================================================================ */

BOOL clfs_parse_control_record(const BYTE *data, DWORD offset,
                               DWORD size, CLFS_PARSED_CONTROL *out)
{
    CLFS_PARSER_CTX p;

    if (!data || !out) return FALSE;
    memset(out, 0, sizeof(*out));

    /* Verify offset is within bounds */
    if (offset >= size) return FALSE;
    if (!safe_region_in_bounds(offset, CLFS_MIN_CONTROL_RECORD_SIZE, size))
        return FALSE;

    parser_init(&p, data, size);
    if (!parser_seek(&p, offset)) return FALSE;

    /* CLFS_METADATA_RECORD_HEADER: DumpCount (8 bytes) */
    if (!parser_read_u64(&p, &out->dumpCount)) return FALSE;

    /* Magic (should be CLFS_MAGIC = 0x19930520) */
    if (!parser_read_u32(&p, &out->magic)) return FALSE;
    out->magicValid = (out->magic == CLFS_MAGIC);

    /* Version */
    if (!parser_read_u32(&p, &out->version)) return FALSE;

    /* Encoding style */
    if (!parser_read_u32(&p, &out->encodingStyle)) return FALSE;

    out->present = TRUE;
    return TRUE;
}

/* ================================================================
 * Base record parsing
 * ================================================================ */

BOOL clfs_parse_base_record(const BYTE *data, DWORD offset,
                            DWORD size, CLFS_PARSED_BASE_RECORD *out)
{
    CLFS_PARSER_CTX p;

    if (!data || !out) return FALSE;
    memset(out, 0, sizeof(*out));

    /* Verify offset is within bounds */
    if (offset >= size) return FALSE;
    if (!safe_region_in_bounds(offset, CLFS_MIN_BASE_RECORD_SIZE, size))
        return FALSE;

    parser_init(&p, data, size);
    if (!parser_seek(&p, offset)) return FALSE;

    /* CLFS_METADATA_RECORD_HEADER: DumpCount (8 bytes) */
    if (!parser_read_u64(&p, &out->dumpCount)) return FALSE;

    /* 0x08: NumberOfContainers */
    if (!parser_read_u32(&p, &out->numContainers)) return FALSE;
    /* 0x0C: NumberOfClients */
    if (!parser_read_u32(&p, &out->numClients)) return FALSE;
    /* 0x10: ContainerContextOffset (from base record start) */
    if (!parser_read_u32(&p, &out->containerContextOffset)) return FALSE;
    /* 0x14: ClientContextOffset (from base record start) */
    if (!parser_read_u32(&p, &out->clientContextOffset)) return FALSE;
    /* 0x18: ContainerContextLength */
    if (!parser_read_u32(&p, &out->containerContextLength)) return FALSE;
    /* 0x1C: ClientContextLength */
    if (!parser_read_u32(&p, &out->clientContextLength)) return FALSE;
    /* 0x20: ContainerSymbolTableOffset */
    if (!parser_read_u32(&p, &out->symbolTableOffset)) return FALSE;
    /* 0x24: ContainerSymbolTableLength */
    if (!parser_read_u32(&p, &out->symbolTableLength)) return FALSE;

    out->present = TRUE;
    return TRUE;
}

/* ================================================================
 * Container context parsing
 *
 * Parses individual container entries from the container context
 * array in the base record. Each entry is CLFS_CONTAINER_CONTEXT_SIZE
 * bytes and describes a physical container file.
 * ================================================================ */

static BOOL parse_container_entry(const BYTE *data, DWORD entryOffset,
                                  DWORD totalSize,
                                  CLFS_PARSED_CONTAINER *out,
                                  DWORD index)
{
    CLFS_PARSER_CTX p;

    if (!data || !out) return FALSE;
    memset(out, 0, sizeof(*out));
    out->index = index;

    if (!safe_region_in_bounds(entryOffset, CLFS_CONTAINER_CONTEXT_SIZE,
                               totalSize))
        return FALSE;

    parser_init(&p, data, totalSize);
    if (!parser_seek(&p, entryOffset)) return FALSE;

    /* 0x00: ContainerSize (8 bytes) */
    if (!parser_read_u64(&p, &out->size)) return FALSE;
    /* 0x08: ContainerId */
    if (!parser_read_u32(&p, &out->containerId)) return FALSE;
    /* 0x0C: State */
    if (!parser_read_u32(&p, &out->state)) return FALSE;
    /* 0x10: PhysicalContainerNumber */
    if (!parser_read_u32(&p, &out->physicalNum)) return FALSE;
    /* 0x14: VirtualContainerNumber */
    if (!parser_read_u32(&p, &out->virtualNum)) return FALSE;
    /* 0x18: LogicalContainerId LSN (skip 16 bytes) */
    if (!parser_skip(&p, 16)) return FALSE;
    /* 0x28: ContainerNameOffset */
    if (!parser_read_u32(&p, &out->nameOffset)) return FALSE;
    /* 0x2C: ContainerNameLength */
    if (!parser_read_u32(&p, &out->nameLength)) return FALSE;

    out->nameValid  = FALSE;
    out->offsetInBounds = TRUE;
    out->name[0] = L'\0';

    return TRUE;
}

/* ================================================================
 * Client context parsing
 * ================================================================ */

static BOOL parse_client_entry(const BYTE *data, DWORD entryOffset,
                               DWORD totalSize,
                               CLFS_PARSED_CLIENT *out,
                               DWORD index)
{
    CLFS_PARSER_CTX p;

    if (!data || !out) return FALSE;
    memset(out, 0, sizeof(*out));
    out->index = index;

    if (!safe_region_in_bounds(entryOffset, CLFS_CLIENT_CONTEXT_SIZE,
                               totalSize))
        return FALSE;

    parser_init(&p, data, totalSize);
    if (!parser_seek(&p, entryOffset)) return FALSE;

    /* 0x00: ClientId */
    if (!parser_read_u32(&p, &out->clientId)) return FALSE;
    /* 0x04: Flags */
    if (!parser_read_u32(&p, &out->flags)) return FALSE;
    /* 0x08: skip ClientNameOffset/Length (16 bytes) */
    if (!parser_skip(&p, 16)) return FALSE;
    /* 0x18: BaseLSN */
    if (!parser_read_u64(&p, &out->baseLSN)) return FALSE;
    /* 0x20: LastLSN */
    if (!parser_read_u64(&p, &out->lastLSN)) return FALSE;
    /* 0x28: RestartLSN */
    if (!parser_read_u64(&p, &out->restartLSN)) return FALSE;

    return TRUE;
}

/* ================================================================
 * Container name resolution
 *
 * Container names are stored in the symbol table as null-terminated
 * wide strings. The ContainerNameOffset in each container context
 * entry points into this table.
 * ================================================================ */

static void resolve_container_names(CLFS_PARSED_LOG *log,
                                    DWORD baseRecordFileOffset)
{
    DWORD symTabFileOffset, symTabLen;
    DWORD i;

    if (!log->baseRecord.present) return;
    if (log->baseRecord.symbolTableLength == 0) return;

    /* Compute absolute file offset of symbol table */
    if (!safe_add_u32(baseRecordFileOffset,
                      log->baseRecord.symbolTableOffset,
                      &symTabFileOffset))
        return;

    symTabLen = log->baseRecord.symbolTableLength;

    /* Bounds check: symbol table must fit in file */
    if (!safe_region_in_bounds(symTabFileOffset, symTabLen, log->rawDataSize)) {
        log->hasSymbolTableCorrupt = TRUE;
        return;
    }

    /* Cap symbol table length for sanity */
    if (symTabLen > CLFS_MAX_SYMBOL_TABLE) {
        log->hasSymbolTableCorrupt = TRUE;
        return;
    }

    for (i = 0; i < log->containersParsed; i++) {
        CLFS_PARSED_CONTAINER *c = &log->containers[i];
        DWORD nameFileOffset, nameEnd;
        DWORD copyLen;

        if (c->nameLength == 0 || c->nameLength > MAX_PATH * sizeof(WCHAR))
            continue;

        /* Name offset is relative to the symbol table */
        if (c->nameOffset >= symTabLen) {
            c->offsetInBounds = FALSE;
            continue;
        }

        if (!safe_add_u32(symTabFileOffset, c->nameOffset, &nameFileOffset)) {
            c->offsetInBounds = FALSE;
            continue;
        }

        if (!safe_add_u32(nameFileOffset, c->nameLength, &nameEnd)) {
            c->offsetInBounds = FALSE;
            continue;
        }

        if (nameEnd > log->rawDataSize) {
            c->offsetInBounds = FALSE;
            continue;
        }

        /* Copy the name, capping to our buffer */
        copyLen = c->nameLength;
        if (copyLen > (MAX_PATH - 1) * sizeof(WCHAR))
            copyLen = (MAX_PATH - 1) * sizeof(WCHAR);

        memcpy(c->name, log->rawData + nameFileOffset, copyLen);
        /* Ensure null termination */
        c->name[copyLen / sizeof(WCHAR)] = L'\0';
        c->nameValid = TRUE;
    }
}

/* ================================================================
 * Block header validation checks
 * ================================================================ */

static void validate_block_header(CLFS_PARSED_LOG *log)
{
    /* Check 1: FixedLength should be 0x70 */
    if (log->fixedLength == CLFS_BLOCK_HEADER_SIZE) {
        record_check(log, CLFS_CHECK_PASS, "FixedLength",
                     "Block header FixedLength is 0x%X (expected 0x70)",
                     log->fixedLength);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "FixedLength",
                     "Block header FixedLength is 0x%X (expected 0x70), "
                     "possible corruption or tampering",
                     log->fixedLength);
    }

    /* Check 2: Version sanity */
    if (log->majorVersion >= 1 && log->majorVersion <= 2 &&
        log->minorVersion <= 10) {
        record_check(log, CLFS_CHECK_PASS, "Version",
                     "CLFS version %u.%u is within expected range",
                     log->majorVersion, log->minorVersion);
    } else {
        record_check(log, CLFS_CHECK_WARN, "Version",
                     "CLFS version %u.%u is unusual (expected 1.x or 2.x)",
                     log->majorVersion, log->minorVersion);
    }

    /* Check 3: Sector counts */
    if (log->totalSectorCount > 0 &&
        log->totalSectorCount <= CLFS_MAX_SECTOR_COUNT) {
        record_check(log, CLFS_CHECK_PASS, "TotalSectorCount",
                     "Total sector count %u is within sane range",
                     log->totalSectorCount);
    } else {
        record_check(log, CLFS_CHECK_WARN, "TotalSectorCount",
                     "Total sector count %u is suspicious (file size %u bytes)",
                     log->totalSectorCount, log->fileSize);
    }

    if (log->validSectorCount <= log->totalSectorCount) {
        record_check(log, CLFS_CHECK_PASS, "ValidSectorCount",
                     "Valid sector count %u <= total %u",
                     log->validSectorCount, log->totalSectorCount);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "ValidSectorCount",
                     "Valid sector count %u exceeds total %u, "
                     "indicates corruption",
                     log->validSectorCount, log->totalSectorCount);
    }

    /* Check 4: Sector count vs file size consistency */
    {
        DWORD expectedMinSize;
        if (safe_mul_u32(log->totalSectorCount, CLFS_SECTOR_SIZE,
                         &expectedMinSize)) {
            if (expectedMinSize > 0 && expectedMinSize <= log->fileSize) {
                record_check(log, CLFS_CHECK_PASS, "SectorFileSize",
                             "Sector count * 512 = %u fits in file size %u",
                             expectedMinSize, log->fileSize);
            } else if (expectedMinSize > log->fileSize) {
                record_check(log, CLFS_CHECK_WARN, "SectorFileSize",
                             "Sector-implied size %u exceeds file size %u",
                             expectedMinSize, log->fileSize);
            }
        }
    }

    /* Check 5: SignaturesOffset bounds */
    if (log->signatureOffset > 0 && log->signatureOffset < log->fileSize) {
        record_check(log, CLFS_CHECK_PASS, "SignaturesOffset",
                     "Signatures offset 0x%X within file bounds",
                     log->signatureOffset);
    } else if (log->signatureOffset >= log->fileSize) {
        record_check(log, CLFS_CHECK_FAIL, "SignaturesOffset",
                     "Signatures offset 0x%X beyond file end (size 0x%X)",
                     log->signatureOffset, log->fileSize);
        log->hasOffsetOOB = TRUE;
    }

    /* Check 6: Block flags */
    if (log->blockFlags & CLFS_BLOCK_FLAG_ENCODED) {
        record_check(log, CLFS_CHECK_WARN, "BlockFlags",
                     "Block is marked as encoded (flags=0x%X); "
                     "encoded blocks need decoding before analysis",
                     log->blockFlags);
        log->hasEncodingAnomaly = TRUE;
    } else {
        record_check(log, CLFS_CHECK_PASS, "BlockFlags",
                     "Block flags 0x%X (not encoded)", log->blockFlags);
    }
}

/* ================================================================
 * CRC32 checksum validation
 * ================================================================ */

static void validate_checksum(CLFS_PARSED_LOG *log)
{
    DWORD computed;
    DWORD blockEnd;

    if (!log->rawData || log->rawDataSize < CLFS_BLOCK_HEADER_SIZE) {
        record_check(log, CLFS_CHECK_WARN, "CRC32",
                     "Insufficient data for checksum computation");
        return;
    }

    /*
     * The CLFS checksum covers the first logical block, which extends
     * from the start of the file through (ValidSectorCount * SectorSize).
     * If ValidSectorCount is zero or the region exceeds file size,
     * fall back to computing over the entire file.
     */
    if (log->validSectorCount > 0) {
        if (safe_mul_u32(log->validSectorCount, CLFS_SECTOR_SIZE, &blockEnd) &&
            blockEnd <= log->rawDataSize) {
            computed = crc32c_compute_block(log->rawData, blockEnd);
        } else {
            computed = crc32c_compute_block(log->rawData, log->rawDataSize);
        }
    } else {
        computed = crc32c_compute_block(log->rawData, log->rawDataSize);
    }

    log->computedChecksum = computed;
    log->checksumValid = (computed == log->checksum);

    if (log->checksumValid) {
        record_check(log, CLFS_CHECK_PASS, "CRC32",
                     "Block checksum 0x%08X matches computed value",
                     log->checksum);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "CRC32",
                     "Block checksum 0x%08X does not match "
                     "computed 0x%08X, file may be tampered or corrupt",
                     log->checksum, computed);
        log->hasChecksumMismatch = TRUE;
    }
}

/* ================================================================
 * Control record validation
 * ================================================================ */

static void validate_control_record(CLFS_PARSED_LOG *log)
{
    if (!log->controlRecord.present) {
        record_check(log, CLFS_CHECK_WARN, "ControlRecord",
                     "Control record not present or could not be parsed");
        return;
    }

    /* Check magic */
    if (log->controlRecord.magicValid) {
        record_check(log, CLFS_CHECK_PASS, "ControlMagic",
                     "Control record magic 0x%08X matches CLFS signature",
                     log->controlRecord.magic);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "ControlMagic",
                     "Control record magic 0x%08X does not match "
                     "expected 0x%08X (CLFS_MAGIC)",
                     log->controlRecord.magic, CLFS_MAGIC);
    }

    /* Check encoding style */
    if (log->controlRecord.encodingStyle <= 1) {
        record_check(log, CLFS_CHECK_PASS, "EncodingStyle",
                     "Encoding style %u is within expected range",
                     log->controlRecord.encodingStyle);
    } else {
        record_check(log, CLFS_CHECK_WARN, "EncodingStyle",
                     "Encoding style %u is non-standard (expected 0 or 1)",
                     log->controlRecord.encodingStyle);
        log->hasEncodingAnomaly = TRUE;
    }
}

/* ================================================================
 * Base record validation
 * ================================================================ */

static void validate_base_record(CLFS_PARSED_LOG *log)
{
    if (!log->baseRecord.present) {
        record_check(log, CLFS_CHECK_WARN, "BaseRecord",
                     "Base record not present or could not be parsed");
        return;
    }

    /* Check container count sanity */
    if (log->baseRecord.numContainers <= CLFS_MAX_CONTAINERS) {
        record_check(log, CLFS_CHECK_PASS, "ContainerCount",
                     "Declared %u containers (max %u)",
                     log->baseRecord.numContainers, CLFS_MAX_CONTAINERS);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "ContainerCount",
                     "Declared %u containers exceeds sane limit %u",
                     log->baseRecord.numContainers, CLFS_MAX_CONTAINERS);
        log->hasInvalidCounts = TRUE;
    }

    /* Check client count sanity */
    if (log->baseRecord.numClients <= CLFS_MAX_CLIENTS) {
        record_check(log, CLFS_CHECK_PASS, "ClientCount",
                     "Declared %u clients (max %u)",
                     log->baseRecord.numClients, CLFS_MAX_CLIENTS);
    } else {
        record_check(log, CLFS_CHECK_FAIL, "ClientCount",
                     "Declared %u clients exceeds sane limit %u",
                     log->baseRecord.numClients, CLFS_MAX_CLIENTS);
        log->hasInvalidCounts = TRUE;
    }

    /* Verify declared count matches available space */
    if (log->baseRecord.numContainers > 0 &&
        log->baseRecord.containerContextLength > 0) {
        DWORD expectedLen;
        if (safe_mul_u32(log->baseRecord.numContainers,
                         CLFS_CONTAINER_CONTEXT_SIZE, &expectedLen)) {
            if (expectedLen > log->baseRecord.containerContextLength) {
                record_check(log, CLFS_CHECK_FAIL, "ContainerSpace",
                             "%u containers need %u bytes but only %u "
                             "bytes allocated, count/space mismatch",
                             log->baseRecord.numContainers,
                             expectedLen,
                             log->baseRecord.containerContextLength);
                log->hasInvalidCounts = TRUE;
            } else {
                record_check(log, CLFS_CHECK_PASS, "ContainerSpace",
                             "%u containers fit in %u bytes allocated",
                             log->baseRecord.numContainers,
                             log->baseRecord.containerContextLength);
            }
        } else {
            record_check(log, CLFS_CHECK_FAIL, "ContainerSpace",
                         "Container count * entry size overflows 32-bit, "
                         "possible integer overflow attack");
            log->hasIntegerOverflow = TRUE;
        }
    }

    /* Same check for clients */
    if (log->baseRecord.numClients > 0 &&
        log->baseRecord.clientContextLength > 0) {
        DWORD expectedLen;
        if (safe_mul_u32(log->baseRecord.numClients,
                         CLFS_CLIENT_CONTEXT_SIZE, &expectedLen)) {
            if (expectedLen > log->baseRecord.clientContextLength) {
                record_check(log, CLFS_CHECK_FAIL, "ClientSpace",
                             "%u clients need %u bytes but only %u "
                             "bytes allocated, count/space mismatch",
                             log->baseRecord.numClients,
                             expectedLen,
                             log->baseRecord.clientContextLength);
                log->hasInvalidCounts = TRUE;
            } else {
                record_check(log, CLFS_CHECK_PASS, "ClientSpace",
                             "%u clients fit in %u bytes allocated",
                             log->baseRecord.numClients,
                             log->baseRecord.clientContextLength);
            }
        } else {
            record_check(log, CLFS_CHECK_FAIL, "ClientSpace",
                         "Client count * entry size overflows 32-bit, "
                         "possible integer overflow attack");
            log->hasIntegerOverflow = TRUE;
        }
    }

    /* Symbol table length check */
    if (log->baseRecord.symbolTableLength > CLFS_MAX_SYMBOL_TABLE) {
        record_check(log, CLFS_CHECK_WARN, "SymbolTableSize",
                     "Symbol table length %u exceeds sane limit %u",
                     log->baseRecord.symbolTableLength,
                     CLFS_MAX_SYMBOL_TABLE);
        log->hasSymbolTableCorrupt = TRUE;
    } else if (log->baseRecord.symbolTableLength > 0) {
        record_check(log, CLFS_CHECK_PASS, "SymbolTableSize",
                     "Symbol table length %u within limits",
                     log->baseRecord.symbolTableLength);
    }
}

/* ================================================================
 * Offset bounds validation (clfs_validate_offsets)
 *
 * Every offset field in the BLF structures is checked to ensure it
 * points within the file boundary. Out-of-bounds offsets are the
 * simplest class of CLFS exploitation primitives, enabling arbitrary
 * read/write relative to the kernel mapping of the BLF.
 * ================================================================ */

void clfs_validate_offsets(CLFS_PARSED_LOG *log)
{
    DWORD i;
    DWORD baseOffset;

    if (!log || !log->rawData) return;

    /* Check all 6 record offsets in block header */
    for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++) {
        DWORD off = log->recordOffsets[i];
        const char *names[] = {
            "Control", "Base", "Truncate",
            "ControlShadow", "BaseShadow", "TruncateShadow"
        };

        if (off == 0) {
            /* Zero offset means record is not present */
            record_check(log, CLFS_CHECK_PASS, "RecordOffset",
                         "RecordOffsets[%u] (%s) = 0 (not present)",
                         i, names[i]);
            continue;
        }

        if (off < log->fileSize) {
            record_check(log, CLFS_CHECK_PASS, "RecordOffset",
                         "RecordOffsets[%u] (%s) = 0x%X within file "
                         "(size 0x%X)",
                         i, names[i], off, log->fileSize);
        } else {
            record_check(log, CLFS_CHECK_FAIL, "RecordOffset",
                         "RecordOffsets[%u] (%s) = 0x%X beyond file end "
                         "(size 0x%X), out-of-bounds read in kernel",
                         i, names[i], off, log->fileSize);
            log->hasOffsetOOB = TRUE;
        }
    }

    /* Check base record sub-offsets (relative to base record start) */
    if (!log->baseRecord.present) return;

    baseOffset = log->recordOffsets[CLFS_RECORD_BASE];
    if (baseOffset == 0 || baseOffset >= log->fileSize) return;

    /* Container context offset (relative to base record) */
    {
        DWORD absOffset;
        if (log->baseRecord.containerContextOffset > 0) {
            if (safe_add_u32(baseOffset,
                             log->baseRecord.containerContextOffset,
                             &absOffset)) {
                if (absOffset < log->fileSize) {
                    record_check(log, CLFS_CHECK_PASS, "ContainerCtxOff",
                                 "Container context at absolute 0x%X "
                                 "within file", absOffset);
                } else {
                    record_check(log, CLFS_CHECK_FAIL, "ContainerCtxOff",
                                 "Container context at absolute 0x%X "
                                 "beyond file end (0x%X)",
                                 absOffset, log->fileSize);
                    log->hasOffsetOOB = TRUE;
                }
            } else {
                record_check(log, CLFS_CHECK_FAIL, "ContainerCtxOff",
                             "Base offset + container context offset "
                             "overflows 32-bit");
                log->hasIntegerOverflow = TRUE;
            }
        }
    }

    /* Client context offset */
    {
        DWORD absOffset;
        if (log->baseRecord.clientContextOffset > 0) {
            if (safe_add_u32(baseOffset,
                             log->baseRecord.clientContextOffset,
                             &absOffset)) {
                if (absOffset < log->fileSize) {
                    record_check(log, CLFS_CHECK_PASS, "ClientCtxOff",
                                 "Client context at absolute 0x%X "
                                 "within file", absOffset);
                } else {
                    record_check(log, CLFS_CHECK_FAIL, "ClientCtxOff",
                                 "Client context at absolute 0x%X "
                                 "beyond file end (0x%X)",
                                 absOffset, log->fileSize);
                    log->hasOffsetOOB = TRUE;
                }
            } else {
                record_check(log, CLFS_CHECK_FAIL, "ClientCtxOff",
                             "Base offset + client context offset "
                             "overflows 32-bit");
                log->hasIntegerOverflow = TRUE;
            }
        }
    }

    /* Symbol table offset */
    {
        DWORD absOffset;
        if (log->baseRecord.symbolTableOffset > 0 &&
            log->baseRecord.symbolTableLength > 0) {
            if (safe_add_u32(baseOffset,
                             log->baseRecord.symbolTableOffset,
                             &absOffset)) {
                if (safe_region_in_bounds(absOffset,
                                         log->baseRecord.symbolTableLength,
                                         log->fileSize)) {
                    record_check(log, CLFS_CHECK_PASS, "SymbolTableOff",
                                 "Symbol table [0x%X, 0x%X) within file",
                                 absOffset,
                                 absOffset +
                                     log->baseRecord.symbolTableLength);
                } else {
                    record_check(log, CLFS_CHECK_FAIL, "SymbolTableOff",
                                 "Symbol table [0x%X, +%u) exceeds file "
                                 "end (0x%X)",
                                 absOffset,
                                 log->baseRecord.symbolTableLength,
                                 log->fileSize);
                    log->hasOffsetOOB = TRUE;
                    log->hasSymbolTableCorrupt = TRUE;
                }
            } else {
                record_check(log, CLFS_CHECK_FAIL, "SymbolTableOff",
                             "Base offset + symbol table offset "
                             "overflows 32-bit");
                log->hasIntegerOverflow = TRUE;
                log->hasSymbolTableCorrupt = TRUE;
            }
        }
    }

    /* Per-container name offset validation */
    for (i = 0; i < log->containersParsed; i++) {
        CLFS_PARSED_CONTAINER *c = &log->containers[i];
        if (!c->offsetInBounds) {
            record_check(log, CLFS_CHECK_FAIL, "ContainerName",
                         "Container[%u] name offset 0x%X/len %u "
                         "exceeds symbol table bounds",
                         i, c->nameOffset, c->nameLength);
            log->hasOffsetOOB = TRUE;
        }
    }
}

/* ================================================================
 * Overlap detection (clfs_check_overlaps)
 *
 * CVE-2022-24521 and related CLFS EoP vulnerabilities exploit
 * overlapping metadata regions. When container_context and
 * client_context regions intersect, the CLFS driver may interpret
 * the same bytes as two different structure types, enabling type
 * confusion and arbitrary kernel memory corruption.
 *
 * We check all pairs of metadata regions for intersection.
 * ================================================================ */

void clfs_check_overlaps(CLFS_PARSED_LOG *log)
{
    DWORD baseOffset;
    DWORD ccOff, ccLen, clOff, clLen, stOff, stLen;

    if (!log || !log->rawData) return;
    if (!log->baseRecord.present) return;

    baseOffset = log->recordOffsets[CLFS_RECORD_BASE];
    if (baseOffset == 0 || baseOffset >= log->fileSize) return;

    /* Compute absolute offsets for all three regions */
    if (!safe_add_u32(baseOffset,
                      log->baseRecord.containerContextOffset, &ccOff))
        ccOff = 0;
    ccLen = log->baseRecord.containerContextLength;

    if (!safe_add_u32(baseOffset,
                      log->baseRecord.clientContextOffset, &clOff))
        clOff = 0;
    clLen = log->baseRecord.clientContextLength;

    if (!safe_add_u32(baseOffset,
                      log->baseRecord.symbolTableOffset, &stOff))
        stOff = 0;
    stLen = log->baseRecord.symbolTableLength;

    /* Check 1: Container context vs client context */
    if (ccLen > 0 && clLen > 0 && ccOff > 0 && clOff > 0) {
        if (regions_overlap(ccOff, ccLen, clOff, clLen)) {
            record_check(log, CLFS_CHECK_FAIL, "Overlap_CC_CL",
                         "Container context [0x%X +%u] overlaps "
                         "client context [0x%X +%u] - "
                         "CVE-2022-24521 pattern (type confusion)",
                         ccOff, ccLen, clOff, clLen);
            log->hasOverlap = TRUE;
        } else {
            record_check(log, CLFS_CHECK_PASS, "Overlap_CC_CL",
                         "Container context and client context "
                         "do not overlap");
        }
    }

    /* Check 2: Container context vs symbol table */
    if (ccLen > 0 && stLen > 0 && ccOff > 0 && stOff > 0) {
        if (regions_overlap(ccOff, ccLen, stOff, stLen)) {
            record_check(log, CLFS_CHECK_FAIL, "Overlap_CC_ST",
                         "Container context [0x%X +%u] overlaps "
                         "symbol table [0x%X +%u] - "
                         "metadata corruption vector",
                         ccOff, ccLen, stOff, stLen);
            log->hasOverlap = TRUE;
        } else {
            record_check(log, CLFS_CHECK_PASS, "Overlap_CC_ST",
                         "Container context and symbol table "
                         "do not overlap");
        }
    }

    /* Check 3: Client context vs symbol table */
    if (clLen > 0 && stLen > 0 && clOff > 0 && stOff > 0) {
        if (regions_overlap(clOff, clLen, stOff, stLen)) {
            record_check(log, CLFS_CHECK_FAIL, "Overlap_CL_ST",
                         "Client context [0x%X +%u] overlaps "
                         "symbol table [0x%X +%u] - "
                         "metadata corruption vector",
                         clOff, clLen, stOff, stLen);
            log->hasOverlap = TRUE;
        } else {
            record_check(log, CLFS_CHECK_PASS, "Overlap_CL_ST",
                         "Client context and symbol table "
                         "do not overlap");
        }
    }

    /* Check 4: Primary vs shadow record offsets */
    {
        int pair;
        const char *pairNames[] = {
            "Control/ControlShadow",
            "Base/BaseShadow",
            "Truncate/TruncateShadow"
        };

        for (pair = 0; pair < 3; pair++) {
            DWORD primaryOff = log->recordOffsets[pair];
            DWORD shadowOff  = log->recordOffsets[pair + 3];

            if (primaryOff == 0 || shadowOff == 0) continue;

            if (primaryOff == shadowOff) {
                record_check(log, CLFS_CHECK_WARN, "ShadowAlias",
                             "%s records share the same offset 0x%X, "
                             "shadow is not independent",
                             pairNames[pair], primaryOff);
                log->hasShadowMismatch = TRUE;
            } else {
                record_check(log, CLFS_CHECK_PASS, "ShadowAlias",
                             "%s records at different offsets "
                             "(0x%X, 0x%X)",
                             pairNames[pair], primaryOff, shadowOff);
            }
        }
    }

    /* Check 5: Record offset regions should not overlap each other.
     * We check using a minimum record size of 0x40 as a conservative
     * estimate. The actual sizes vary, but overlap within this range
     * indicates corruption or deliberate manipulation. */
    {
        int a, b;
        for (a = 0; a < CLFS_RECORD_OFFSETS_COUNT; a++) {
            if (log->recordOffsets[a] == 0) continue;
            for (b = a + 1; b < CLFS_RECORD_OFFSETS_COUNT; b++) {
                if (log->recordOffsets[b] == 0) continue;
                if (log->recordOffsets[a] == log->recordOffsets[b])
                    continue; /* handled above in shadow check */

                if (regions_overlap(log->recordOffsets[a], 0x40,
                                    log->recordOffsets[b], 0x40)) {
                    record_check(log, CLFS_CHECK_FAIL, "RecordOverlap",
                                 "Records[%d] (0x%X) and Records[%d] "
                                 "(0x%X) have overlapping regions",
                                 a, log->recordOffsets[a],
                                 b, log->recordOffsets[b]);
                    log->hasOverlap = TRUE;
                }
            }
        }
    }

    if (!log->hasOverlap) {
        record_check(log, CLFS_CHECK_PASS, "OverlapSummary",
                     "No overlapping metadata regions detected");
    }
}

/* ================================================================
 * Integer overflow detection (clfs_check_integer_overflows)
 *
 * CLFS historically used unchecked ULONG arithmetic when computing
 * region boundaries from (base_offset + relative_offset + length).
 * Crafted values that cause 32-bit wraparound can redirect the
 * kernel to access memory outside the mapped BLF page, achieving
 * arbitrary read/write.
 *
 * This function tests every (offset + size) combination for wrap.
 * ================================================================ */

void clfs_check_integer_overflows(CLFS_PARSED_LOG *log)
{
    DWORD baseOffset;
    DWORD result;
    int   overflowFound = 0;

    if (!log || !log->rawData) return;
    if (!log->baseRecord.present) return;

    baseOffset = log->recordOffsets[CLFS_RECORD_BASE];
    if (baseOffset == 0) return;

    /* Test 1: baseOffset + containerContextOffset */
    if (!safe_add_u32(baseOffset,
                      log->baseRecord.containerContextOffset, &result)) {
        record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CC_Off",
                     "baseOffset(0x%X) + containerContextOffset(0x%X) "
                     "overflows ULONG, potential exploitation primitive",
                     baseOffset, log->baseRecord.containerContextOffset);
        overflowFound = 1;
    }

    /* Test 2: (baseOffset + containerContextOffset) + containerContextLength */
    if (!safe_add_u32(baseOffset,
                      log->baseRecord.containerContextOffset, &result)) {
        /* Already caught above */
    } else if (!safe_add_u32(result,
                             log->baseRecord.containerContextLength,
                             &result)) {
        record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CC_End",
                     "Container context end (0x%X + 0x%X + 0x%X) "
                     "overflows ULONG",
                     baseOffset,
                     log->baseRecord.containerContextOffset,
                     log->baseRecord.containerContextLength);
        overflowFound = 1;
    }

    /* Test 3: baseOffset + clientContextOffset */
    if (!safe_add_u32(baseOffset,
                      log->baseRecord.clientContextOffset, &result)) {
        record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CL_Off",
                     "baseOffset(0x%X) + clientContextOffset(0x%X) "
                     "overflows ULONG",
                     baseOffset, log->baseRecord.clientContextOffset);
        overflowFound = 1;
    }

    /* Test 4: (baseOffset + clientContextOffset) + clientContextLength */
    if (!safe_add_u32(baseOffset,
                      log->baseRecord.clientContextOffset, &result)) {
        /* Already caught */
    } else if (!safe_add_u32(result,
                             log->baseRecord.clientContextLength,
                             &result)) {
        record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CL_End",
                     "Client context end (0x%X + 0x%X + 0x%X) "
                     "overflows ULONG",
                     baseOffset,
                     log->baseRecord.clientContextOffset,
                     log->baseRecord.clientContextLength);
        overflowFound = 1;
    }

    /* Test 5: baseOffset + symbolTableOffset */
    if (log->baseRecord.symbolTableOffset > 0) {
        if (!safe_add_u32(baseOffset,
                          log->baseRecord.symbolTableOffset, &result)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_ST_Off",
                         "baseOffset(0x%X) + symbolTableOffset(0x%X) "
                         "overflows ULONG",
                         baseOffset, log->baseRecord.symbolTableOffset);
            overflowFound = 1;
        } else if (!safe_add_u32(result,
                                 log->baseRecord.symbolTableLength,
                                 &result)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_ST_End",
                         "Symbol table end (0x%X + 0x%X + 0x%X) "
                         "overflows ULONG",
                         baseOffset,
                         log->baseRecord.symbolTableOffset,
                         log->baseRecord.symbolTableLength);
            overflowFound = 1;
        }
    }

    /* Test 6: numContainers * CLFS_CONTAINER_CONTEXT_SIZE */
    if (log->baseRecord.numContainers > 0) {
        if (!safe_mul_u32(log->baseRecord.numContainers,
                          CLFS_CONTAINER_CONTEXT_SIZE, &result)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CC_Mul",
                         "numContainers(%u) * 0x%X overflows ULONG, "
                         "heap or pool overflow in kernel",
                         log->baseRecord.numContainers,
                         CLFS_CONTAINER_CONTEXT_SIZE);
            overflowFound = 1;
        }
    }

    /* Test 7: numClients * CLFS_CLIENT_CONTEXT_SIZE */
    if (log->baseRecord.numClients > 0) {
        if (!safe_mul_u32(log->baseRecord.numClients,
                          CLFS_CLIENT_CONTEXT_SIZE, &result)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_CL_Mul",
                         "numClients(%u) * 0x%X overflows ULONG, "
                         "heap or pool overflow in kernel",
                         log->baseRecord.numClients,
                         CLFS_CLIENT_CONTEXT_SIZE);
            overflowFound = 1;
        }
    }

    /* Test 8: SignaturesOffset + (sector_count * 2) for signature array.
     * Each sector has a 2-byte signature entry. */
    if (log->signatureOffset > 0 && log->totalSectorCount > 0) {
        DWORD sigArraySize;
        if (!safe_mul_u32(log->totalSectorCount, 2, &sigArraySize)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_SigArr",
                         "totalSectorCount(%u) * 2 overflows ULONG",
                         log->totalSectorCount);
            overflowFound = 1;
        } else if (!safe_add_u32(log->signatureOffset, sigArraySize,
                                 &result)) {
            record_check(log, CLFS_CHECK_FAIL, "IntOverflow_SigEnd",
                         "SignaturesOffset(0x%X) + sigArraySize(%u) "
                         "overflows ULONG",
                         log->signatureOffset, sigArraySize);
            overflowFound = 1;
        }
    }

    if (overflowFound) {
        log->hasIntegerOverflow = TRUE;
        record_check(log, CLFS_CHECK_FAIL, "IntOverflowSummary",
                     "One or more integer overflow conditions detected, "
                     "file may be crafted for exploitation");
    } else {
        record_check(log, CLFS_CHECK_PASS, "IntOverflowSummary",
                     "No integer overflow conditions detected in "
                     "offset/size calculations");
    }
}

/* ================================================================
 * Record chain walking with cycle detection
 *
 * CLFS metadata records reference each other (primary and shadow
 * copies). Circular references could cause infinite loops in the
 * kernel parser. We walk the chain with a small visited-set.
 * ================================================================ */

static void check_record_chain(CLFS_PARSED_LOG *log)
{
    DWORD visited[CLFS_RECORD_OFFSETS_COUNT * 2];
    int   visitCount = 0;
    int   i, j;
    BOOL  cycleFound = FALSE;

    if (!log || !log->rawData) return;

    /*
     * Walk all record offsets and check for duplicate values
     * (which would indicate a cycle or aliasing). Skip zero offsets
     * as they indicate absent records.
     */
    for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++) {
        DWORD off = log->recordOffsets[i];
        if (off == 0) continue;

        /* Check if we've seen this offset before (in non-shadow position) */
        for (j = 0; j < visitCount; j++) {
            if (visited[j] == off) {
                /* Allow primary/shadow pairs to point to same location
                 * (handled separately in overlap checks), but flag if
                 * two primary records or two shadows collide */
                if ((i < 3 && j < 3) || (i >= 3 && j >= 3)) {
                    record_check(log, CLFS_CHECK_FAIL, "ChainCycle",
                                 "Record[%d] and earlier record share "
                                 "offset 0x%X, possible chain cycle",
                                 i, off);
                    cycleFound = TRUE;
                }
                break;
            }
        }

        if (visitCount < (int)(sizeof(visited) / sizeof(visited[0])))
            visited[visitCount++] = off;
    }

    /*
     * Additional chain integrity check: if the base record contains
     * offsets that point back into the block header region, that is
     * suspicious (the kernel would re-interpret header bytes as record
     * data).
     */
    for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++) {
        DWORD off = log->recordOffsets[i];
        if (off == 0) continue;

        if (off < CLFS_BLOCK_HEADER_SIZE && off > 0) {
            record_check(log, CLFS_CHECK_FAIL, "ChainBackRef",
                         "Record[%d] offset 0x%X points into block "
                         "header region (< 0x70), data confusion risk",
                         i, off);
            cycleFound = TRUE;
        }
    }

    if (cycleFound) {
        log->hasCircularChain = TRUE;
    } else {
        record_check(log, CLFS_CHECK_PASS, "ChainIntegrity",
                     "Record offset chain has no cycles or back-references");
    }
}

/* ================================================================
 * HMAC detection (post-hardening check)
 *
 * Starting with KB5022282 (January 2023), Microsoft added HMAC
 * validation to CLFS metadata blocks to mitigate exploitation of
 * corrupted BLF files. The presence of a valid-looking HMAC field
 * indicates the file was created or modified on a patched system.
 * ================================================================ */

static void check_hmac_presence(CLFS_PARSED_LOG *log)
{
    DWORD controlOffset;
    DWORD hmacFieldOffset;
    BOOL  allZero;
    DWORD i;

    if (!log || !log->rawData) return;

    controlOffset = log->recordOffsets[CLFS_RECORD_CONTROL];
    if (controlOffset == 0 || controlOffset >= log->fileSize)
        return;

    /* HMAC field is at a fixed offset within the control record */
    if (!safe_add_u32(controlOffset, CLFS_HMAC_FIELD_OFFSET,
                      &hmacFieldOffset))
        return;

    if (!safe_region_in_bounds(hmacFieldOffset, CLFS_HMAC_LENGTH,
                               log->fileSize))
        return;

    /* Check if the HMAC field is non-zero (present) */
    allZero = TRUE;
    for (i = 0; i < CLFS_HMAC_LENGTH; i++) {
        if (log->rawData[hmacFieldOffset + i] != 0) {
            allZero = FALSE;
            break;
        }
    }

    if (!allZero) {
        log->hasHMAC = TRUE;
        record_check(log, CLFS_CHECK_PASS, "HMAC",
                     "HMAC field at control+0x%X is non-zero, "
                     "post-hardening protection detected (KB5022282+)",
                     CLFS_HMAC_FIELD_OFFSET);
    } else {
        record_check(log, CLFS_CHECK_WARN, "HMAC",
                     "HMAC field at control+0x%X is all zeros, "
                     "file lacks post-hardening HMAC (pre-KB5022282 "
                     "or HMAC stripped for exploitation)",
                     CLFS_HMAC_FIELD_OFFSET);
    }
}

/* ================================================================
 * Shadow record consistency check
 *
 * Each primary metadata record (control, base, truncate) has a
 * shadow copy. The shadow should match the primary. Discrepancies
 * indicate either corruption or deliberate manipulation.
 * ================================================================ */

static void check_shadow_consistency(CLFS_PARSED_LOG *log)
{
    int pair;
    const char *pairNames[] = { "Control", "Base", "Truncate" };

    if (!log || !log->rawData) return;

    for (pair = 0; pair < 3; pair++) {
        DWORD primaryOff = log->recordOffsets[pair];
        DWORD shadowOff  = log->recordOffsets[pair + 3];
        DWORD compareLen;
        DWORD primaryEnd, shadowEnd;

        if (primaryOff == 0 || shadowOff == 0) continue;
        if (primaryOff == shadowOff) continue; /* aliased, checked elsewhere */
        if (primaryOff >= log->fileSize || shadowOff >= log->fileSize)
            continue;

        /*
         * Compare the metadata record header (DumpCount, 8 bytes).
         * Full comparison of the entire record is complicated by the
         * fact that record sizes vary, but the DumpCount at offset 0
         * of each record should match between primary and shadow.
         */
        compareLen = sizeof(ULONGLONG); /* 8 bytes */

        if (!safe_add_u32(primaryOff, compareLen, &primaryEnd) ||
            primaryEnd > log->fileSize)
            continue;
        if (!safe_add_u32(shadowOff, compareLen, &shadowEnd) ||
            shadowEnd > log->fileSize)
            continue;

        if (memcmp(log->rawData + primaryOff,
                   log->rawData + shadowOff, compareLen) == 0) {
            record_check(log, CLFS_CHECK_PASS, "ShadowMatch",
                         "%s record DumpCount matches shadow",
                         pairNames[pair]);
        } else {
            record_check(log, CLFS_CHECK_WARN, "ShadowMatch",
                         "%s record DumpCount differs from shadow "
                         "(primary at 0x%X, shadow at 0x%X), "
                         "possible partial corruption or in-flight write",
                         pairNames[pair], primaryOff, shadowOff);
            log->hasShadowMismatch = TRUE;
        }
    }
}

/* ================================================================
 * Container and client enumeration
 *
 * Parse all container and client entries from the base record.
 * Each entry is independently bounds-checked. Parse failures
 * for individual entries do not abort the overall parse; we
 * report what we can and flag the rest.
 * ================================================================ */

static void enumerate_containers(CLFS_PARSED_LOG *log,
                                 DWORD baseRecordFileOffset)
{
    DWORD numContainers;
    DWORD absContextOffset;
    DWORD i;

    if (!log->baseRecord.present) return;

    numContainers = log->baseRecord.numContainers;
    if (numContainers == 0) return;

    /* Cap to safe maximum */
    if (numContainers > CLFS_MAX_CONTAINERS)
        numContainers = CLFS_MAX_CONTAINERS;

    /* Compute absolute file offset of container context array */
    if (!safe_add_u32(baseRecordFileOffset,
                      log->baseRecord.containerContextOffset,
                      &absContextOffset))
        return;

    /* Allocate array */
    log->containers = (CLFS_PARSED_CONTAINER *)calloc(
        numContainers, sizeof(CLFS_PARSED_CONTAINER));
    if (!log->containers) return;

    for (i = 0; i < numContainers; i++) {
        DWORD entryOffset;
        DWORD stride;

        if (!safe_mul_u32(i, CLFS_CONTAINER_CONTEXT_SIZE, &stride))
            break;
        if (!safe_add_u32(absContextOffset, stride, &entryOffset))
            break;

        if (parse_container_entry(log->rawData, entryOffset,
                                  log->rawDataSize,
                                  &log->containers[i], i)) {
            log->containersParsed++;
        } else {
            /* Mark remaining as not parsed and stop */
            break;
        }
    }

    /* Check parsed count vs declared */
    if (log->containersParsed < log->baseRecord.numContainers) {
        record_check(log, CLFS_CHECK_WARN, "ContainerParse",
                     "Parsed %u of %u declared containers "
                     "(remaining are out of bounds)",
                     log->containersParsed,
                     log->baseRecord.numContainers);
    }
}

static void enumerate_clients(CLFS_PARSED_LOG *log,
                              DWORD baseRecordFileOffset)
{
    DWORD numClients;
    DWORD absContextOffset;
    DWORD i;

    if (!log->baseRecord.present) return;

    numClients = log->baseRecord.numClients;
    if (numClients == 0) return;

    /* Cap to safe maximum */
    if (numClients > CLFS_MAX_CLIENTS)
        numClients = CLFS_MAX_CLIENTS;

    /* Compute absolute file offset of client context array */
    if (!safe_add_u32(baseRecordFileOffset,
                      log->baseRecord.clientContextOffset,
                      &absContextOffset))
        return;

    /* Allocate array */
    log->clients = (CLFS_PARSED_CLIENT *)calloc(
        numClients, sizeof(CLFS_PARSED_CLIENT));
    if (!log->clients) return;

    for (i = 0; i < numClients; i++) {
        DWORD entryOffset;
        DWORD stride;

        if (!safe_mul_u32(i, CLFS_CLIENT_CONTEXT_SIZE, &stride))
            break;
        if (!safe_add_u32(absContextOffset, stride, &entryOffset))
            break;

        if (parse_client_entry(log->rawData, entryOffset,
                               log->rawDataSize,
                               &log->clients[i], i)) {
            log->clientsParsed++;
        } else {
            break;
        }
    }

    if (log->clientsParsed < log->baseRecord.numClients) {
        record_check(log, CLFS_CHECK_WARN, "ClientParse",
                     "Parsed %u of %u declared clients "
                     "(remaining are out of bounds)",
                     log->clientsParsed,
                     log->baseRecord.numClients);
    }
}

/* ================================================================
 * Container state validation
 *
 * Check each parsed container for sane state values and flag
 * suspicious patterns.
 * ================================================================ */

static void validate_container_states(CLFS_PARSED_LOG *log)
{
    DWORD i;

    for (i = 0; i < log->containersParsed; i++) {
        CLFS_PARSED_CONTAINER *c = &log->containers[i];

        if (c->state < CLFS_CONTAINER_STATE_MAX) {
            record_check(log, CLFS_CHECK_PASS, "ContainerState",
                         "Container[%u] state=%u (%s)",
                         i, c->state,
                         clfs_container_state_name(c->state));
        } else {
            record_check(log, CLFS_CHECK_WARN, "ContainerState",
                         "Container[%u] state=0x%X is unknown "
                         "(expected 0-5)",
                         i, c->state);
        }

        /* Zero-size active container is suspicious */
        if (c->state == CLFS_CONTAINER_ACTIVE && c->size == 0) {
            record_check(log, CLFS_CHECK_WARN, "ContainerZeroSize",
                         "Container[%u] is active but has zero size, "
                         "possible corruption",
                         i);
        }

        /* Container ID should generally match the array index */
        if (c->containerId != i) {
            record_check(log, CLFS_CHECK_WARN, "ContainerIdMismatch",
                         "Container[%u] has ContainerId=%u "
                         "(expected %u), possible reordering",
                         i, c->containerId, i);
        }
    }
}

/* ================================================================
 * Main parse entry point
 * ================================================================ */

DWORD clfs_parse_file(const WCHAR *path, CLFS_PARSED_LOG *out)
{
    BYTE  *data = NULL;
    DWORD  dataSize = 0;
    CLFS_LOG_BLOCK_HEADER blockHeader;
    DWORD  baseRecordFileOffset;

    if (!path || !out) return CLFS_PARSE_ERR_OPEN;

    /* Zero-initialize output */
    memset(out, 0, sizeof(*out));
    wcsncpy(out->path, path, MAX_PATH - 1);
    out->path[MAX_PATH - 1] = L'\0';

    /* ---- Phase 1: Read file into memory ---- */

    data = read_file_to_buffer(path, &dataSize, &out->lastModified);
    if (!data) {
        /* Determine specific error */
        HANDLE hTest = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                                   NULL, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, NULL);
        if (hTest == INVALID_HANDLE_VALUE) {
            return CLFS_PARSE_ERR_OPEN;
        } else {
            DWORD sz = GetFileSize(hTest, NULL);
            CloseHandle(hTest);
            if (sz < CLFS_MIN_FILE_SIZE || sz > CLFS_MAX_FILE_SIZE)
                return CLFS_PARSE_ERR_SIZE;
            return CLFS_PARSE_ERR_READ;
        }
    }

    out->rawData     = data;
    out->rawDataSize = dataSize;
    out->fileSize    = dataSize;

    /* ---- Phase 2: Parse block header ---- */

    if (!clfs_parse_block_header(data, dataSize, &blockHeader)) {
        return CLFS_PARSE_ERR_HEADER;
    }

    /* Copy header fields to output */
    out->majorVersion    = blockHeader.MajorVersion;
    out->minorVersion    = blockHeader.MinorVersion;
    out->signatureOffset = blockHeader.SignaturesOffset;
    out->fixedLength     = blockHeader.FixedLength;
    out->checksum        = blockHeader.Checksum;
    out->blockFlags      = blockHeader.Flags;
    out->totalSectorCount = blockHeader.TotalSectorCount;
    out->validSectorCount = blockHeader.ValidSectorCount;
    out->dumpCount       = blockHeader.DumpCount;

    {
        int i;
        for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++)
            out->recordOffsets[i] = blockHeader.RecordOffsets[i];
    }

    /* Validate block header fields */
    validate_block_header(out);

    /* ---- Phase 3: CRC32 checksum ---- */

    validate_checksum(out);

    /* ---- Phase 4: Parse control record ---- */

    if (out->recordOffsets[CLFS_RECORD_CONTROL] != 0) {
        clfs_parse_control_record(data,
                                  out->recordOffsets[CLFS_RECORD_CONTROL],
                                  dataSize,
                                  &out->controlRecord);
    }
    validate_control_record(out);

    /* ---- Phase 5: Parse base record ---- */

    if (out->recordOffsets[CLFS_RECORD_BASE] != 0) {
        clfs_parse_base_record(data,
                               out->recordOffsets[CLFS_RECORD_BASE],
                               dataSize,
                               &out->baseRecord);
    }
    validate_base_record(out);

    /* ---- Phase 6: Enumerate containers and clients ---- */

    baseRecordFileOffset = out->recordOffsets[CLFS_RECORD_BASE];

    if (out->baseRecord.present && baseRecordFileOffset > 0) {
        enumerate_containers(out, baseRecordFileOffset);
        enumerate_clients(out, baseRecordFileOffset);
        resolve_container_names(out, baseRecordFileOffset);
        validate_container_states(out);
    }

    /* ---- Phase 7: Run all vulnerability detection checks ---- */

    clfs_validate_offsets(out);
    clfs_check_overlaps(out);
    clfs_check_integer_overflows(out);
    check_record_chain(out);
    check_hmac_presence(out);
    check_shadow_consistency(out);

    return CLFS_PARSE_OK;
}

/* ================================================================
 * Resource cleanup
 * ================================================================ */

void clfs_free_parsed(CLFS_PARSED_LOG *log)
{
    if (!log) return;

    if (log->rawData) {
        /* Scrub raw data before freeing (may contain sensitive log info) */
        SecureZeroMemory(log->rawData, log->rawDataSize);
        free(log->rawData);
        log->rawData = NULL;
    }

    if (log->containers) {
        free(log->containers);
        log->containers = NULL;
    }

    if (log->clients) {
        free(log->clients);
        log->clients = NULL;
    }

    log->rawDataSize       = 0;
    log->containersParsed  = 0;
    log->clientsParsed     = 0;
}

/* ================================================================
 * Display name helpers
 * ================================================================ */

const char *clfs_container_state_name(ULONG state)
{
    switch (state) {
    case CLFS_CONTAINER_INACTIVE:       return "Inactive";
    case CLFS_CONTAINER_INITIALIZING:   return "Initializing";
    case CLFS_CONTAINER_ACTIVE:         return "Active";
    case CLFS_CONTAINER_ACTIVE_PENDING: return "ActivePending";
    case CLFS_CONTAINER_PENDING_DELETE: return "PendingDelete";
    case CLFS_CONTAINER_RECYCLED:       return "Recycled";
    default: {
        /* Return a static buffer for unknown states.
         * Not thread-safe, but sufficient for display purposes. */
        static char buf[32];
        snprintf(buf, sizeof(buf), "Unknown(0x%X)", state);
        return buf;
    }
    }
}

const char *clfs_parse_result_name(DWORD code)
{
    switch (code) {
    case CLFS_PARSE_OK:           return "OK";
    case CLFS_PARSE_ERR_OPEN:     return "Cannot open file";
    case CLFS_PARSE_ERR_SIZE:     return "File too small or too large";
    case CLFS_PARSE_ERR_READ:     return "Read error";
    case CLFS_PARSE_ERR_ALLOC:    return "Memory allocation failure";
    case CLFS_PARSE_ERR_MAGIC:    return "Bad magic signature";
    case CLFS_PARSE_ERR_HEADER:   return "Block header validation failed";
    case CLFS_PARSE_ERR_RECORDS:  return "Record offsets invalid";
    case CLFS_PARSE_ERR_CORRUPT:  return "Structural corruption";
    default:                      return "Unknown error";
    }
}

/* ================================================================
 * Standalone test driver
 *
 * When compiled with /DVTLZERO_STANDALONE, provides a command-line
 * tool that parses a .BLF file and prints all extracted metadata
 * and validation results.
 *
 * Usage: clfs_parser.exe <path.blf>
 * ================================================================ */

#ifdef VTLZERO_STANDALONE

static void print_separator(void)
{
    printf(CLR_DIM
           "------------------------------------------------------"
           CLR_RESET "\n");
}

static void print_header(const char *title)
{
    printf("\n" CLR_CYAN "===[ %s ]" CLR_RESET, title);
    {
        int len = (int)strlen(title);
        int pad = 54 - len;
        int i;
        for (i = 0; i < pad && i < 50; i++)
            printf(CLR_DIM "=" CLR_RESET);
    }
    printf("\n\n");
}

static void print_check(const CLFS_CHECK_RESULT *chk)
{
    const char *indicator;
    const char *color;

    switch (chk->status) {
    case CLFS_CHECK_PASS:
        indicator = "[+]"; color = CLR_GREEN; break;
    case CLFS_CHECK_FAIL:
        indicator = "[-]"; color = CLR_RED; break;
    case CLFS_CHECK_WARN:
        indicator = "[!]"; color = CLR_YELLOW; break;
    default:
        indicator = "[?]"; color = CLR_WHITE; break;
    }

    printf("  %s%s%s %-18s %s\n",
           color, indicator, CLR_RESET,
           chk->name, chk->message);
}

static void print_vuln_indicator(const char *label, BOOL value)
{
    if (value) {
        printf("  " CLR_RED "[-] %-32s YES" CLR_RESET "\n", label);
    } else {
        printf("  " CLR_GREEN "[+] %-32s No" CLR_RESET "\n", label);
    }
}

int wmain(int argc, wchar_t *argv[])
{
    CLFS_PARSED_LOG log;
    DWORD result;
    int i;

    /* Enable VT100 sequences on Windows 10+ */
    {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (hOut != INVALID_HANDLE_VALUE &&
            GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | 0x0004);
        }
    }

    printf(CLR_CYAN
           "\n"
           "  CLFS BLF Parser - VTLZero Framework\n"
           "  Zero-Day Hunting in Common Log File System\n"
           CLR_RESET "\n");

    if (argc < 2) {
        printf("Usage: %ls <path.blf>\n", argv[0]);
        return 1;
    }

    result = clfs_parse_file(argv[1], &log);

    /* ---- File Info ---- */
    print_header("FILE INFORMATION");
    wprintf(L"  Path:          %s\n", log.path);
    printf("  Size:          %u bytes (0x%X)\n", log.fileSize, log.fileSize);
    printf("  Parse result:  %s\n", clfs_parse_result_name(result));
    printf("\n");

    if (result != CLFS_PARSE_OK && result != CLFS_PARSE_ERR_HEADER) {
        printf(CLR_RED "  Parse failed at early stage, limited output.\n"
               CLR_RESET);
        clfs_free_parsed(&log);
        return (int)result;
    }

    /* ---- Block Header ---- */
    print_header("BLOCK HEADER");
    printf("  Version:           %u.%u\n",
           log.majorVersion, log.minorVersion);
    printf("  FixedLength:       0x%X\n", log.fixedLength);
    printf("  Flags:             0x%X\n", log.blockFlags);
    printf("  Checksum:          0x%08X (computed: 0x%08X) %s\n",
           log.checksum, log.computedChecksum,
           log.checksumValid ? CLR_GREEN "[MATCH]" CLR_RESET
                             : CLR_RED "[MISMATCH]" CLR_RESET);
    printf("  TotalSectors:      %u\n", log.totalSectorCount);
    printf("  ValidSectors:      %u\n", log.validSectorCount);
    printf("  DumpCount:         %u\n", log.dumpCount);
    printf("  SignaturesOffset:  0x%X\n", log.signatureOffset);
    printf("\n");

    printf("  Record Offsets:\n");
    {
        const char *names[] = {
            "Control", "Base", "Truncate",
            "CtrlShadow", "BaseShadow", "TruncShadow"
        };
        for (i = 0; i < CLFS_RECORD_OFFSETS_COUNT; i++) {
            printf("    [%d] %-14s 0x%08X%s\n",
                   i, names[i], log.recordOffsets[i],
                   (log.recordOffsets[i] >= log.fileSize &&
                    log.recordOffsets[i] != 0)
                       ? CLR_RED " (OOB!)" CLR_RESET : "");
        }
    }
    printf("\n");

    /* ---- Control Record ---- */
    if (log.controlRecord.present) {
        print_header("CONTROL RECORD");
        printf("  Magic:           0x%08X %s\n",
               log.controlRecord.magic,
               log.controlRecord.magicValid
                   ? CLR_GREEN "[Valid]" CLR_RESET
                   : CLR_RED "[Invalid]" CLR_RESET);
        printf("  Version:         %u\n", log.controlRecord.version);
        printf("  EncodingStyle:   %u\n", log.controlRecord.encodingStyle);
        printf("  DumpCount:       %llu\n",
               (unsigned long long)log.controlRecord.dumpCount);
        printf("\n");
    }

    /* ---- Base Record ---- */
    if (log.baseRecord.present) {
        print_header("BASE RECORD");
        printf("  DumpCount:             %llu\n",
               (unsigned long long)log.baseRecord.dumpCount);
        printf("  Containers:            %u\n", log.baseRecord.numContainers);
        printf("  Clients:               %u\n", log.baseRecord.numClients);
        printf("  ContainerCtxOffset:    0x%X\n",
               log.baseRecord.containerContextOffset);
        printf("  ContainerCtxLength:    0x%X\n",
               log.baseRecord.containerContextLength);
        printf("  ClientCtxOffset:       0x%X\n",
               log.baseRecord.clientContextOffset);
        printf("  ClientCtxLength:       0x%X\n",
               log.baseRecord.clientContextLength);
        printf("  SymbolTableOffset:     0x%X\n",
               log.baseRecord.symbolTableOffset);
        printf("  SymbolTableLength:     0x%X\n",
               log.baseRecord.symbolTableLength);
        printf("\n");
    }

    /* ---- Containers ---- */
    if (log.containersParsed > 0) {
        print_header("CONTAINERS");
        for (i = 0; i < (int)log.containersParsed; i++) {
            CLFS_PARSED_CONTAINER *c = &log.containers[i];
            printf("  Container[%u]:\n", i);
            printf("    ID:        %u\n", c->containerId);
            printf("    State:     %s (%u)\n",
                   clfs_container_state_name(c->state), c->state);
            printf("    Size:      %llu bytes\n",
                   (unsigned long long)c->size);
            printf("    Physical:  %u  Virtual: %u\n",
                   c->physicalNum, c->virtualNum);
            if (c->nameValid)
                wprintf(L"    Name:      %s\n", c->name);
            else if (c->nameLength > 0)
                printf("    Name:      " CLR_RED
                       "(unresolvable, offset 0x%X)" CLR_RESET "\n",
                       c->nameOffset);
            printf("\n");
        }
    }

    /* ---- Clients ---- */
    if (log.clientsParsed > 0) {
        print_header("CLIENTS");
        for (i = 0; i < (int)log.clientsParsed; i++) {
            CLFS_PARSED_CLIENT *cl = &log.clients[i];
            printf("  Client[%u]:\n", i);
            printf("    ID:         %u\n", cl->clientId);
            printf("    Flags:      0x%X\n", cl->flags);
            printf("    BaseLSN:    0x%016llX\n",
                   (unsigned long long)cl->baseLSN);
            printf("    LastLSN:    0x%016llX\n",
                   (unsigned long long)cl->lastLSN);
            printf("    RestartLSN: 0x%016llX\n",
                   (unsigned long long)cl->restartLSN);
            printf("\n");
        }
    }

    /* ---- Validation Results ---- */
    print_header("VALIDATION RESULTS");
    printf("  Total checks:   %d\n", log.totalChecks);
    printf("  Passed:         " CLR_GREEN "%d" CLR_RESET "\n",
           log.passedChecks);
    printf("  Failed:         " CLR_RED "%d" CLR_RESET "\n",
           log.failedChecks);
    printf("  Warnings:       " CLR_YELLOW "%d" CLR_RESET "\n",
           log.warningChecks);
    printf("\n");

    print_separator();
    printf("\n");

    for (i = 0; i < log.checkCount; i++) {
        print_check(&log.checks[i]);
    }
    printf("\n");

    /* ---- Vulnerability Indicators ---- */
    print_header("VULNERABILITY INDICATORS");
    print_vuln_indicator("Overlapping regions (CVE-2022-24521):",
                         log.hasOverlap);
    print_vuln_indicator("Out-of-bounds offset:",
                         log.hasOffsetOOB);
    print_vuln_indicator("Integer overflow:",
                         log.hasIntegerOverflow);
    print_vuln_indicator("Checksum mismatch:",
                         log.hasChecksumMismatch);
    print_vuln_indicator("Invalid counts:",
                         log.hasInvalidCounts);
    print_vuln_indicator("Circular chain:",
                         log.hasCircularChain);
    print_vuln_indicator("HMAC present (hardened):",
                         log.hasHMAC);
    print_vuln_indicator("Encoding anomaly:",
                         log.hasEncodingAnomaly);
    print_vuln_indicator("Shadow mismatch:",
                         log.hasShadowMismatch);
    print_vuln_indicator("Symbol table corruption:",
                         log.hasSymbolTableCorrupt);
    printf("\n");

    /* ---- Risk Assessment ---- */
    print_header("RISK ASSESSMENT");
    {
        int riskScore = 0;
        const char *riskLevel;
        const char *riskColor;

        if (log.hasOverlap)         riskScore += 30;
        if (log.hasOffsetOOB)       riskScore += 25;
        if (log.hasIntegerOverflow) riskScore += 25;
        if (log.hasChecksumMismatch) riskScore += 10;
        if (log.hasInvalidCounts)   riskScore += 15;
        if (log.hasCircularChain)   riskScore += 10;
        if (log.hasShadowMismatch)  riskScore += 5;
        if (log.hasSymbolTableCorrupt) riskScore += 5;
        if (!log.hasHMAC)           riskScore += 5;

        if (riskScore >= 50) {
            riskLevel = "CRITICAL - Likely weaponized BLF";
            riskColor = CLR_RED;
        } else if (riskScore >= 30) {
            riskLevel = "HIGH - Multiple anomalies, possible exploit";
            riskColor = CLR_RED;
        } else if (riskScore >= 15) {
            riskLevel = "MEDIUM - Structural anomalies present";
            riskColor = CLR_YELLOW;
        } else if (riskScore > 0) {
            riskLevel = "LOW - Minor issues detected";
            riskColor = CLR_YELLOW;
        } else {
            riskLevel = "CLEAN - No anomalies detected";
            riskColor = CLR_GREEN;
        }

        printf("  Risk Score:  %s%d/130%s\n",
               riskColor, riskScore, CLR_RESET);
        printf("  Assessment:  %s%s%s\n",
               riskColor, riskLevel, CLR_RESET);
        printf("\n");

        if (log.hasOverlap) {
            printf("  " CLR_RED "[!]" CLR_RESET
                   " OVERLAP DETECTED: This BLF exhibits the same\n"
                   "      overlapping metadata pattern used in "
                   "CVE-2022-24521 and\n"
                   "      CVE-2023-28252 (Nokoyawa ransomware). "
                   "The overlapping regions\n"
                   "      enable type confusion in CLFS.sys when the "
                   "file is loaded.\n\n");
        }

        if (log.hasIntegerOverflow) {
            printf("  " CLR_RED "[!]" CLR_RESET
                   " INTEGER OVERFLOW: Size/offset calculations in "
                   "this BLF\n"
                   "      wrap around 32-bit boundaries. The CLFS "
                   "driver performs\n"
                   "      these same calculations in kernel mode, "
                   "potentially\n"
                   "      enabling out-of-bounds memory access.\n\n");
        }

        if (!log.hasHMAC) {
            printf("  " CLR_YELLOW "[*]" CLR_RESET
                   " NO HMAC: This BLF lacks the post-hardening HMAC "
                   "added in\n"
                   "      KB5022282 (Jan 2023). It was either created "
                   "before the\n"
                   "      patch, or the HMAC was deliberately stripped "
                   "or never\n"
                   "      written (pre-patch system or offline "
                   "crafting).\n\n");
        }
    }

    clfs_free_parsed(&log);
    return 0;
}

#endif /* VTLZERO_STANDALONE */
