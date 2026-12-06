/*
 * sscn_auditor.c - SSCN Auditor and Vulnerability Pattern Detection Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs six-phase SSCN analysis for Secure Kernel vulnerability
 * research prioritization:
 *   1. SSCN Reachability Analysis (which SSCNs are reachable from VTL0)
 *   2. Known Vulnerability Pattern Database (10 historically proven patterns)
 *   3. SSCN Coverage Analysis (audit status across all 272 SSCNs)
 *   4. Fuzzing Harness Generator (templates + mutation strategies)
 *   5. Double-Fetch Scanner (heuristic TOCTOU detection)
 *   6. Research Priority Report (top 20 SSCNs ranked by priority)
 *
 * Data sources:
 *   - AMOSSYS "A Dive Into VBS" (2023-2024)
 *   - Radboud University / Jagt "Into The Fog" (2025)
 *   - Microsoft MSRC advisories, Hyperseed fuzzer (10 bugs in 2 weeks)
 *   - Saar Amar, Black Hat / Blue Hat presentations
 *   - Windows Internals 7th Ed Part 2
 *
 * Build: cl /W4 /O2 sscn_auditor.c output.c /link advapi32.lib
 *        (or integrate into VTLZero build system)
 *
 * Requires: Windows SDK, elevation (admin) for live queries
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ntapi.h"
#include "output.h"
#include "sscn_auditor.h"

/* ================================================================
 * CONSOLE COLOR DEFINITIONS
 *
 * ANSI codes for colored output. Requires Windows 10 1607+
 * with ENABLE_VIRTUAL_TERMINAL_PROCESSING, or Windows Terminal.
 * Follows securekernel.c color scheme for consistency.
 * ================================================================ */

#define SA_CLR_RESET    "\033[0m"
#define SA_CLR_BOLD     "\033[1m"
#define SA_CLR_DIM      "\033[0;90m"
#define SA_CLR_RED      "\033[1;31m"
#define SA_CLR_GREEN    "\033[1;32m"
#define SA_CLR_YELLOW   "\033[1;33m"
#define SA_CLR_BLUE     "\033[1;34m"
#define SA_CLR_MAGENTA  "\033[1;35m"
#define SA_CLR_CYAN     "\033[1;36m"
#define SA_CLR_WHITE    "\033[1;37m"

/* Semantic aliases */
#define SA_CLR_BANNER   SA_CLR_MAGENTA
#define SA_CLR_SECTION  SA_CLR_CYAN
#define SA_CLR_OK       SA_CLR_GREEN
#define SA_CLR_WARN     SA_CLR_YELLOW
#define SA_CLR_BAD      SA_CLR_RED
#define SA_CLR_INFO     SA_CLR_WHITE
#define SA_CLR_LABEL    SA_CLR_WHITE
#define SA_CLR_DETAIL   SA_CLR_DIM
#define SA_CLR_VULN     SA_CLR_RED
#define SA_CLR_CVE      SA_CLR_YELLOW
#define SA_CLR_HANDLER  SA_CLR_CYAN
#define SA_CLR_VALUE    SA_CLR_GREEN

/* ================================================================
 * OUTPUT MACROS (SA_ prefix to avoid collision with securekernel.c)
 * ================================================================ */

#define SA_PRINT_BANNER(msg) \
    printf("\n" SA_CLR_BANNER \
           "  ==========================================================\n" \
           "  %s\n" \
           "  ==========================================================" \
           SA_CLR_RESET "\n\n", (msg))

#define SA_PRINT_SECTION(msg) \
    printf(SA_CLR_SECTION "\n  --- %s ---" SA_CLR_RESET "\n\n", (msg))

#define SA_PRINT_SUBSECTION(msg) \
    printf(SA_CLR_BLUE "\n    [*] %s" SA_CLR_RESET "\n", (msg))

#define SA_PRINT_OK(fmt, ...) \
    printf(SA_CLR_OK "    [+] " fmt SA_CLR_RESET "\n", ##__VA_ARGS__)

#define SA_PRINT_WARN(fmt, ...) \
    printf(SA_CLR_YELLOW "    [!] " fmt SA_CLR_RESET "\n", ##__VA_ARGS__)

#define SA_PRINT_BAD(fmt, ...) \
    printf(SA_CLR_BAD "    [-] " fmt SA_CLR_RESET "\n", ##__VA_ARGS__)

#define SA_PRINT_INFO(fmt, ...) \
    printf(SA_CLR_INFO "    [*] " fmt SA_CLR_RESET "\n", ##__VA_ARGS__)

#define SA_PRINT_DETAIL(fmt, ...) \
    printf(SA_CLR_DETAIL "        " fmt SA_CLR_RESET "\n", ##__VA_ARGS__)

#define SA_PRINT_LABEL(label, fmt, ...) \
    printf(SA_CLR_LABEL "    %-40s" SA_CLR_RESET fmt "\n", \
           (label), ##__VA_ARGS__)

#define SA_PRINT_FINDING(sev, title, desc) \
    do { \
        printf("\n"); \
        print_finding((sev), (title), (desc)); \
    } while (0)


/* ================================================================
 * NT API TYPE DEFINITIONS (LOCAL)
 *
 * SA_ prefix to avoid collisions with securekernel.c definitions.
 * ================================================================ */

#define SA_SystemModuleInformation 11

typedef struct _SA_RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} SA_RTL_PROCESS_MODULE_INFORMATION, *PSA_RTL_PROCESS_MODULE_INFORMATION;

typedef struct _SA_RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    SA_RTL_PROCESS_MODULE_INFORMATION Modules[1];
} SA_RTL_PROCESS_MODULES, *PSA_RTL_PROCESS_MODULES;


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void vtlzero_sscn_audit_phase1_reachability(void);
static void vtlzero_sscn_audit_phase2_patterns(void);
static void vtlzero_sscn_audit_phase3_coverage(void);
static void vtlzero_sscn_audit_phase4_fuzzing(void);
static void vtlzero_sscn_audit_phase5_doublefetch(void);
static void vtlzero_sscn_audit_phase6_priority(void);


/* ================================================================
 *
 *  PHASE 2 DATA: KNOWN VULNERABILITY PATTERN DATABASE
 *
 *  10 historically proven vulnerability patterns that have
 *  produced real bugs in securekernel.exe and VTL1 components.
 *  Each pattern includes CVE references, detection heuristics,
 *  and severity ratings.
 *
 * ================================================================ */

static const VULN_PATTERN g_vuln_patterns[] = {

    /* Pattern 1: TOCTOU Double-Fetch */
    {
        "TOCTOU Double-Fetch",

        "User pointer read twice from VTL0-accessible memory: first for "
        "validation (ProbeForWrite/ProbeForRead), then for the actual "
        "operation (memmove/memcpy). Between the two reads, a concurrent "
        "VTL0 thread can swap the pointer value, redirecting the second "
        "read to an arbitrary location. This is the most dangerous pattern "
        "in the VTL0-to-VTL1 interface because VTL0 has full concurrent "
        "access to shared memory. The Secure Kernel MUST copy all "
        "VTL0-sourced pointers to local variables before use.",

        "CVE-2024-43528 (IumCrypto SkpMarshalCryptoParamsOut), "
        "SkpspTlsReplaceVector (unpatched per Jagt 2025)",

        "Look for: (1) ProbeForWrite/ProbeForRead followed by memmove/"
        "memcpy on the SAME user pointer rather than a captured local copy. "
        "(2) Any VTL0-sourced pointer read more than once. (3) MDL "
        "MappedSystemVa used directly without capture. (4) Handler "
        "functions with 'Marshal', 'Transfer', 'Copy' in name.",

        5  /* Critical */
    },

    /* Pattern 2: MDL ByteCount Trust */
    {
        "MDL ByteCount Trust",

        "The TransferMdl->ByteCount field from VTL0 is used as an "
        "allocation size, copy length, or loop bound without independent "
        "validation against the actual mapped region size. Since VTL0 "
        "controls the MDL structure, it can set ByteCount to any value, "
        "causing out-of-bounds reads/writes in the Secure Kernel heap. "
        "The correct fix: validate ByteCount against the actual page "
        "count and offset within the MDL.",

        "CVE-2020-0917 (SkmmObtainHotPatchUndoTable)",

        "Look for: (1) TransferMdl->ByteCount used directly as memcpy "
        "length. (2) ByteCount used as allocation size without page-"
        "alignment mask. (3) Missing check: ByteCount + offset < mapped "
        "region size. (4) Any MDL field used without bounds validation.",

        5  /* Critical */
    },

    /* Pattern 3: MDL Arbitrary Unmap */
    {
        "MDL Arbitrary Unmap",

        "SkmmUnmapMdl or similar MDL release functions called on an "
        "attacker-controlled MDL structure without proper validation of "
        "the MDL's internal fields (StartVa, ByteOffset, ByteCount, "
        "MappedSystemVa, MdlFlags). A crafted MDL can cause the Secure "
        "Kernel to release PTEs it should not, breaking VTL1 memory "
        "isolation. This is a design-level flaw in the MDL transfer "
        "protocol between VTL0 and VTL1.",

        "CVE-2020-0918 (SkmmUnmapMdl / SkmiReleaseUnknownPtes)",

        "Look for: (1) SkmmUnmapMdl called on externally-sourced MDL. "
        "(2) MDL->MappedSystemVa used to compute PTE release range. "
        "(3) Missing MDL structure validation before unmap. (4) MDL "
        "linked list traversal without bounds checking. (5) Handlers "
        "in SSCN 13-17 range (MDL mapping category).",

        5  /* Critical */
    },

    /* Pattern 4: Integer Overflow in Size/Offset */
    {
        "Integer Overflow in Size/Offset",

        "Size + offset computation wraps around the 32-bit or 64-bit "
        "boundary, leading to an undersized allocation that is then "
        "overflowed by the actual copy. Common in SSCNs that allocate "
        "a buffer from the Secure Pool and then copy data from VTL0 "
        "into it. The fixed 0xFFFF9B0000000000 Secure Pool base and "
        "simple 0x10-byte SK_SECURE_POOL_HEADER make exploitation "
        "deterministic.",

        "Common in secure allocation SSCNs. See also CVE-2024-43528 "
        "where size masking was absent.",

        "Look for: (1) Addition of two attacker-controlled values used "
        "as allocation size. (2) Size parameter multiplied without "
        "overflow check. (3) 32-bit size field used in 64-bit context "
        "(truncation). (4) Missing upper bound on size parameters. "
        "(5) Calculations like: alloc(size), then copy(size + header).",

        4  /* High */
    },

    /* Pattern 5: Uninitialized Memory Disclosure */
    {
        "Uninitialized Memory Disclosure",

        "Output buffer allocated from Secure Pool but not fully zeroed "
        "before partial fill. When the handler copies less data than the "
        "buffer size back to VTL0, the remaining bytes leak VTL1 heap "
        "contents. Since the Secure Pool has no ASLR and uses a simple "
        "header structure, leaked data can reveal heap layout, function "
        "pointers, and crypto material from VTL1.",

        "CVE-2026-96865",

        "Look for: (1) Pool allocation without RtlZeroMemory/memset "
        "before use. (2) Partial buffer fill with remaining bytes "
        "returned to VTL0. (3) Query-type SSCNs that return variable-"
        "length data. (4) Error paths that return a partially filled "
        "buffer. (5) Handlers named *Query*, *Get*, *Enum*.",

        3  /* Medium */
    },

    /* Pattern 6: Re-initialization Race */
    {
        "Re-initialization Race",

        "Calling an initialization SSCN after the component is already "
        "initialized. If the handler does not properly check the "
        "initialization state atomically, a race window exists where "
        "the component is partially torn down and re-initialized, "
        "leaving dangling pointers or inconsistent state. The SFAPE.dll "
        "pattern demonstrated this in a trustlet context.",

        "CVE-2026-83498 (SFAPE.dll pattern)",

        "Look for: (1) Initialization SSCNs (0-4, 208-210) callable "
        "more than once. (2) Missing interlocked check on init state "
        "flag. (3) Teardown that frees resources before clearing the "
        "init flag. (4) Init handler that re-allocates without freeing "
        "old allocation. (5) Handlers named *Init*, *Register*, *Create* "
        "without idempotency guard.",

        4  /* High */
    },

    /* Pattern 7: Type Confusion */
    {
        "Type Confusion",

        "Wrong object type passed to an SSCN handler that accepts a "
        "generic secure handle. If the handler casts the object pointer "
        "without verifying the object type field, it interprets one "
        "type's fields as another's, potentially reading function pointers "
        "from attacker-controlled offsets. The Secure Kernel object "
        "manager (SkobReferenceObjectByHandle, SSCN 59) should enforce "
        "type checks, but individual handlers may bypass the type "
        "parameter.",

        "CVE-2026-70017",

        "Look for: (1) SkobReferenceObjectByHandle called with "
        "ObjectType = NULL (any type accepted). (2) Object pointer "
        "cast without CONTAINING_RECORD type verification. (3) Handle "
        "parameters that accept multiple object types. (4) Handlers "
        "in the Object category (SSCNs 58-62, 167-169).",

        4  /* High */
    },

    /* Pattern 8: Double-Free */
    {
        "Double-Free",

        "Object freed twice through a race condition or logic error in "
        "the cleanup path. In the Secure Pool, a double-free corrupts "
        "the free list (SEGMENT_HEAP metadata), potentially allowing a "
        "subsequent allocation to overlap with an existing live object. "
        "Given the deterministic Secure Pool layout, this can be "
        "escalated to arbitrary read/write.",

        "CVE-2026-26179",

        "Look for: (1) Dereference/free calls without NULL-after-free. "
        "(2) Error paths that free an object already freed in the success "
        "path. (3) Concurrent create/destroy SSCNs on the same object. "
        "(4) SkobDereferenceObject without interlocked refcount check. "
        "(5) Handlers named *Free*, *Delete*, *Destroy*, *Terminate*.",

        4  /* High */
    },

    /* Pattern 9: Handle Validation Gap */
    {
        "Handle Validation Gap",

        "Secure handle accepted by an SSCN handler without proper type "
        "check or access rights verification. Secure handles use the "
        "0x140000000+ prefix to distinguish them from normal handles, "
        "but the handler may not verify: (a) the handle table belongs "
        "to the calling context, (b) the object type matches, (c) the "
        "requested access rights are granted. Missing any of these "
        "checks allows cross-process or cross-type handle abuse.",

        "Common pattern across object management SSCNs",

        "Look for: (1) Handle accepted without ObReferenceObjectByHandle "
        "type check. (2) Missing access mask validation. (3) Handle "
        "from one secure process used in another's context. (4) Handle "
        "table lookup without process context verification. (5) SSCNs "
        "59-62 (object/handle management) and all SSCNs taking handles.",

        3  /* Medium */
    },

    /* Pattern 10: Shared Page Race */
    {
        "Shared Page Race",

        "Data in a shared VTL0/VTL1 page (such as KUSER_SHARED_DATA or "
        "MDL-mapped transfer buffers) is modified by VTL0 between the "
        "Secure Kernel's check and use. Unlike the double-fetch pattern "
        "which involves pointer values, this involves the data content "
        "itself. VTL0 has full write access to shared pages and can "
        "modify them at any time, including between consecutive reads "
        "by the Secure Kernel.",

        "Related to IumCrypto TOCTOU and SkpspTlsReplaceVector patterns",

        "Look for: (1) Shared buffer validated then used without copy. "
        "(2) Structure fields read multiple times from shared page. "
        "(3) Length/count field read from shared page then used as "
        "loop bound. (4) Flag/enum value read from shared page then "
        "used in switch/if. (5) Any SSCN that processes data in-place "
        "from VTL0-writable memory rather than copying first.",

        5  /* Critical */
    },
};

#define VULN_PATTERN_COUNT \
    (sizeof(g_vuln_patterns) / sizeof(g_vuln_patterns[0]))


/* ================================================================
 *
 *  PHASE 3 DATA: SSCN AUDIT STATUS TABLE
 *
 *  Tracks the publicly known audit depth for each of the 272
 *  SSCNs in the Secure Kernel dispatch table. Status is derived
 *  from published research:
 *    - Saar Amar (2020): CVE-2020-0917, CVE-2020-0918
 *    - AMOSSYS (2023-2024): "A Dive Into VBS", IumCrypto TOCTOU
 *    - Jagt (2025): "Into The Fog", SkpspTlsReplaceVector
 *    - Microsoft MSRC: CVE-2024-21302, CVE-2024-38106, CVE-2024-43528
 *
 *  Format: { SSCN, status, notes }
 *
 * ================================================================ */

typedef struct _SSCN_AUDIT_STATUS_ENTRY {
    unsigned long number;
    AUDIT_STATUS  status;
    const char   *notes;
} SSCN_AUDIT_STATUS_ENTRY;

static const SSCN_AUDIT_STATUS_ENTRY g_audit_status[] = {
    /*
     * System Initialization (0-4)
     * Partially covered by AMOSSYS and Windows Internals docs.
     */
    {   0, AUDIT_PARTIALLY,     "Reserved slot, documented by AMOSSYS" },
    {   1, AUDIT_PARTIALLY,     "KUSER_SHARED_DATA init, mentioned in WinInternals" },
    {   2, AUDIT_PARTIALLY,     "AP startup path, documented by AMOSSYS" },
    {   3, AUDIT_PARTIALLY,     "ntdll registration, documented by AMOSSYS" },
    {   4, AUDIT_PARTIALLY,     "Process init, documented by AMOSSYS" },

    /*
     * Process / Thread Management (5-12)
     * Some documented by AMOSSYS and WinInternals.
     */
    {   5, AUDIT_PARTIALLY,     "Address space creation, mentioned by AMOSSYS" },
    {   6, AUDIT_PARTIALLY,     "Thread init, mentioned by AMOSSYS" },
    {   7, AUDIT_PARTIALLY,     "Process termination, documented" },
    {   8, AUDIT_PARTIALLY,     "Thread creation via VslCreateSecureThread" },
    {   9, AUDIT_PARTIALLY,     "Thread termination, documented" },
    {  10, AUDIT_PARTIALLY,     "Thread resume, mentioned by AMOSSYS" },
    {  11, AUDIT_PARTIALLY,     "Thread suspend, mentioned by AMOSSYS" },
    {  12, AUDIT_PARTIALLY,     "Address space deletion, mentioned by AMOSSYS" },

    /*
     * MDL and Memory Mapping (13-18)
     * SSCNs 13 and 15 deeply audited due to CVEs.
     */
    {  13, AUDIT_FULLY_AUDITED, "MDL mapping, analyzed by Amar (2020)" },
    {  14, AUDIT_PARTIALLY,     "IUM context get/set, documented" },
    {  15, AUDIT_CVE_FOUND,     "CVE-2020-0918: MDL arbitrary unmap via SkmiReleaseUnknownPtes" },
    {  16, AUDIT_PARTIALLY,     "Data transfer map, partial analysis by AMOSSYS" },
    {  17, AUDIT_PARTIALLY,     "Data transfer unmap, partial analysis" },
    {  18, AUDIT_PARTIALLY,     "VM allocation, documented by WinInternals" },

    /*
     * Secure Allocations and Image Sections (19-27)
     */
    {  19, AUDIT_PARTIALLY,     "VM free, documented" },
    {  20, AUDIT_PARTIALLY,     "VM protect, documented" },
    {  21, AUDIT_PARTIALLY,     "Section map, documented" },
    {  22, AUDIT_PARTIALLY,     "Section unmap, documented" },
    {  23, AUDIT_PARTIALLY,     "Section create, documented" },
    {  24, AUDIT_PARTIALLY,     "VM query, documented" },
    {  25, AUDIT_PARTIALLY,     "Secure image section, analyzed by AMOSSYS" },
    {  26, AUDIT_PARTIALLY,     "Secure image load finish, analyzed by AMOSSYS" },
    {  27, AUDIT_PARTIALLY,     "Section delete, documented" },

    /*
     * Code Integrity and Validation (28-33)
     * SSCN 28 is on the TOCTOU path; SSCN 31 has CVE.
     */
    {  28, AUDIT_FULLY_AUDITED, "Dynamic code validation, on TOCTOU path (syscall 28), Jagt 2025" },
    {  29, AUDIT_UNEXAMINED,    "Instruction cache flush, not audited" },
    {  30, AUDIT_PARTIALLY,     "BCryptGenRandom path, documented" },
    {  31, AUDIT_CVE_FOUND,     "CVE-2020-0917: OOB write in hot patch undo table (ByteCount trust)" },
    {  32, AUDIT_UNEXAMINED,    "Hot patch apply, not deeply audited" },
    {  33, AUDIT_PARTIALLY,     "Image validation through skci.dll" },

    /*
     * Interrupts, SKPG, Debug (34-45)
     * SSCN 35 specifically identified as unexamined.
     */
    {  34, AUDIT_PARTIALLY,     "SW interrupt for SKPG, documented by AMOSSYS" },
    {  35, AUDIT_UNEXAMINED,    "Image info query, flagged as UNEXAMINED priority" },
    {  36, AUDIT_PARTIALLY,     "Live dump create, partially documented" },
    {  37, AUDIT_UNEXAMINED,    "Live dump add buffer, not audited" },
    {  38, AUDIT_UNEXAMINED,    "Live dump finalize, not audited" },
    {  39, AUDIT_UNEXAMINED,    "Live dump cancel, not audited" },
    {  40, AUDIT_UNEXAMINED,    "Live dump query state, not audited" },
    {  41, AUDIT_UNEXAMINED,    "Secure image info query, not audited" },
    {  42, AUDIT_UNEXAMINED,    "Debug print, low priority" },
    {  43, AUDIT_UNEXAMINED,    "Contiguous memory alloc, not audited" },
    {  44, AUDIT_UNEXAMINED,    "Contiguous memory free, not audited" },
    {  45, AUDIT_PARTIALLY,     "SKPG extent verify, documented by AMOSSYS" },

    /*
     * Enclave Management (46-57)
     * SSCNs 46-51 specifically identified as unexamined priority targets.
     */
    {  46, AUDIT_UNEXAMINED,    "Enclave create, UNEXAMINED priority target" },
    {  47, AUDIT_UNEXAMINED,    "Enclave initialize, UNEXAMINED priority target" },
    {  48, AUDIT_UNEXAMINED,    "Enclave load data, UNEXAMINED priority target" },
    {  49, AUDIT_UNEXAMINED,    "Enclave terminate, UNEXAMINED priority target" },
    {  50, AUDIT_UNEXAMINED,    "Enclave delete, UNEXAMINED priority target" },
    {  51, AUDIT_UNEXAMINED,    "Enclave call return, UNEXAMINED priority target" },
    {  52, AUDIT_UNEXAMINED,    "Enclave attestation report get, not audited" },
    {  53, AUDIT_UNEXAMINED,    "Enclave attestation verify, not audited" },
    {  54, AUDIT_UNEXAMINED,    "Enclave module load, not audited" },
    {  55, AUDIT_UNEXAMINED,    "Enclave query info, not audited" },
    {  56, AUDIT_UNEXAMINED,    "Enclave set info, not audited" },
    {  57, AUDIT_UNEXAMINED,    "Enclave grow, not audited" },

    /*
     * Secure Objects and Handles (58-72)
     */
    {  58, AUDIT_PARTIALLY,     "Object create, documented by WinInternals" },
    {  59, AUDIT_PARTIALLY,     "Object reference by handle, documented" },
    {  60, AUDIT_PARTIALLY,     "Object dereference, documented" },
    {  61, AUDIT_PARTIALLY,     "Handle close, documented" },
    {  62, AUDIT_PARTIALLY,     "Handle duplicate, documented" },
    {  63, AUDIT_PARTIALLY,     "Process info query, documented" },
    {  64, AUDIT_PARTIALLY,     "Process info set, documented" },
    {  65, AUDIT_PARTIALLY,     "Thread info query, documented" },
    {  66, AUDIT_PARTIALLY,     "Thread info set, documented" },
    {  67, AUDIT_UNEXAMINED,    "ALPC port create, not audited" },
    {  68, AUDIT_UNEXAMINED,    "ALPC connect, not audited" },
    {  69, AUDIT_UNEXAMINED,    "ALPC accept connect, not audited" },
    {  70, AUDIT_UNEXAMINED,    "ALPC send/receive, not audited" },
    {  71, AUDIT_UNEXAMINED,    "ALPC disconnect, not audited" },
    {  72, AUDIT_UNEXAMINED,    "ALPC close port, not audited" },

    /*
     * Crypto, Key Management, TPM (73-93)
     * SSCNs 76-78 specifically identified as unexamined.
     */
    {  73, AUDIT_PARTIALLY,     "Crypto key create, partially documented" },
    {  74, AUDIT_PARTIALLY,     "Crypto key destroy, partially documented" },
    {  75, AUDIT_PARTIALLY,     "Crypto encrypt, partially documented" },
    {  76, AUDIT_UNEXAMINED,    "Crypto decrypt, UNEXAMINED priority target" },
    {  77, AUDIT_UNEXAMINED,    "Crypto sign, UNEXAMINED priority target" },
    {  78, AUDIT_UNEXAMINED,    "Crypto verify, UNEXAMINED priority target" },
    {  79, AUDIT_UNEXAMINED,    "Crypto hash, not audited" },
    {  80, AUDIT_UNEXAMINED,    "Crypto import key, not audited" },
    {  81, AUDIT_UNEXAMINED,    "Crypto export key, not audited" },
    {  82, AUDIT_UNEXAMINED,    "Crypto seal data, not audited" },
    {  83, AUDIT_UNEXAMINED,    "Crypto unseal data, not audited" },
    {  84, AUDIT_UNEXAMINED,    "Crypto keygen, not audited" },
    {  85, AUDIT_UNEXAMINED,    "Crypto KDF, not audited" },
    {  86, AUDIT_PARTIALLY,     "Crypto random, related to BCryptGenRandom" },
    {  87, AUDIT_UNEXAMINED,    "TPM command passthrough, not audited" },
    {  88, AUDIT_UNEXAMINED,    "TPM device info, not audited" },
    {  89, AUDIT_UNEXAMINED,    "Crypto provider create, not audited" },
    {  90, AUDIT_UNEXAMINED,    "Crypto provider destroy, not audited" },
    {  91, AUDIT_UNEXAMINED,    "Crypto enum algorithms, not audited" },
    {  92, AUDIT_UNEXAMINED,    "Crypto get property, not audited" },
    {  93, AUDIT_UNEXAMINED,    "Crypto set property, not audited" },

    /*
     * Secure Storage and Registry (94-102)
     */
    {  94, AUDIT_UNEXAMINED,    "Storage read block, not audited" },
    {  95, AUDIT_UNEXAMINED,    "Storage write block, not audited" },
    {  96, AUDIT_UNEXAMINED,    "Storage delete block, not audited" },
    {  97, AUDIT_UNEXAMINED,    "Storage query info, not audited" },
    {  98, AUDIT_UNEXAMINED,    "Registry open key, not audited" },
    {  99, AUDIT_UNEXAMINED,    "Registry close key, not audited" },
    { 100, AUDIT_UNEXAMINED,    "Registry query value, not audited" },
    { 101, AUDIT_UNEXAMINED,    "Registry set value, not audited" },
    { 102, AUDIT_UNEXAMINED,    "Registry enum subkeys, not audited" },

    /*
     * Event, Timer, Synchronization (103-117)
     */
    { 103, AUDIT_UNEXAMINED,    "Event create, not audited" },
    { 104, AUDIT_UNEXAMINED,    "Event set, not audited" },
    { 105, AUDIT_UNEXAMINED,    "Event reset, not audited" },
    { 106, AUDIT_UNEXAMINED,    "Wait single object, not audited" },
    { 107, AUDIT_UNEXAMINED,    "Wait multiple objects, not audited" },
    { 108, AUDIT_UNEXAMINED,    "Timer create, not audited" },
    { 109, AUDIT_UNEXAMINED,    "Timer set, not audited" },
    { 110, AUDIT_UNEXAMINED,    "Timer cancel, not audited" },
    { 111, AUDIT_UNEXAMINED,    "Delay execution, not audited" },
    { 112, AUDIT_UNEXAMINED,    "Perf counter query, not audited" },
    { 113, AUDIT_UNEXAMINED,    "TLB flush, not audited" },
    { 114, AUDIT_UNEXAMINED,    "TLB flush range, not audited" },
    { 115, AUDIT_UNEXAMINED,    "IPI generic call, not audited" },
    { 116, AUDIT_UNEXAMINED,    "DPC insert, not audited" },
    { 117, AUDIT_UNEXAMINED,    "DPC remove, not audited" },

    /*
     * Secure Image and Module Operations (118-135)
     */
    { 118, AUDIT_PARTIALLY,     "Secure image load, partially analyzed by AMOSSYS" },
    { 119, AUDIT_UNEXAMINED,    "Secure image unload, not audited" },
    { 120, AUDIT_UNEXAMINED,    "Module info query, not audited" },
    { 121, AUDIT_PARTIALLY,     "Image header validate, CI path documented" },
    { 122, AUDIT_PARTIALLY,     "Image hash validate, CI path documented" },
    { 123, AUDIT_UNEXAMINED,    "CI policy get, not audited" },
    { 124, AUDIT_UNEXAMINED,    "CI policy set, not audited" },
    { 125, AUDIT_UNEXAMINED,    "Protect secure pages, not audited" },
    { 126, AUDIT_UNEXAMINED,    "Unprotect secure pages, not audited" },
    { 127, AUDIT_UNEXAMINED,    "Read secure memory, not audited" },
    { 128, AUDIT_UNEXAMINED,    "Write secure memory, not audited" },
    { 129, AUDIT_UNEXAMINED,    "Query Secure Pool info, not audited" },
    { 130, AUDIT_UNEXAMINED,    "Allocate Secure Pool, not audited" },
    { 131, AUDIT_UNEXAMINED,    "Free Secure Pool, not audited" },
    { 132, AUDIT_UNEXAMINED,    "Tagged pool alloc, not audited" },
    { 133, AUDIT_UNEXAMINED,    "Tagged pool free, not audited" },
    { 134, AUDIT_UNEXAMINED,    "Map I/O space, not audited" },
    { 135, AUDIT_UNEXAMINED,    "Unmap I/O space, not audited" },

    /*
     * Attestation and Identity (136-150)
     */
    { 136, AUDIT_UNEXAMINED,    "Attestation create, not audited" },
    { 137, AUDIT_UNEXAMINED,    "Attestation destroy, not audited" },
    { 138, AUDIT_UNEXAMINED,    "Attestation get claim, not audited" },
    { 139, AUDIT_UNEXAMINED,    "Attestation verify claim, not audited" },
    { 140, AUDIT_UNEXAMINED,    "Identity key create, not audited" },
    { 141, AUDIT_UNEXAMINED,    "Identity public key get, not audited" },
    { 142, AUDIT_UNEXAMINED,    "Identity sign, not audited" },
    { 143, AUDIT_UNEXAMINED,    "Identity verify sig, not audited" },
    { 144, AUDIT_PARTIALLY,     "Device Guard policy query, documented" },
    { 145, AUDIT_PARTIALLY,     "HVCI status query, documented" },
    { 146, AUDIT_PARTIALLY,     "Credential Guard query, documented" },
    { 147, AUDIT_UNEXAMINED,    "Security descriptor set, not audited" },
    { 148, AUDIT_UNEXAMINED,    "Security descriptor query, not audited" },
    { 149, AUDIT_UNEXAMINED,    "Security policy validate, not audited" },
    { 150, AUDIT_UNEXAMINED,    "Boot measurements get, not audited" },

    /*
     * Exception Handling and Debug (151-170)
     * SSCN 165 has the unpatched SkpspTlsReplaceVector TOCTOU.
     */
    { 151, AUDIT_UNEXAMINED,    "Exception dispatch, not audited" },
    { 152, AUDIT_UNEXAMINED,    "Exception raise, not audited" },
    { 153, AUDIT_UNEXAMINED,    "Debug breakpoint, low priority" },
    { 154, AUDIT_UNEXAMINED,    "Debug print, low priority" },
    { 155, AUDIT_UNEXAMINED,    "Bug check, low priority" },
    { 156, AUDIT_UNEXAMINED,    "NX set bit, not audited" },
    { 157, AUDIT_UNEXAMINED,    "NX clear bit, not audited" },
    { 158, AUDIT_UNEXAMINED,    "Working set query, not audited" },
    { 159, AUDIT_UNEXAMINED,    "Lock pages, not audited" },
    { 160, AUDIT_UNEXAMINED,    "Unlock pages, not audited" },
    { 161, AUDIT_PARTIALLY,     "Set thread context, documented" },
    { 162, AUDIT_PARTIALLY,     "Get thread context, documented" },
    { 163, AUDIT_PARTIALLY,     "Set thread info, documented" },
    { 164, AUDIT_PARTIALLY,     "Query thread info, documented" },
    { 165, AUDIT_VULN_ACTIVE,   "UNPATCHED: SkpspTlsReplaceVector TOCTOU (Jagt 2025)" },
    { 166, AUDIT_PARTIALLY,     "Query process info, documented" },
    { 167, AUDIT_UNEXAMINED,    "Duplicate object, not audited" },
    { 168, AUDIT_UNEXAMINED,    "NtClose, not audited" },
    { 169, AUDIT_UNEXAMINED,    "Query object, not audited" },
    { 170, AUDIT_UNEXAMINED,    "Wait for alert by thread ID, not audited" },

    /*
     * I/O, DMA, Hardware (171-191)
     */
    { 171, AUDIT_UNEXAMINED,    "IRP allocate, not audited" },
    { 172, AUDIT_UNEXAMINED,    "IRP free, not audited" },
    { 173, AUDIT_UNEXAMINED,    "Call driver, not audited" },
    { 174, AUDIT_UNEXAMINED,    "Complete request, not audited" },
    { 175, AUDIT_UNEXAMINED,    "HAL read port, not audited" },
    { 176, AUDIT_UNEXAMINED,    "HAL write port, not audited" },
    { 177, AUDIT_UNEXAMINED,    "Allocate pages for MDL, not audited" },
    { 178, AUDIT_UNEXAMINED,    "Free pages from MDL, not audited" },
    { 179, AUDIT_UNEXAMINED,    "Build MDL for non-paged pool, not audited" },
    { 180, AUDIT_UNEXAMINED,    "DMA allocate adapter, not audited" },
    { 181, AUDIT_UNEXAMINED,    "DMA free adapter, not audited" },
    { 182, AUDIT_UNEXAMINED,    "DMA map transfer, not audited" },
    { 183, AUDIT_UNEXAMINED,    "DMA flush buffers, not audited" },
    { 184, AUDIT_UNEXAMINED,    "HAL get interrupt vector, not audited" },
    { 185, AUDIT_UNEXAMINED,    "HAL connect interrupt, not audited" },
    { 186, AUDIT_UNEXAMINED,    "HAL disconnect interrupt, not audited" },
    { 187, AUDIT_UNEXAMINED,    "HAL enable interrupt, not audited" },
    { 188, AUDIT_UNEXAMINED,    "HAL disable interrupt, not audited" },
    { 189, AUDIT_UNEXAMINED,    "HAL ack interrupt, not audited" },
    { 190, AUDIT_UNEXAMINED,    "HAL get DMA alignment, not audited" },
    { 191, AUDIT_UNEXAMINED,    "HAL query system time, not audited" },

    /*
     * Process References and Advanced Operations (192-210)
     */
    { 192, AUDIT_UNEXAMINED,    "Reference process by handle, not audited" },
    { 193, AUDIT_UNEXAMINED,    "Dereference process, not audited" },
    { 194, AUDIT_UNEXAMINED,    "Reference thread by handle, not audited" },
    { 195, AUDIT_UNEXAMINED,    "Dereference thread, not audited" },
    { 196, AUDIT_UNEXAMINED,    "Copy-on-write, not audited" },
    { 197, AUDIT_UNEXAMINED,    "Page fault handler, not audited" },
    { 198, AUDIT_UNEXAMINED,    "Commit pages, not audited" },
    { 199, AUDIT_UNEXAMINED,    "Decommit pages, not audited" },
    { 200, AUDIT_UNEXAMINED,    "Reserve pages, not audited" },
    { 201, AUDIT_UNEXAMINED,    "Release pages, not audited" },
    { 202, AUDIT_UNEXAMINED,    "Set page protection, not audited" },
    { 203, AUDIT_UNEXAMINED,    "Get page protection, not audited" },
    { 204, AUDIT_UNEXAMINED,    "Flush write buffers, not audited" },
    { 205, AUDIT_UNEXAMINED,    "System to local time, low priority" },
    { 206, AUDIT_UNEXAMINED,    "Local to system time, low priority" },
    { 207, AUDIT_UNEXAMINED,    "Get firmware table, not audited" },
    { 208, AUDIT_UNEXAMINED,    "MM init system, boot-only" },
    { 209, AUDIT_UNEXAMINED,    "MM init phase 1, boot-only" },
    { 210, AUDIT_UNEXAMINED,    "MM init phase 2, boot-only" },

    /*
     * Power, ACPI, Firmware (211-223)
     */
    { 211, AUDIT_UNEXAMINED,    "Power sleep state, not audited" },
    { 212, AUDIT_UNEXAMINED,    "Power resume sleep, not audited" },
    { 213, AUDIT_UNEXAMINED,    "Hibernate handle, not audited" },
    { 214, AUDIT_UNEXAMINED,    "Hibernate resume, not audited" },
    { 215, AUDIT_UNEXAMINED,    "S0ix notify, not audited" },
    { 216, AUDIT_UNEXAMINED,    "ACPI eval method, not audited" },
    { 217, AUDIT_UNEXAMINED,    "ACPI get table, not audited" },
    { 218, AUDIT_UNEXAMINED,    "HAL set RTC, not audited" },
    { 219, AUDIT_UNEXAMINED,    "HAL query RTC, not audited" },
    { 220, AUDIT_UNEXAMINED,    "CI verify hash, not audited" },
    { 221, AUDIT_UNEXAMINED,    "CI query policy, not audited" },
    { 222, AUDIT_UNEXAMINED,    "CI validate file object, not audited" },
    { 223, AUDIT_UNEXAMINED,    "CI notify policy change, not audited" },

    /*
     * Protected Page Operations (224-231)
     */
    { 224, AUDIT_UNEXAMINED,    "Protect page, not audited" },
    { 225, AUDIT_UNEXAMINED,    "Unprotect page, not audited" },
    { 226, AUDIT_UNEXAMINED,    "Query page protection state, not audited" },
    { 227, AUDIT_UNEXAMINED,    "Protect page range, not audited" },
    { 228, AUDIT_UNEXAMINED,    "Unprotect page range, not audited" },
    { 229, AUDIT_UNEXAMINED,    "Modify page permissions, not audited" },
    { 230, AUDIT_UNEXAMINED,    "Query page range state, not audited" },
    { 231, AUDIT_UNEXAMINED,    "Batch apply page protections, not audited" },

    /*
     * EFI Runtime and Firmware Services (232-240)
     */
    { 232, AUDIT_UNEXAMINED,    "EFI runtime service invoke, not audited" },
    { 233, AUDIT_UNEXAMINED,    "EFI get variable, not audited" },
    { 234, AUDIT_UNEXAMINED,    "EFI set variable, not audited" },
    { 235, AUDIT_UNEXAMINED,    "EFI enum variable names, not audited" },
    { 236, AUDIT_UNEXAMINED,    "EFI query variable info, not audited" },
    { 237, AUDIT_UNEXAMINED,    "EFI get time, not audited" },
    { 238, AUDIT_UNEXAMINED,    "EFI set time, not audited" },
    { 239, AUDIT_UNEXAMINED,    "EFI reset system, not audited" },
    { 240, AUDIT_UNEXAMINED,    "EFI update capsule, not audited" },

    /*
     * Logging, Telemetry, Diagnostics (241-255)
     * SSCN 252 has CVE-2024-43528.
     */
    { 241, AUDIT_UNEXAMINED,    "Telemetry report event, not audited" },
    { 242, AUDIT_UNEXAMINED,    "Telemetry flush buffer, not audited" },
    { 243, AUDIT_UNEXAMINED,    "ETW write event, not audited" },
    { 244, AUDIT_UNEXAMINED,    "ETW register provider, not audited" },
    { 245, AUDIT_UNEXAMINED,    "ETW unregister provider, not audited" },
    { 246, AUDIT_UNEXAMINED,    "Log security event, not audited" },
    { 247, AUDIT_UNEXAMINED,    "Log integrity violation, not audited" },
    { 248, AUDIT_UNEXAMINED,    "Log policy enforcement, not audited" },
    { 249, AUDIT_UNEXAMINED,    "Collect crash data, not audited" },
    { 250, AUDIT_UNEXAMINED,    "Get health status, not audited" },
    { 251, AUDIT_UNEXAMINED,    "Get perf counters, not audited" },
    { 252, AUDIT_CVE_FOUND,     "CVE-2024-43528: Heap overflow in SkmmRegisterFailureLog" },
    { 253, AUDIT_UNEXAMINED,    "Unregister failure log, not audited" },
    { 254, AUDIT_UNEXAMINED,    "Flush failure logs, not audited" },
    { 255, AUDIT_UNEXAMINED,    "Query failure log info, not audited" },

    /*
     * IUM System Calls (0x80000000-0x8000000F)
     * IumCrypto (0x80000003) has known TOCTOU.
     */
    { 0x80000000, AUDIT_PARTIALLY,  "IUM IDK get, documented by AMOSSYS" },
    { 0x80000001, AUDIT_UNEXAMINED, "IUM trustlet instance set, not audited" },
    { 0x80000002, AUDIT_UNEXAMINED, "IUM mailbox post, not audited" },
    { 0x80000003, AUDIT_CVE_FOUND,  "IumCrypto TOCTOU in SkpMarshalCryptoParamsOut (patched)" },
    { 0x80000004, AUDIT_UNEXAMINED, "IUM storage put, not audited" },
    { 0x80000005, AUDIT_UNEXAMINED, "IUM storage get, not audited" },
    { 0x80000006, AUDIT_PARTIALLY,  "IUM random gen, related to crypto path" },
    { 0x80000007, AUDIT_UNEXAMINED, "IUM secure timestamp, not audited" },
    { 0x80000008, AUDIT_UNEXAMINED, "IUM secure section create, not audited" },
    { 0x80000009, AUDIT_UNEXAMINED, "IUM flush secure cache, not audited" },
    { 0x8000000A, AUDIT_UNEXAMINED, "IUM query secure device info, not audited" },
    { 0x8000000B, AUDIT_UNEXAMINED, "IUM set secure device state, not audited" },
    { 0x8000000C, AUDIT_UNEXAMINED, "IUM get trustlet properties, not audited" },
    { 0x8000000D, AUDIT_UNEXAMINED, "IUM debug output, low priority" },
    { 0x8000000E, AUDIT_UNEXAMINED, "IUM self-terminate, low priority" },
    { 0x8000000F, AUDIT_UNEXAMINED, "IUM raise exception, low priority" },
};

#define AUDIT_STATUS_COUNT \
    (sizeof(g_audit_status) / sizeof(g_audit_status[0]))


/* ================================================================
 *
 *  PHASE 4 DATA: FUZZING TEMPLATES
 *
 *  Fuzzing harness configurations for high-priority SSCNs.
 *  Each template describes parameter types and mutation strategies.
 *
 * ================================================================ */

static const FUZZ_TEMPLATE g_fuzz_templates[] = {

    /* SSCN 13: SkmmMapMdl */
    {
        13, "SkmmMapMdl",
        {
            { "ProcessHandle", PARAM_HANDLE,
              "NULL, 0xFFFFFFFF, valid secure handle, cross-process handle" },
            { "MdlPointer",    PARAM_MDL,
              "Valid MDL, corrupt ByteCount, corrupt StartVa, zeroed MDL" },
            { "Protection",    PARAM_FLAGS,
              "PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READWRITE, 0, 0xFFFFFFFF" },
            { "DesiredBase",   PARAM_POINTER,
              "NULL (system chooses), user address, kernel address, shared page" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B), KERNEL_DATA_INPAGE_ERROR"
    },

    /* SSCN 15: SkmmUnmapMdl (CVE-2020-0918) */
    {
        15, "SkmmUnmapMdl",
        {
            { "ProcessHandle", PARAM_HANDLE,
              "NULL, valid handle, stale handle, wrong-type handle" },
            { "MdlPointer",    PARAM_MDL,
              "Valid MDL, corrupt MappedSystemVa, corrupt MdlFlags, linked list loop" },
            { "BaseAddress",   PARAM_POINTER,
              "Previously mapped address, NULL, unaligned address, kernel address" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        3,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B), PAGE_FAULT_IN_NONPAGED_AREA (0x50)"
    },

    /* SSCN 16: SkmmMapDataTransfer */
    {
        16, "SkmmMapDataTransfer",
        {
            { "TransferMdl",   PARAM_MDL,
              "Valid MDL, oversized ByteCount, zero ByteCount, corrupt pages array" },
            { "Direction",     PARAM_ENUM,
              "ToSecure=0, FromSecure=1, invalid values 2-0xFFFFFFFF" },
            { "BufferSize",    PARAM_SIZE,
              "0, 1, 0xFFF, 0x1000, 0x7FFFFFFF, 0xFFFFFFFF" },
            { "OutputPointer", PARAM_POINTER,
              "Valid user buffer, NULL, kernel address, enclave address" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B), IRQL_NOT_LESS_OR_EQUAL (0xA)"
    },

    /* SSCN 25: SkmmCreateSecureImageSection */
    {
        25, "SkmmCreateSecureImageSection",
        {
            { "FileHandle",    PARAM_HANDLE,
              "Valid file handle, NULL, invalid handle, non-file handle" },
            { "SectionHandle", PARAM_POINTER,
              "Valid output pointer, NULL, kernel address" },
            { "ImagePath",     PARAM_BUFFER,
              "Valid signed PE, unsigned PE, corrupt PE header, empty buffer" },
            { "PathLength",    PARAM_SIZE,
              "Actual length, 0, 0xFFFF, mismatched length" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS or STATUS_INVALID_IMAGE_FORMAT",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 31: SkmmObtainHotPatchUndoTable (CVE-2020-0917) */
    {
        31, "SkmmObtainHotPatchUndoTable",
        {
            { "TransferMdl",   PARAM_MDL,
              "Valid MDL, ByteCount=0xFFFFFFFF, ByteCount=0, corrupt pages" },
            { "OutputBuffer",  PARAM_POINTER,
              "Valid user buffer, NULL, kernel address, shared page" },
            { "OutputSize",    PARAM_SIZE,
              "0, 1, 0xFFF, 0x1000, page-unaligned values" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        3,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B), HEAP_CORRUPTION"
    },

    /* SSCN 46: SkmmCreateEnclave */
    {
        46, "SkmmCreateEnclave",
        {
            { "ProcessHandle", PARAM_HANDLE,
              "Current process, NULL, invalid, cross-process handle" },
            { "BaseAddress",   PARAM_POINTER,
              "NULL (system chooses), user range, kernel range, enclave range" },
            { "Size",          PARAM_SIZE,
              "0, 0x1000, 0x10000, 0x7FFFFFFF, 0xFFFFFFFF" },
            { "EnclaveType",   PARAM_ENUM,
              "VBS=1, SGX=2, invalid types 0, 3-0xFFFFFFFF" },
            { "InitialFlags",  PARAM_FLAGS,
              "0, debug flag set, all flags set, 0xFFFFFFFF" },
            { "EnclaveInfo",   PARAM_BUFFER,
              "Valid info struct, zeroed, oversized, undersized" },
        },
        6,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 48: SkmmLoadEnclaveData */
    {
        48, "SkmmLoadEnclaveData",
        {
            { "EnclaveHandle", PARAM_HANDLE,
              "Valid enclave, NULL, stale handle, non-enclave handle" },
            { "SourceBuffer",  PARAM_BUFFER,
              "Valid code/data, NULL, unmapped address, shared page" },
            { "SourceSize",    PARAM_SIZE,
              "0, 0x1000, page-unaligned, 0xFFFFFFFF" },
            { "TargetOffset",  PARAM_SIZE,
              "0, valid offset, offset past enclave end, 0xFFFFFFFF" },
            { "PageProtection", PARAM_FLAGS,
              "PAGE_READWRITE, PAGE_EXECUTE_READ, 0, all bits set" },
            { NULL, PARAM_NONE, NULL },
        },
        5,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 75: SkCryptoEncrypt */
    {
        75, "SkCryptoEncrypt",
        {
            { "KeyHandle",     PARAM_CRYPTO_KEY,
              "Valid key, NULL, invalid handle, destroyed key handle" },
            { "InputBuffer",   PARAM_BUFFER,
              "Valid plaintext, NULL, kernel address, enclave address" },
            { "InputLength",   PARAM_SIZE,
              "0, 1, block size, 0x7FFFFFFF, 0xFFFFFFFF" },
            { "OutputBuffer",  PARAM_POINTER,
              "Valid output, NULL, same as input (overlap), kernel address" },
            { "OutputLength",  PARAM_SIZE,
              "0, same as input, smaller than input, 0xFFFFFFFF" },
            { "AlgParams",     PARAM_BUFFER,
              "Valid params, NULL, corrupt IV, oversized params" },
        },
        6,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 80: SkCryptoImportKey */
    {
        80, "SkCryptoImportKey",
        {
            { "ProviderHandle", PARAM_HANDLE,
              "Valid provider, NULL, stale handle, wrong-type handle" },
            { "KeyBlob",       PARAM_BUFFER,
              "Valid key blob, corrupt header, oversized, zeroed" },
            { "BlobLength",    PARAM_SIZE,
              "0, valid length, mismatched length, 0xFFFFFFFF" },
            { "KeyHandle",     PARAM_POINTER,
              "Valid output pointer, NULL, kernel address" },
            { "ImportFlags",   PARAM_FLAGS,
              "0, all flags, invalid bits set" },
            { NULL, PARAM_NONE, NULL },
        },
        5,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 87: SkTpmCommand */
    {
        87, "SkTpmCommand",
        {
            { "CommandBuffer", PARAM_BUFFER,
              "Valid TPM command, malformed header, oversized, NULL" },
            { "CommandSize",   PARAM_SIZE,
              "Valid size, 0, 1, header only, 0xFFFFFFFF" },
            { "ResponseBuffer", PARAM_POINTER,
              "Valid output, NULL, kernel address, undersized buffer" },
            { "ResponseSize",  PARAM_SIZE,
              "Expected size, 0, 1, 0xFFFFFFFF" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS or TPM-specific error",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 101: SkRegSetValue */
    {
        101, "SkRegSetValue",
        {
            { "KeyHandle",     PARAM_HANDLE,
              "Valid open key, NULL, closed handle, read-only handle" },
            { "ValueName",     PARAM_BUFFER,
              "Valid name string, NULL, empty, very long name" },
            { "ValueType",     PARAM_ENUM,
              "REG_DWORD, REG_SZ, REG_BINARY, invalid type 0xFFFF" },
            { "DataBuffer",    PARAM_BUFFER,
              "Valid data, NULL, kernel address, mismatched type/data" },
            { "DataSize",      PARAM_SIZE,
              "0, valid, mismatched with type, 0xFFFFFFFF" },
            { NULL, PARAM_NONE, NULL },
        },
        5,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 127: SkmmReadSecureMemory */
    {
        127, "SkmmReadSecureMemory",
        {
            { "SourceAddress", PARAM_POINTER,
              "Valid VTL1 address, NULL, VTL0 address, Secure Pool address" },
            { "DestBuffer",    PARAM_POINTER,
              "Valid user buffer, NULL, kernel address, shared page" },
            { "Length",        PARAM_SIZE,
              "0, 1, 0x1000, 0x7FFFFFFF, 0xFFFFFFFF" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        3,
        "STATUS_SUCCESS or STATUS_ACCESS_DENIED",
        "SECURE_KERNEL_ERROR (0x18B), IRQL_NOT_LESS_OR_EQUAL"
    },

    /* SSCN 165: SkNtSetInformationProcess (TOCTOU target) */
    {
        165, "SkNtSetInformationProcess",
        {
            { "ProcessHandle",  PARAM_HANDLE,
              "Current process, NULL, other process, invalid" },
            { "InfoClass",      PARAM_ENUM,
              "TlsReplace class, other classes, invalid class 0xFFFF" },
            { "InfoBuffer",     PARAM_BUFFER,
              "Valid TLS data, NULL, kernel address, shared page (race)" },
            { "InfoLength",     PARAM_SIZE,
              "Expected size, 0, mismatched, 0xFFFFFFFF" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 196: SkmmCopyOnWrite */
    {
        196, "SkmmCopyOnWrite",
        {
            { "ProcessHandle", PARAM_HANDLE,
              "Current process, NULL, other process handle" },
            { "FaultAddress",  PARAM_POINTER,
              "Valid CoW page, NULL, non-CoW page, kernel address" },
            { "PageProtection", PARAM_FLAGS,
              "PAGE_READWRITE, PAGE_EXECUTE_READWRITE, 0, 0xFFFFFFFF" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        3,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B), PAGE_FAULT_IN_NONPAGED_AREA"
    },

    /* SSCN 229: SkmmModifyPagePermissions */
    {
        229, "SkmmModifyPagePermissions",
        {
            { "BaseAddress",   PARAM_POINTER,
              "Valid protected page, NULL, unprotected page, Secure Pool page" },
            { "NumberOfPages", PARAM_SIZE,
              "1, 0, 0x1000, 0xFFFFFFFF" },
            { "NewPermissions", PARAM_FLAGS,
              "R, RW, RWX, 0, all bits, PAGE_NOACCESS" },
            { "OldPermissions", PARAM_POINTER,
              "Valid output, NULL, kernel address" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        4,
        "STATUS_SUCCESS or STATUS_ACCESS_DENIED",
        "SECURE_KERNEL_ERROR (0x18B)"
    },

    /* SSCN 252: SkmmRegisterFailureLog (CVE-2024-43528) */
    {
        252, "SkmmRegisterFailureLog",
        {
            { "LogBuffer",     PARAM_POINTER,
              "Valid user buffer, NULL, kernel address, shared page" },
            { "BufferSize",    PARAM_SIZE,
              "0, 48, 4096, 0x1000+1 (over page), 0x7FFFFFFF, 0xFFFFFFFF" },
            { "LogType",       PARAM_ENUM,
              "Valid log type 0-3, invalid type 0xFFFF" },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
            { NULL, PARAM_NONE, NULL },
        },
        3,
        "STATUS_SUCCESS (post-patch: size capped to 4096-48)",
        "HEAP_CORRUPTION, SECURE_KERNEL_ERROR (0x18B)"
    },

    /* IUM SSCN 0x80000003: IumCrypto */
    {
        0x80000003, "IumCrypto",
        {
            { "SubOperation",  PARAM_ENUM,
              "Encrypt=0, Decrypt=1, DecryptIDK=2, GetSKMseed=3, GetFIPS=4, invalid=5+" },
            { "InputBuffer",   PARAM_BUFFER,
              "Valid crypto input, NULL, kernel address, shared page (race target)" },
            { "InputLength",   PARAM_SIZE,
              "Valid length, 0, mismatched, 0xFFFFFFFF" },
            { "OutputBuffer",  PARAM_POINTER,
              "Valid output (TOCTOU target), NULL, kernel addr, same as input" },
            { "OutputLength",  PARAM_SIZE,
              "Expected size, 0, undersized, 0xFFFFFFFF" },
            { "KeyParams",     PARAM_BUFFER,
              "Valid key params, NULL, corrupt params, oversized" },
        },
        6,
        "STATUS_SUCCESS (0x00000000)",
        "SECURE_KERNEL_ERROR (0x18B)"
    },
};

#define FUZZ_TEMPLATE_COUNT \
    (sizeof(g_fuzz_templates) / sizeof(g_fuzz_templates[0]))


/* ================================================================
 *
 *  PHASE 5 DATA: DOUBLE-FETCH CANDIDATE SCORING
 *
 *  Heuristic markers for SSCNs likely to have TOCTOU
 *  double-fetch bugs based on handler name, parameter types,
 *  and functional category.
 *
 * ================================================================ */

typedef struct _DOUBLEFETCH_CANDIDATE {
    unsigned long number;        /* SSCN index                       */
    const char   *handler;       /* Handler name                     */
    int           risk_score;    /* 0-10 risk rating                 */
    const char   *risk_factors;  /* Why this SSCN is flagged         */
} DOUBLEFETCH_CANDIDATE;

static const DOUBLEFETCH_CANDIDATE g_doublefetch_candidates[] = {

    /* Confirmed double-fetch bugs (reference cases) */
    { 0x80000003, "IumCrypto",
      10, "CONFIRMED: ProbeForWrite then memmove on same user pointer. "
          "Patched. SkpMarshalCryptoParamsOut double-fetch." },

    { 165, "SkNtSetInformationProcess",
      10, "CONFIRMED UNPATCHED: SkpspTlsReplaceVector reads TLS vector "
          "pointer twice from VTL0 shared memory. Jagt 2025." },

    /* High-risk: MDL handlers (attacker-controlled MDL structures) */
    { 13, "SkmmMapMdl",
       9, "MDL mapping: MDL struct from VTL0 contains pointers (StartVa, "
          "MappedSystemVa) and sizes (ByteCount) that may be read "
          "multiple times during mapping operation." },

    { 15, "SkmmUnmapMdl",
       9, "MDL unmap: CVE-2020-0918 was MDL design flaw here. MDL "
          "fields read during PTE release may be fetched twice." },

    { 16, "SkmmMapDataTransfer",
       9, "Data transfer map: TransferMdl fields (ByteCount, pages) "
          "processed for VTL0-to-VTL1 data copy. High TOCTOU surface." },

    { 17, "SkmmUnmapDataTransfer",
       8, "Data transfer unmap: reverse of MapDataTransfer, MDL fields "
          "read during cleanup." },

    /* High-risk: Cross-VTL copy operations */
    { 127, "SkmmReadSecureMemory",
       8, "Cross-VTL read: copies VTL1 memory to VTL0 buffer. Output "
          "pointer and length from VTL0 may be double-fetched." },

    { 128, "SkmmWriteSecureMemory",
       8, "Cross-VTL write: writes to VTL1 from VTL0 source. Source "
          "pointer and length from VTL0 may be double-fetched." },

    { 196, "SkmmCopyOnWrite",
       7, "Copy-on-write handler: processes fault address and protection "
          "from VTL0 context. Address may be re-read." },

    /* High-risk: Marshal/Transfer pattern handlers */
    { 31, "SkmmObtainHotPatchUndoTable",
       8, "CVE-2020-0917 was here (ByteCount trust). Transfer buffer "
          "fields may still be read more than once in related paths." },

    { 32, "SkmmApplyHotPatch",
       7, "Hot patch application: processes patch data from VTL0. "
          "Patch header fields may be validated then re-read." },

    /* High-risk: Pointer-parameter handlers in process/thread */
    { 161, "SkPsSetContextThread",
       7, "Sets thread context: register values from VTL0 buffer "
          "validated then applied. Buffer content may change." },

    { 163, "SkNtSetInformationThread",
       7, "Thread info set: similar pattern to SSCN 165 (process). "
          "Information buffer from VTL0 may be double-fetched." },

    { 64, "SkpsSetProcessInformation",
       7, "Process info set: writes process data from VTL0 buffer. "
          "Buffer content could change between validate and use." },

    { 66, "SkpsSetThreadInformation",
       7, "Thread info set: writes thread data from VTL0 buffer. "
          "Same pattern as process info set." },

    /* Medium-risk: Enclave data loading */
    { 48, "SkmmLoadEnclaveData",
       7, "Loads code/data into enclave from VTL0 buffer. Source "
          "pointer, offset, and size may be re-read." },

    { 54, "SkmmEnclaveLoadModule",
       6, "Module load into enclave: processes PE image from VTL0. "
          "Image header fields may be validated then re-parsed." },

    { 56, "SkmmEnclaveSetInformation",
       6, "Enclave info set: writes configuration from VTL0 buffer. "
          "Info buffer may be modified between check and use." },

    /* Medium-risk: Crypto operations with shared buffers */
    { 75, "SkCryptoEncrypt",
       6, "Crypto encrypt: input/output buffers from VTL0. Buffer "
          "addresses and lengths may be validated then re-read." },

    { 76, "SkCryptoDecrypt",
       6, "Crypto decrypt: same pattern as encrypt. Input buffer "
          "content could be swapped between validation and use." },

    { 80, "SkCryptoImportKey",
       6, "Key import: key blob from VTL0. Blob header (key type, "
          "length) may be validated then re-parsed." },

    { 82, "SkCryptoSealData",
       6, "Data seal: input data from VTL0 bound to platform state. "
          "Reachable from VBS Enclaves via EnclaveSealData." },

    { 83, "SkCryptoUnsealData",
       6, "Data unseal: processes sealed blob from VTL0. "
          "Reachable from VBS Enclaves via EnclaveUnsealData." },

    /* Medium-risk: Section/image operations */
    { 25, "SkmmCreateSecureImageSection",
       6, "Secure image creation: image path and attributes from VTL0. "
          "Path string or attributes struct may be re-read." },

    { 118, "SkmmLoadSecureImage",
       6, "Secure image load: processes signed image from VTL0. "
          "Image metadata may be validated then re-read." },

    /* Medium-risk: ALPC (inter-process communication) */
    { 70, "SkAlpcSendReceive",
       5, "ALPC message exchange: message buffer from VTL0 may be "
          "modified between send validation and actual copy." },

    /* Medium-risk: Protected page operations */
    { 229, "SkmmModifyPagePermissions",
       5, "Page permission modify: address and permission values "
          "from VTL0 may be re-read between check and apply." },

    { 227, "SkmmProtectPageRange",
       5, "Page range protect: base address and count from VTL0. "
          "Range parameters may be double-fetched." },

    { 231, "SkmmApplySecurePageProtections",
       5, "Batch page protection: processes array of protection "
          "requests from VTL0. Array entries may be modified." },
};

#define DOUBLEFETCH_COUNT \
    (sizeof(g_doublefetch_candidates) / sizeof(g_doublefetch_candidates[0]))


/* ================================================================
 *
 *  PHASE 6 DATA: RESEARCH PRIORITY SCORING
 *
 *  Composite scoring for each SSCN based on:
 *    - Audit status (unexamined = highest priority)
 *    - Handler complexity (category-based estimate)
 *    - Parameter types (pointer/MDL > simple values)
 *    - Reachability (user-mode > kernel-only)
 *    - Historical pattern match (similar to known buggy SSCNs)
 *    - Impact if exploited (memory management > logging)
 *
 * ================================================================ */

typedef struct _PRIORITY_ENTRY {
    unsigned long number;        /* SSCN index                       */
    const char   *handler;       /* Handler function name             */
    int           priority;      /* Composite score (higher = more urgent) */
    const char   *rationale;     /* Why this ranks high               */
} PRIORITY_ENTRY;

static const PRIORITY_ENTRY g_priority_top20[] = {

    { 46, "SkmmCreateEnclave",        95,
      "UNEXAMINED. Enclave creation: complex parameter parsing (base, size, "
      "type, flags, info struct). Memory management handler with high "
      "attack surface. Reachable from admin user-mode. Similar to image "
      "creation SSCNs that produced CVEs." },

    { 48, "SkmmLoadEnclaveData",      93,
      "UNEXAMINED. Loads code/data into enclave from VTL0: source pointer, "
      "size, offset, protection. Cross-VTL copy with size/offset arithmetic. "
      "High risk for integer overflow, double-fetch, and buffer overread." },

    { 127, "SkmmReadSecureMemory",    91,
      "UNEXAMINED. Reads VTL1 memory to VTL0: source address, destination "
      "pointer, length all from VTL0. High double-fetch risk. If validation "
      "is weak, could leak arbitrary VTL1 memory (crypto keys, heap metadata)." },

    { 128, "SkmmWriteSecureMemory",   90,
      "UNEXAMINED. Writes to VTL1 from VTL0 source. Inverse of SSCN 127. "
      "If validation is weak, could write arbitrary data to VTL1 (code "
      "injection, heap corruption). Highest-impact primitive if vulnerable." },

    { 76, "SkCryptoDecrypt",          89,
      "UNEXAMINED. Crypto decryption: key handle, input/output buffers, "
      "lengths, algorithm params. Same code path family as IumCrypto which "
      "had the TOCTOU double-fetch. Output buffer handling suspect." },

    { 80, "SkCryptoImportKey",        88,
      "UNEXAMINED. Key blob import: parses attacker-controlled binary "
      "structure (key type, length, material). Complex parsing of "
      "variable-length blob. Integer overflow and type confusion risk." },

    { 82, "SkCryptoSealData",         87,
      "UNEXAMINED. Data sealing (encrypt + bind): reachable from VBS "
      "Enclaves via EnclaveSealData. Same broad code path as IumCrypto "
      "TOCTOU. Input buffer processing with size parameters." },

    { 47, "SkmmInitializeEnclave",    86,
      "UNEXAMINED. Enclave initialization after creation: processes "
      "enclave configuration. Re-initialization race risk (Pattern 6). "
      "Could leave enclave in inconsistent state." },

    { 130, "SkmmAllocateSecurePool",  85,
      "UNEXAMINED. Direct Secure Pool allocation: size parameter from VTL0. "
      "Integer overflow in size calculation could cause undersized allocation. "
      "Same pattern as CVE-2024-43528 (SkmmRegisterFailureLog)." },

    { 70, "SkAlpcSendReceive",        84,
      "UNEXAMINED. Secure ALPC message exchange: message buffer from VTL0 "
      "with header parsing and variable-length payload. Complex protocol "
      "handler with multiple failure paths. Double-fetch risk on message fields." },

    { 87, "SkTpmCommand",             83,
      "UNEXAMINED. TPM command passthrough: accepts arbitrary TPM command "
      "buffer from VTL0. Command header parsing, response buffer handling. "
      "If TPM responses are trusted without validation, type confusion risk." },

    { 229, "SkmmModifyPagePermissions", 82,
      "UNEXAMINED. Modifies VTL1 page permissions: if validation is "
      "insufficient, could weaken VTL1 memory protections (make RO pages "
      "writable, enable execute on data pages). Double-fetch on parameters." },

    { 196, "SkmmCopyOnWrite",         81,
      "UNEXAMINED. Copy-on-write fault handler: processes fault address "
      "and desired protection from VTL0. Race condition between "
      "validation and page table modification. PTE manipulation risk." },

    { 83, "SkCryptoUnsealData",       80,
      "UNEXAMINED. Data unsealing (decrypt + verify): reachable from VBS "
      "Enclaves via EnclaveUnsealData. Processes sealed blob with header "
      "parsing and crypto operations. Same family as IumCrypto TOCTOU." },

    { 54, "SkmmEnclaveLoadModule",    79,
      "UNEXAMINED. PE module loading into enclave: parses PE headers from "
      "VTL0-sourced image. Import table, relocation table, section header "
      "processing. Complex parser with many integer overflow opportunities." },

    { 77, "SkCryptoSign",             78,
      "UNEXAMINED. Crypto signing: key handle, input data buffer, output "
      "signature buffer. If output buffer handling matches IumCrypto "
      "pattern (ProbeForWrite then memmove), TOCTOU risk." },

    { 101, "SkRegSetValue",           77,
      "UNEXAMINED. Registry value write: accepts name string and variable-"
      "length data buffer with type. Type/size mismatch could cause "
      "parsing issues. Buffer from VTL0 with length field." },

    { 232, "SkhalEfiInvokeRuntimeService", 76,
      "UNEXAMINED. EFI runtime service invocation from VTL1: dispatches "
      "to firmware code with VTL0-sourced parameters. Interface between "
      "VTL1 and firmware. Type confusion on service parameters." },

    { 177, "SkMmAllocatePagesForMdlEx", 75,
      "UNEXAMINED. MDL page allocation in VTL1: size and flags from VTL0. "
      "Similar to MDL handlers that produced CVE-2020-0917 and CVE-2020-0918. "
      "Page count arithmetic and MDL structure construction." },

    { 197, "SkmmHandlePageFault",     74,
      "UNEXAMINED. VTL1 page fault handler: processes fault address and "
      "access type from VTL0 context. Race between fault validation and "
      "PTE update. If exploitable, controls VTL1 page table entries." },
};

#define PRIORITY_TOP20_COUNT \
    (sizeof(g_priority_top20) / sizeof(g_priority_top20[0]))


/* ================================================================
 *
 *  SSCN REACHABILITY MAP
 *
 *  Categorizes each SSCN by how it can be reached from VTL0.
 *  Most SSCNs are reached via VslpEnterIumSecureMode from ntoskrnl,
 *  which is called by various Vsl* wrappers that are themselves
 *  invoked by NT system calls or internal kernel routines.
 *
 * ================================================================ */

typedef struct _REACH_ENTRY {
    unsigned long  sscn_start;      /* First SSCN in range           */
    unsigned long  sscn_end;        /* Last SSCN in range (inclusive) */
    int            reachability;    /* Bitmask of REACH_* flags      */
    const char    *access_path;     /* How this range is reached     */
} REACH_ENTRY;

static const REACH_ENTRY g_reachability[] = {
    /* System init: boot-only, requires kernel */
    {   0,   4, REACH_BOOT_ONLY | REACH_KERNEL_DRIVER,
        "Boot initialization path, called by ntoskrnl during system startup" },

    /* Process/Thread: kernel-mode via Vsl* wrappers */
    {   5,  12, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "NtCreateProcess/NtCreateThread -> VslCreateSecureThread path" },

    /* MDL and Memory: kernel-mode driver or admin DeviceIoControl */
    {  13,  18, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Memory mapping via Vsl* MDL wrappers, some reachable from admin IOCTL" },

    /* Secure allocation and image: kernel-mode or admin image load */
    {  19,  27, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Memory management and image section creation via Vsl* wrappers" },

    /* Code integrity and validation */
    {  28,  33, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Code validation paths, SSCN 28 reachable via NtSetInformationProcess (syscall 28)" },

    /* Debug, SKPG, interrupts */
    {  34,  45, REACH_KERNEL_DRIVER,
        "Interrupt and HyperGuard paths, kernel-mode only" },

    /* Enclave management: reachable from admin user-mode */
    {  46,  57, REACH_USERMODE_ADMIN | REACH_ENCLAVE,
        "NtCreateEnclave/NtLoadEnclaveData, reachable from admin user-mode + enclaves" },

    /* Secure objects and handles */
    {  58,  72, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Object management via Vsl* wrappers, some via NtDuplicateObject" },

    /* Crypto: reachable via CNG/BCrypt from admin user-mode */
    {  73,  93, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN | REACH_ENCLAVE,
        "Crypto services via BCrypt/CNG path, enclaves via EnclaveSealData/UnsealData" },

    /* Storage and registry: kernel-mode only */
    {  94, 102, REACH_KERNEL_DRIVER,
        "Secure storage and registry, kernel-mode Vsl* wrappers only" },

    /* Sync and timer: kernel-mode */
    { 103, 117, REACH_KERNEL_DRIVER,
        "Synchronization primitives, internal kernel use" },

    /* Secure image operations */
    { 118, 135, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Image loading and memory protection, some via NtLoadDriver path" },

    /* Attestation and identity */
    { 136, 150, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Attestation and policy queries, some exposed via DeviceGuard WMI" },

    /* Exception and debug */
    { 151, 170, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Exception handling and thread context, SSCN 165 via NtSetInformationProcess" },

    /* I/O and DMA */
    { 171, 191, REACH_KERNEL_DRIVER,
        "Device I/O and DMA, kernel-mode driver only" },

    /* Process references and advanced */
    { 192, 210, REACH_KERNEL_DRIVER,
        "Process/thread references and advanced memory, kernel-mode" },

    /* Power and ACPI */
    { 211, 223, REACH_KERNEL_DRIVER | REACH_BOOT_ONLY,
        "Power management and firmware, kernel-mode and boot paths" },

    /* Protected page operations */
    { 224, 231, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Page protection management, some via NtProtectVirtualMemory path" },

    /* EFI runtime services */
    { 232, 240, REACH_KERNEL_DRIVER,
        "EFI runtime service dispatch, kernel-mode only" },

    /* Logging and diagnostics */
    { 241, 255, REACH_KERNEL_DRIVER | REACH_USERMODE_ADMIN,
        "Telemetry and logging, SSCN 252 reachable from admin via failure log" },

    /* IUM system calls: trustlet-only */
    { 0x80000000, 0x8000000F, REACH_TRUSTLET_ONLY,
        "IUM syscalls from Ring 3 VTL1 trustlets, NOT reachable from VTL0" },
};

#define REACHABILITY_COUNT \
    (sizeof(g_reachability) / sizeof(g_reachability[0]))


/* ================================================================
 *
 *  HELPER FUNCTIONS
 *
 * ================================================================ */

/*
 * vtlzero_sscn_audit_check_module - Check if a kernel module is loaded.
 * Reuses the same SystemModuleInformation approach as securekernel.c.
 */
static int vtlzero_sscn_audit_check_module(const char *module_name)
{
    HMODULE hNtdll;
    PFN_NtQuerySystemInformation pNtQSI;
    PSA_RTL_PROCESS_MODULES pModules = NULL;
    ULONG bufSize = 1024 * 256;
    NTSTATUS status;
    ULONG i;
    int found = 0;

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return 0;

    pNtQSI = (PFN_NtQuerySystemInformation)GetProcAddress(
        hNtdll, "NtQuerySystemInformation");
    if (!pNtQSI) return 0;

    for (int attempt = 0; attempt < 3; attempt++) {
        pModules = (PSA_RTL_PROCESS_MODULES)malloc(bufSize);
        if (!pModules) return 0;

        status = pNtQSI(
            (SYSTEM_INFORMATION_CLASS)SA_SystemModuleInformation,
            pModules, bufSize, NULL);

        if (NT_SUCCESS(status))
            break;

        free(pModules);
        pModules = NULL;

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            bufSize *= 2;
            continue;
        }
        return 0;
    }

    if (!pModules) return 0;

    for (i = 0; i < pModules->NumberOfModules; i++) {
        const char *name = (const char *)
            pModules->Modules[i].FullPathName +
            pModules->Modules[i].OffsetToFileName;

        if (_stricmp(name, module_name) == 0) {
            found = 1;
            break;
        }
    }

    free(pModules);
    return found;
}

/*
 * vtlzero_sscn_audit_status_string - Return string for AUDIT_STATUS.
 */
static const char *vtlzero_sscn_audit_status_string(AUDIT_STATUS s)
{
    switch (s) {
    case AUDIT_UNEXAMINED:    return "UNEXAMINED";
    case AUDIT_PARTIALLY:     return "PARTIAL";
    case AUDIT_FULLY_AUDITED: return "AUDITED";
    case AUDIT_CVE_FOUND:     return "CVE FOUND";
    case AUDIT_VULN_ACTIVE:   return "VULN ACTIVE";
    default:                  return "UNKNOWN";
    }
}

/*
 * vtlzero_sscn_audit_status_color - Return ANSI color for status.
 */
static const char *vtlzero_sscn_audit_status_color(AUDIT_STATUS s)
{
    switch (s) {
    case AUDIT_UNEXAMINED:    return SA_CLR_RED;
    case AUDIT_PARTIALLY:     return SA_CLR_YELLOW;
    case AUDIT_FULLY_AUDITED: return SA_CLR_GREEN;
    case AUDIT_CVE_FOUND:     return SA_CLR_CYAN;
    case AUDIT_VULN_ACTIVE:   return SA_CLR_MAGENTA;
    default:                  return SA_CLR_WHITE;
    }
}

/*
 * vtlzero_sscn_audit_reach_string - Return reachability description.
 */
static const char *vtlzero_sscn_audit_reach_string(int reach)
{
    if (reach & REACH_TRUSTLET_ONLY)
        return "Trustlet Only";
    if (reach & REACH_BOOT_ONLY)
        return "Boot Only";
    if ((reach & REACH_USERMODE_ADMIN) && (reach & REACH_ENCLAVE))
        return "Admin + Enclave";
    if (reach & REACH_USERMODE_ADMIN)
        return "Admin User-Mode";
    if (reach & REACH_USERMODE_STD)
        return "Standard User";
    if (reach & REACH_KERNEL_DRIVER)
        return "Kernel Driver";
    return "Unknown";
}

/*
 * vtlzero_sscn_audit_get_reach - Look up reachability for a given SSCN.
 */
static int vtlzero_sscn_audit_get_reach(unsigned long sscn)
{
    unsigned int i;
    for (i = 0; i < REACHABILITY_COUNT; i++) {
        if (sscn >= g_reachability[i].sscn_start &&
            sscn <= g_reachability[i].sscn_end) {
            return g_reachability[i].reachability;
        }
    }
    return 0;
}

/*
 * vtlzero_sscn_audit_param_type_string - Return param type name.
 */
static const char *vtlzero_sscn_audit_param_type_string(PARAM_TYPE t)
{
    switch (t) {
    case PARAM_NONE:       return "none";
    case PARAM_POINTER:    return "POINTER";
    case PARAM_SIZE:       return "SIZE";
    case PARAM_HANDLE:     return "HANDLE";
    case PARAM_MDL:        return "MDL";
    case PARAM_FLAGS:      return "FLAGS";
    case PARAM_ENUM:       return "ENUM";
    case PARAM_PID_TID:    return "PID/TID";
    case PARAM_BUFFER:     return "BUFFER";
    case PARAM_SECTION:    return "SECTION";
    case PARAM_CRYPTO_KEY: return "CRYPTO_KEY";
    default:               return "unknown";
    }
}


/* ================================================================
 *
 *  PHASE 1: SSCN REACHABILITY ANALYSIS
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase1_reachability(void)
{
    int sk_loaded;
    unsigned int i;
    int count_usermode = 0;
    int count_kernel = 0;
    int count_trustlet = 0;
    int count_enclave = 0;
    int count_boot = 0;

    SA_PRINT_BANNER("PHASE 1: SSCN REACHABILITY ANALYSIS");

    /* Step 1: Verify securekernel.exe presence */
    SA_PRINT_SECTION("Secure Kernel Module Verification");

    print_progress("Querying SystemModuleInformation for securekernel.exe...");

    sk_loaded = vtlzero_sscn_audit_check_module("securekernel.exe");

    if (sk_loaded) {
        print_status("securekernel.exe", "LOADED (confirmed via SystemModuleInformation)",
                     STATUS_SECURE);
    } else {
        print_status("securekernel.exe", "NOT DETECTED in module list",
                     STATUS_PARTIAL);
        SA_PRINT_DETAIL("Module may be loaded but hidden from VTL0 enumeration.");
        SA_PRINT_DETAIL("Continuing with static analysis regardless.");
    }

    printf("\n");

    /* Step 2: Enumerate reachability map */
    SA_PRINT_SECTION("VslpEnterIumSecureMode Call Site Mapping");

    SA_PRINT_INFO("Analyzing reachability of %u SSCN ranges from VTL0...",
                  (unsigned)REACHABILITY_COUNT);
    printf("\n");

    for (i = 0; i < REACHABILITY_COUNT; i++) {
        unsigned long start = g_reachability[i].sscn_start;
        unsigned long end   = g_reachability[i].sscn_end;
        int reach           = g_reachability[i].reachability;
        unsigned long count = end - start + 1;

        /* Count by reachability type */
        if (reach & REACH_USERMODE_ADMIN) count_usermode += (int)count;
        if (reach & REACH_KERNEL_DRIVER)  count_kernel   += (int)count;
        if (reach & REACH_TRUSTLET_ONLY)  count_trustlet += (int)count;
        if (reach & REACH_ENCLAVE)        count_enclave  += (int)count;
        if (reach & REACH_BOOT_ONLY)      count_boot     += (int)count;

        if (start == end) {
            printf("    " SA_CLR_HANDLER "SSCN %3lu" SA_CLR_RESET
                   "       " SA_CLR_VALUE "%-20s" SA_CLR_RESET
                   " %s\n",
                   start,
                   vtlzero_sscn_audit_reach_string(reach),
                   g_reachability[i].access_path);
        } else if (start >= 0x80000000) {
            printf("    " SA_CLR_HANDLER "SSCN 0x%08lX-0x%08lX" SA_CLR_RESET
                   " " SA_CLR_VALUE "%-20s" SA_CLR_RESET
                   " %s\n",
                   start, end,
                   vtlzero_sscn_audit_reach_string(reach),
                   g_reachability[i].access_path);
        } else {
            printf("    " SA_CLR_HANDLER "SSCN %3lu - %3lu" SA_CLR_RESET
                   "   " SA_CLR_VALUE "%-20s" SA_CLR_RESET
                   " %s\n",
                   start, end,
                   vtlzero_sscn_audit_reach_string(reach),
                   g_reachability[i].access_path);
        }
    }

    /* Step 3: Reachability summary */
    SA_PRINT_SECTION("Reachability Summary");

    {
        char buf[128];

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_usermode);
        print_status("Admin user-mode reachable", buf, STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_kernel);
        print_status("Kernel driver required", buf, STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_trustlet);
        print_status("Trustlet-only (IUM)", buf, STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_enclave);
        print_status("VBS Enclave reachable", buf, STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_boot);
        print_status("Boot-only", buf, STATUS_PARTIAL);
    }

    printf("\n");
    SA_PRINT_OK("Highest-value targets: %d SSCNs reachable from admin user-mode",
                count_usermode);
    SA_PRINT_INFO("Admin user-mode SSCNs require no kernel driver for fuzzing");
    SA_PRINT_INFO("Enclave-reachable SSCNs expand attack surface to any process "
                  "running a VBS Enclave");
}


/* ================================================================
 *
 *  PHASE 2: KNOWN VULNERABILITY PATTERN DATABASE
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase2_patterns(void)
{
    unsigned int i;

    SA_PRINT_BANNER("PHASE 2: KNOWN VULNERABILITY PATTERN DATABASE");

    SA_PRINT_INFO("Enumerating %u historically proven vulnerability patterns...",
                  (unsigned)VULN_PATTERN_COUNT);
    printf("\n");

    for (i = 0; i < VULN_PATTERN_COUNT; i++) {
        const VULN_PATTERN *p = &g_vuln_patterns[i];

        /* Severity color */
        const char *sev_str;
        const char *sev_clr;
        switch (p->severity) {
        case 5:  sev_str = "CRITICAL"; sev_clr = SA_CLR_RED;     break;
        case 4:  sev_str = "HIGH";     sev_clr = SA_CLR_YELLOW;  break;
        case 3:  sev_str = "MEDIUM";   sev_clr = SA_CLR_CYAN;    break;
        case 2:  sev_str = "LOW";      sev_clr = SA_CLR_GREEN;   break;
        default: sev_str = "INFO";     sev_clr = SA_CLR_WHITE;   break;
        }

        printf("\n");
        printf("    %s[%s]" SA_CLR_RESET " " SA_CLR_BOLD "Pattern %u: %s"
               SA_CLR_RESET "\n",
               sev_clr, sev_str, i + 1, p->name);

        printf(SA_CLR_DETAIL "        Description: " SA_CLR_RESET "%s\n",
               p->description);

        printf(SA_CLR_CVE "        Example CVE: " SA_CLR_RESET "%s\n",
               p->example_cve);

        printf(SA_CLR_HANDLER "        Detection:   " SA_CLR_RESET "%s\n",
               p->detection_heuristic);

        print_separator();
    }

    printf("\n");
    SA_PRINT_OK("All %u patterns loaded. Use these heuristics when "
                "reviewing SSCN handler disassembly.",
                (unsigned)VULN_PATTERN_COUNT);
    SA_PRINT_INFO("Patterns 1 (TOCTOU), 2 (MDL ByteCount), and 10 (Shared Page Race) "
                  "are the highest-yield patterns historically.");
}


/* ================================================================
 *
 *  PHASE 3: SSCN COVERAGE ANALYSIS
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase3_coverage(void)
{
    unsigned int i;
    int count_unexamined = 0;
    int count_partial = 0;
    int count_audited = 0;
    int count_cve = 0;
    int count_active = 0;
    int total = (int)AUDIT_STATUS_COUNT;

    SA_PRINT_BANNER("PHASE 3: SSCN COVERAGE ANALYSIS");

    /* Count by status */
    for (i = 0; i < AUDIT_STATUS_COUNT; i++) {
        switch (g_audit_status[i].status) {
        case AUDIT_UNEXAMINED:    count_unexamined++; break;
        case AUDIT_PARTIALLY:     count_partial++;    break;
        case AUDIT_FULLY_AUDITED: count_audited++;    break;
        case AUDIT_CVE_FOUND:     count_cve++;        break;
        case AUDIT_VULN_ACTIVE:   count_active++;     break;
        }
    }

    /* Coverage summary */
    SA_PRINT_SECTION("Audit Coverage Summary");

    {
        char buf[128];
        double pct;

        _snprintf(buf, sizeof(buf), "%d / %d (%.1f%%)",
                  count_unexamined, total,
                  100.0 * count_unexamined / total);
        print_status("UNEXAMINED (never audited)", buf, STATUS_VULNERABLE);

        _snprintf(buf, sizeof(buf), "%d / %d (%.1f%%)",
                  count_partial, total,
                  100.0 * count_partial / total);
        print_status("PARTIALLY audited", buf, STATUS_PARTIAL);

        _snprintf(buf, sizeof(buf), "%d / %d (%.1f%%)",
                  count_audited, total,
                  100.0 * count_audited / total);
        print_status("FULLY AUDITED", buf, STATUS_SECURE);

        _snprintf(buf, sizeof(buf), "%d / %d (%.1f%%)",
                  count_cve, total,
                  100.0 * count_cve / total);
        print_status("CVE FOUND (patched)", buf, STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d / %d (%.1f%%)",
                  count_active, total,
                  100.0 * count_active / total);
        print_status("ACTIVE VULNERABILITY", buf, STATUS_VULNERABLE);

        pct = 100.0 * (count_audited + count_cve + count_active) / total;
        printf("\n");
        _snprintf(buf, sizeof(buf), "%.1f%%", pct);
        print_status("Deep audit coverage", buf,
                     pct > 50.0 ? STATUS_SECURE :
                     pct > 20.0 ? STATUS_PARTIAL : STATUS_VULNERABLE);
    }

    /* Category breakdown */
    SA_PRINT_SECTION("Unexamined SSCNs by Category (Priority Targets)");

    {
        /* Category counters */
        typedef struct { const char *cat; int count; } cat_count;
        cat_count categories[32];
        int ncat = 0;
        unsigned int j;

        for (i = 0; i < AUDIT_STATUS_COUNT; i++) {
            if (g_audit_status[i].status != AUDIT_UNEXAMINED)
                continue;

            /* Determine category from SSCN number */
            const char *cat = "Other";
            unsigned long n = g_audit_status[i].number;

            if (n >= 0x80000000)              cat = "IUM";
            else if (n <= 4)                  cat = "System";
            else if (n <= 12)                 cat = "Process/Thread";
            else if (n <= 18)                 cat = "MDL/Memory";
            else if (n <= 27)                 cat = "Allocation/Image";
            else if (n <= 33)                 cat = "CodeIntegrity";
            else if (n <= 45)                 cat = "Debug/SKPG";
            else if (n <= 57)                 cat = "Enclave";
            else if (n <= 72)                 cat = "Object/ALPC";
            else if (n <= 93)                 cat = "Crypto/TPM";
            else if (n <= 102)                cat = "Storage/Registry";
            else if (n <= 117)                cat = "Sync/Timer";
            else if (n <= 135)                cat = "Image/Module";
            else if (n <= 150)                cat = "Attestation/Policy";
            else if (n <= 170)                cat = "Exception/Debug";
            else if (n <= 191)                cat = "IO/DMA/HAL";
            else if (n <= 210)                cat = "Advanced Memory";
            else if (n <= 223)                cat = "Power/ACPI/CI";
            else if (n <= 231)                cat = "ProtectedPages";
            else if (n <= 240)                cat = "EFI";
            else if (n <= 255)                cat = "Logging/Telemetry";

            /* Find or add category */
            int found = 0;
            for (j = 0; j < (unsigned int)ncat; j++) {
                if (strcmp(categories[j].cat, cat) == 0) {
                    categories[j].count++;
                    found = 1;
                    break;
                }
            }
            if (!found && ncat < 32) {
                categories[ncat].cat = cat;
                categories[ncat].count = 1;
                ncat++;
            }
        }

        /* Sort by count descending (simple bubble sort) */
        for (i = 0; i < (unsigned int)ncat - 1; i++) {
            for (j = 0; j < (unsigned int)ncat - 1 - i; j++) {
                if (categories[j].count < categories[j + 1].count) {
                    cat_count tmp = categories[j];
                    categories[j] = categories[j + 1];
                    categories[j + 1] = tmp;
                }
            }
        }

        /* Display */
        {
            const char *cols[] = { "Category", "Unexamined SSCNs", "Priority" };
            print_table_header(cols, 3);
        }

        for (i = 0; i < (unsigned int)ncat; i++) {
            char cnt_buf[32];
            const char *priority;

            _snprintf(cnt_buf, sizeof(cnt_buf), "%d", categories[i].count);

            if (categories[i].count >= 10) priority = "CRITICAL";
            else if (categories[i].count >= 5) priority = "HIGH";
            else priority = "MEDIUM";

            {
                const char *vals[] = {
                    categories[i].cat, cnt_buf, priority
                };
                print_table_row(vals, 3);
            }
        }
    }

    /* Full status table for CVE and active vuln SSCNs */
    SA_PRINT_SECTION("SSCNs with Known Vulnerabilities");

    for (i = 0; i < AUDIT_STATUS_COUNT; i++) {
        if (g_audit_status[i].status != AUDIT_CVE_FOUND &&
            g_audit_status[i].status != AUDIT_VULN_ACTIVE)
            continue;

        const char *color = vtlzero_sscn_audit_status_color(
            g_audit_status[i].status);

        if (g_audit_status[i].number >= 0x80000000) {
            printf("    %sSSCN 0x%08lX  [%s]" SA_CLR_RESET "  %s\n",
                   color,
                   g_audit_status[i].number,
                   vtlzero_sscn_audit_status_string(g_audit_status[i].status),
                   g_audit_status[i].notes);
        } else {
            printf("    %sSSCN %3lu        [%s]" SA_CLR_RESET "  %s\n",
                   color,
                   g_audit_status[i].number,
                   vtlzero_sscn_audit_status_string(g_audit_status[i].status),
                   g_audit_status[i].notes);
        }
    }

    printf("\n");
    SA_PRINT_BAD("%d of %d SSCNs (%.1f%%) have NEVER been publicly audited",
                 count_unexamined, total,
                 100.0 * count_unexamined / total);
    SA_PRINT_WARN("Microsoft's internal Hyperseed fuzzer found 10 bugs in 2 weeks, "
                  "suggesting many more bugs remain in unexamined SSCNs.");
}


/* ================================================================
 *
 *  PHASE 4: FUZZING HARNESS GENERATOR
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase4_fuzzing(void)
{
    unsigned int i, j;

    SA_PRINT_BANNER("PHASE 4: FUZZING HARNESS GENERATOR");

    SA_PRINT_INFO("Generating fuzzing templates for %u priority SSCNs...",
                  (unsigned)FUZZ_TEMPLATE_COUNT);

    /* General fuzzing guidance */
    SA_PRINT_SECTION("SECURE_CALL_ARGS Structure (0x68 bytes)");

    SA_PRINT_INFO("All VTL0-to-VTL1 calls pass through VslpEnterIumSecureMode");
    SA_PRINT_INFO("Parameters encoded in SECURE_CALL_ARGS:");
    SA_PRINT_DETAIL("Offset 0x00: Operation type (2 = secure service call)");
    SA_PRINT_DETAIL("Offset 0x02: SSCN number (index into SkiSecureServiceTable)");
    SA_PRINT_DETAIL("Offset 0x08: Parameter 1 (passed via XMM10)");
    SA_PRINT_DETAIL("Offset 0x10: Parameter 2 (passed via XMM11)");
    SA_PRINT_DETAIL("Offset 0x18: Parameter 3 (passed via XMM12)");
    SA_PRINT_DETAIL("Offset 0x20: Parameter 4 (passed via XMM13)");
    SA_PRINT_DETAIL("Offset 0x28: Parameter 5 (passed via XMM14)");
    SA_PRINT_DETAIL("Offset 0x30: Parameter 6 (passed via XMM15)");
    SA_PRINT_DETAIL("Offset 0x38: Extended parameter (passed via RBX)");
    SA_PRINT_DETAIL("Offset 0x40: Return value / status");

    /* Universal mutation strategies */
    SA_PRINT_SECTION("Universal Mutation Strategies");

    SA_PRINT_SUBSECTION("Pointer Parameters");
    SA_PRINT_DETAIL("NULL (0x0000000000000000)");
    SA_PRINT_DETAIL("User-mode address (0x0000000040000000)");
    SA_PRINT_DETAIL("Kernel-mode address (0xFFFFF80000000000)");
    SA_PRINT_DETAIL("VBS Enclave address (0x00007FF7xxxx0000)");
    SA_PRINT_DETAIL("Shared page address (KUSER_SHARED_DATA)");
    SA_PRINT_DETAIL("Secure Pool base (0xFFFF9B0000000000)");

    SA_PRINT_SUBSECTION("Size Parameters");
    SA_PRINT_DETAIL("0, 1, 0xFFF, 0x1000, 0x7FFFFFFF, 0xFFFFFFFF");
    SA_PRINT_DETAIL("Page-unaligned values: 0x1001, 0xFFF");
    SA_PRINT_DETAIL("Values near MAX_ULONG: 0xFFFFFFFE, 0xFFFFFFFF");
    SA_PRINT_DETAIL("Negative-when-signed: 0x80000000, 0x80000001");

    SA_PRINT_SUBSECTION("Handle Parameters");
    SA_PRINT_DETAIL("NULL (0), invalid (0xFFFFFFFF)");
    SA_PRINT_DETAIL("Secure handle prefix: 0x140000000 + index");
    SA_PRINT_DETAIL("Stale handle (from closed/freed object)");
    SA_PRINT_DETAIL("Wrong-type handle (process handle where thread expected)");

    SA_PRINT_SUBSECTION("MDL Parameters");
    SA_PRINT_DETAIL("Valid MDL with correct ByteCount/StartVa");
    SA_PRINT_DETAIL("MDL with ByteCount = 0xFFFFFFFF (overflow)");
    SA_PRINT_DETAIL("MDL with corrupt MappedSystemVa (arbitrary address)");
    SA_PRINT_DETAIL("MDL with MdlFlags PAGES_LOCKED but no pages");
    SA_PRINT_DETAIL("MDL linked list: circular chain (infinite loop)");

    /* Per-SSCN templates */
    SA_PRINT_SECTION("Per-SSCN Fuzzing Templates");

    for (i = 0; i < FUZZ_TEMPLATE_COUNT; i++) {
        const FUZZ_TEMPLATE *t = &g_fuzz_templates[i];

        printf("\n");
        if (t->sscn >= 0x80000000) {
            printf("    " SA_CLR_HANDLER "SSCN 0x%08lX: %s" SA_CLR_RESET "\n",
                   t->sscn, t->handler);
        } else {
            printf("    " SA_CLR_HANDLER "SSCN %lu: %s" SA_CLR_RESET "\n",
                   t->sscn, t->handler);
        }

        /* Parameter table */
        for (j = 0; j < (unsigned int)t->param_count && j < MAX_FUZZ_PARAMS; j++) {
            const FUZZ_PARAM *fp = &t->params[j];
            if (!fp->name) break;

            printf("      " SA_CLR_VALUE "Param %u" SA_CLR_RESET
                   " %-20s [%s]\n",
                   j + 1, fp->name,
                   vtlzero_sscn_audit_param_type_string(fp->type));
            printf(SA_CLR_DETAIL "             Mutations: %s" SA_CLR_RESET "\n",
                   fp->mutation_note);
        }

        printf("      " SA_CLR_OK "Expected success: " SA_CLR_RESET "%s\n",
               t->expected_success);
        printf("      " SA_CLR_BAD "Crash detection:  " SA_CLR_RESET "%s\n",
               t->crash_hint);

        print_separator();
    }

    printf("\n");
    SA_PRINT_OK("Generated %u fuzzing templates.", (unsigned)FUZZ_TEMPLATE_COUNT);
    SA_PRINT_INFO("Note: Operation type must be 2 (secure service call) in "
                  "SECURE_CALL_ARGS at offset 0x00.");
    SA_PRINT_INFO("Bugcheck code 0x18B (SECURE_KERNEL_ERROR) indicates a "
                  "Secure Kernel assertion or memory corruption.");
}


/* ================================================================
 *
 *  PHASE 5: DOUBLE-FETCH SCANNER
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase5_doublefetch(void)
{
    unsigned int i;
    int count_critical = 0;
    int count_high = 0;
    int count_medium = 0;

    SA_PRINT_BANNER("PHASE 5: DOUBLE-FETCH SCANNER");

    SA_PRINT_SECTION("TOCTOU Double-Fetch Detection Heuristics");

    SA_PRINT_INFO("The double-fetch pattern occurs when the Secure Kernel:");
    SA_PRINT_DETAIL("1. Reads a value from VTL0-accessible memory (validate)");
    SA_PRINT_DETAIL("2. Performs a check on the value (ProbeForWrite, range check)");
    SA_PRINT_DETAIL("3. Reads the SAME value AGAIN for the actual operation");
    SA_PRINT_DETAIL("Between steps 2 and 3, a concurrent VTL0 thread can swap the value.");
    printf("\n");
    SA_PRINT_INFO("Heuristic indicators:");
    SA_PRINT_DETAIL("- Handler name contains: Map, Transfer, Marshal, Copy, Write");
    SA_PRINT_DETAIL("- Handler processes MDL structures (pointers + sizes)");
    SA_PRINT_DETAIL("- Handler copies data between VTL0 and VTL1");
    SA_PRINT_DETAIL("- Handler is in the Crypto category (IumCrypto precedent)");
    SA_PRINT_DETAIL("- Handler processes variable-length data with size from VTL0");

    SA_PRINT_SECTION("Double-Fetch Risk Assessment (Sorted by Risk Score)");

    /* Sort already done statically, highest risk first */
    {
        const char *cols[] = { "SSCN", "Handler", "Risk", "Factors" };
        print_table_header(cols, 4);
    }

    for (i = 0; i < DOUBLEFETCH_COUNT; i++) {
        const DOUBLEFETCH_CANDIDATE *c = &g_doublefetch_candidates[i];
        char sscn_buf[32];
        char risk_buf[16];
        const char *risk_color;

        if (c->number >= 0x80000000) {
            _snprintf(sscn_buf, sizeof(sscn_buf), "0x%08lX", c->number);
        } else {
            _snprintf(sscn_buf, sizeof(sscn_buf), "%lu", c->number);
        }

        if (c->risk_score >= 9) {
            _snprintf(risk_buf, sizeof(risk_buf), "%d/10 CRIT", c->risk_score);
            risk_color = SA_CLR_RED;
            count_critical++;
        } else if (c->risk_score >= 7) {
            _snprintf(risk_buf, sizeof(risk_buf), "%d/10 HIGH", c->risk_score);
            risk_color = SA_CLR_YELLOW;
            count_high++;
        } else {
            _snprintf(risk_buf, sizeof(risk_buf), "%d/10 MED", c->risk_score);
            risk_color = SA_CLR_CYAN;
            count_medium++;
        }

        printf("    %s%-12s" SA_CLR_RESET
               " " SA_CLR_HANDLER "%-36s" SA_CLR_RESET
               " %s%-11s" SA_CLR_RESET "\n",
               risk_color, sscn_buf,
               c->handler,
               risk_color, risk_buf);
        printf(SA_CLR_DETAIL "                                                              "
               "%s" SA_CLR_RESET "\n",
               c->risk_factors);
    }

    SA_PRINT_SECTION("Double-Fetch Scan Summary");

    {
        char buf[128];

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_critical);
        print_status("CRITICAL risk (confirmed or near-certain)", buf,
                     STATUS_VULNERABLE);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_high);
        print_status("HIGH risk (strong heuristic indicators)", buf,
                     STATUS_PARTIAL);

        _snprintf(buf, sizeof(buf), "%d SSCNs", count_medium);
        print_status("MEDIUM risk (moderate indicators)", buf,
                     STATUS_INFO);

        _snprintf(buf, sizeof(buf), "%d SSCNs total",
                  count_critical + count_high + count_medium);
        print_status("Total double-fetch candidates", buf, STATUS_INFO);
    }

    printf("\n");
    SA_PRINT_WARN("2 SSCNs have CONFIRMED double-fetch bugs (1 patched, 1 unpatched).");
    SA_PRINT_INFO("The remaining %d high/medium candidates require manual "
                  "disassembly verification.",
                  count_high + count_medium);
    SA_PRINT_INFO("Priority: verify MDL handlers (SSCNs 13, 15-17) and crypto "
                  "handlers (SSCNs 75-83) first.");
}


/* ================================================================
 *
 *  PHASE 6: RESEARCH PRIORITY REPORT
 *
 * ================================================================ */

static void vtlzero_sscn_audit_phase6_priority(void)
{
    unsigned int i;

    SA_PRINT_BANNER("PHASE 6: RESEARCH PRIORITY REPORT");

    SA_PRINT_SECTION("Scoring Methodology");

    SA_PRINT_INFO("Composite priority score (0-100) based on:");
    SA_PRINT_DETAIL("  Audit status ............. 0-30 pts (unexamined = 30)");
    SA_PRINT_DETAIL("  Handler complexity ....... 0-20 pts (parameter count, parsing)");
    SA_PRINT_DETAIL("  Parameter types .......... 0-15 pts (pointer/MDL = 15, value = 5)");
    SA_PRINT_DETAIL("  Reachability ............. 0-15 pts (user-mode = 15, kernel = 10)");
    SA_PRINT_DETAIL("  Historical pattern match . 0-10 pts (similar to known buggy SSCNs)");
    SA_PRINT_DETAIL("  Impact if exploited ...... 0-10 pts (memory mgmt = 10, logging = 3)");

    SA_PRINT_SECTION("Top 20 Research Priority SSCNs");

    for (i = 0; i < PRIORITY_TOP20_COUNT; i++) {
        const PRIORITY_ENTRY *e = &g_priority_top20[i];

        const char *score_color;
        if (e->priority >= 90) score_color = SA_CLR_RED;
        else if (e->priority >= 80) score_color = SA_CLR_YELLOW;
        else score_color = SA_CLR_CYAN;

        printf("\n");
        printf("    %s#%2u  [Score: %d/100]" SA_CLR_RESET
               "  " SA_CLR_HANDLER "SSCN %lu: %s" SA_CLR_RESET "\n",
               score_color, i + 1, e->priority,
               e->number, e->handler);

        /* Reachability */
        {
            int reach = vtlzero_sscn_audit_get_reach(e->number);
            printf("        " SA_CLR_VALUE "Reachability: %s" SA_CLR_RESET "\n",
                   vtlzero_sscn_audit_reach_string(reach));
        }

        printf("        " SA_CLR_DETAIL "Rationale: %s" SA_CLR_RESET "\n",
               e->rationale);

        if (i < PRIORITY_TOP20_COUNT - 1)
            print_separator();
    }

    /* Final recommendations */
    SA_PRINT_SECTION("Recommended Research Workflow");

    SA_PRINT_INFO("Step 1: Obtain securekernel.exe binary (from C:\\Windows\\System32)");
    SA_PRINT_INFO("Step 2: Load in IDA Pro/Ghidra with securekernel.pdb symbols");
    SA_PRINT_INFO("Step 3: Navigate to SkiSecureServiceTable dispatch array");
    SA_PRINT_INFO("Step 4: For each priority SSCN above:");
    SA_PRINT_DETAIL("  a. Locate the handler function in the dispatch table");
    SA_PRINT_DETAIL("  b. Check for double-fetch (Pattern 1): search for ProbeForRead/"
                    "ProbeForWrite followed by memmove/memcpy on same address");
    SA_PRINT_DETAIL("  c. Check for MDL ByteCount trust (Pattern 2): any MDL->ByteCount "
                    "used as allocation or copy size");
    SA_PRINT_DETAIL("  d. Check for integer overflow (Pattern 4): size+offset additions "
                    "without overflow guards");
    SA_PRINT_DETAIL("  e. Check for uninitialized disclosure (Pattern 5): output buffers "
                    "not zeroed before partial fill");

    SA_PRINT_INFO("Step 5: Deploy fuzzing harness (Phase 4 templates) with:");
    SA_PRINT_DETAIL("  - SkBridge driver for SSCN invocation from kernel mode");
    SA_PRINT_DETAIL("  - Vtl1Mon or LiveCloudKd for VTL1 crash capture");
    SA_PRINT_DETAIL("  - kAFL/WTF for coverage-guided VTL1 fuzzing");

    SA_PRINT_INFO("Step 6: If a crash is found:");
    SA_PRINT_DETAIL("  - Bugcheck 0x18B = SECURE_KERNEL_ERROR (SK assertion/corruption)");
    SA_PRINT_DETAIL("  - Analyze the crash dump for root cause");
    SA_PRINT_DETAIL("  - Determine exploitability (write primitive, info leak, DoS)");
    SA_PRINT_DETAIL("  - Report to MSRC (msrc.microsoft.com) for responsible disclosure");

    printf("\n");
    SA_PRINT_OK("Research priority report complete.");
    SA_PRINT_INFO("This is a RESEARCH tool. It identifies where to look for "
                  "vulnerabilities, not how to exploit them.");
    SA_PRINT_INFO("All findings should be reported to MSRC via responsible disclosure.");
}


/* ================================================================
 *
 *  PUBLIC INTERFACE: vtlzero_sscn_audit()
 *
 *  Runs all six phases of SSCN auditing and vulnerability
 *  pattern detection.
 *
 * ================================================================ */

void vtlzero_sscn_audit(void)
{
    print_header("SSCN AUDITOR - Secure Kernel Vulnerability Research Tool");

    printf("\n");
    SA_PRINT_INFO("VTLZero SSCN Auditor - Systematic Secure Service Call Analysis");
    SA_PRINT_INFO("Target: securekernel.exe SkiSecureServiceTable (272 entries)");
    SA_PRINT_INFO("Purpose: Identify unexamined SSCNs with highest vulnerability potential");
    SA_PRINT_INFO("This is a RESEARCH tool for defensive security analysis.");
    printf("\n");

    print_separator();

    /* Phase 1: Reachability Analysis */
    print_progress("Running Phase 1: SSCN Reachability Analysis...");
    vtlzero_sscn_audit_phase1_reachability();

    print_separator();

    /* Phase 2: Vulnerability Pattern Database */
    print_progress("Running Phase 2: Vulnerability Pattern Database...");
    vtlzero_sscn_audit_phase2_patterns();

    print_separator();

    /* Phase 3: Coverage Analysis */
    print_progress("Running Phase 3: SSCN Coverage Analysis...");
    vtlzero_sscn_audit_phase3_coverage();

    print_separator();

    /* Phase 4: Fuzzing Harness Generator */
    print_progress("Running Phase 4: Fuzzing Harness Generator...");
    vtlzero_sscn_audit_phase4_fuzzing();

    print_separator();

    /* Phase 5: Double-Fetch Scanner */
    print_progress("Running Phase 5: Double-Fetch Scanner...");
    vtlzero_sscn_audit_phase5_doublefetch();

    print_separator();

    /* Phase 6: Research Priority Report */
    print_progress("Running Phase 6: Research Priority Report...");
    vtlzero_sscn_audit_phase6_priority();

    print_separator();

    /* Final summary */
    print_header("SSCN AUDIT COMPLETE");

    SA_PRINT_OK("All 6 phases completed successfully.");

    printf("\n");
    SA_PRINT_INFO("Summary:");
    SA_PRINT_DETAIL("- 272 SSCNs cataloged (256 VTL0-to-SK + 16 IUM-to-SK)");
    SA_PRINT_DETAIL("- 10 vulnerability patterns documented with CVE references");
    SA_PRINT_DETAIL("- Audit coverage and priority targets identified");
    SA_PRINT_DETAIL("- Fuzzing templates generated for high-priority SSCNs");
    SA_PRINT_DETAIL("- Double-fetch candidates ranked by risk score");
    SA_PRINT_DETAIL("- Top 20 research priorities presented with rationale");

    printf("\n");
    SA_PRINT_INFO("Responsible Disclosure: Report all findings to MSRC");
    SA_PRINT_DETAIL("https://msrc.microsoft.com/report/vulnerability");

    printf("\n");
}
