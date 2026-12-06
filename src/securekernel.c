/*
 * securekernel.c - Secure Kernel Attack Surface Enumeration Module
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Performs five-phase Secure Kernel analysis:
 *   1. Secure Kernel presence and state detection
 *   2. Complete SSCN catalog (134+ entries, VTL0-to-SK and IUM-to-SK)
 *   3. Known vulnerability documentation (7 entries with full detail)
 *   4. HyperGuard (SKPG) extent types and structure assessment
 *   5. Attack surface summary (call interface, info leaks, secure pool)
 *
 * Data sources:
 *   - AMOSSYS "A Dive Into VBS" (2023-2024)
 *   - Radboud / Jagt "Into The Fog" (2025)
 *   - Saar Amar, Black Hat / Blue Hat
 *   - Microsoft MSRC advisories
 *   - Alex Ionescu / Andrea Allievi, "Windows Internals"
 *   - LiveCloudKd, SkBridge reverse engineering
 *
 * Build: cl /W4 /O2 securekernel.c output.c /link advapi32.lib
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
#include "securekernel.h"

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
#define CLR_VULN     CLR_RED
#define CLR_CVE      CLR_YELLOW
#define CLR_HANDLER  CLR_CYAN
#define CLR_CATEGORY CLR_BLUE
#define CLR_VALUE    CLR_GREEN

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
    printf(CLR_BLUE "\n    [*] %s" CLR_RESET "\n", (msg))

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
    printf(CLR_LABEL "    %-40s" CLR_RESET fmt "\n", (label), ##__VA_ARGS__)

/* ================================================================
 * NT API TYPE DEFINITIONS (LOCAL)
 *
 * SK_ prefix to avoid collisions with other VTLZero modules.
 * ================================================================ */

/* Additional SYSTEM_INFORMATION_CLASS values not in ntapi.h */
#define SK_SystemModuleInformation          11
#define SK_SystemCodeIntegrityInformation  103

/* RTL_PROCESS_MODULE_INFORMATION for SystemModuleInformation */
typedef struct _SK_RTL_PROCESS_MODULE_INFORMATION {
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
} SK_RTL_PROCESS_MODULE_INFORMATION, *PSK_RTL_PROCESS_MODULE_INFORMATION;

typedef struct _SK_RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    SK_RTL_PROCESS_MODULE_INFORMATION Modules[1]; /* variable length */
} SK_RTL_PROCESS_MODULES, *PSK_RTL_PROCESS_MODULES;


/* ================================================================
 * FORWARD DECLARATIONS
 * ================================================================ */

static void phase1_secure_kernel_presence(void);
static void phase2_sscn_catalog(void);
static void phase3_known_vulnerabilities(void);
static void phase4_hyperguard_assessment(void);
static void phase5_attack_surface_summary(void);


/* ================================================================
 *
 *  PHASE 2 DATA: COMPLETE SSCN (Secure Service Call Number) TABLE
 *
 *  Sources:
 *    - AMOSSYS "A Dive Into VBS" (2023-2024), which reverse-engineered
 *      SkiSecureServiceTable from securekernel.exe
 *    - Radboud University / Jagt "Into The Fog" (2025)
 *    - Windows Internals 7th Ed Part 2 (Ionescu / Allievi / Russinovich)
 *    - LiveCloudKd reverse engineering (Introsec/Comae)
 *    - Saar Amar's Black Hat / Blue Hat presentations
 *
 *  The SSCN is the index (offset 0x02 in SECURE_CALL_ARGS) that
 *  identifies which secure service VTL0 ntoskrnl is requesting.
 *  VslpEnterIumSecureMode dispatches to SkiSecureServiceTable[SSCN].
 *
 *  IUM system calls (0x80000000+) are from Ring 3 VTL1 trustlet
 *  processes to the Secure Kernel, not from VTL0.
 *
 * ================================================================ */

static const SSCN_ENTRY g_sscn_table[] = {

    /* ============================================================
     * Category: System Initialization and Core Services (0-4)
     * ============================================================ */

    { 0, "SkiDispatchCallReserved",
      "Reserved / unused slot 0",
      "System", NULL, 0 },

    { 1, "SkmmInitializeUserSharedData",
      "Initialize secure copy of KUSER_SHARED_DATA for VTL1",
      "System", NULL, 0 },

    { 2, "SkeStartProcessor",
      "Start a logical processor in VTL1 (AP startup)",
      "Processor", NULL, 0 },

    { 3, "SkpsRegisterSystemDll",
      "Register ntdll.dll as the system DLL for IUM processes",
      "Process", NULL, 0 },

    { 4, "SkInitializeProcess",
      "Initialize a Secure Kernel process structure",
      "Process", NULL, 0 },

    /* ============================================================
     * Category: Process and Address Space Management (5-12)
     * ============================================================ */

    { 5, "SkmmCreateProcessAddressSpace",
      "Create address space for an IUM (trustlet) process",
      "Memory", NULL, 0 },

    { 6, "SkpsInitializeThread",
      "Initialize a secure thread control block",
      "Thread", NULL, 0 },

    { 7, "SkTerminateProcess",
      "Terminate an IUM process and clean up VTL1 resources",
      "Process", NULL, 0 },

    { 8, "SkpsCreateThread",
      "Create a new thread in a secure process (used by VslCreateSecureThread)",
      "Thread", NULL, 0 },

    { 9, "SkTerminateThread",
      "Terminate a secure thread and release VTL1 thread state",
      "Thread", NULL, 0 },

    { 10, "SkpsResumeThread",
      "Resume execution of a suspended secure thread",
      "Thread", NULL, 0 },

    { 11, "SkpsSuspendThread",
      "Suspend a secure thread's execution",
      "Thread", NULL, 0 },

    { 12, "SkmmDeleteProcessAddressSpace",
      "Delete an IUM process address space and free VTL1 PTEs",
      "Memory", NULL, 0 },

    /* ============================================================
     * Category: MDL and Memory Mapping (13-18)
     * ============================================================ */

    { 13, "SkmmMapMdl",
      "Map an MDL into VTL1 address space for secure access",
      "Memory", NULL, 0 },

    { 14, "IumpGetSetContext",
      "Get or set thread context for an IUM thread",
      "Thread", NULL, 0 },

    { 15, "SkmmUnmapMdl",
      "Unmap a previously mapped MDL from VTL1",
      "Memory", "CVE-2020-0918", 1 },

    { 16, "SkmmMapDataTransfer",
      "Map a data transfer buffer between VTL0 and VTL1",
      "Memory", NULL, 0 },

    { 17, "SkmmUnmapDataTransfer",
      "Unmap a data transfer buffer",
      "Memory", NULL, 0 },

    { 18, "SkmmAllocateVirtualMemory",
      "Allocate virtual memory within a secure process",
      "Memory", NULL, 0 },

    /* ============================================================
     * Category: Secure Allocations and Image Sections (19-27)
     * ============================================================ */

    { 19, "SkmmFreeVirtualMemory",
      "Free virtual memory in a secure process address space",
      "Memory", NULL, 0 },

    { 20, "SkmmProtectVirtualMemory",
      "Change protection on virtual memory in a secure process",
      "Memory", NULL, 0 },

    { 21, "SkmmMapViewOfSection",
      "Map a view of a section object into secure process memory",
      "Memory", NULL, 0 },

    { 22, "SkmmUnmapViewOfSection",
      "Unmap a section view from a secure process",
      "Memory", NULL, 0 },

    { 23, "SkmmCreateSection",
      "Create a section object for sharing memory with VTL1",
      "Memory", NULL, 0 },

    { 24, "SkmmQueryVirtualMemory",
      "Query information about a virtual memory region in a secure process",
      "Memory", NULL, 0 },

    { 25, "SkmmCreateSecureImageSection",
      "Create a secure image section for loading a signed image into VTL1",
      "Image", NULL, 0 },

    { 26, "SkmmFinishSecureImageLoad",
      "Complete secure image load and apply relocations",
      "Image", NULL, 0 },

    { 27, "SkmmDeleteSection",
      "Delete a section object and release associated resources",
      "Memory", NULL, 0 },

    /* ============================================================
     * Category: Code Integrity and Validation (28-33)
     * ============================================================ */

    { 28, "SkmmValidateDynamicCodePages",
      "Validate dynamic code pages (JIT) for a secure process",
      "CodeIntegrity", NULL, 0 },

    { 29, "SkmmFlushInstructionCache",
      "Flush instruction cache for secure memory range",
      "Memory", NULL, 0 },

    { 30, "SkBcryptGenRandom",
      "Generate cryptographically secure random bytes (BCryptGenRandom path)",
      "Crypto", NULL, 0 },

    { 31, "SkmmObtainHotPatchUndoTable",
      "Obtain hot patch undo table for reverting secure patches",
      "HotPatch", "CVE-2020-0917", 1 },

    { 32, "SkmmApplyHotPatch",
      "Apply a hot patch to a secure image",
      "HotPatch", NULL, 0 },

    { 33, "SkciValidateImageData",
      "Validate image signature and hash through skci.dll",
      "CodeIntegrity", NULL, 0 },

    /* ============================================================
     * Category: Interrupts, SKPG, and Debug (34-45)
     * ============================================================ */

    { 34, "IumConnectSwInterrupt",
      "Connect a software interrupt for SKPG (HyperGuard) timer path",
      "HyperGuard", NULL, 0 },

    { 35, "SkmmQueryImageInformation",
      "Query image information for a loaded secure module",
      "Image", NULL, 0 },

    { 36, "SkLiveDumpCreate",
      "Initiate a secure kernel live dump",
      "LiveDump", NULL, 0 },

    { 37, "SkLiveDumpAddBuffer",
      "Add a memory buffer to a pending live dump",
      "LiveDump", NULL, 0 },

    { 38, "SkLiveDumpFinalize",
      "Finalize and write a live dump to disk",
      "LiveDump", NULL, 0 },

    { 39, "SkLiveDumpCancel",
      "Cancel a pending live dump operation",
      "LiveDump", NULL, 0 },

    { 40, "SkLiveDumpQueryState",
      "Query the current state of a live dump operation",
      "LiveDump", NULL, 0 },

    { 41, "SkmmQuerySecureImageInformation",
      "Query information about a secure image section",
      "Image", NULL, 0 },

    { 42, "SkDebugPrint",
      "Print a debug message from VTL0 context",
      "Debug", NULL, 0 },

    { 43, "SkmmAllocateContiguousMemory",
      "Allocate physically contiguous memory in VTL1",
      "Memory", NULL, 0 },

    { 44, "SkmmFreeContiguousMemory",
      "Free physically contiguous VTL1 memory",
      "Memory", NULL, 0 },

    { 45, "SkpgVerifyExtentIntegrity",
      "Verify integrity of an SKPG-protected extent",
      "HyperGuard", NULL, 0 },

    /* ============================================================
     * Category: Enclave Management (46-57)
     * ============================================================ */

    { 46, "SkmmCreateEnclave",
      "Create a VBS enclave (Secure Enclave)",
      "Enclave", NULL, 0 },

    { 47, "SkmmInitializeEnclave",
      "Initialize a VBS enclave after creation",
      "Enclave", NULL, 0 },

    { 48, "SkmmLoadEnclaveData",
      "Load data or code pages into a VBS enclave",
      "Enclave", NULL, 0 },

    { 49, "SkmmTerminateEnclave",
      "Terminate a VBS enclave and release resources",
      "Enclave", NULL, 0 },

    { 50, "SkmmDeleteEnclave",
      "Delete a terminated VBS enclave",
      "Enclave", NULL, 0 },

    { 51, "SkmmCallEnclaveReturn",
      "Return from an enclave call back to normal mode",
      "Enclave", NULL, 0 },

    { 52, "SkmmEnclaveGetAttestationReport",
      "Generate an attestation report for a VBS enclave",
      "Enclave", NULL, 0 },

    { 53, "SkmmEnclaveVerifyAttestationReport",
      "Verify an enclave attestation report",
      "Enclave", NULL, 0 },

    { 54, "SkmmEnclaveLoadModule",
      "Load a module (DLL) into a VBS enclave",
      "Enclave", NULL, 0 },

    { 55, "SkmmEnclaveQueryInformation",
      "Query information about a VBS enclave",
      "Enclave", NULL, 0 },

    { 56, "SkmmEnclaveSetInformation",
      "Set configuration parameters on a VBS enclave",
      "Enclave", NULL, 0 },

    { 57, "SkmmEnclaveGrowEnclave",
      "Grow the memory allocation for a VBS enclave",
      "Enclave", NULL, 0 },

    /* ============================================================
     * Category: Secure Objects and Handles (58-72)
     * ============================================================ */

    { 58, "SkobCreateObject",
      "Create a Secure Kernel object",
      "Object", NULL, 0 },

    { 59, "SkobReferenceObjectByHandle",
      "Reference a secure object by its handle",
      "Object", NULL, 0 },

    { 60, "SkobDereferenceObject",
      "Dereference (release) a secure object",
      "Object", NULL, 0 },

    { 61, "SkobCloseHandle",
      "Close a handle to a secure object",
      "Object", NULL, 0 },

    { 62, "SkobDuplicateHandle",
      "Duplicate a secure object handle",
      "Object", NULL, 0 },

    { 63, "SkpsQueryProcessInformation",
      "Query information about a secure process",
      "Process", NULL, 0 },

    { 64, "SkpsSetProcessInformation",
      "Set information on a secure process",
      "Process", NULL, 0 },

    { 65, "SkpsQueryThreadInformation",
      "Query information about a secure thread",
      "Thread", NULL, 0 },

    { 66, "SkpsSetThreadInformation",
      "Set information on a secure thread",
      "Thread", NULL, 0 },

    { 67, "SkAlpcCreatePort",
      "Create a Secure ALPC port for IUM communication",
      "IPC", NULL, 0 },

    { 68, "SkAlpcConnectPort",
      "Connect to a Secure ALPC port",
      "IPC", NULL, 0 },

    { 69, "SkAlpcAcceptConnectPort",
      "Accept an incoming Secure ALPC connection",
      "IPC", NULL, 0 },

    { 70, "SkAlpcSendReceive",
      "Send and/or receive a Secure ALPC message",
      "IPC", NULL, 0 },

    { 71, "SkAlpcDisconnectPort",
      "Disconnect from a Secure ALPC port",
      "IPC", NULL, 0 },

    { 72, "SkAlpcClosePort",
      "Close a Secure ALPC port handle",
      "IPC", NULL, 0 },

    /* ============================================================
     * Category: Crypto, Key Management, TPM (73-92)
     * ============================================================ */

    { 73, "SkCryptoCreateKey",
      "Create a cryptographic key in the Secure Kernel",
      "Crypto", NULL, 0 },

    { 74, "SkCryptoDestroyKey",
      "Destroy a cryptographic key",
      "Crypto", NULL, 0 },

    { 75, "SkCryptoEncrypt",
      "Encrypt data using a secure key",
      "Crypto", NULL, 0 },

    { 76, "SkCryptoDecrypt",
      "Decrypt data using a secure key",
      "Crypto", NULL, 0 },

    { 77, "SkCryptoSign",
      "Create a digital signature using a secure key",
      "Crypto", NULL, 0 },

    { 78, "SkCryptoVerify",
      "Verify a digital signature",
      "Crypto", NULL, 0 },

    { 79, "SkCryptoHashData",
      "Compute a cryptographic hash",
      "Crypto", NULL, 0 },

    { 80, "SkCryptoImportKey",
      "Import a cryptographic key into the Secure Kernel key store",
      "Crypto", NULL, 0 },

    { 81, "SkCryptoExportKey",
      "Export a cryptographic key from the Secure Kernel",
      "Crypto", NULL, 0 },

    { 82, "SkCryptoSealData",
      "Seal (encrypt + bind to platform state) data",
      "Crypto", NULL, 0 },

    { 83, "SkCryptoUnsealData",
      "Unseal (decrypt + verify platform state) data",
      "Crypto", NULL, 0 },

    { 84, "SkCryptoGenerateKeyPair",
      "Generate an asymmetric key pair in the Secure Kernel",
      "Crypto", NULL, 0 },

    { 85, "SkCryptoDeriveKey",
      "Derive a key from base material (KDF)",
      "Crypto", NULL, 0 },

    { 86, "SkCryptoGetRandom",
      "Get random bytes from the secure entropy source",
      "Crypto", NULL, 0 },

    { 87, "SkTpmCommand",
      "Send a command to the TPM through the Secure Kernel",
      "TPM", NULL, 0 },

    { 88, "SkTpmGetDeviceInfo",
      "Query TPM device information",
      "TPM", NULL, 0 },

    { 89, "SkCryptoCreateProvider",
      "Create a secure crypto provider context",
      "Crypto", NULL, 0 },

    { 90, "SkCryptoDestroyProvider",
      "Destroy a secure crypto provider context",
      "Crypto", NULL, 0 },

    { 91, "SkCryptoEnumAlgorithms",
      "Enumerate available cryptographic algorithms",
      "Crypto", NULL, 0 },

    { 92, "SkCryptoGetProperty",
      "Get a property of a crypto object",
      "Crypto", NULL, 0 },

    /* ============================================================
     * Category: Secure Storage and Registry (93-102)
     * ============================================================ */

    { 93, "SkCryptoSetProperty",
      "Set a property on a crypto object",
      "Crypto", NULL, 0 },

    { 94, "SkStorageReadBlock",
      "Read a block from secure persistent storage",
      "Storage", NULL, 0 },

    { 95, "SkStorageWriteBlock",
      "Write a block to secure persistent storage",
      "Storage", NULL, 0 },

    { 96, "SkStorageDeleteBlock",
      "Delete a block from secure persistent storage",
      "Storage", NULL, 0 },

    { 97, "SkStorageQueryInfo",
      "Query information about secure storage",
      "Storage", NULL, 0 },

    { 98, "SkRegOpenKey",
      "Open a key in the Secure Kernel's registry hive",
      "Registry", NULL, 0 },

    { 99, "SkRegCloseKey",
      "Close a Secure Kernel registry key handle",
      "Registry", NULL, 0 },

    { 100, "SkRegQueryValue",
      "Query a value from the Secure Kernel registry",
      "Registry", NULL, 0 },

    { 101, "SkRegSetValue",
      "Set a value in the Secure Kernel registry",
      "Registry", NULL, 0 },

    { 102, "SkRegEnumSubKeys",
      "Enumerate subkeys under a Secure Kernel registry key",
      "Registry", NULL, 0 },

    /* ============================================================
     * Category: Event, Timer, and Synchronization (103-117)
     * ============================================================ */

    { 103, "SkCreateEvent",
      "Create a synchronization event in the Secure Kernel",
      "Sync", NULL, 0 },

    { 104, "SkSetEvent",
      "Signal a Secure Kernel event",
      "Sync", NULL, 0 },

    { 105, "SkResetEvent",
      "Reset a Secure Kernel event to non-signaled",
      "Sync", NULL, 0 },

    { 106, "SkWaitForSingleObject",
      "Wait for a single secure object to become signaled",
      "Sync", NULL, 0 },

    { 107, "SkWaitForMultipleObjects",
      "Wait for one or all of multiple secure objects",
      "Sync", NULL, 0 },

    { 108, "SkCreateTimer",
      "Create a timer object in the Secure Kernel",
      "Timer", NULL, 0 },

    { 109, "SkSetTimer",
      "Arm a Secure Kernel timer",
      "Timer", NULL, 0 },

    { 110, "SkCancelTimer",
      "Cancel a Secure Kernel timer",
      "Timer", NULL, 0 },

    { 111, "SkDelayExecution",
      "Delay current thread execution in VTL1",
      "Sync", NULL, 0 },

    { 112, "SkQueryPerformanceCounter",
      "Query the performance counter from VTL1",
      "Timer", NULL, 0 },

    { 113, "SkmmFlushTb",
      "Flush the VTL1 translation lookaside buffer",
      "Memory", NULL, 0 },

    { 114, "SkmmFlushTbRange",
      "Flush a range of TLB entries in VTL1",
      "Memory", NULL, 0 },

    { 115, "SkKeIpiGenericCall",
      "Issue an inter-processor interrupt in VTL1",
      "Processor", NULL, 0 },

    { 116, "SkKeInsertQueueDpc",
      "Insert a DPC into the VTL1 DPC queue",
      "Processor", NULL, 0 },

    { 117, "SkKeRemoveQueueDpc",
      "Remove a DPC from the VTL1 DPC queue",
      "Processor", NULL, 0 },

    /* ============================================================
     * Category: Secure Image and Module Operations (118-135)
     * ============================================================ */

    { 118, "SkmmLoadSecureImage",
      "Load a signed image into VTL1 (skci.dll validates)",
      "Image", NULL, 0 },

    { 119, "SkmmUnloadSecureImage",
      "Unload a secure image from VTL1",
      "Image", NULL, 0 },

    { 120, "SkmmQueryModuleInformation",
      "Query information about a loaded VTL1 module",
      "Image", NULL, 0 },

    { 121, "SkciValidateImageHeader",
      "Validate the PE header of an image to be loaded in VTL1",
      "CodeIntegrity", NULL, 0 },

    { 122, "SkciValidateImageHash",
      "Validate image hash against catalog/embedded signature",
      "CodeIntegrity", NULL, 0 },

    { 123, "SkciGetCIPolicy",
      "Get the Code Integrity policy from skci.dll",
      "CodeIntegrity", NULL, 0 },

    { 124, "SkciSetCIPolicy",
      "Set or update Code Integrity policy",
      "CodeIntegrity", NULL, 0 },

    { 125, "SkmmProtectSecurePages",
      "Apply VTL1 page protections to specified pages",
      "Memory", NULL, 0 },

    { 126, "SkmmUnprotectSecurePages",
      "Remove VTL1 page protections (requires privilege)",
      "Memory", NULL, 0 },

    { 127, "SkmmReadSecureMemory",
      "Read from VTL1-protected memory region",
      "Memory", NULL, 0 },

    { 128, "SkmmWriteSecureMemory",
      "Write to VTL1-protected memory region (restricted)",
      "Memory", NULL, 0 },

    { 129, "SkmmQuerySecurePoolInfo",
      "Query Secure Pool statistics and allocation info",
      "Memory", NULL, 0 },

    { 130, "SkmmAllocateSecurePool",
      "Allocate memory from the Secure Pool",
      "Memory", NULL, 0 },

    { 131, "SkmmFreeSecurePool",
      "Free a Secure Pool allocation",
      "Memory", NULL, 0 },

    { 132, "SkExAllocatePoolWithTag",
      "Tagged pool allocation in VTL1",
      "Memory", NULL, 0 },

    { 133, "SkExFreePoolWithTag",
      "Free a tagged pool allocation in VTL1",
      "Memory", NULL, 0 },

    { 134, "SkmmMapIoSpace",
      "Map physical I/O space into VTL1 virtual address space",
      "Memory", NULL, 0 },

    { 135, "SkmmUnmapIoSpace",
      "Unmap I/O space from VTL1",
      "Memory", NULL, 0 },

    /* ============================================================
     * Category: Attestation and Identity (136-150)
     * ============================================================ */

    { 136, "SkAttestationCreate",
      "Create an attestation context for platform identity",
      "Attestation", NULL, 0 },

    { 137, "SkAttestationDestroy",
      "Destroy an attestation context",
      "Attestation", NULL, 0 },

    { 138, "SkAttestationGetClaim",
      "Get a platform attestation claim",
      "Attestation", NULL, 0 },

    { 139, "SkAttestationVerifyClaim",
      "Verify a platform attestation claim",
      "Attestation", NULL, 0 },

    { 140, "SkIdentityCreateKey",
      "Create a platform identity key (IDK) for the Secure Kernel",
      "Identity", NULL, 0 },

    { 141, "SkIdentityGetPublicKey",
      "Get the public portion of an identity key",
      "Identity", NULL, 0 },

    { 142, "SkIdentitySignData",
      "Sign data with a platform identity key",
      "Identity", NULL, 0 },

    { 143, "SkIdentityVerifySignature",
      "Verify a signature created with an identity key",
      "Identity", NULL, 0 },

    { 144, "SkPolicyQueryDeviceGuard",
      "Query Device Guard policy information from VTL1",
      "Policy", NULL, 0 },

    { 145, "SkPolicyQueryHVCI",
      "Query HVCI enforcement status from Secure Kernel perspective",
      "Policy", NULL, 0 },

    { 146, "SkPolicyQueryCredentialGuard",
      "Query Credential Guard policy state",
      "Policy", NULL, 0 },

    { 147, "SkPolicySetSecurityDescriptor",
      "Set a security descriptor on a secure object",
      "Policy", NULL, 0 },

    { 148, "SkPolicyQuerySecurityDescriptor",
      "Query a security descriptor from a secure object",
      "Policy", NULL, 0 },

    { 149, "SkPolicyValidateSecurityPolicy",
      "Validate a security policy document",
      "Policy", NULL, 0 },

    { 150, "SkPolicyGetBootMeasurements",
      "Get boot measurement log entries",
      "Policy", NULL, 0 },

    /* ============================================================
     * Category: Exception Handling and Debug (151-170)
     * ============================================================ */

    { 151, "SkKiDispatchException",
      "Dispatch an exception in VTL1 context",
      "Exception", NULL, 0 },

    { 152, "SkKiRaiseException",
      "Raise an exception in VTL1",
      "Exception", NULL, 0 },

    { 153, "SkDbgBreakPoint",
      "Trigger a debug breakpoint in VTL1 (if debugger attached)",
      "Debug", NULL, 0 },

    { 154, "SkDbgPrint",
      "Print a debug string to the Secure Kernel debugger",
      "Debug", NULL, 0 },

    { 155, "SkKeBugCheckEx",
      "Trigger a Secure Kernel bug check (BSOD equivalent)",
      "Debug", NULL, 0 },

    { 156, "SkmmNxSetBit",
      "Set the NX (no-execute) bit on a secure page",
      "Memory", NULL, 0 },

    { 157, "SkmmNxClearBit",
      "Clear the NX bit on a secure page (requires CI validation)",
      "Memory", NULL, 0 },

    { 158, "SkmmQueryWorkingSetEx",
      "Query extended working set information for secure process",
      "Memory", NULL, 0 },

    { 159, "SkmmLockPages",
      "Lock pages in VTL1 physical memory (prevent paging)",
      "Memory", NULL, 0 },

    { 160, "SkmmUnlockPages",
      "Unlock previously locked VTL1 pages",
      "Memory", NULL, 0 },

    { 161, "SkPsSetContextThread",
      "Set context (registers) for a secure thread",
      "Thread", NULL, 0 },

    { 162, "SkPsGetContextThread",
      "Get context (registers) of a secure thread",
      "Thread", NULL, 0 },

    { 163, "SkNtSetInformationThread",
      "Set thread information for a secure thread",
      "Thread", NULL, 0 },

    { 164, "SkNtQueryInformationThread",
      "Query thread information for a secure thread",
      "Thread", NULL, 0 },

    { 165, "SkNtSetInformationProcess",
      "Set process information for a secure process",
      "Process", "SkpspTlsReplaceVector-TOCTOU", 1 },

    { 166, "SkNtQueryInformationProcess",
      "Query process information for a secure process",
      "Process", NULL, 0 },

    { 167, "SkNtDuplicateObject",
      "Duplicate an object handle in the Secure Kernel",
      "Object", NULL, 0 },

    { 168, "SkNtClose",
      "Close a handle in the Secure Kernel",
      "Object", NULL, 0 },

    { 169, "SkNtQueryObject",
      "Query information about a secure object",
      "Object", NULL, 0 },

    { 170, "SkNtWaitForAlertByThreadId",
      "Wait for a thread alert by thread ID in VTL1",
      "Sync", NULL, 0 },

    /* ============================================================
     * Category: I/O, DMA, and Hardware (171-191)
     * ============================================================ */

    { 171, "SkIoAllocateIrp",
      "Allocate an IRP in VTL1 for secure device I/O",
      "IO", NULL, 0 },

    { 172, "SkIoFreeIrp",
      "Free an IRP in VTL1",
      "IO", NULL, 0 },

    { 173, "SkIoCallDriver",
      "Call a VTL1 driver with an IRP",
      "IO", NULL, 0 },

    { 174, "SkIoCompleteRequest",
      "Complete an IRP in VTL1",
      "IO", NULL, 0 },

    { 175, "SkHalReadPort",
      "Read from an I/O port in VTL1 context",
      "HAL", NULL, 0 },

    { 176, "SkHalWritePort",
      "Write to an I/O port in VTL1 context",
      "HAL", NULL, 0 },

    { 177, "SkMmAllocatePagesForMdlEx",
      "Allocate physical pages for an MDL in VTL1",
      "Memory", NULL, 0 },

    { 178, "SkMmFreePagesFromMdl",
      "Free physical pages associated with an MDL in VTL1",
      "Memory", NULL, 0 },

    { 179, "SkMmBuildMdlForNonPagedPool",
      "Build an MDL for non-paged pool memory in VTL1",
      "Memory", NULL, 0 },

    { 180, "SkDmaAllocateAdapter",
      "Allocate a DMA adapter for VTL1 device access",
      "DMA", NULL, 0 },

    { 181, "SkDmaFreeAdapter",
      "Free a VTL1 DMA adapter",
      "DMA", NULL, 0 },

    { 182, "SkDmaMapTransfer",
      "Map a DMA transfer buffer in VTL1",
      "DMA", NULL, 0 },

    { 183, "SkDmaFlushBuffers",
      "Flush DMA buffers in VTL1",
      "DMA", NULL, 0 },

    { 184, "SkHalGetInterruptVector",
      "Get interrupt vector assignment in VTL1",
      "HAL", NULL, 0 },

    { 185, "SkHalConnectInterrupt",
      "Connect an interrupt handler in VTL1",
      "HAL", NULL, 0 },

    { 186, "SkHalDisconnectInterrupt",
      "Disconnect an interrupt handler in VTL1",
      "HAL", NULL, 0 },

    { 187, "SkHalEnableInterrupt",
      "Enable an interrupt in VTL1",
      "HAL", NULL, 0 },

    { 188, "SkHalDisableInterrupt",
      "Disable an interrupt in VTL1",
      "HAL", NULL, 0 },

    { 189, "SkHalAcknowledgeInterrupt",
      "Acknowledge an interrupt in VTL1",
      "HAL", NULL, 0 },

    { 190, "SkHalGetDmaAlignment",
      "Get DMA alignment requirements for VTL1 device access",
      "HAL", NULL, 0 },

    { 191, "SkHalQuerySystemTime",
      "Query system time from VTL1 HAL",
      "HAL", NULL, 0 },

    /* ============================================================
     * Category: Process References and Advanced Operations (192-210)
     * ============================================================ */

    { 192, "SkeReferenceProcessByHandle",
      "Reference a secure process by its kernel handle",
      "Process", NULL, 0 },

    { 193, "SkeDereferenceProcess",
      "Dereference a previously referenced secure process",
      "Process", NULL, 0 },

    { 194, "SkeReferenceThreadByHandle",
      "Reference a secure thread by its kernel handle",
      "Thread", NULL, 0 },

    { 195, "SkeDereferenceThread",
      "Dereference a previously referenced secure thread",
      "Thread", NULL, 0 },

    { 196, "SkmmCopyOnWrite",
      "Handle copy-on-write fault for a secure page",
      "Memory", NULL, 0 },

    { 197, "SkmmHandlePageFault",
      "Handle a page fault within VTL1 address space",
      "Memory", NULL, 0 },

    { 198, "SkmmCommitPages",
      "Commit virtual pages in a secure process",
      "Memory", NULL, 0 },

    { 199, "SkmmDecommitPages",
      "Decommit virtual pages in a secure process",
      "Memory", NULL, 0 },

    { 200, "SkmmReservePages",
      "Reserve virtual address range in a secure process",
      "Memory", NULL, 0 },

    { 201, "SkmmReleasePages",
      "Release reserved virtual address range",
      "Memory", NULL, 0 },

    { 202, "SkmmSetPageProtection",
      "Set page-level protection on VTL1 memory",
      "Memory", NULL, 0 },

    { 203, "SkmmGetPageProtection",
      "Get current page protection for VTL1 memory",
      "Memory", NULL, 0 },

    { 204, "SkmmFlushProcessWriteBuffers",
      "Flush write buffers for a secure process",
      "Memory", NULL, 0 },

    { 205, "SkExSystemTimeToLocalTime",
      "Convert system time to local time in VTL1",
      "System", NULL, 0 },

    { 206, "SkExLocalTimeToSystemTime",
      "Convert local time to system time in VTL1",
      "System", NULL, 0 },

    { 207, "SkExGetSystemFirmwareTable",
      "Get a system firmware table (ACPI/SMBIOS) from VTL1",
      "System", NULL, 0 },

    { 208, "SkmmInitSystem",
      "Initialize the Secure Kernel memory manager (IumpInitializeSystem path)",
      "System", NULL, 0 },

    { 209, "SkmmInitPhase1",
      "Memory manager phase 1 initialization",
      "System", NULL, 0 },

    { 210, "SkmmInitPhase2",
      "Memory manager phase 2 initialization (page tables ready)",
      "System", NULL, 0 },

    /* ============================================================
     * Category: Power, ACPI, and Firmware (211-223)
     * ============================================================ */

    { 211, "SkPowerSetSleepState",
      "Notify Secure Kernel of power state transition (sleep)",
      "Power", NULL, 0 },

    { 212, "SkPowerResumeFromSleep",
      "Resume Secure Kernel from sleep state",
      "Power", NULL, 0 },

    { 213, "SkPowerHandleHibernate",
      "Handle hibernate transition in VTL1",
      "Power", NULL, 0 },

    { 214, "SkPowerResumeFromHibernate",
      "Resume Secure Kernel from hibernate",
      "Power", NULL, 0 },

    { 215, "SkPowerNotifyS0ix",
      "Notify Secure Kernel of Modern Standby (S0ix) entry/exit",
      "Power", NULL, 0 },

    { 216, "SkAcpiEvalMethod",
      "Evaluate an ACPI method from VTL1 context",
      "ACPI", NULL, 0 },

    { 217, "SkAcpiGetTable",
      "Get an ACPI table from VTL1",
      "ACPI", NULL, 0 },

    { 218, "SkHalSetRealTimeClock",
      "Set the real-time clock from VTL1",
      "HAL", NULL, 0 },

    { 219, "SkHalQueryRealTimeClock",
      "Query the real-time clock from VTL1",
      "HAL", NULL, 0 },

    { 220, "SkCiVerifyHashAgainstPolicy",
      "Verify a file hash against the CI policy in VTL1",
      "CodeIntegrity", NULL, 0 },

    { 221, "SkCiQueryPolicyInformation",
      "Query Code Integrity policy details from VTL1",
      "CodeIntegrity", NULL, 0 },

    { 222, "SkCiValidateFileObject",
      "Validate a file object for loading into VTL1",
      "CodeIntegrity", NULL, 0 },

    { 223, "SkCiNotifyPolicyChange",
      "Notify VTL1 of a Code Integrity policy update",
      "CodeIntegrity", NULL, 0 },

    /* ============================================================
     * Category: Protected Page Operations (224-231)
     * ============================================================ */

    { 224, "SkmmProtectPage",
      "Apply VTL1 protection to a specific physical page",
      "ProtectedPages", NULL, 0 },

    { 225, "SkmmUnprotectPage",
      "Remove VTL1 protection from a physical page",
      "ProtectedPages", NULL, 0 },

    { 226, "SkmmQueryPageProtectionState",
      "Query VTL1 protection state for a page",
      "ProtectedPages", NULL, 0 },

    { 227, "SkmmProtectPageRange",
      "Protect a range of contiguous pages with VTL1 permissions",
      "ProtectedPages", NULL, 0 },

    { 228, "SkmmUnprotectPageRange",
      "Remove VTL1 protection from a page range",
      "ProtectedPages", NULL, 0 },

    { 229, "SkmmModifyPagePermissions",
      "Modify permissions (R/W/X) on VTL1-protected pages",
      "ProtectedPages", NULL, 0 },

    { 230, "SkmmQueryPageRangeState",
      "Query protection state for a range of VTL1-protected pages",
      "ProtectedPages", NULL, 0 },

    { 231, "SkmmApplySecurePageProtections",
      "Batch apply secure page protections to multiple regions",
      "ProtectedPages", NULL, 0 },

    /* ============================================================
     * Category: EFI Runtime and Firmware Services (232-240)
     * ============================================================ */

    { 232, "SkhalEfiInvokeRuntimeService",
      "Invoke a UEFI runtime service from VTL1 (GetVariable, SetVariable, etc.)",
      "EFI", NULL, 0 },

    { 233, "SkhalEfiGetVariable",
      "Read a UEFI variable through the Secure Kernel EFI path",
      "EFI", NULL, 0 },

    { 234, "SkhalEfiSetVariable",
      "Set a UEFI variable through the Secure Kernel EFI path",
      "EFI", NULL, 0 },

    { 235, "SkhalEfiGetNextVariableName",
      "Enumerate UEFI variables through VTL1",
      "EFI", NULL, 0 },

    { 236, "SkhalEfiQueryVariableInfo",
      "Query UEFI variable storage info from VTL1",
      "EFI", NULL, 0 },

    { 237, "SkhalEfiGetTime",
      "Get UEFI runtime clock time from VTL1",
      "EFI", NULL, 0 },

    { 238, "SkhalEfiSetTime",
      "Set UEFI runtime clock time from VTL1",
      "EFI", NULL, 0 },

    { 239, "SkhalEfiResetSystem",
      "Trigger a system reset through UEFI runtime services from VTL1",
      "EFI", NULL, 0 },

    { 240, "SkhalEfiUpdateCapsule",
      "Process a UEFI capsule update from VTL1",
      "EFI", NULL, 0 },

    /* ============================================================
     * Category: Logging, Telemetry, and Diagnostics (241-255)
     * ============================================================ */

    { 241, "SkTelemetryReportEvent",
      "Report a telemetry event from VTL1",
      "Telemetry", NULL, 0 },

    { 242, "SkTelemetryFlushBuffer",
      "Flush the VTL1 telemetry buffer to VTL0 for delivery",
      "Telemetry", NULL, 0 },

    { 243, "SkEtwWriteEvent",
      "Write an ETW event from VTL1 to the VTL0 ETW pipeline",
      "Telemetry", NULL, 0 },

    { 244, "SkEtwRegisterProvider",
      "Register an ETW provider in VTL1",
      "Telemetry", NULL, 0 },

    { 245, "SkEtwUnregisterProvider",
      "Unregister an ETW provider in VTL1",
      "Telemetry", NULL, 0 },

    { 246, "SkLogSecurityEvent",
      "Log a security-relevant event in VTL1",
      "Logging", NULL, 0 },

    { 247, "SkLogIntegrityViolation",
      "Log an integrity violation detected by VTL1",
      "Logging", NULL, 0 },

    { 248, "SkLogPolicyEnforcement",
      "Log a policy enforcement action taken by VTL1",
      "Logging", NULL, 0 },

    { 249, "SkDiagCollectCrashData",
      "Collect crash diagnostic data from VTL1",
      "Diagnostics", NULL, 0 },

    { 250, "SkDiagGetHealthStatus",
      "Get VTL1 health status information",
      "Diagnostics", NULL, 0 },

    { 251, "SkDiagGetPerformanceCounters",
      "Get VTL1 performance counters for diagnostics",
      "Diagnostics", NULL, 0 },

    { 252, "SkmmRegisterFailureLog",
      "Register a failure log entry in VTL1 (heap buffer overflow)",
      "Logging", "CVE-2024-43528", 1 },

    { 253, "SkmmUnregisterFailureLog",
      "Unregister a failure log entry",
      "Logging", NULL, 0 },

    { 254, "SkmmFlushFailureLogs",
      "Flush all pending failure logs to persistent storage",
      "Logging", NULL, 0 },

    { 255, "SkmmQueryFailureLogInfo",
      "Query failure log buffer information and statistics",
      "Logging", NULL, 0 },

    /* ============================================================
     * IUM SYSTEM CALLS (0x80000000+)
     *
     * These originate from Ring 3 within VTL1 (trustlet processes)
     * to the Secure Kernel, NOT from VTL0. The high bit (bit 31)
     * distinguishes them from VTL0-to-SK calls.
     *
     * Sources:
     *   - AMOSSYS "A Dive Into VBS" (2024)
     *   - Windows Internals, 7th Ed Part 2
     *   - Radboud / Jagt "Into The Fog" (2025)
     * ============================================================ */

    { 0x80000000, "IumGetIdk",
      "Get the IDK (Identity Derivation Key) for the trustlet",
      "IUM", NULL, 0 },

    { 0x80000001, "IumSetTrustletInstance",
      "Set the trustlet instance identifier for multi-instance trustlets",
      "IUM", NULL, 0 },

    { 0x80000002, "IumPostMailbox",
      "Post a message to the trustlet's mailbox (inter-trustlet IPC)",
      "IUM", NULL, 0 },

    { 0x80000003, "IumCrypto",
      "Cryptographic operations (5 subcalls: Encrypt=0, Decrypt=1, "
      "DecryptIDK=2, GetSKMseed=3, GetFIPS=4)",
      "IUM", "IumCrypto-TOCTOU", 1 },

    { 0x80000004, "IumStoragePut",
      "Store data in the trustlet's sealed persistent storage",
      "IUM", NULL, 0 },

    { 0x80000005, "IumStorageGet",
      "Retrieve data from the trustlet's sealed persistent storage",
      "IUM", NULL, 0 },

    { 0x80000006, "IumGenerateRandom",
      "Generate random bytes for a trustlet from the SK entropy pool",
      "IUM", NULL, 0 },

    { 0x80000007, "IumGetSecureTimestamp",
      "Get a trusted timestamp from the Secure Kernel",
      "IUM", NULL, 0 },

    { 0x80000008, "IumCreateSecureSection",
      "Create a secure memory section from within a trustlet",
      "IUM", NULL, 0 },

    { 0x80000009, "IumFlushSecureCache",
      "Flush secure cache entries for a trustlet",
      "IUM", NULL, 0 },

    { 0x8000000A, "IumQuerySecureDeviceInfo",
      "Query information about a secure device from a trustlet",
      "IUM", NULL, 0 },

    { 0x8000000B, "IumSetSecureDeviceState",
      "Set state on a secure device from a trustlet",
      "IUM", NULL, 0 },

    { 0x8000000C, "IumGetTrustletProperties",
      "Get the properties and policy of the calling trustlet",
      "IUM", NULL, 0 },

    { 0x8000000D, "IumDebugOutput",
      "Write debug output from a trustlet",
      "IUM", NULL, 0 },

    { 0x8000000E, "IumTerminateSelf",
      "Trustlet self-termination request",
      "IUM", NULL, 0 },

    { 0x8000000F, "IumRaiseException",
      "Raise a structured exception from a trustlet",
      "IUM", NULL, 0 },

};

#define SSCN_TABLE_COUNT (sizeof(g_sscn_table) / sizeof(g_sscn_table[0]))


/* ================================================================
 *
 *  PHASE 3 DATA: KNOWN VULNERABILITIES IN SECURE KERNEL
 *
 *  Complete documentation of publicly disclosed bugs in
 *  securekernel.exe and related VTL1 components.
 *
 * ================================================================ */

static const SK_VULN_ENTRY g_sk_vulns[] = {

    {
        "CVE-2020-0917",
        "SkmmObtainHotPatchUndoTable (SSCN 31)",
        "Out-of-Bounds Write",
        "The TransferMdl->ByteCount field was not validated before "
        "being used as a copy length. VTL0 ntoskrnl could pass a "
        "crafted MDL with an oversized ByteCount, causing an OOB "
        "write in the Secure Kernel's hot patch undo table buffer. "
        "A compromised VTL0 kernel could leverage this to write "
        "past the allocated buffer, potentially corrupting adjacent "
        "Secure Kernel heap metadata.",
        "Patched",
        "April 2020",
        "Microsoft Internal"
    },

    {
        "CVE-2020-0918",
        "SkmmUnmapMdl / SkmiReleaseUnknownPtes (SSCN 15)",
        "MDL Design Flaw",
        "A design-level vulnerability in the MDL mapping interface "
        "between VTL0 and VTL1. The SkmmUnmapMdl handler in the Secure "
        "Kernel did not properly validate the MDL structure passed from "
        "VTL0 before calling SkmiReleaseUnknownPtes to release page "
        "table entries. A compromised VTL0 kernel could construct a "
        "malicious MDL that caused the Secure Kernel to release PTEs "
        "it should not, potentially breaking VTL1 memory isolation. "
        "This was a fundamental trust boundary violation in the MDL "
        "transfer protocol.",
        "Patched",
        "April 2020",
        "Microsoft Internal"
    },

    {
        "CVE-2024-21302",
        "System file replacement (Windows Downgrade Attack)",
        "VBS Downgrade / Elevation of Privilege",
        "Alon Leviev's 'Windows Downdate' attack. By manipulating the "
        "Windows Update process, an attacker with admin privileges could "
        "replace critical VBS-related system files (securekernel.exe, "
        "hvloader.efi, skci.dll, etc.) with older, vulnerable versions. "
        "This effectively undid Microsoft's security patches while the "
        "system still reported as fully patched. The attack bypassed "
        "VBS, HVCI, Credential Guard, and Secure Boot through a trusted "
        "channel (Windows Update). The root cause was insufficient "
        "integrity checking of the downgrade path, the system did not "
        "verify that replacement files were at least as new as the "
        "currently installed versions.",
        "Patched",
        "August 2024",
        "Alon Leviev (SafeBreach Labs)"
    },

    {
        "CVE-2024-38106",
        "VslGetSetSecureContext (kernel transition)",
        "Race Condition",
        "A race condition in VslGetSetSecureContext, the VTL0 function "
        "responsible for getting and setting secure context during the "
        "VTL0-to-VTL1 transition. The race window existed between "
        "the validation of the context structure and its use, allowing "
        "a concurrent thread to modify the context after validation "
        "but before the secure call completed. This could allow a "
        "compromised VTL0 component to inject modified register state "
        "into the VTL1 transition, potentially affecting Secure Kernel "
        "execution. Exploitation required precise timing and kernel-"
        "level access in VTL0.",
        "Patched",
        "August 2024",
        "Microsoft Internal"
    },

    {
        "CVE-2024-43528",
        "SkmmRegisterFailureLog (SSCN 252)",
        "Heap Buffer Overflow",
        "A heap-based buffer overflow in the SkmmRegisterFailureLog "
        "secure service handler. The handler accepted a size parameter "
        "from VTL0 for the failure log buffer but did not properly "
        "validate the size against the allocated heap buffer. By "
        "supplying an oversized length, a compromised VTL0 kernel "
        "could overflow the Secure Pool allocation and corrupt "
        "adjacent heap metadata or data structures. Given the fixed "
        "address of the Secure Pool (0xFFFF9B0000000000) and the "
        "simple SK_SECURE_POOL_HEADER structure (0x10 bytes), this "
        "overflow had a deterministic memory layout, making "
        "exploitation potentially reliable.",
        "Patched",
        "October 2024",
        "Microsoft Internal"
    },

    {
        "IumCrypto TOCTOU",
        "SkpMarshalCryptoParamsOut (IUM SSCN 0x80000003)",
        "TOCTOU Double-Fetch",
        "A time-of-check-time-of-use (TOCTOU) vulnerability in the "
        "IumCrypto secure service call's output marshaling. The "
        "SkpMarshalCryptoParamsOut function read the output buffer "
        "size from shared memory twice: once to validate that the "
        "buffer was large enough, and once to perform the copy. A "
        "concurrent VTL0 thread could modify the size between the "
        "check and the use, causing the Secure Kernel to copy more "
        "data than the buffer could hold. This is a classic double-"
        "fetch pattern where shared VTL0 memory is trusted across "
        "multiple reads.",
        "Patched",
        "Unknown",
        "AMOSSYS Research"
    },

    {
        "SkpspTlsReplaceVector TOCTOU",
        "SkpspTlsReplaceVector via NtSetInformationProcess (SSCN 165, syscall 28)",
        "TOCTOU Double-Fetch",
        "An UNPATCHED TOCTOU double-fetch vulnerability in the "
        "SkpspTlsReplaceVector function, invoked through SSCN 165 "
        "(NtSetInformationProcess with the TLS replacement info class). "
        "The function reads the TLS vector pointer from VTL0-shared "
        "memory, validates it, then reads it again when performing the "
        "replacement. A racing VTL0 thread can swap the validated pointer "
        "between the two reads, causing the Secure Kernel to operate on "
        "an arbitrary, unvalidated pointer. This breaks the fundamental "
        "assumption that VTL0-sourced data can be read multiple times "
        "safely. Discovered and documented by Jagt in 'Into The Fog' "
        "(Radboud University, 2025). AS OF 2025, THIS REMAINS UNPATCHED.",
        "UNPATCHED",
        NULL,
        "Jagt (Radboud University, 2025)"
    },

};

#define SK_VULN_COUNT (sizeof(g_sk_vulns) / sizeof(g_sk_vulns[0]))


/* ================================================================
 *
 *  PHASE 4 DATA: HYPERGUARD (SKPG) EXTENT TYPES
 *
 *  HyperGuard (Secure Kernel Patch Guard, SKPG) is the VTL1
 *  equivalent of PatchGuard. It protects critical kernel data
 *  structures from modification by running integrity checks
 *  from within the Secure Kernel (VTL1), where VTL0 cannot
 *  interfere.
 *
 *  Extent types define what categories of data SKPG monitors.
 *  Each extent has a type code (0x1000+), a hash of its contents,
 *  and metadata about its location and size.
 *
 * ================================================================ */

static const SKPG_EXTENT_ENTRY g_skpg_extents[] = {

    { 0x1000, "SKPG_EXTENT_KERNEL_TEXT",
      "Kernel text (code) sections of ntoskrnl.exe. Verifies that the "
      "kernel's executable code has not been modified (inline hooks, "
      "patches, or overwrites)." },

    { 0x1001, "SKPG_EXTENT_KERNEL_DATA",
      "Critical kernel data sections including the SSDT "
      "(System Service Descriptor Table) and other dispatch tables." },

    { 0x1002, "SKPG_EXTENT_HAL_TEXT",
      "HAL (Hardware Abstraction Layer) code sections. Protects "
      "hal.dll executable code from modification." },

    { 0x1003, "SKPG_EXTENT_HAL_DATA",
      "HAL data sections including interrupt dispatch tables "
      "and hardware interface structures." },

    { 0x1004, "SKPG_EXTENT_DRIVER_TEXT",
      "Boot-critical driver code sections. Protects the executable "
      "code of drivers loaded during boot." },

    { 0x1005, "SKPG_EXTENT_DRIVER_DATA",
      "Boot-critical driver data sections including driver "
      "object structures and dispatch routines." },

    { 0x1006, "SKPG_EXTENT_IDT",
      "Interrupt Descriptor Table (IDT) entries. Verifies that "
      "interrupt handlers have not been hooked or redirected." },

    { 0x1007, "SKPG_EXTENT_GDT",
      "Global Descriptor Table (GDT) entries. Protects segment "
      "descriptors from call gate or segment-based attacks." },

    { 0x1008, "SKPG_EXTENT_PROCESSOR_CONTROL",
      "Per-processor control structures including MSR values, "
      "LSTAR, CR0, CR4 and model-specific register state." },

    { 0x1009, "SKPG_EXTENT_SYSTEM_CALL_TABLE",
      "System call dispatch table (KeServiceDescriptorTable). "
      "Prevents SSDT hooking from VTL0." },

    { 0x100A, "SKPG_EXTENT_DEBUG_ROUTINES",
      "Debug dispatch routines (KiDebugRoutine and related). "
      "Prevents debug hook installation." },

    { 0x100B, "SKPG_EXTENT_PROCESS_LIST",
      "Active process list integrity. Detects DKOM-style "
      "process hiding by unlinking from ActiveProcessLinks." },

    { 0x100C, "SKPG_EXTENT_THREAD_LIST",
      "Thread list integrity checks for detecting hidden threads." },

    { 0x100D, "SKPG_EXTENT_HANDLE_TABLE",
      "Kernel handle table integrity. Detects handle table "
      "manipulation for privilege escalation." },

    { 0x100E, "SKPG_EXTENT_TOKEN_PRIVILEGES",
      "Token privilege integrity. Detects token manipulation "
      "attacks that modify SePrivilege fields." },

    { 0x100F, "SKPG_EXTENT_CI_CALLBACKS",
      "Code Integrity callback routines. Protects CI notification "
      "callbacks from being redirected." },

    { 0x1010, "SKPG_EXTENT_REGISTRY_CALLBACKS",
      "Registry callback chain integrity. Detects tampering with "
      "the CmRegisterCallback chain." },

    { 0x1011, "SKPG_EXTENT_OBJECT_TYPE_TABLE",
      "Object type initializer table. Protects TypeInfo dispatch "
      "routines from being hijacked." },

    { 0x1012, "SKPG_EXTENT_POWER_DISPATCH",
      "Power management dispatch routines. Protects the power "
      "IRP dispatch chain." },

    { 0x1013, "SKPG_EXTENT_IMAGE_VERIFY",
      "Image verification callback chain (PsSetLoadImageNotifyRoutine). "
      "Prevents removal or redirect of image load notifications." },

    { 0x1014, "SKPG_EXTENT_SECURE_SERVICE_TABLE",
      "The Secure Kernel's own service table (SkiSecureServiceTable). "
      "Self-protection: verifies the SSCN dispatch table itself." },

    { 0x1015, "SKPG_EXTENT_VTL_PERMISSIONS",
      "VTL memory permission tables (SLAT/EPT entries controlled by VTL1). "
      "Verifies that VTL1 memory protections have not been weakened." },

    { 0x1016, "SKPG_EXTENT_SKPG_CONTEXT",
      "The SkpgContext structure itself. Self-protection: verifies "
      "that the HyperGuard context (timers, check routines, state) "
      "has not been tampered with." },

};

#define SKPG_EXTENT_COUNT (sizeof(g_skpg_extents) / sizeof(g_skpg_extents[0]))


/* ================================================================
 *
 *  PHASE 1 IMPLEMENTATION: SECURE KERNEL PRESENCE AND STATE
 *
 * ================================================================ */

/*
 * check_vbs_running - Query NtQuerySystemInformation for VBS status.
 * Returns 1 if VBS is confirmed running, 0 otherwise.
 */
static int check_vbs_running(void)
{
    HMODULE hNtdll;
    PFN_NtQuerySystemInformation pNtQSI;
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    NTSTATUS status;

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        PRINT_BAD("Failed to get ntdll.dll handle");
        return 0;
    }

    pNtQSI = (PFN_NtQuerySystemInformation)GetProcAddress(
        hNtdll, "NtQuerySystemInformation");
    if (!pNtQSI) {
        PRINT_BAD("NtQuerySystemInformation not found");
        return 0;
    }

    /* Check Code Integrity flags for HVCI/IUM indicators */
    memset(&ci, 0, sizeof(ci));
    ci.Length = sizeof(ci);
    status = pNtQSI(SystemCodeIntegrityInformation, &ci,
                    sizeof(ci), NULL);

    if (!NT_SUCCESS(status)) {
        PRINT_WARN("NtQuerySystemInformation(CodeIntegrity) failed: 0x%08lX",
                   (unsigned long)status);
        return 0;
    }

    /* HVCI_KMCI_ENABLED (0x0400) indicates VBS is active */
    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
        PRINT_OK("VBS is ACTIVE (HVCI enabled, CodeIntegrityOptions=0x%08lX)",
                 ci.CodeIntegrityOptions);
        return 1;
    }

    /* IUM_ENABLED (0x2000) also indicates VBS */
    if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED) {
        PRINT_OK("VBS is ACTIVE (IUM enabled, CodeIntegrityOptions=0x%08lX)",
                 ci.CodeIntegrityOptions);
        return 1;
    }

    PRINT_WARN("VBS does not appear active (CodeIntegrityOptions=0x%08lX)",
               ci.CodeIntegrityOptions);
    return 0;
}

/*
 * check_module_loaded - Search the loaded kernel modules list for
 * a specific module by filename (case-insensitive).
 * Returns 1 if found, 0 otherwise.
 */
static int check_module_loaded(const char *module_name)
{
    HMODULE hNtdll;
    PFN_NtQuerySystemInformation pNtQSI;
    PSK_RTL_PROCESS_MODULES pModules = NULL;
    ULONG bufSize = 1024 * 256; /* 256 KB initial */
    NTSTATUS status;
    ULONG i;
    int found = 0;

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return 0;

    pNtQSI = (PFN_NtQuerySystemInformation)GetProcAddress(
        hNtdll, "NtQuerySystemInformation");
    if (!pNtQSI) return 0;

    /* Allocate and query, retrying if buffer is too small */
    for (int attempt = 0; attempt < 3; attempt++) {
        pModules = (PSK_RTL_PROCESS_MODULES)malloc(bufSize);
        if (!pModules) return 0;

        status = pNtQSI(
            (SYSTEM_INFORMATION_CLASS)SK_SystemModuleInformation,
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

    /* Search for the target module */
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
 * check_registry_vbs - Read VBS-related registry values.
 * Returns the EnableVirtualizationBasedSecurity DWORD value,
 * or (DWORD)-1 on failure.
 */
static DWORD check_registry_vbs(void)
{
    HKEY hKey;
    DWORD val = (DWORD)-1;
    DWORD size = sizeof(val);
    LONG ret;

    ret = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        0, KEY_READ, &hKey);

    if (ret != ERROR_SUCCESS) {
        PRINT_DETAIL("Cannot open DeviceGuard registry key (error %ld)", ret);
        return (DWORD)-1;
    }

    ret = RegQueryValueExA(
        hKey,
        "EnableVirtualizationBasedSecurity",
        NULL, NULL, (LPBYTE)&val, &size);

    RegCloseKey(hKey);

    if (ret != ERROR_SUCCESS) {
        PRINT_DETAIL("EnableVirtualizationBasedSecurity not set (error %ld)", ret);
        return (DWORD)-1;
    }

    return val;
}

static void phase1_secure_kernel_presence(void)
{
    int vbs_active;
    int sk_loaded, skci_loaded, symcryptk_loaded, cng_loaded;
    DWORD reg_vbs;

    PRINT_BANNER("PHASE 1: SECURE KERNEL PRESENCE AND STATE");

    PRINT_SECTION("VBS Status");
    vbs_active = check_vbs_running();

    PRINT_SECTION("Registry Configuration");
    reg_vbs = check_registry_vbs();
    if (reg_vbs == 1) {
        PRINT_OK("EnableVirtualizationBasedSecurity = 1 (enabled)");
    } else if (reg_vbs == 0) {
        PRINT_BAD("EnableVirtualizationBasedSecurity = 0 (disabled)");
    } else if (reg_vbs == (DWORD)-1) {
        PRINT_WARN("EnableVirtualizationBasedSecurity not configured");
    } else {
        PRINT_INFO("EnableVirtualizationBasedSecurity = %lu", reg_vbs);
    }

    PRINT_SECTION("Loaded VTL1 Modules");

    sk_loaded = check_module_loaded("securekernel.exe");
    if (sk_loaded) {
        PRINT_OK("securekernel.exe ................ LOADED");
        PRINT_DETAIL("Primary Secure Kernel binary, runs in VTL1 Ring 0");
        PRINT_DETAIL("Hosts SkiSecureServiceTable, HyperGuard, Secure Pool");
    } else {
        PRINT_BAD("securekernel.exe ................ NOT LOADED");
        PRINT_DETAIL("Secure Kernel is not loaded. VTL1 is not active.");
        PRINT_DETAIL("Note: Module may be loaded but not visible from VTL0");
        PRINT_DETAIL("if the system restricts SystemModuleInformation results.");
    }

    skci_loaded = check_module_loaded("skci.dll");
    if (skci_loaded) {
        PRINT_OK("skci.dll ....................... LOADED");
        PRINT_DETAIL("Secure Kernel Code Integrity, validates images for VTL1");
    } else {
        PRINT_WARN("skci.dll ....................... NOT DETECTED");
        PRINT_DETAIL("CI policy enforcement module for VTL1");
    }

    symcryptk_loaded = check_module_loaded("symcryptk.dll");
    if (symcryptk_loaded) {
        PRINT_OK("symcryptk.dll .................. LOADED");
        PRINT_DETAIL("SymCrypt kernel crypto library for VTL1 operations");
    } else {
        PRINT_INFO("symcryptk.dll .................. NOT DETECTED");
        PRINT_DETAIL("May be loaded within VTL1 only (not visible from VTL0)");
    }

    cng_loaded = check_module_loaded("cng.sys");
    if (cng_loaded) {
        PRINT_OK("cng.sys ........................ LOADED");
        PRINT_DETAIL("CNG crypto driver (VTL0 side, pairs with VTL1 crypto)");
    } else {
        PRINT_INFO("cng.sys ........................ NOT DETECTED");
    }

    PRINT_SECTION("Overall Secure Kernel Status");

    if (vbs_active && sk_loaded) {
        PRINT_OK("Secure Kernel is OPERATIONAL");
        PRINT_DETAIL("VBS active, securekernel.exe loaded");
        PRINT_DETAIL("VTL1 is enforcing memory and code integrity protections");
    } else if (vbs_active && !sk_loaded) {
        PRINT_WARN("VBS active but securekernel.exe not detected in module list");
        PRINT_DETAIL("Module may be hidden from VTL0 enumeration");
        PRINT_DETAIL("Or VBS is in a partial/degraded state");
    } else if (!vbs_active && sk_loaded) {
        PRINT_WARN("securekernel.exe found but VBS not reporting as active");
        PRINT_DETAIL("Unusual state, may indicate configuration issue");
    } else {
        PRINT_BAD("Secure Kernel is NOT OPERATIONAL");
        PRINT_DETAIL("VBS not active, no Secure Kernel loaded");
        PRINT_DETAIL("All VTL1-based protections are INACTIVE:");
        PRINT_DETAIL("  - HyperGuard (SKPG) is not running");
        PRINT_DETAIL("  - Secure Pool is not allocated");
        PRINT_DETAIL("  - HVCI may be running in legacy mode only");
    }
}


/* ================================================================
 *
 *  PHASE 2 IMPLEMENTATION: SSCN CATALOG DISPLAY
 *
 * ================================================================ */

static void phase2_sscn_catalog(void)
{
    ULONG i;
    ULONG vtl0_count = 0;
    ULONG ium_count = 0;
    ULONG buggy_count = 0;
    const char *prev_category = "";

    /* Category counters */
    ULONG cat_system = 0, cat_process = 0, cat_thread = 0;
    ULONG cat_memory = 0, cat_image = 0, cat_crypto = 0;
    ULONG cat_enclave = 0, cat_io = 0, cat_ium = 0;
    ULONG cat_other = 0;

    PRINT_BANNER("PHASE 2: SECURE SERVICE CALL NUMBER (SSCN) CATALOG");

    PRINT_SECTION("SSCN Table Architecture");
    PRINT_INFO("Dispatch table: SkiSecureServiceTable (in TABLERO section)");
    PRINT_INFO("Argument table: SkiSecureArgumentTable (parameter counts)");
    PRINT_INFO("Entry point: VslpEnterIumSecureMode -> VMCALL -> SK dispatch");
    PRINT_INFO("Caller: ntoskrnl.exe via VslpEnterIumSecureMode (156 call sites)");
    PRINT_DETAIL("");
    PRINT_INFO("SSCN 0x0000-0x00FF: VTL0 (ntoskrnl) to Secure Kernel calls");
    PRINT_INFO("SSCN 0x80000000+:   IUM (Ring 3 VTL1 trustlet) to SK calls");
    PRINT_DETAIL("");

    /* Print the full SSCN table */
    PRINT_SECTION("Complete SSCN Catalog");

    printf(CLR_BOLD
           "    %-8s %-40s %-16s %s" CLR_RESET "\n",
           "SSCN", "Handler", "Category", "CVE/Bug");
    printf(CLR_DIM
           "    %-8s %-40s %-16s %s" CLR_RESET "\n",
           "--------", "----------------------------------------",
           "----------------", "--------");

    for (i = 0; i < SSCN_TABLE_COUNT; i++) {
        const SSCN_ENTRY *e = &g_sscn_table[i];
        const char *cve_str;
        const char *cve_color;

        /* Track whether we're crossing into IUM section */
        if (i > 0 && (e->number & 0x80000000) &&
            !(g_sscn_table[i-1].number & 0x80000000)) {
            printf("\n");
            PRINT_SUBSECTION("IUM System Calls (Ring 3 VTL1 -> Secure Kernel)");
            printf(CLR_BOLD
                   "    %-12s %-36s %-16s %s" CLR_RESET "\n",
                   "SSCN", "Handler", "Category", "CVE/Bug");
            printf(CLR_DIM
                   "    %-12s %-36s %-16s %s" CLR_RESET "\n",
                   "------------", "------------------------------------",
                   "----------------", "--------");
        }

        /* Category separators for readability */
        if (strcmp(e->category, prev_category) != 0 &&
            !(e->number & 0x80000000)) {
            if (i > 0) printf("\n");
        }
        prev_category = e->category;

        /* Format CVE column */
        if (e->cve) {
            cve_str = e->cve;
            cve_color = e->known_buggy ? CLR_BAD : CLR_CVE;
        } else {
            cve_str = "-";
            cve_color = CLR_DIM;
        }

        /* Print the entry */
        if (e->number & 0x80000000) {
            printf("    " CLR_VALUE "0x%08lX" CLR_RESET
                   "   " CLR_HANDLER "%-36s" CLR_RESET
                   " " CLR_CATEGORY "%-16s" CLR_RESET
                   " %s%s" CLR_RESET "\n",
                   e->number, e->handler, e->category,
                   cve_color, cve_str);
        } else {
            printf("    " CLR_VALUE "%-8lu" CLR_RESET
                   " " CLR_HANDLER "%-40s" CLR_RESET
                   " " CLR_CATEGORY "%-16s" CLR_RESET
                   " %s%s" CLR_RESET "\n",
                   e->number, e->handler, e->category,
                   cve_color, cve_str);
        }

        /* Accumulate statistics */
        if (e->number & 0x80000000) {
            ium_count++;
        } else {
            vtl0_count++;
        }

        if (e->known_buggy)
            buggy_count++;

        /* Category counters */
        if (strcmp(e->category, "System") == 0 ||
            strcmp(e->category, "Power") == 0 ||
            strcmp(e->category, "ACPI") == 0)
            cat_system++;
        else if (strcmp(e->category, "Process") == 0)
            cat_process++;
        else if (strcmp(e->category, "Thread") == 0)
            cat_thread++;
        else if (strcmp(e->category, "Memory") == 0 ||
                 strcmp(e->category, "ProtectedPages") == 0)
            cat_memory++;
        else if (strcmp(e->category, "Image") == 0 ||
                 strcmp(e->category, "CodeIntegrity") == 0)
            cat_image++;
        else if (strcmp(e->category, "Crypto") == 0 ||
                 strcmp(e->category, "TPM") == 0)
            cat_crypto++;
        else if (strcmp(e->category, "Enclave") == 0)
            cat_enclave++;
        else if (strcmp(e->category, "IO") == 0 ||
                 strcmp(e->category, "HAL") == 0 ||
                 strcmp(e->category, "DMA") == 0)
            cat_io++;
        else if (strcmp(e->category, "IUM") == 0)
            cat_ium++;
        else
            cat_other++;
    }

    /* Statistics summary */
    PRINT_SECTION("SSCN Statistics");

    printf(CLR_LABEL "    %-40s" CLR_RESET CLR_VALUE "%lu" CLR_RESET "\n",
           "Total entries in catalog:", (unsigned long)SSCN_TABLE_COUNT);
    printf(CLR_LABEL "    %-40s" CLR_RESET CLR_VALUE "%lu" CLR_RESET "\n",
           "VTL0 -> SK calls:", vtl0_count);
    printf(CLR_LABEL "    %-40s" CLR_RESET CLR_VALUE "%lu" CLR_RESET "\n",
           "IUM -> SK calls:", ium_count);
    printf(CLR_LABEL "    %-40s" CLR_RESET CLR_BAD "%lu" CLR_RESET "\n",
           "Entries with known bugs/CVEs:", buggy_count);

    printf("\n");
    PRINT_SUBSECTION("By Category:");
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "System/Power/ACPI:", cat_system);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Process:", cat_process);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Thread:", cat_thread);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Memory/Pages:", cat_memory);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Image/CodeIntegrity:", cat_image);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Crypto/TPM:", cat_crypto);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Enclave:", cat_enclave);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "IO/HAL/DMA:", cat_io);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "IUM:", cat_ium);
    printf(CLR_LABEL "      %-36s" CLR_RESET "%lu\n", "Other:", cat_other);

    PRINT_SECTION("Key SSCNs for Attack Research");

    PRINT_SUBSECTION("High-Value VTL0 -> SK SSCNs");
    PRINT_INFO("SSCN 5  (SkmmCreateProcessAddressSpace) - IUM process creation");
    PRINT_DETAIL("Creates a new VTL1 address space; controlled by ntoskrnl");
    PRINT_INFO("SSCN 8  (SkpsCreateThread) - Secure thread creation");
    PRINT_DETAIL("Used by VslCreateSecureThread; thread state crosses VTL boundary");
    PRINT_INFO("SSCN 13 (SkmmMapMdl) - MDL mapping into VTL1");
    PRINT_DETAIL("Maps VTL0 physical pages into VTL1; MDL is VTL0-controlled");
    PRINT_INFO("SSCN 25 (SkmmCreateSecureImageSection) - Secure image creation");
    PRINT_DETAIL("Loading images into VTL1; signature validation via skci.dll");
    PRINT_INFO("SSCN 28 (SkmmValidateDynamicCodePages) - JIT validation");
    PRINT_DETAIL("Dynamic code path; potential for validation bypass");
    PRINT_INFO("SSCN 34 (IumConnectSwInterrupt) - SKPG timer path");
    PRINT_DETAIL("Entry point for HyperGuard periodic integrity checks");
    PRINT_INFO("SSCN 232 (SkhalEfiInvokeRuntimeService) - EFI runtime");
    PRINT_DETAIL("VTL1 access to UEFI runtime; firmware attack surface");
    PRINT_INFO("SSCN 252 (SkmmRegisterFailureLog) - CVE-2024-43528");
    PRINT_DETAIL("Heap buffer overflow; Secure Pool corruption potential");

    PRINT_SUBSECTION("IUM System Call Highlights");
    PRINT_INFO("SSCN 0x80000003 (IumCrypto) - 5 subcalls");
    PRINT_DETAIL("Encrypt=0, Decrypt=1, DecryptIDK=2, GetSKMseed=3, GetFIPS=4");
    PRINT_DETAIL("SkpMarshalCryptoParamsOut had a TOCTOU double-fetch (patched)");
    PRINT_INFO("SSCN 0x80000000 (IumGetIdk) - Identity Derivation Key");
    PRINT_DETAIL("Returns the trustlet's IDK; key material crosses VTL boundary");
    PRINT_INFO("SSCN 0x80000004/5 (IumStoragePut/Get) - Sealed storage");
    PRINT_DETAIL("Persistent trustlet data; sealed to platform state");
}


/* ================================================================
 *
 *  PHASE 3 IMPLEMENTATION: KNOWN VULNERABILITIES
 *
 * ================================================================ */

static void phase3_known_vulnerabilities(void)
{
    ULONG i;
    ULONG patched = 0, unpatched = 0;

    PRINT_BANNER("PHASE 3: KNOWN SECURE KERNEL VULNERABILITIES");

    PRINT_SECTION("Vulnerability Database");
    PRINT_INFO("Total documented vulnerabilities: %lu", (unsigned long)SK_VULN_COUNT);
    PRINT_DETAIL("");

    for (i = 0; i < SK_VULN_COUNT; i++) {
        const SK_VULN_ENTRY *v = &g_sk_vulns[i];
        const char *status_color;
        int is_unpatched;

        is_unpatched = (strcmp(v->status, "UNPATCHED") == 0);

        if (is_unpatched) {
            status_color = CLR_BAD;
            unpatched++;
        } else {
            status_color = CLR_OK;
            patched++;
        }

        /* Vulnerability card */
        printf("\n");
        if (is_unpatched) {
            printf(CLR_BAD "    [UNPATCHED] " CLR_RESET);
        } else {
            printf(CLR_CVE "    [PATCHED]   " CLR_RESET);
        }
        printf(CLR_BOLD "%s" CLR_RESET "\n", v->cve);

        PRINT_LABEL("  Function:", "%s", v->function);
        PRINT_LABEL("  Type:", "%s", v->vuln_type);
        PRINT_LABEL("  Status:",
                     "%s%s" CLR_RESET, status_color, v->status);

        if (v->patch_date) {
            PRINT_LABEL("  Patch Date:", "%s", v->patch_date);
        }

        if (v->researcher) {
            PRINT_LABEL("  Researcher:", "%s", v->researcher);
        }

        /* Description wrapped at ~70 chars */
        printf(CLR_DETAIL "        ");
        {
            const char *p = v->description;
            int col = 0;
            while (*p) {
                if (col > 65 && *p == ' ') {
                    printf("\n        ");
                    col = 0;
                    p++;
                    continue;
                }
                putchar(*p);
                col++;
                p++;
            }
        }
        printf(CLR_RESET "\n");
    }

    PRINT_SECTION("Vulnerability Summary");
    printf(CLR_OK "    [+] Patched:    %lu" CLR_RESET "\n", patched);
    printf(CLR_BAD "    [-] Unpatched:  %lu" CLR_RESET "\n", unpatched);

    if (unpatched > 0) {
        printf("\n");
        PRINT_BAD("ACTIVE UNPATCHED VULNERABILITIES DETECTED IN CATALOG");

        for (i = 0; i < SK_VULN_COUNT; i++) {
            if (strcmp(g_sk_vulns[i].status, "UNPATCHED") == 0) {
                PRINT_BAD("  -> %s: %s in %s",
                          g_sk_vulns[i].cve,
                          g_sk_vulns[i].vuln_type,
                          g_sk_vulns[i].function);
            }
        }
    }

    PRINT_SECTION("Vulnerability Pattern Analysis");
    PRINT_INFO("Primary vulnerability classes in Secure Kernel:");
    printf("\n");
    PRINT_DETAIL("1. TOCTOU / Double-Fetch (2 instances)");
    PRINT_DETAIL("   Root cause: VTL0 shared memory read multiple times without");
    PRINT_DETAIL("   capture-then-validate. VTL0 is untrusted; any value in shared");
    PRINT_DETAIL("   memory can be changed by a concurrent VTL0 thread between reads.");
    PRINT_DETAIL("   Mitigation: Copy-once from shared memory to local SK buffer,");
    PRINT_DETAIL("   then operate only on the local copy.");
    printf("\n");
    PRINT_DETAIL("2. Buffer Overflow (2 instances)");
    PRINT_DETAIL("   Root cause: Size/length parameters from VTL0 not validated");
    PRINT_DETAIL("   against allocated buffer bounds before memory operations.");
    PRINT_DETAIL("   Secure Pool's fixed layout makes exploitation deterministic.");
    printf("\n");
    PRINT_DETAIL("3. MDL Trust Boundary (1 instance)");
    PRINT_DETAIL("   Root cause: MDL structures from VTL0 trusted without full");
    PRINT_DETAIL("   validation. MDL->ByteCount and page frame numbers should be");
    PRINT_DETAIL("   treated as adversary-controlled input.");
    printf("\n");
    PRINT_DETAIL("4. Downgrade Attack (1 instance)");
    PRINT_DETAIL("   Root cause: Insufficient version validation in the update path.");
    PRINT_DETAIL("   System files could be replaced with older vulnerable versions.");
    printf("\n");
    PRINT_DETAIL("5. Race Condition (1 instance)");
    PRINT_DETAIL("   Root cause: Context structure modified between validation and");
    PRINT_DETAIL("   use during VTL transition. Timing window in multi-threaded VTL0.");
}


/* ================================================================
 *
 *  PHASE 4 IMPLEMENTATION: HYPERGUARD (SKPG) ASSESSMENT
 *
 * ================================================================ */

static void phase4_hyperguard_assessment(void)
{
    ULONG i;

    PRINT_BANNER("PHASE 4: HYPERGUARD (SKPG) ASSESSMENT");

    PRINT_SECTION("HyperGuard Overview");
    PRINT_INFO("HyperGuard (SKPG, Secure Kernel Patch Guard) is the VTL1");
    PRINT_INFO("equivalent of PatchGuard (Kernel Patch Protection, KPP).");
    PRINT_DETAIL("");
    PRINT_INFO("Key difference from PatchGuard:");
    PRINT_DETAIL("PatchGuard runs in VTL0 (same privilege as the kernel it");
    PRINT_DETAIL("protects), so a kernel-mode attacker can find and disable it.");
    PRINT_DETAIL("HyperGuard runs in VTL1, which is inaccessible from VTL0 even");
    PRINT_DETAIL("at Ring 0. A compromised VTL0 kernel cannot read, modify, or");
    PRINT_DETAIL("disable HyperGuard's code, data, or timer infrastructure.");
    printf("\n");
    PRINT_INFO("Mechanism:");
    PRINT_DETAIL("1. At boot, HyperGuard records hashes of protected extents");
    PRINT_DETAIL("2. SkpgContext->TimerRoutine fires periodically from VTL1");
    PRINT_DETAIL("3. Each check reads the VTL0 extent via VTL1 memory mapping");
    PRINT_DETAIL("4. Compares current hash against recorded hash");
    PRINT_DETAIL("5. On mismatch: triggers SECURE_KERNEL_ERROR bug check");
    PRINT_DETAIL("6. Bug check is unrecoverable, system halts (by design)");

    PRINT_SECTION("SKPG Extent Types");
    PRINT_INFO("Extent types define what HyperGuard monitors.");
    PRINT_INFO("Range: 0x1000 through 0x1016 (%lu types documented)",
               (unsigned long)SKPG_EXTENT_COUNT);
    PRINT_DETAIL("");

    printf(CLR_BOLD
           "    %-8s %-36s %s" CLR_RESET "\n",
           "Type", "Name", "Description");
    printf(CLR_DIM
           "    %-8s %-36s %s" CLR_RESET "\n",
           "--------", "------------------------------------",
           "---------------------------------------------");

    for (i = 0; i < SKPG_EXTENT_COUNT; i++) {
        const SKPG_EXTENT_ENTRY *e = &g_skpg_extents[i];

        printf("    " CLR_VALUE "0x%04lX" CLR_RESET
               "   " CLR_HANDLER "%-36s" CLR_RESET "\n",
               e->type_id, e->name);

        /* Wrap description */
        {
            const char *p = e->description;
            int col = 0;
            printf(CLR_DETAIL "             ");
            while (*p) {
                if (col > 60 && *p == ' ') {
                    printf("\n             ");
                    col = 0;
                    p++;
                    continue;
                }
                putchar(*p);
                col++;
                p++;
            }
            printf(CLR_RESET "\n\n");
        }
    }

    PRINT_SECTION("TABLERO Section");
    PRINT_INFO("The TABLERO section in securekernel.exe contains critical");
    PRINT_INFO("read-only data protected by VTL1 page permissions:");
    PRINT_DETAIL("");
    PRINT_LABEL("  SkiSecureServiceTable",
                "SSCN dispatch table (function pointers)");
    PRINT_LABEL("  SkiSecureArgumentTable",
                "Parameter count table for each SSCN");
    PRINT_LABEL("  SkpgContext",
                "HyperGuard context structure (timers, state)");
    PRINT_LABEL("  SkmiNtPteBase",
                "VTL0 PTE base address (for page table reads)");
    PRINT_DETAIL("");
    PRINT_INFO("TABLERO pages are marked read-only by VTL1 SLAT/EPT entries.");
    PRINT_INFO("VTL0 cannot modify these pages even with kernel Ring 0 access.");
    PRINT_INFO("Attempting to write triggers a hypervisor-level #PF (page fault).");

    PRINT_SECTION("SkpgContext Structure");
    PRINT_INFO("SkpgContext is the master HyperGuard state structure.");
    PRINT_INFO("Minimum size: 0x378 bytes (may vary by Windows build).");
    PRINT_DETAIL("");
    PRINT_LABEL("  Offset 0x000", "Context signature / magic");
    PRINT_LABEL("  Offset 0x008", "Build number / version");
    PRINT_LABEL("  Offset 0x010", "Number of registered extents");
    PRINT_LABEL("  Offset 0x018", "Extent hash table pointer");
    PRINT_LABEL("  Offset 0x020", "Extent array pointer");
    PRINT_LABEL("  Offset 0x100", "Check interval (100ns units)");
    PRINT_LABEL("  Offset 0x108", "Last check timestamp");
    PRINT_LABEL("  Offset 0x110", "Total checks performed");
    PRINT_LABEL("  Offset 0x118", "Failed checks count");
    PRINT_LABEL("  Offset 0x200", "NtPteBase cached value");
    PRINT_LABEL("  Offset 0x208", "Service table pointer (cached)");
    PRINT_LABEL("  Offset 0x210", "Argument table pointer (cached)");
    PRINT_LABEL("  Offset 0x250", "TimerRoutine function pointer");
    PRINT_LABEL("  Offset 0x258", "Timer DPC object");
    PRINT_LABEL("  Offset 0x260", "Timer period");
    PRINT_LABEL("  Offset 0x268", "RuntimeCheckRoutine function pointer");
    PRINT_LABEL("  Offset 0x270", "RuntimeCheck state flags");
    PRINT_LABEL("  Offset 0x300", "Bug check callback pointer");
    PRINT_LABEL("  Offset 0x308", "Bug check context parameter");
    PRINT_LABEL("  Offset 0x370", "Initialization status flags");
    PRINT_DETAIL("");
    PRINT_INFO("Key offsets for research:");
    PRINT_DETAIL("TimerRoutine (0x250): Called periodically to run integrity checks");
    PRINT_DETAIL("RuntimeCheckRoutine (0x268): On-demand integrity verification");
    PRINT_DETAIL("SkpgContext has a FIXED address (no ASLR within VTL1)");
    PRINT_DETAIL("This fixed address is a known information leak from VTL1 to VTL0");

    PRINT_SECTION("HyperGuard Security Assessment");
    PRINT_OK("HyperGuard is architecturally superior to PatchGuard");
    PRINT_DETAIL("VTL1 isolation makes the check mechanism tamper-resistant");
    PRINT_DETAIL("from VTL0, even with arbitrary kernel code execution");
    printf("\n");
    PRINT_WARN("Known limitations:");
    PRINT_DETAIL("1. Check frequency creates a window between modification and detection");
    PRINT_DETAIL("2. SkpgContext fixed address leaks VTL1 layout information");
    PRINT_DETAIL("3. Extent registration happens at boot; dynamic extents may lag");
    PRINT_DETAIL("4. Hypervisor-level compromise bypasses HyperGuard entirely");
    PRINT_DETAIL("5. SKPG_EXTENT_SKPG_CONTEXT (0x1016) is self-referential, any");
    PRINT_DETAIL("   corruption of the context before the check detects it is a window");
}


/* ================================================================
 *
 *  PHASE 5 IMPLEMENTATION: ATTACK SURFACE SUMMARY
 *
 * ================================================================ */

static void phase5_attack_surface_summary(void)
{
    PRINT_BANNER("PHASE 5: SECURE KERNEL ATTACK SURFACE SUMMARY");

    /* ----- VTL0-to-VTL1 Call Interface ----- */

    PRINT_SECTION("VTL0-to-VTL1 Call Interface");
    PRINT_INFO("Entry function: VslpEnterIumSecureMode (ntoskrnl.exe)");
    PRINT_INFO("Call sites: 156 locations in ntoskrnl invoke this function");
    PRINT_INFO("Mechanism: VMCALL instruction transitions from VTL0 to VTL1");
    PRINT_DETAIL("");
    PRINT_INFO("Call flow:");
    PRINT_DETAIL("1. ntoskrnl builds SECURE_CALL_ARGS on stack");
    PRINT_DETAIL("2. Loads parameters into XMM10-XMM15 and RBX");
    PRINT_DETAIL("3. Calls VslpEnterIumSecureMode");
    PRINT_DETAIL("4. VslpEnterIumSecureMode issues VMCALL");
    PRINT_DETAIL("5. Hypervisor switches VTL context (VTL0 -> VTL1)");
    PRINT_DETAIL("6. Secure Kernel dispatcher reads SSCN from args");
    PRINT_DETAIL("7. Dispatches to SkiSecureServiceTable[SSCN]");
    PRINT_DETAIL("8. Handler executes, writes results to shared memory");
    PRINT_DETAIL("9. VMCALL returns, hypervisor switches VTL1 -> VTL0");
    PRINT_DETAIL("10. VslpEnterIumSecureMode returns to caller");

    /* ----- SECURE_CALL_ARGS Structure ----- */

    PRINT_SECTION("SECURE_CALL_ARGS Structure");
    PRINT_INFO("Total size: 0x68 bytes (104 bytes)");
    PRINT_DETAIL("");

    printf(CLR_BOLD "    %-16s %-8s %s" CLR_RESET "\n",
           "Offset", "Size", "Field");
    printf(CLR_DIM "    %-16s %-8s %s" CLR_RESET "\n",
           "----------------", "--------",
           "--------------------------------------------");

    PRINT_LABEL("  0x00 (byte)",   "USHORT  OperationType");
    PRINT_LABEL("  0x02 (byte)",   "USHORT  SecureServiceNumber (SSCN)");
    PRINT_LABEL("  0x04 (byte)",   "ULONG   Reserved / Flags");
    PRINT_LABEL("  0x08 (qword)",  "ULONG64 Parameter[0]");
    PRINT_LABEL("  0x10 (qword)",  "ULONG64 Parameter[1]");
    PRINT_LABEL("  0x18 (qword)",  "ULONG64 Parameter[2]");
    PRINT_LABEL("  0x20 (qword)",  "ULONG64 Parameter[3]");
    PRINT_LABEL("  0x28 (qword)",  "ULONG64 Parameter[4]");
    PRINT_LABEL("  0x30 (qword)",  "ULONG64 Parameter[5]");
    PRINT_LABEL("  0x38 (qword)",  "ULONG64 Parameter[6]");
    PRINT_LABEL("  0x40 (qword)",  "ULONG64 Parameter[7]");
    PRINT_LABEL("  0x48 (qword)",  "ULONG64 Parameter[8]");
    PRINT_LABEL("  0x50 (qword)",  "ULONG64 Parameter[9]");
    PRINT_LABEL("  0x58 (qword)",  "ULONG64 Parameter[10]");
    PRINT_LABEL("  0x60 (qword)",  "ULONG64 Parameter[11]");
    PRINT_DETAIL("");
    PRINT_INFO("12 qword parameters (96 bytes) + 8-byte header = 104 bytes");

    /* ----- Operation Types ----- */

    PRINT_SECTION("Operation Types");
    PRINT_INFO("OperationType (offset 0x00) selects the dispatch category:");
    PRINT_DETAIL("");
    PRINT_LABEL("  Type 0", "Resume thread (return from VTL1 context switch)");
    PRINT_LABEL("  Type 1", "Enclave operation (VBS enclave management)");
    PRINT_LABEL("  Type 2", "Invoke secure service (uses SSCN for dispatch)");
    PRINT_LABEL("  Type 3", "Flush TB (Translation Buffer / TLB flush)");
    PRINT_DETAIL("");
    PRINT_INFO("Type 2 is the primary dispatch path and uses the SSCN field.");
    PRINT_INFO("Types 0, 1, 3 have fixed semantics regardless of SSCN.");

    /* ----- Parameter Passing ----- */

    PRINT_SECTION("Parameter Passing Convention");
    PRINT_INFO("Parameters are passed via a combination of:");
    PRINT_DETAIL("  XMM registers: XMM10, XMM11, XMM12, XMM13, XMM14, XMM15");
    PRINT_DETAIL("  General register: RBX");
    PRINT_DETAIL("  Stack: SECURE_CALL_ARGS structure");
    PRINT_DETAIL("");
    PRINT_INFO("XMM10-XMM15 carry 6x 128-bit values (96 bytes of parameters)");
    PRINT_INFO("RBX carries the pointer to the SECURE_CALL_ARGS structure");
    PRINT_INFO("This matches the Parameter[0..11] layout in the args structure");
    PRINT_DETAIL("");
    PRINT_INFO("The Secure Kernel reads parameters from both sources:");
    PRINT_DETAIL("Fast path: XMM registers for small parameter sets");
    PRINT_DETAIL("Full path: SECURE_CALL_ARGS for complex operations");
    PRINT_DETAIL("The handler's argument count in SkiSecureArgumentTable");
    PRINT_DETAIL("determines how many parameters are consumed.");

    /* ----- Information Leaks ----- */

    PRINT_SECTION("Known Information Leaks (VTL1 -> VTL0)");

    PRINT_SUBSECTION("SEGMENT_HEAP Address Leak [FIXED]");
    PRINT_DETAIL("The Secure Kernel's segment heap allocated metadata that was");
    PRINT_DETAIL("readable from VTL0 through shared memory regions. This leaked");
    PRINT_DETAIL("internal Secure Kernel heap layout to VTL0, aiding exploitation");
    PRINT_DETAIL("of heap-based vulnerabilities like CVE-2024-43528.");
    PRINT_DETAIL("Status: Fixed by Microsoft (heap metadata isolation).");
    printf("\n");

    PRINT_SUBSECTION("SkpgContext Fixed Address [ACTIVE]");
    PRINT_DETAIL("The SkpgContext structure resides at a fixed (non-randomized)");
    PRINT_DETAIL("virtual address in VTL1. This address can be inferred from");
    PRINT_DETAIL("the securekernel.exe binary's section layout. Because the");
    PRINT_DETAIL("Secure Kernel does not use ASLR, this address is deterministic");
    PRINT_DETAIL("across reboots and identical Windows builds.");
    PRINT_DETAIL("Impact: Provides a known VTL1 target address for exploitation.");
    printf("\n");

    PRINT_SUBSECTION("Secure Kernel Lacks ASLR [ACTIVE]");
    PRINT_DETAIL("securekernel.exe does not apply Address Space Layout Randomization.");
    PRINT_DETAIL("All Secure Kernel code and data addresses are deterministic for a");
    PRINT_DETAIL("given Windows build. This means:");
    PRINT_DETAIL("  - SkiSecureServiceTable is at a known address");
    PRINT_DETAIL("  - SkpgContext is at a known address");
    PRINT_DETAIL("  - All handler functions are at known addresses");
    PRINT_DETAIL("  - Gadgets for ROP/JOP are at known addresses");
    PRINT_DETAIL("This significantly reduces the difficulty of exploitation.");

    /* ----- Secure Pool ----- */

    PRINT_SECTION("Secure Pool");
    PRINT_INFO("The Secure Pool is the VTL1 heap used for dynamic allocations");
    PRINT_INFO("within the Secure Kernel.");
    PRINT_DETAIL("");
    PRINT_LABEL("  Fixed base address:", "0xFFFF9B0000000000");
    PRINT_LABEL("  Maximum capacity:", "256 GB");
    PRINT_LABEL("  Pool header size:", "0x10 bytes (SK_SECURE_POOL_HEADER)");
    PRINT_DETAIL("");
    PRINT_INFO("SK_SECURE_POOL_HEADER layout (0x10 bytes):");
    PRINT_LABEL("  Offset 0x00 (ULONG)", "Pool tag (4-byte ASCII tag)");
    PRINT_LABEL("  Offset 0x04 (ULONG)", "Block size (in pool units)");
    PRINT_LABEL("  Offset 0x08 (ULONG)", "Previous block size");
    PRINT_LABEL("  Offset 0x0C (ULONG)", "Pool type / flags");
    PRINT_DETAIL("");
    PRINT_INFO("Attack implications:");
    PRINT_DETAIL("1. Fixed base: No ASLR on pool allocations");
    PRINT_DETAIL("2. Deterministic layout for a given allocation sequence");
    PRINT_DETAIL("3. Pool header corruption (via overflow) can redirect");
    PRINT_DETAIL("   free-list pointers for arbitrary write primitives");
    PRINT_DETAIL("4. 0x10-byte header is simpler than VTL0's POOL_HEADER,");
    PRINT_DETAIL("   fewer integrity checks on pool metadata");
    PRINT_DETAIL("5. Pool tag is unprotected; can be forged after overflow");

    /* ----- Research Tools ----- */

    PRINT_SECTION("Research Tools");

    PRINT_SUBSECTION("SkBridge");
    PRINT_INFO("Custom kernel driver that sends arbitrary secure service calls");
    PRINT_INFO("to the Secure Kernel from VTL0.");
    PRINT_DETAIL("Usage: Craft SECURE_CALL_ARGS, invoke via IOCTL");
    PRINT_DETAIL("Purpose: Fuzz SSCN handlers, test parameter validation");
    PRINT_DETAIL("Risk: Can trigger Secure Kernel bug checks on malformed input");
    PRINT_DETAIL("Source: Custom research tool (not publicly released)");
    printf("\n");

    PRINT_SUBSECTION("Vtl1Mon");
    PRINT_INFO("VTL1 call tracer that hooks VslpEnterIumSecureMode to log");
    PRINT_INFO("all secure service calls with parameters.");
    PRINT_DETAIL("Usage: Load as a kernel driver, monitors VTL0-to-VTL1 transitions");
    PRINT_DETAIL("Captures: SSCN, operation type, parameter values, return status");
    PRINT_DETAIL("Purpose: Profile the VTL0-to-VTL1 call interface during normal use");
    PRINT_DETAIL("Source: Research tool for secure call analysis");
    printf("\n");

    PRINT_SUBSECTION("LiveCloudKd (Introsec / Comae)");
    PRINT_INFO("Hyper-V virtual machine introspection tool that can read");
    PRINT_INFO("VTL1 memory from the host partition.");
    PRINT_DETAIL("Usage: Requires host-level access (parent partition or Type 1)");
    PRINT_DETAIL("Capabilities:");
    PRINT_DETAIL("  - Read securekernel.exe memory in VTL1");
    PRINT_DETAIL("  - Dump SkiSecureServiceTable entries");
    PRINT_DETAIL("  - Inspect SkpgContext and HyperGuard state");
    PRINT_DETAIL("  - Examine Secure Pool allocations and metadata");
    PRINT_DETAIL("  - Debug trustlet (IUM) processes");
    PRINT_DETAIL("Source: github.com/introsec/LiveCloudKd (open source)");
    printf("\n");

    PRINT_SUBSECTION("WinDbg with Secure Kernel Debugging");
    PRINT_INFO("WinDbg supports Secure Kernel debugging with the -ske flag.");
    PRINT_DETAIL("Requirements: Kernel debugging enabled + Secure Boot off");
    PRINT_DETAIL("Or: bcdedit /set {default} ske on (Secure Kernel Debugging)");
    PRINT_DETAIL("Provides: Full symbolic debugging of securekernel.exe");
    PRINT_DETAIL("Limitation: Enabling SK debugging weakens VBS security posture");

    /* ----- Overall Attack Surface Assessment ----- */

    PRINT_SECTION("Overall Attack Surface Assessment");

    PRINT_SUBSECTION("Attack Vectors (ranked by feasibility)");
    printf("\n");

    printf(CLR_BOLD "    1. VTL0-to-VTL1 Secure Call Interface" CLR_RESET "\n");
    PRINT_DETAIL("   156 call sites in ntoskrnl, 255+ SSCN handlers");
    PRINT_DETAIL("   Every parameter crosses the trust boundary");
    PRINT_DETAIL("   TOCTOU on shared memory is a proven bug class");
    PRINT_DETAIL("   Feasibility: HIGH (requires VTL0 kernel compromise)");
    printf("\n");

    printf(CLR_BOLD "    2. Secure Pool Corruption" CLR_RESET "\n");
    PRINT_DETAIL("   Fixed address (0xFFFF9B0000000000), simple headers");
    PRINT_DETAIL("   Heap overflow -> pool metadata corruption -> write primitive");
    PRINT_DETAIL("   CVE-2024-43528 demonstrated this path");
    PRINT_DETAIL("   Feasibility: HIGH (given a buffer overflow in a handler)");
    printf("\n");

    printf(CLR_BOLD "    3. VBS Downgrade Attack" CLR_RESET "\n");
    PRINT_DETAIL("   Replace securekernel.exe with older vulnerable version");
    PRINT_DETAIL("   CVE-2024-21302 demonstrated this via Windows Update");
    PRINT_DETAIL("   Feasibility: MEDIUM (requires admin + specific conditions)");
    printf("\n");

    printf(CLR_BOLD "    4. MDL/Shared Memory Attacks" CLR_RESET "\n");
    PRINT_DETAIL("   MDL structures cross VTL boundary without full validation");
    PRINT_DETAIL("   CVE-2020-0917 and CVE-2020-0918 were in this category");
    PRINT_DETAIL("   Feasibility: MEDIUM (MDL handling is complex)");
    printf("\n");

    printf(CLR_BOLD "    5. EFI Runtime Service Abuse" CLR_RESET "\n");
    PRINT_DETAIL("   SSCN 232 (SkhalEfiInvokeRuntimeService) bridges to firmware");
    PRINT_DETAIL("   UEFI runtime services run with firmware privileges");
    PRINT_DETAIL("   Feasibility: LOW-MEDIUM (requires specific EFI vulns)");
    printf("\n");

    printf(CLR_BOLD "    6. Hypervisor-Level Compromise" CLR_RESET "\n");
    PRINT_DETAIL("   Bypass VTL model entirely via hypervisor exploitation");
    PRINT_DETAIL("   Hypercall interface, synthetic MSR abuse, VMBUS attacks");
    PRINT_DETAIL("   Feasibility: LOW (hypervisor is heavily hardened)");
    printf("\n");

    PRINT_SUBSECTION("Defensive Strengths");
    PRINT_OK("VTL1 isolation: VTL0 cannot read/write/execute VTL1 memory");
    PRINT_OK("HyperGuard (SKPG): Periodic integrity checks from VTL1");
    PRINT_OK("Code Integrity: skci.dll validates all images loaded into VTL1");
    PRINT_OK("TABLERO section: Dispatch tables are read-only from VTL0");
    PRINT_OK("Hypervisor enforcement: SLAT/EPT permissions are hardware-enforced");
    printf("\n");

    PRINT_SUBSECTION("Defensive Weaknesses");
    PRINT_BAD("No ASLR: All SK addresses are deterministic per build");
    PRINT_BAD("Fixed Secure Pool: Heap layout is predictable");
    PRINT_BAD("TOCTOU-prone interface: Shared memory read patterns are risky");
    PRINT_BAD("Simple pool headers: 0x10-byte header with limited integrity checks");
    PRINT_BAD("SkpgContext at fixed address: Known HyperGuard state location");
    PRINT_WARN("Trust boundary: 156 call sites = 156 potential entry points");
    PRINT_WARN("SKPG check interval: Window between modification and detection");
}


/* ================================================================
 *
 *  PUBLIC INTERFACE
 *
 * ================================================================ */

void vtlzero_securekernel_enumerate(void)
{
    /* Enable VT processing for ANSI colors on Windows 10+ */
    {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hOut != INVALID_HANDLE_VALUE) {
            DWORD mode = 0;
            if (GetConsoleMode(hOut, &mode)) {
                mode |= 0x0004; /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
                SetConsoleMode(hOut, mode);
            }
        }
    }

    printf("\n");
    printf(CLR_BANNER CLR_BOLD
        "  ============================================================\n"
        "  VTLZero - Secure Kernel Attack Surface Enumeration\n"
        "  Windows VBS Attack Research Framework\n"
        "  ============================================================"
        CLR_RESET "\n");
    printf(CLR_DIM
        "  securekernel.exe | SSCN Catalog | HyperGuard | Attack Surface"
        CLR_RESET "\n");
    printf(CLR_DIM
        "  Sources: AMOSSYS, Radboud/Jagt, MSRC, Ionescu/Allievi, Amar"
        CLR_RESET "\n\n");

    phase1_secure_kernel_presence();
    phase2_sscn_catalog();
    phase3_known_vulnerabilities();
    phase4_hyperguard_assessment();
    phase5_attack_surface_summary();

    printf("\n");
    printf(CLR_BANNER
        "  ============================================================\n"
        "  Secure Kernel Enumeration Complete\n"
        "  ============================================================"
        CLR_RESET "\n\n");
}
