/*
 * hypercall.c - Hyper-V Hypercall Interface Exploration Module
 *
 * Usermode component that enumerates the Hyper-V hypercall interface
 * from VTL0. Performs CPUID-based feature detection and communicates
 * with the VTLZero kernel driver for privileged MSR reads and
 * hypercall page inspection.
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Build (MSVC):
 *   cl /W4 /O2 hypercall.c /Fe:vtlzero_hcall.exe
 */

#include "hypercall.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>   /* __cpuid, __cpuidex */

#pragma comment(lib, "advapi32.lib")

/* ================================================================
 * Console Initialization
 * ================================================================ */

BOOL vtlzero_init_console(void)
{
    HANDLE hOut;
    DWORD  mode;

    hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE)
        return FALSE;

    if (!GetConsoleMode(hOut, &mode))
        return FALSE;

    mode |= 0x0004; /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
    return SetConsoleMode(hOut, mode);
}

/* ================================================================
 * CPUID Wrapper
 * ================================================================ */

static void cpuid_query(UINT32 leaf, CPUID_RESULT *result)
{
    int regs[4] = {0};
    __cpuid(regs, (int)leaf);
    result->eax = (UINT32)regs[0];
    result->ebx = (UINT32)regs[1];
    result->ecx = (UINT32)regs[2];
    result->edx = (UINT32)regs[3];
}

static void cpuid_query_ex(UINT32 leaf, UINT32 subleaf, CPUID_RESULT *result)
{
    int regs[4] = {0};
    __cpuidex(regs, (int)leaf, (int)subleaf);
    result->eax = (UINT32)regs[0];
    result->ebx = (UINT32)regs[1];
    result->ecx = (UINT32)regs[2];
    result->edx = (UINT32)regs[3];
}

/* ================================================================
 * Output Helpers
 * ================================================================ */

static void print_banner(void)
{
    printf("\n");
    printf(VTZ_BANNER
        "============================================================\n"
        "  VTLZero - Hyper-V Hypercall Interface Explorer\n"
        "  Windows VBS Attack Research Framework\n"
        "============================================================\n"
        VTZ_RESET "\n");
}

static void print_section(const char *title)
{
    printf("\n" VTZ_SECTION "--- %s ---" VTZ_RESET "\n\n", title);
}

static void print_subsection(const char *title)
{
    printf("\n  " VTZ_BCYAN "%s" VTZ_RESET "\n", title);
}

static void print_field(const char *label, const char *fmt, ...)
{
    va_list args;
    printf("  " VTZ_LABEL "%-36s" VTZ_RESET, label);
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

static void print_bit_flag(const char *name, UINT32 value, UINT32 mask)
{
    BOOLEAN set = (value & mask) != 0;
    printf("    " VTZ_DIM "%-40s" VTZ_RESET " %s%s" VTZ_RESET "\n",
           name,
           set ? VTZ_BGREEN : VTZ_DIM,
           set ? "Yes" : "No");
}

static void print_bit_flag_warn(const char *name, UINT32 value, UINT32 mask,
                                const char *note_if_set)
{
    BOOLEAN set = (value & mask) != 0;
    printf("    " VTZ_DIM "%-40s" VTZ_RESET " %s%s" VTZ_RESET,
           name,
           set ? VTZ_BGREEN : VTZ_DIM,
           set ? "Yes" : "No");
    if (set && note_if_set)
        printf("  " VTZ_VNOTE "(%s)" VTZ_RESET, note_if_set);
    printf("\n");
}

/* ================================================================
 * Driver Communication
 * ================================================================ */

static BOOL driver_read_msr(HANDLE hDriver, UINT32 msr_addr, UINT64 *value)
{
    VTLZERO_MSR_REQUEST req = {0};
    DWORD               bytes_returned = 0;

    if (hDriver == INVALID_HANDLE_VALUE || hDriver == NULL)
        return FALSE;

    req.msr_address = msr_addr;

    if (!DeviceIoControl(hDriver,
                         IOCTL_VTLZERO_READ_MSR,
                         &req, sizeof(req),
                         &req, sizeof(req),
                         &bytes_returned, NULL))
    {
        return FALSE;
    }

    if (bytes_returned < sizeof(req))
        return FALSE;

    *value = req.msr_value;
    return TRUE;
}

static BOOL driver_get_hypercall_page(HANDLE hDriver,
                                      VTLZERO_HCALL_PAGE_INFO *info)
{
    DWORD bytes_returned = 0;

    if (hDriver == INVALID_HANDLE_VALUE || hDriver == NULL)
        return FALSE;

    memset(info, 0, sizeof(*info));

    if (!DeviceIoControl(hDriver,
                         IOCTL_VTLZERO_GET_HCALL_PAGE,
                         NULL, 0,
                         info, sizeof(*info),
                         &bytes_returned, NULL))
    {
        return FALSE;
    }

    return (bytes_returned >= sizeof(*info));
}

static BOOL driver_get_vp_index(HANDLE hDriver, UINT32 *vp_index)
{
    DWORD bytes_returned = 0;
    UINT32 idx = 0;

    if (hDriver == INVALID_HANDLE_VALUE || hDriver == NULL)
        return FALSE;

    if (!DeviceIoControl(hDriver,
                         IOCTL_VTLZERO_GET_VP_INDEX,
                         NULL, 0,
                         &idx, sizeof(idx),
                         &bytes_returned, NULL))
    {
        return FALSE;
    }

    if (bytes_returned < sizeof(idx))
        return FALSE;

    *vp_index = idx;
    return TRUE;
}

/* ================================================================
 * Phase 1: Hyper-V Detection (CPUID 0x40000000)
 *
 * Returns TRUE if running under Hyper-V.
 * ================================================================ */

static BOOL detect_hyperv(void)
{
    CPUID_RESULT r;
    char         vendor[13];
    UINT32       max_leaf;

    print_section("Phase 1: Hyper-V Detection");

    cpuid_query(HV_CPUID_VENDOR_AND_MAX_LEAF, &r);

    max_leaf = r.eax;

    /* Reconstruct vendor string from EBX, ECX, EDX */
    memcpy(vendor + 0, &r.ebx, 4);
    memcpy(vendor + 4, &r.ecx, 4);
    memcpy(vendor + 8, &r.edx, 4);
    vendor[12] = '\0';

    print_field("CPUID Leaf 0x40000000:", VTZ_VNOTE "max_leaf=0x%08X" VTZ_RESET, max_leaf);
    print_field("Hypervisor Vendor ID:", VTZ_VALUE "%s" VTZ_RESET, vendor);

    /* Check for Microsoft Hv signature */
    if (r.ebx == HV_CPUID_SIGNATURE_EBX &&
        r.ecx == HV_CPUID_SIGNATURE_ECX &&
        r.edx == HV_CPUID_SIGNATURE_EDX)
    {
        printf(VTZ_OK "Hyper-V detected: vendor signature matches \"Microsoft Hv\"\n");
        print_field("Max hypervisor CPUID leaf:", VTZ_VALUE "0x%08X" VTZ_RESET, max_leaf);
        return TRUE;
    }

    /* Not Hyper-V but some hypervisor is present */
    if (max_leaf >= 0x40000000) {
        printf(VTZ_WARN "Hypervisor detected but vendor is not Microsoft Hyper-V\n");
        printf(VTZ_INFO "Vendor: \"%s\" (expected \"Microsoft Hv\")\n", vendor);
        return FALSE;
    }

    printf(VTZ_FAIL "No hypervisor detected (CPUID leaf 0x40000000 returned 0)\n");
    return FALSE;
}

/* ================================================================
 * Phase 2: Hyper-V Version Identification (CPUID 0x40000001-0x40000002)
 * ================================================================ */

static void enumerate_version(void)
{
    CPUID_RESULT r;
    char         sig[5];

    print_section("Phase 2: Hyper-V Version Identification");

    /* Leaf 0x40000001: Interface identification */
    cpuid_query(HV_CPUID_INTERFACE_IDENTIFICATION, &r);

    memcpy(sig, &r.eax, 4);
    sig[4] = '\0';

    print_field("Interface Signature (EAX):", VTZ_VALUE "0x%08X (\"%s\")" VTZ_RESET,
                r.eax, sig);

    if (r.eax == HV_INTERFACE_SIGNATURE) {
        printf(VTZ_OK "Hyper-V interface version: Hv#1 (standard TLFS interface)\n");
    } else {
        printf(VTZ_WARN "Non-standard interface signature: 0x%08X\n", r.eax);
    }

    print_field("Reserved (EBX):", VTZ_DIM "0x%08X" VTZ_RESET, r.ebx);

    /* Leaf 0x40000002: Version identification */
    cpuid_query(HV_CPUID_VERSION_IDENTIFICATION, &r);

    print_subsection("Hypervisor Version (Leaf 0x40000002):");

    print_field("Build Number:", VTZ_VALUE "%u" VTZ_RESET, r.eax);
    print_field("Major Version:", VTZ_VALUE "%u" VTZ_RESET, (r.ebx >> 16) & 0xFFFF);
    print_field("Minor Version:", VTZ_VALUE "%u" VTZ_RESET, r.ebx & 0xFFFF);
    print_field("Service Pack:", VTZ_VALUE "%u" VTZ_RESET, r.ecx);
    print_field("Service Branch:", VTZ_VALUE "%u" VTZ_RESET, (r.edx >> 24) & 0xFF);
    print_field("Service Number:", VTZ_VALUE "%u" VTZ_RESET, r.edx & 0x00FFFFFF);
}

/* ================================================================
 * Phase 3: Feature Identification (CPUID 0x40000003)
 * ================================================================ */

static void enumerate_features(void)
{
    CPUID_RESULT r;

    print_section("Phase 3: Hyper-V Feature Identification");

    cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);

    printf("  " VTZ_DIM "Raw: EAX=0x%08X EBX=0x%08X ECX=0x%08X EDX=0x%08X"
           VTZ_RESET "\n\n", r.eax, r.ebx, r.ecx, r.edx);

    /* EAX: Partition privilege flags */
    print_subsection("Partition Privileges (EAX):");

    print_bit_flag("AccessVpRunTimeReg",           r.eax, HV_FEATURE_PRIV_VP_RUNTIME);
    print_bit_flag("AccessPartitionReferenceCounter", r.eax, HV_FEATURE_PRIV_TIME_REF_COUNT);
    print_bit_flag("AccessSynicRegs",              r.eax, HV_FEATURE_PRIV_SYNIC_TIMERS);
    print_bit_flag("AccessApicFrequencyReg",       r.eax, HV_FEATURE_PRIV_APIC_FREQUENCY);
    print_bit_flag_warn("CreatePartitions",        r.eax, HV_FEATURE_PRIV_CREATE_PARTITIONS,
                        "root partition");
    print_bit_flag("AccessPartitionId",            r.eax, HV_FEATURE_PRIV_ACCESS_PARTITION_ID);
    print_bit_flag("AccessMemoryPool",             r.eax, HV_FEATURE_PRIV_ACCESS_MEMORY_POOL);
    print_bit_flag("AdjustMessageBuffers",         r.eax, HV_FEATURE_PRIV_ADJUST_MSG_BUFFERS);
    print_bit_flag("PostMessages",                 r.eax, HV_FEATURE_PRIV_POST_MESSAGES);
    print_bit_flag("SignalEvents",                 r.eax, HV_FEATURE_PRIV_SIGNAL_EVENTS);
    print_bit_flag("CreatePort",                   r.eax, HV_FEATURE_PRIV_CREATE_PORT);
    print_bit_flag("ConnectPort",                  r.eax, HV_FEATURE_PRIV_CONNECT_PORT);
    print_bit_flag("AccessStats",                  r.eax, HV_FEATURE_PRIV_ACCESS_STATS);
    print_bit_flag_warn("Debugging",               r.eax, HV_FEATURE_PRIV_DEBUGGING,
                        "debug access");
    print_bit_flag("CpuManagement",                r.eax, HV_FEATURE_PRIV_CPU_MANAGEMENT);
    print_bit_flag("ConfigureProfiler",            r.eax, HV_FEATURE_PRIV_CONFIGURE_PROFILER);
    print_bit_flag("EnableExpandedStackWalk",      r.eax, HV_FEATURE_PRIV_ENABLE_EXPANDED_STACKWALK);
    print_bit_flag_warn("AccessVsm",               r.eax, HV_FEATURE_PRIV_ACCESS_VSM,
                        "VTL management");
    print_bit_flag("AccessVpRegisters",            r.eax, HV_FEATURE_PRIV_ACCESS_VP_REGISTERS);
    print_bit_flag("ExtendedHypercalls",           r.eax, HV_FEATURE_PRIV_EXTENDED_HYPERCALLS);
    print_bit_flag("StartVirtualProcessor",        r.eax, HV_FEATURE_PRIV_START_VP);

    /* EBX: Feature flags */
    print_subsection("Feature Availability Flags (EBX):");

    print_bit_flag("MWAIT Available",              r.ebx, HV_FEATURE_FLAG_MWAIT);
    print_bit_flag("Guest Debugging",              r.ebx, HV_FEATURE_FLAG_GUEST_DEBUGGING);
    print_bit_flag("Performance Monitor",          r.ebx, HV_FEATURE_FLAG_PERF_MONITOR);
    print_bit_flag("Physical CPU Dynamic Partitioning", r.ebx, HV_FEATURE_FLAG_PHYS_CPU_DYN_PART);
    print_bit_flag("XMM Fast Hypercall Input",     r.ebx, HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL);
    print_bit_flag("Virtual Guest Idle",           r.ebx, HV_FEATURE_FLAG_GUEST_IDLE);
    print_bit_flag("Hypervisor Sleep State",       r.ebx, HV_FEATURE_FLAG_HYPERVISOR_SLEEP);
    print_bit_flag("NUMA Distance Query",          r.ebx, HV_FEATURE_FLAG_NUMA_DISTANCE);
    print_bit_flag("Timer Frequency Available",    r.ebx, HV_FEATURE_FLAG_TIMER_FREQ);
    print_bit_flag("Inject Synthetic MC Exceptions", r.ebx, HV_FEATURE_FLAG_INJECT_SYNTH_MC);
    print_bit_flag("Guest Crash MSRs",             r.ebx, HV_FEATURE_FLAG_GUEST_CRASH_MSRS);
    print_bit_flag("Debug MSRs",                   r.ebx, HV_FEATURE_FLAG_DEBUG_MSRS);
    print_bit_flag("NPIEP (Non-Privileged Instr Exec Prevention)",
                                                   r.ebx, HV_FEATURE_FLAG_NPIEP);
    print_bit_flag("Disable Hypervisor Available",  r.ebx, HV_FEATURE_FLAG_DISABLE_HYPERVISOR);
    print_bit_flag("Extended GVA Ranges for TLB Flush", r.ebx, HV_FEATURE_FLAG_EXTENDED_GVA_RANGES);
    print_bit_flag("XMM Fast Hypercall Output",    r.ebx, HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL_OUTPUT);
    print_bit_flag("SINTx Polling Mode",           r.ebx, HV_FEATURE_FLAG_SINT_POLLING);
    print_bit_flag("Hypercall MSR Lock",           r.ebx, HV_FEATURE_FLAG_HYPERCALL_MSR_LOCK);
    print_bit_flag("Direct Synthetic Timers",      r.ebx, HV_FEATURE_FLAG_DIRECT_SYNTH_TIMERS);
    print_bit_flag("PAT Register Available",       r.ebx, HV_FEATURE_FLAG_PAT_REGISTER);
    print_bit_flag("BNDCFGS Register Available",   r.ebx, HV_FEATURE_FLAG_BNDCFGS_REGISTER);
    print_bit_flag("Synthetic Time Unhalted Timer", r.ebx, HV_FEATURE_FLAG_SYNTH_TIME_UNHALTED);
    print_bit_flag("Extended Hypercall Buffer",    r.ebx, HV_FEATURE_FLAG_EXTENDED_HYPERCALL_BUF);

    /* ECX: Power management, isolation */
    print_subsection("Power and Isolation (ECX):");

    printf("    " VTZ_DIM "%-40s" VTZ_RESET " " VTZ_VALUE "%u" VTZ_RESET "\n",
           "Max Processor Power State (C-state)", r.ecx & 0xF);
    print_bit_flag("HPET Required for C3",         r.ecx, (1U << 4));

    /* EDX: Misc capabilities */
    print_subsection("Miscellaneous Capabilities (EDX):");

    print_bit_flag("MWAIT Available (deprecated)",  r.edx, HV_FEATURE_CPU_MWAIT_DEPRECATED);
    print_bit_flag("Guest Debugging Available",    r.edx, HV_FEATURE_CPU_GUEST_DEBUGGING_AVAIL);
    print_bit_flag("Performance Monitor Available", r.edx, HV_FEATURE_CPU_PERFORMANCE_MON);
}

/* ================================================================
 * Phase 4: Enlightenment Recommendations (CPUID 0x40000004)
 * ================================================================ */

static void enumerate_enlightenments(void)
{
    CPUID_RESULT r;

    print_section("Phase 4: Enlightenment Recommendations");

    cpuid_query(HV_CPUID_ENLIGHTENMENT_RECS, &r);

    printf("  " VTZ_DIM "Raw: EAX=0x%08X EBX=0x%08X" VTZ_RESET "\n\n",
           r.eax, r.ebx);

    print_subsection("Recommended Enlightenments (EAX):");

    print_bit_flag("Use Hypercall for AS Switching",    r.eax, HV_ENLIGHTEN_USE_HYPERCALL_SWITCHING);
    print_bit_flag("Use Hypercall for Local TLB Flush", r.eax, HV_ENLIGHTEN_USE_HCALL_LOCAL_TLB_FLUSH);
    print_bit_flag("Use Hypercall for Remote TLB Flush", r.eax, HV_ENLIGHTEN_USE_HCALL_REMOTE_TLB_FLUSH);
    print_bit_flag("Use MSRs for APIC Access",          r.eax, HV_ENLIGHTEN_USE_APIC_MSRS);
    print_bit_flag("Use Hypervisor Reset Register",     r.eax, HV_ENLIGHTEN_USE_HV_RESET_REG);
    print_bit_flag("Use Relaxed Timing",                r.eax, HV_ENLIGHTEN_USE_RELAXED_TIMING);
    print_bit_flag("Use DMA Remapping",                 r.eax, HV_ENLIGHTEN_USE_DMA_REMAPPING);
    print_bit_flag("Use Interrupt Remapping",           r.eax, HV_ENLIGHTEN_USE_INTERRUPT_REMAPPING);
    print_bit_flag("Use x2APIC MSRs",                   r.eax, HV_ENLIGHTEN_USE_X2APIC_MSRS);
    print_bit_flag("Deprecate Auto-EOI",                r.eax, HV_ENLIGHTEN_DEPRECATE_AUTO_EOI);
    print_bit_flag("Use Synthetic Cluster IPI",         r.eax, HV_ENLIGHTEN_USE_SYNTH_CLUSTER_IPI);
    print_bit_flag("Use Extended Processor Masks",       r.eax, HV_ENLIGHTEN_USE_EX_PROC_MASKS);
    print_bit_flag_warn("Nested Hypervisor",            r.eax, HV_ENLIGHTEN_NESTED_HYPERV,
                        "nested virt active");
    print_bit_flag("Use Int for MBEC (Mode-Based Exec Control)",
                                                        r.eax, HV_ENLIGHTEN_USE_INT_MBEC);
    print_bit_flag("Use Enlightened VMCS",              r.eax, HV_ENLIGHTEN_USE_VMCS_ENLIGHTENMENTS);
    print_bit_flag("Use Synced Timeline",               r.eax, HV_ENLIGHTEN_USE_SYNCED_TIMELINE);
    print_bit_flag("Use Direct Local Flush Entire",     r.eax, HV_ENLIGHTEN_USE_DIRECT_LOCAL_FLUSH);

    /* EBX: Spinlock retry count recommendation */
    print_field("Recommended Spinlock Retries:", VTZ_VALUE "0x%08X (%u)" VTZ_RESET,
                r.ebx, r.ebx);
}

/* ================================================================
 * Phase 5: Implementation Limits (CPUID 0x40000005)
 * ================================================================ */

static void enumerate_limits(void)
{
    CPUID_RESULT r;

    print_section("Phase 5: Implementation Limits");

    cpuid_query(HV_CPUID_IMPLEMENTATION_LIMITS, &r);

    print_field("Max Virtual Processors:", VTZ_VALUE "%u" VTZ_RESET, r.eax);
    print_field("Max Logical Processors:", VTZ_VALUE "%u" VTZ_RESET, r.ebx);
    print_field("Max Physical Interrupt Vectors:", VTZ_VALUE "%u" VTZ_RESET, r.ecx);
}

/* ================================================================
 * Phase 6: Implementation Hardware Features (CPUID 0x40000006)
 * ================================================================ */

static void enumerate_hardware(void)
{
    CPUID_RESULT r;

    print_section("Phase 6: Implementation Hardware Features");

    cpuid_query(HV_CPUID_IMPLEMENTATION_HARDWARE, &r);

    printf("  " VTZ_DIM "Raw: EAX=0x%08X" VTZ_RESET "\n\n", r.eax);

    print_subsection("Hardware Features Exposed (EAX):");

    print_bit_flag("APIC Overlay Assist",           r.eax, HV_HW_APIC_OVERLAY);
    print_bit_flag("MSR Bitmaps",                   r.eax, HV_HW_MSR_BITMAPS);
    print_bit_flag("Architectural Performance Counters", r.eax, HV_HW_ARCH_PERF_COUNTERS);
    print_bit_flag_warn("Second-Level Address Translation (SLAT)",
                        r.eax, HV_HW_SLAT, "EPT/NPT");
    print_bit_flag("DMA Remapping",                 r.eax, HV_HW_DMA_REMAPPING);
    print_bit_flag("Interrupt Remapping",           r.eax, HV_HW_INTERRUPT_REMAPPING);
    print_bit_flag("Memory Patrol Scrubber",        r.eax, HV_HW_MEMPATROL_SCRUBBER);
    print_bit_flag("DMA Protection",                r.eax, HV_HW_DMA_PROTECTION);
    print_bit_flag("HPET Requested",                r.eax, HV_HW_HPET_REQUESTED);
    print_bit_flag("Synthetic Timers Volatile",     r.eax, HV_HW_STIMER_VOLATILE);
}

/* ================================================================
 * Phase 7: Hypercall Calling Convention Documentation
 * ================================================================ */

static void document_calling_convention(void)
{
    CPUID_RESULT r;
    int          cpu_info[4] = {0};

    print_section("Phase 7: Hypercall Calling Convention (x64)");

    printf("  " VTZ_LABEL "The x64 hypercall calling convention:" VTZ_RESET "\n\n");

    printf("    " VTZ_BCYAN "Register" VTZ_RESET "    " VTZ_LABEL "Purpose" VTZ_RESET "\n");
    printf("    " VTZ_DIM "--------    -------" VTZ_RESET "\n");
    printf("    " VTZ_VALUE "RCX" VTZ_RESET "         Hypercall Input Value\n");
    printf("                " VTZ_DIM "(call code, fast bit, rep count, nested)" VTZ_RESET "\n");
    printf("    " VTZ_VALUE "RDX" VTZ_RESET "         Input Parameters GPA\n");
    printf("                " VTZ_DIM "(guest physical address of input page)" VTZ_RESET "\n");
    printf("    " VTZ_VALUE "R8" VTZ_RESET "          Output Parameters GPA\n");
    printf("                " VTZ_DIM "(guest physical address of output page)" VTZ_RESET "\n");
    printf("    " VTZ_VALUE "RAX" VTZ_RESET "         Result Value (return)\n");
    printf("                " VTZ_DIM "(status code and reps completed)" VTZ_RESET "\n\n");

    /* Determine CPU vendor to show correct instruction */
    __cpuid(cpu_info, 0);

    /*
     * Check vendor: Intel uses VMCALL, AMD uses VMMCALL.
     * The hypercall page contains the correct instruction
     * automatically, so callers just jump into the page.
     */
    if (cpu_info[1] == 0x756E6547 &&   /* "Genu" */
        cpu_info[3] == 0x49656E69 &&   /* "ineI" */
        cpu_info[2] == 0x6C65746E)     /* "ntel" */
    {
        printf(VTZ_INFO "CPU Vendor: " VTZ_VALUE "Intel" VTZ_RESET "\n");
        printf(VTZ_INFO "Hypercall Instruction: " VTZ_VALUE "VMCALL" VTZ_RESET
               " (opcode: 0F 01 C1)\n");
    }
    else if (cpu_info[1] == 0x68747541 &&  /* "Auth" */
             cpu_info[3] == 0x69746E65 &&  /* "enti" */
             cpu_info[2] == 0x444D4163)    /* "cAMD" */
    {
        printf(VTZ_INFO "CPU Vendor: " VTZ_VALUE "AMD" VTZ_RESET "\n");
        printf(VTZ_INFO "Hypercall Instruction: " VTZ_VALUE "VMMCALL" VTZ_RESET
               " (opcode: 0F 01 D9)\n");
    }
    else
    {
        printf(VTZ_WARN "Unknown CPU vendor, cannot determine instruction\n");
    }

    printf("\n");
    printf("  " VTZ_LABEL "Hypercall Input Value Layout (RCX):" VTZ_RESET "\n\n");
    printf("    " VTZ_DIM "Bits 15:0 " VTZ_RESET "  Call Code (hypercall number)\n");
    printf("    " VTZ_DIM "Bit  16   " VTZ_RESET "  Fast flag (1=register params, 0=memory)\n");
    printf("    " VTZ_DIM "Bits 26:17" VTZ_RESET "  Variable header size (QWORDs)\n");
    printf("    " VTZ_DIM "Bit  31   " VTZ_RESET "  Nested flag\n");
    printf("    " VTZ_DIM "Bits 43:32" VTZ_RESET "  Rep count\n");
    printf("    " VTZ_DIM "Bits 55:48" VTZ_RESET "  Rep start index\n\n");

    /* XMM fast hypercall info */
    cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);

    if (r.ebx & HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL) {
        printf(VTZ_OK "XMM Fast Hypercall Input supported\n");
        printf(VTZ_DETAIL "XMM0-XMM5 can carry input parameters for fast hypercalls\n");
    }
    if (r.ebx & HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL_OUTPUT) {
        printf(VTZ_OK "XMM Fast Hypercall Output supported\n");
        printf(VTZ_DETAIL "XMM0-XMM5 can carry output parameters for fast hypercalls\n");
    }
}

/* ================================================================
 * Phase 8: Synthetic MSR Enumeration (via driver)
 * ================================================================ */

/*
 * Table of Hyper-V synthetic MSRs to enumerate.
 * The driver reads each one; failures indicate the MSR is
 * either not accessible from VTL0 or not implemented.
 */
static const HV_MSR_DESC g_hv_msrs[] = {
    {
        HV_X64_MSR_GUEST_OS_ID,
        "HV_X64_MSR_GUEST_OS_ID",
        "Guest OS identity register",
        FALSE
    },
    {
        HV_X64_MSR_HYPERCALL,
        "HV_X64_MSR_HYPERCALL",
        "Hypercall page enable and GPA",
        FALSE
    },
    {
        HV_X64_MSR_VP_INDEX,
        "HV_X64_MSR_VP_INDEX",
        "Virtual processor index (current VP)",
        FALSE
    },
    {
        HV_X64_MSR_VP_RUNTIME,
        "HV_X64_MSR_VP_RUNTIME",
        "Virtual processor runtime (100ns units)",
        FALSE
    },
    {
        HV_X64_MSR_TIME_REF_COUNT,
        "HV_X64_MSR_TIME_REF_COUNT",
        "Partition reference time counter (100ns)",
        FALSE
    },
    {
        HV_X64_MSR_REFERENCE_TSC,
        "HV_X64_MSR_REFERENCE_TSC",
        "Reference TSC page GPA",
        FALSE
    },
    {
        HV_X64_MSR_TSC_FREQUENCY,
        "HV_X64_MSR_TSC_FREQUENCY",
        "TSC frequency in Hz",
        FALSE
    },
    {
        HV_X64_MSR_APIC_FREQUENCY,
        "HV_X64_MSR_APIC_FREQUENCY",
        "APIC frequency in Hz",
        FALSE
    },
    {
        HV_X64_MSR_SCONTROL,
        "HV_X64_MSR_SCONTROL",
        "SynIC control register",
        FALSE
    },
    {
        HV_X64_MSR_SVERSION,
        "HV_X64_MSR_SVERSION",
        "SynIC version register",
        FALSE
    },
    {
        HV_X64_MSR_SIEFP,
        "HV_X64_MSR_SIEFP",
        "SynIC event flags page GPA",
        FALSE
    },
    {
        HV_X64_MSR_SIMP,
        "HV_X64_MSR_SIMP",
        "SynIC message page GPA",
        FALSE
    },
    {
        HV_X64_MSR_EOM,
        "HV_X64_MSR_EOM",
        "SynIC end of message register",
        FALSE
    },
    {
        HV_X64_MSR_STIMER0_CONFIG,
        "HV_X64_MSR_STIMER0_CONFIG",
        "Synthetic timer 0 configuration",
        FALSE
    },
    {
        HV_X64_MSR_CRASH_P0,
        "HV_X64_MSR_CRASH_P0",
        "Guest crash parameter 0",
        FALSE
    },
    {
        HV_X64_MSR_CRASH_CTL,
        "HV_X64_MSR_CRASH_CTL",
        "Guest crash notification control",
        FALSE
    },
    {
        HV_X64_MSR_REENLIGHTENMENT_CONTROL,
        "HV_X64_MSR_REENLIGHTENMENT_CONTROL",
        "Re-enlightenment control (live migration)",
        FALSE
    },
    {
        HV_X64_MSR_TSC_EMULATION_CONTROL,
        "HV_X64_MSR_TSC_EMULATION_CONTROL",
        "TSC emulation control",
        FALSE
    },
    {
        HV_X64_MSR_TSC_EMULATION_STATUS,
        "HV_X64_MSR_TSC_EMULATION_STATUS",
        "TSC emulation status",
        FALSE
    },
    {
        HV_X64_MSR_NESTED_CONTROL,
        "HV_X64_MSR_NESTED_CONTROL",
        "Nested virtualization control",
        TRUE
    },
};

#define HV_MSR_COUNT (sizeof(g_hv_msrs) / sizeof(g_hv_msrs[0]))

static void enumerate_msrs(HANDLE hDriver)
{
    UINT64  value;
    UINT32  i;
    UINT32  read_count = 0;
    UINT32  fail_count = 0;

    print_section("Phase 8: Hyper-V Synthetic MSR Enumeration");

    if (hDriver == INVALID_HANDLE_VALUE || hDriver == NULL) {
        printf(VTZ_FAIL "Driver not loaded, cannot read MSRs.\n");
        printf(VTZ_INFO "Load vtlzero_drv.sys to enable MSR enumeration.\n");
        return;
    }

    printf("  " VTZ_LABEL "%-42s %-10s %s" VTZ_RESET "\n",
           "MSR Name", "Address", "Value");
    printf("  " VTZ_DIM
           "----------------------------------------------"
           "-----------------------------" VTZ_RESET "\n");

    for (i = 0; i < HV_MSR_COUNT; i++) {
        const HV_MSR_DESC *m = &g_hv_msrs[i];

        printf("  " VTZ_LABEL "%-42s" VTZ_RESET " " VTZ_BCYAN "0x%08X" VTZ_RESET " ",
               m->name, m->msr_address);

        if (driver_read_msr(hDriver, m->msr_address, &value)) {
            printf(VTZ_VALUE "0x%016llX" VTZ_RESET, (unsigned long long)value);
            read_count++;
        } else {
            printf(VTZ_VWARN "READ FAILED" VTZ_RESET);
            fail_count++;
        }
        printf("\n");

        printf("    " VTZ_DIM "%s" VTZ_RESET "\n", m->description);
    }

    printf("\n");
    printf(VTZ_INFO "MSR read results: "
           VTZ_BGREEN "%u" VTZ_RESET " succeeded, "
           VTZ_BRED "%u" VTZ_RESET " failed\n",
           read_count, fail_count);

    /* Decode specific MSRs if readable */

    /* Guest OS ID decode */
    if (driver_read_msr(hDriver, HV_X64_MSR_GUEST_OS_ID, &value) && value != 0) {
        UINT16 vendor   = (UINT16)((value & HV_GUEST_OS_VENDOR_MASK) >> HV_GUEST_OS_VENDOR_SHIFT);
        UINT8  os_type  = (UINT8)((value & HV_GUEST_OS_TYPE_MASK) >> HV_GUEST_OS_TYPE_SHIFT);
        UINT8  os_major = (UINT8)((value & HV_GUEST_OS_MAJOR_MASK) >> HV_GUEST_OS_MAJOR_SHIFT);
        UINT8  os_minor = (UINT8)((value & HV_GUEST_OS_MINOR_MASK) >> HV_GUEST_OS_MINOR_SHIFT);
        UINT8  svc_ver  = (UINT8)((value & HV_GUEST_OS_SERVICE_MASK) >> HV_GUEST_OS_SERVICE_SHIFT);
        UINT16 build    = (UINT16)(value & HV_GUEST_OS_BUILD_MASK);

        print_subsection("Guest OS ID Decode:");

        const char *vendor_str = "Unknown";
        if (vendor == HV_GUEST_OS_VENDOR_MICROSOFT) vendor_str = "Microsoft";
        else if (vendor == HV_GUEST_OS_VENDOR_HPUX) vendor_str = "HP-UX";
        else if (vendor == HV_GUEST_OS_VENDOR_LINUX) vendor_str = "Linux";

        print_field("OS Vendor:", VTZ_VALUE "%s (0x%04X)" VTZ_RESET, vendor_str, vendor);
        print_field("OS Type:", VTZ_VALUE "0x%02X" VTZ_RESET, os_type);
        print_field("Version:", VTZ_VALUE "%u.%u (SP%u)" VTZ_RESET, os_major, os_minor, svc_ver);
        print_field("Build:", VTZ_VALUE "%u" VTZ_RESET, build);
    }

    /* VP Index */
    {
        UINT32 vp_idx;
        if (driver_get_vp_index(hDriver, &vp_idx)) {
            print_subsection("Virtual Processor Index:");
            print_field("Current VP Index:", VTZ_VALUE "%u" VTZ_RESET, vp_idx);
        }
    }

    /* Reference TSC decode */
    if (driver_read_msr(hDriver, HV_X64_MSR_REFERENCE_TSC, &value)) {
        BOOLEAN reftsc_en = (value & HV_MSR_REFTSC_ENABLE) != 0;
        UINT64  reftsc_gpa = value & HV_MSR_REFTSC_GPA_MASK;

        print_subsection("Reference TSC Page:");
        print_field("Enabled:", "%s%s" VTZ_RESET,
                    reftsc_en ? VTZ_BGREEN : VTZ_BRED,
                    reftsc_en ? "Yes" : "No");
        if (reftsc_en) {
            print_field("TSC Page GPA:", VTZ_VALUE "0x%016llX" VTZ_RESET,
                        (unsigned long long)reftsc_gpa);
        }
    }
}

/* ================================================================
 * Phase 9: Hypercall Page Analysis (via driver)
 * ================================================================ */

static void analyze_hypercall_page(HANDLE hDriver)
{
    VTLZERO_HCALL_PAGE_INFO info;

    print_section("Phase 9: Hypercall Page Analysis");

    if (hDriver == INVALID_HANDLE_VALUE || hDriver == NULL) {
        printf(VTZ_FAIL "Driver not loaded, cannot query hypercall page.\n");
        printf(VTZ_INFO "Load vtlzero_drv.sys to enable hypercall page analysis.\n");

        /* Still try to get info from CPUID */
        CPUID_RESULT r;
        cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);

        if (r.eax & HV_FEATURE_PRIV_ACCESS_VSM) {
            printf(VTZ_WARN "VSM access privilege is advertised via CPUID\n");
            printf(VTZ_DETAIL "VTL management hypercalls may be restricted to VTL1+\n");
        }
        return;
    }

    if (!driver_get_hypercall_page(hDriver, &info)) {
        printf(VTZ_FAIL "Failed to query hypercall page info from driver\n");
        return;
    }

    print_field("Raw MSR Value:", VTZ_VALUE "0x%016llX" VTZ_RESET,
                (unsigned long long)info.hypercall_msr_value);
    print_field("Hypercall Page Enabled:", "%s%s" VTZ_RESET,
                info.enabled ? VTZ_BGREEN : VTZ_BRED,
                info.enabled ? "Yes" : "No");
    print_field("Hypercall MSR Locked:", "%s%s" VTZ_RESET,
                info.locked ? VTZ_BYELLOW : VTZ_BGREEN,
                info.locked ? "Yes (immutable)" : "No");

    if (info.enabled) {
        print_field("Hypercall Page GPA:", VTZ_VNOTE "0x%016llX" VTZ_RESET,
                    (unsigned long long)info.page_gpa);
        printf("\n");
        printf(VTZ_OK "Hypercall page is mapped at physical address "
               VTZ_VNOTE "0x%llX" VTZ_RESET "\n",
               (unsigned long long)info.page_gpa);
        printf(VTZ_INFO "The page contains the VMCALL/VMMCALL stub for this processor\n");
        printf(VTZ_INFO "Callers jump into this page to invoke hypercalls\n");
    } else {
        printf(VTZ_FAIL "Hypercall page is not enabled\n");
        printf(VTZ_DETAIL "The hypervisor has not set up the hypercall page for this partition\n");
    }

    if (info.locked) {
        printf(VTZ_WARN "MSR is locked: the hypercall page GPA cannot be modified\n");
    }
}

/* ================================================================
 * Phase 10: Known Hypercall Enumeration
 *
 * Documents all known hypercalls by category and indicates
 * VTL0 accessibility based on partition privilege flags.
 * ================================================================ */

static const HV_HYPERCALL_DESC g_hypercall_table[] = {
    /* VTL Management */
    { HvCallEnablePartitionVtl,     "HvCallEnablePartitionVtl",     HV_CAT_VTL_MANAGEMENT,       TRUE,
      "Enable a VTL for a partition" },
    { HvCallEnableVpVtl,            "HvCallEnableVpVtl",            HV_CAT_VTL_MANAGEMENT,       TRUE,
      "Enable a VTL for a virtual processor" },
    { HvCallVtlCall,                "HvCallVtlCall",                HV_CAT_VTL_MANAGEMENT,       FALSE,
      "Transition from lower VTL to higher VTL" },
    { HvCallVtlReturn,              "HvCallVtlReturn",              HV_CAT_VTL_MANAGEMENT,       TRUE,
      "Return from higher VTL to lower VTL (VTL1+ only)" },
    { HvCallModifyVtlProtectionMask, "HvCallModifyVtlProtectionMask", HV_CAT_VTL_MANAGEMENT,     TRUE,
      "Modify VTL memory protection attributes" },
    { HvCallQueryVtlProtectionMask, "HvCallQueryVtlProtectionMask", HV_CAT_VTL_MANAGEMENT,       TRUE,
      "Query VTL memory protection attributes" },

    /* Address Space Management */
    { HvCallSwitchVirtualAddressSpace, "HvCallSwitchVirtualAddressSpace", HV_CAT_ADDRESS_SPACE,   FALSE,
      "Switch the guest virtual address space (CR3)" },
    { HvCallFlushVirtualAddressSpace, "HvCallFlushVirtualAddressSpace", HV_CAT_ADDRESS_SPACE,     FALSE,
      "Flush entire virtual address space TLB" },
    { HvCallFlushVirtualAddressList, "HvCallFlushVirtualAddressList", HV_CAT_ADDRESS_SPACE,       FALSE,
      "Flush specific virtual addresses from TLB" },
    { HvCallFlushVirtualAddressSpaceEx, "HvCallFlushVirtualAddressSpaceEx", HV_CAT_ADDRESS_SPACE, FALSE,
      "Flush VA space with extended processor mask" },
    { HvCallFlushVirtualAddressListEx, "HvCallFlushVirtualAddressListEx", HV_CAT_ADDRESS_SPACE,   FALSE,
      "Flush VA list with extended processor mask" },
    { HvCallTranslateVirtualAddress, "HvCallTranslateVirtualAddress", HV_CAT_ADDRESS_SPACE,       TRUE,
      "Translate GVA to GPA via hypervisor" },

    /* Memory Management */
    { HvCallDepositMemory,          "HvCallDepositMemory",          HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Deposit memory pages to hypervisor pool" },
    { HvCallWithdrawMemory,         "HvCallWithdrawMemory",         HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Withdraw memory pages from hypervisor pool" },
    { HvCallGetMemoryBalance,       "HvCallGetMemoryBalance",       HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Query memory deposit/withdrawal balance" },
    { HvCallMapGpaPages,            "HvCallMapGpaPages",            HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Map guest physical address pages" },
    { HvCallUnmapGpaPages,          "HvCallUnmapGpaPages",          HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Unmap guest physical address pages" },
    { HvCallReadGpa,                "HvCallReadGpa",                HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Read from guest physical address" },
    { HvCallWriteGpa,               "HvCallWriteGpa",               HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Write to guest physical address" },
    { HvCallMapSparseGpaPages,      "HvCallMapSparseGpaPages",      HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Map sparse GPA page ranges" },
    { HvCallModifySparseGpaPages,   "HvCallModifySparseGpaPages",   HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Modify attributes of sparse GPA pages" },
    { HvCallPinGpaPageRanges,       "HvCallPinGpaPageRanges",       HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Pin GPA page ranges in physical memory" },
    { HvCallUnpinGpaPageRanges,     "HvCallUnpinGpaPageRanges",     HV_CAT_MEMORY_MANAGEMENT,    TRUE,
      "Unpin previously pinned GPA page ranges" },

    /* Partition Management */
    { HvCallCreatePartition,        "HvCallCreatePartition",        HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Create a new child partition" },
    { HvCallInitializePartition,    "HvCallInitializePartition",    HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Initialize a created partition" },
    { HvCallFinalizePartition,      "HvCallFinalizePartition",      HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Finalize partition setup (ready to run)" },
    { HvCallDeletePartition,        "HvCallDeletePartition",        HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Delete a partition" },
    { HvCallGetPartitionProperty,   "HvCallGetPartitionProperty",   HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Query a partition property" },
    { HvCallSetPartitionProperty,   "HvCallSetPartitionProperty",   HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Set a partition property" },
    { HvCallGetPartitionId,         "HvCallGetPartitionId",         HV_CAT_PARTITION_MANAGEMENT,  FALSE,
      "Get the current partition ID" },
    { HvCallGetNextChildPartition,  "HvCallGetNextChildPartition",  HV_CAT_PARTITION_MANAGEMENT,  TRUE,
      "Enumerate child partitions" },

    /* Virtual Processor Management */
    { HvCallCreateVp,               "HvCallCreateVp",               HV_CAT_VP_MANAGEMENT,         TRUE,
      "Create a virtual processor" },
    { HvCallDeleteVp,               "HvCallDeleteVp",               HV_CAT_VP_MANAGEMENT,         TRUE,
      "Delete a virtual processor" },
    { HvCallGetVpRegisters,         "HvCallGetVpRegisters",         HV_CAT_VP_MANAGEMENT,         FALSE,
      "Read virtual processor registers" },
    { HvCallSetVpRegisters,         "HvCallSetVpRegisters",         HV_CAT_VP_MANAGEMENT,         TRUE,
      "Write virtual processor registers" },
    { HvCallStartVirtualProcessor,  "HvCallStartVirtualProcessor",  HV_CAT_VP_MANAGEMENT,         TRUE,
      "Start a virtual processor execution" },
    { HvCallGetVpIndexFromApicId,   "HvCallGetVpIndexFromApicId",   HV_CAT_VP_MANAGEMENT,         FALSE,
      "Map APIC ID to VP index" },

    /* Interrupt Management */
    { HvCallInstallIntercept,       "HvCallInstallIntercept",       HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Install an intercept handler" },
    { HvCallAssertVirtualInterrupt, "HvCallAssertVirtualInterrupt", HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Assert a virtual interrupt on a VP" },
    { HvCallClearVirtualInterrupt,  "HvCallClearVirtualInterrupt",  HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Clear a pending virtual interrupt" },
    { HvCallSendSyntheticClusterIpi, "HvCallSendSyntheticClusterIpi", HV_CAT_INTERRUPT_MANAGEMENT, FALSE,
      "Send synthetic cluster IPI" },
    { HvCallSendSyntheticClusterIpiEx, "HvCallSendSyntheticClusterIpiEx", HV_CAT_INTERRUPT_MANAGEMENT, FALSE,
      "Send synthetic cluster IPI (extended)" },
    { HvCallMapDeviceInterrupt,     "HvCallMapDeviceInterrupt",     HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Map a device interrupt" },
    { HvCallUnmapDeviceInterrupt,   "HvCallUnmapDeviceInterrupt",   HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Unmap a device interrupt" },
    { HvCallRetargetDeviceInterrupt, "HvCallRetargetDeviceInterrupt", HV_CAT_INTERRUPT_MANAGEMENT, TRUE,
      "Retarget a device interrupt to another VP" },
    { HvCallAssertDeviceInterrupt,  "HvCallAssertDeviceInterrupt",  HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Assert a device interrupt" },
    { HvCallReserveDeviceInterrupt, "HvCallReserveDeviceInterrupt", HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Reserve a device interrupt vector" },
    { HvCallCommitDeviceInterrupt,  "HvCallCommitDeviceInterrupt",  HV_CAT_INTERRUPT_MANAGEMENT,  TRUE,
      "Commit a reserved device interrupt" },

    /* Port and Messaging */
    { HvCallCreatePort,             "HvCallCreatePort",             HV_CAT_PORT_MESSAGING,        TRUE,
      "Create a synthetic port" },
    { HvCallDeletePort,             "HvCallDeletePort",             HV_CAT_PORT_MESSAGING,        TRUE,
      "Delete a synthetic port" },
    { HvCallConnectPort,            "HvCallConnectPort",            HV_CAT_PORT_MESSAGING,        FALSE,
      "Connect to a synthetic port" },
    { HvCallGetPortProperty,        "HvCallGetPortProperty",        HV_CAT_PORT_MESSAGING,        TRUE,
      "Query port properties" },
    { HvCallDisconnectPort,         "HvCallDisconnectPort",         HV_CAT_PORT_MESSAGING,        FALSE,
      "Disconnect from a synthetic port" },
    { HvCallPostMessage,            "HvCallPostMessage",            HV_CAT_PORT_MESSAGING,        FALSE,
      "Post a message to a connection" },
    { HvCallSignalEvent,            "HvCallSignalEvent",            HV_CAT_PORT_MESSAGING,        FALSE,
      "Signal a synthetic event" },
    { HvCallSetPortProperty,        "HvCallSetPortProperty",        HV_CAT_PORT_MESSAGING,        TRUE,
      "Set port property" },

    /* Scheduler */
    { HvCallNotifyLongSpinWait,     "HvCallNotifyLongSpinWait",     HV_CAT_SCHEDULER,             FALSE,
      "Notify hypervisor of long spin wait" },

    /* Debugging */
    { HvCallPostDebugData,          "HvCallPostDebugData",          HV_CAT_DEBUGGING,             TRUE,
      "Post debug data to hypervisor debugger" },
    { HvCallRetrieveDebugData,      "HvCallRetrieveDebugData",      HV_CAT_DEBUGGING,             TRUE,
      "Retrieve debug data from hypervisor" },
    { HvCallResetDebugSession,      "HvCallResetDebugSession",      HV_CAT_DEBUGGING,             TRUE,
      "Reset the debug session" },
    { HvCallOutputDebugCharacter,   "HvCallOutputDebugCharacter",   HV_CAT_DEBUGGING,             TRUE,
      "Output a debug character" },

    /* Diagnostics */
    { HvCallMapStatsPage,           "HvCallMapStatsPage",           HV_CAT_DIAGNOSTICS,           TRUE,
      "Map a statistics page" },
    { HvCallUnmapStatsPage,         "HvCallUnmapStatsPage",         HV_CAT_DIAGNOSTICS,           TRUE,
      "Unmap a statistics page" },
    { HvCallEchoIncrement,          "HvCallEchoIncrement",          HV_CAT_DIAGNOSTICS,           FALSE,
      "Echo a value back incremented (diagnostic)" },
    { HvCallPerfNop,                "HvCallPerfNop",                HV_CAT_DIAGNOSTICS,           FALSE,
      "Performance no-op (latency measurement)" },
    { HvCallPerfNopInput,           "HvCallPerfNopInput",           HV_CAT_DIAGNOSTICS,           FALSE,
      "Performance no-op with input" },
    { HvCallPerfNopOutput,          "HvCallPerfNopOutput",          HV_CAT_DIAGNOSTICS,           FALSE,
      "Performance no-op with output" },
    { HvCallCollectLivedump,        "HvCallCollectLivedump",        HV_CAT_DIAGNOSTICS,           TRUE,
      "Collect a hypervisor live dump" },
    { HvCallDisableHypervisor,      "HvCallDisableHypervisor",      HV_CAT_DIAGNOSTICS,           TRUE,
      "Disable the hypervisor (until reboot)" },

    /* State Management */
    { HvCallSavePartitionState,     "HvCallSavePartitionState",     HV_CAT_STATE_MANAGEMENT,      TRUE,
      "Save partition state for migration" },
    { HvCallRestorePartitionState,  "HvCallRestorePartitionState",  HV_CAT_STATE_MANAGEMENT,      TRUE,
      "Restore partition state from migration" },

    /* Event Logging */
    { HvCallInitializeEventLogBufferGroup, "HvCallInitializeEventLogBufferGroup", HV_CAT_EVENT_LOG, TRUE,
      "Initialize event log buffer group" },
    { HvCallFinalizeEventLogBufferGroup, "HvCallFinalizeEventLogBufferGroup", HV_CAT_EVENT_LOG,     TRUE,
      "Finalize event log buffer group" },
    { HvCallCreateEventLogBuffer,   "HvCallCreateEventLogBuffer",   HV_CAT_EVENT_LOG,             TRUE,
      "Create an event log buffer" },
    { HvCallDeleteEventLogBuffer,   "HvCallDeleteEventLogBuffer",   HV_CAT_EVENT_LOG,             TRUE,
      "Delete an event log buffer" },
    { HvCallMapEventLogBuffer,      "HvCallMapEventLogBuffer",      HV_CAT_EVENT_LOG,             TRUE,
      "Map event log buffer into guest" },
    { HvCallUnmapEventLogBuffer,    "HvCallUnmapEventLogBuffer",    HV_CAT_EVENT_LOG,             TRUE,
      "Unmap event log buffer" },
    { HvCallSetEventLogGroupSources, "HvCallSetEventLogGroupSources", HV_CAT_EVENT_LOG,           TRUE,
      "Set event log group source filter" },
    { HvCallReleaseEventLogBuffer,  "HvCallReleaseEventLogBuffer",  HV_CAT_EVENT_LOG,             TRUE,
      "Release a consumed event log buffer" },
    { HvCallFlushEventLogBuffer,    "HvCallFlushEventLogBuffer",    HV_CAT_EVENT_LOG,             TRUE,
      "Flush event log buffer" },

    /* Processor Management */
    { HvCallAddLogicalProcessor,    "HvCallAddLogicalProcessor",    HV_CAT_PROCESSOR,             TRUE,
      "Hot-add a logical processor" },
    { HvCallRemoveLogicalProcessor, "HvCallRemoveLogicalProcessor", HV_CAT_PROCESSOR,             TRUE,
      "Hot-remove a logical processor" },
    { HvCallQueryNumaDistance,      "HvCallQueryNumaDistance",      HV_CAT_PROCESSOR,             FALSE,
      "Query NUMA node distance" },
};

#define HYPERCALL_TABLE_SIZE (sizeof(g_hypercall_table) / sizeof(g_hypercall_table[0]))

static const char *category_names[] = {
    "VTL Management",
    "Address Space Management",
    "Memory Management",
    "Partition Management",
    "Virtual Processor Management",
    "Interrupt Management",
    "Port and Messaging",
    "Scheduler / Runtime",
    "Debugging",
    "Diagnostics",
    "State Management",
    "Event Logging",
    "Processor Management",
};

static void enumerate_hypercalls(HANDLE hDriver)
{
    CPUID_RESULT r;
    UINT32       priv_flags;
    UINT32       i;
    INT32        current_cat = -1;
    UINT32       vtl0_accessible = 0;
    UINT32       vtl0_restricted = 0;

    print_section("Phase 10: Known Hypercall Enumeration");

    /* Read partition privilege flags to determine VTL0 access */
    cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);
    priv_flags = r.eax;

    printf(VTZ_INFO "Partition Privilege Flags: "
           VTZ_VALUE "0x%08X" VTZ_RESET "\n\n", priv_flags);

    /*
     * Determine VTL0 accessibility:
     *
     * Hypercalls marked vtl_restricted=TRUE typically require
     * either root partition privileges or VTL1+ execution.
     * We cross-reference with the partition's advertised
     * privilege flags.
     */
    BOOLEAN has_vsm       = (priv_flags & HV_FEATURE_PRIV_ACCESS_VSM) != 0;
    BOOLEAN has_create     = (priv_flags & HV_FEATURE_PRIV_CREATE_PARTITIONS) != 0;
    BOOLEAN has_debug      = (priv_flags & HV_FEATURE_PRIV_DEBUGGING) != 0;
    BOOLEAN has_stats      = (priv_flags & HV_FEATURE_PRIV_ACCESS_STATS) != 0;
    BOOLEAN has_post_msg   = (priv_flags & HV_FEATURE_PRIV_POST_MESSAGES) != 0;
    BOOLEAN has_signal_evt = (priv_flags & HV_FEATURE_PRIV_SIGNAL_EVENTS) != 0;
    BOOLEAN has_vp_regs    = (priv_flags & HV_FEATURE_PRIV_ACCESS_VP_REGISTERS) != 0;

    printf("  " VTZ_LABEL "Privilege Context:" VTZ_RESET "\n");
    print_bit_flag("AccessVsm (VTL management)",   priv_flags, HV_FEATURE_PRIV_ACCESS_VSM);
    print_bit_flag("CreatePartitions (root priv)",  priv_flags, HV_FEATURE_PRIV_CREATE_PARTITIONS);
    print_bit_flag("Debugging",                     priv_flags, HV_FEATURE_PRIV_DEBUGGING);
    print_bit_flag("AccessStats",                   priv_flags, HV_FEATURE_PRIV_ACCESS_STATS);
    print_bit_flag("PostMessages",                  priv_flags, HV_FEATURE_PRIV_POST_MESSAGES);
    print_bit_flag("SignalEvents",                  priv_flags, HV_FEATURE_PRIV_SIGNAL_EVENTS);
    print_bit_flag("AccessVpRegisters",             priv_flags, HV_FEATURE_PRIV_ACCESS_VP_REGISTERS);

    printf("\n");

    for (i = 0; i < HYPERCALL_TABLE_SIZE; i++) {
        const HV_HYPERCALL_DESC *hc = &g_hypercall_table[i];

        /* Print category header on change */
        if ((INT32)hc->category != current_cat) {
            current_cat = (INT32)hc->category;
            printf("\n  " VTZ_SECTION "[ %s ]" VTZ_RESET "\n\n", category_names[hc->category]);
        }

        /*
         * Determine VTL0 accessibility based on:
         * 1. Whether the hypercall is VTL-restricted
         * 2. Whether required privilege flags are present
         */
        BOOLEAN accessible = TRUE;
        const char *access_reason = NULL;

        if (hc->vtl_restricted) {
            /* Check specific category privileges */
            switch (hc->category) {
            case HV_CAT_VTL_MANAGEMENT:
                if (!has_vsm) {
                    accessible = FALSE;
                    access_reason = "requires AccessVsm privilege";
                }
                /* HvCallVtlReturn is always VTL1+ only */
                if (hc->call_code == HvCallVtlReturn) {
                    accessible = FALSE;
                    access_reason = "VTL1+ context required";
                }
                break;

            case HV_CAT_PARTITION_MANAGEMENT:
                if (!has_create) {
                    accessible = FALSE;
                    access_reason = "requires CreatePartitions privilege";
                }
                break;

            case HV_CAT_MEMORY_MANAGEMENT:
                if (!has_create) {
                    accessible = FALSE;
                    access_reason = "requires root partition privilege";
                }
                break;

            case HV_CAT_VP_MANAGEMENT:
                if (!has_create && !has_vp_regs) {
                    accessible = FALSE;
                    access_reason = "requires CreatePartitions or AccessVpRegisters";
                }
                break;

            case HV_CAT_INTERRUPT_MANAGEMENT:
                if (!has_create) {
                    accessible = FALSE;
                    access_reason = "requires root partition privilege";
                }
                break;

            case HV_CAT_DEBUGGING:
                if (!has_debug) {
                    accessible = FALSE;
                    access_reason = "requires Debugging privilege";
                }
                break;

            case HV_CAT_DIAGNOSTICS:
                if (!has_stats && !has_create) {
                    accessible = FALSE;
                    access_reason = "requires AccessStats or root privilege";
                }
                break;

            default:
                if (!has_create) {
                    accessible = FALSE;
                    access_reason = "requires root partition privilege";
                }
                break;
            }
        }

        if (accessible)
            vtl0_accessible++;
        else
            vtl0_restricted++;

        /* Print hypercall entry */
        printf("    %s0x%04X%s  %-40s  %s%-12s%s",
               VTZ_BCYAN, hc->call_code, VTZ_RESET,
               hc->name,
               accessible ? VTZ_BGREEN : VTZ_BRED,
               accessible ? "VTL0 OK" : "RESTRICTED",
               VTZ_RESET);

        if (!accessible && access_reason) {
            printf("  " VTZ_DIM "(%s)" VTZ_RESET, access_reason);
        }

        printf("\n");
        printf("           " VTZ_DIM "%s" VTZ_RESET "\n", hc->description);
    }

    /* Summary */
    printf("\n");
    printf(VTZ_INFO "Hypercall Enumeration Summary:\n");
    printf(VTZ_DETAIL "Total known hypercalls: "
           VTZ_VALUE "%u" VTZ_RESET "\n", (UINT32)HYPERCALL_TABLE_SIZE);
    printf(VTZ_DETAIL "Accessible from VTL0:  "
           VTZ_BGREEN "%u" VTZ_RESET "\n", vtl0_accessible);
    printf(VTZ_DETAIL "Restricted (VTL1+/root): "
           VTZ_BRED "%u" VTZ_RESET "\n", vtl0_restricted);

    /* VTL-specific notes */
    printf("\n");
    if (has_vsm) {
        printf(VTZ_WARN "VSM access privilege detected. This partition can "
               "interact with VTL management.\n");
        printf(VTZ_DETAIL "HvCallVtlCall (0x0011) can transition to VTL1 from VTL0.\n");
        printf(VTZ_DETAIL "HvCallVtlReturn (0x0012) is callable only from VTL1+.\n");
        printf(VTZ_DETAIL "HvCallModifyVtlProtectionMask (0x000C) modifies memory protections.\n");
    } else {
        printf(VTZ_OK "No VSM privilege, VTL management hypercalls are restricted.\n");
        printf(VTZ_DETAIL "This is the typical state for a VTL0 guest partition.\n");
    }

    /* Hypercall page note */
    printf("\n");
    printf(VTZ_INFO "To invoke a hypercall from VTL0:\n");
    printf(VTZ_DETAIL "1. Set up RCX with the input value (call code + flags)\n");
    printf(VTZ_DETAIL "2. Set RDX to the GPA of the input parameter page\n");
    printf(VTZ_DETAIL "3. Set R8 to the GPA of the output parameter page\n");
    printf(VTZ_DETAIL "4. CALL into the hypercall page (contains VMCALL/VMMCALL)\n");
    printf(VTZ_DETAIL "5. Result is returned in RAX\n");

    (void)hDriver;  /* used in future for live probing */
}

/* ================================================================
 * Phase 11: VTL0 Attack Surface Assessment
 * ================================================================ */

static void assess_attack_surface(HANDLE hDriver)
{
    CPUID_RESULT r;
    UINT32       priv_flags;
    UINT32       enlightenments;

    print_section("Phase 11: VTL0 Attack Surface Assessment");

    cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);
    priv_flags = r.eax;

    cpuid_query(HV_CPUID_ENLIGHTENMENT_RECS, &r);
    enlightenments = r.eax;

    printf(VTZ_INFO "Analyzing hypercall attack surface from VTL0 perspective\n\n");

    /* 1. VTL call availability */
    if (priv_flags & HV_FEATURE_PRIV_ACCESS_VSM) {
        printf(VTZ_WARN "HvCallVtlCall is AVAILABLE from VTL0\n");
        printf(VTZ_DETAIL "Implication: VTL0 can initiate transitions to VTL1\n");
        printf(VTZ_DETAIL "The VTL call context (register state) is controlled by VTL0\n");
        printf(VTZ_DETAIL "Research: Investigate VTL1 entry point handling of\n");
        printf(VTZ_DETAIL "          attacker-controlled register state from VTL0\n");
    } else {
        printf(VTZ_OK "VTL call not available, VSM access denied from this partition\n");
    }

    /* 2. Hypercall page manipulation */
    printf("\n");
    {
        CPUID_RESULT feat;
        cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &feat);

        if (feat.ebx & HV_FEATURE_FLAG_HYPERCALL_MSR_LOCK) {
            printf(VTZ_INFO "Hypercall MSR lock supported\n");

            if (hDriver != INVALID_HANDLE_VALUE && hDriver != NULL) {
                VTLZERO_HCALL_PAGE_INFO info;
                if (driver_get_hypercall_page(hDriver, &info)) {
                    if (info.locked) {
                        printf(VTZ_OK "Hypercall MSR is locked, page cannot be redirected\n");
                    } else {
                        printf(VTZ_WARN "Hypercall MSR is NOT locked\n");
                        printf(VTZ_DETAIL "A kernel-mode attacker could potentially redirect\n");
                        printf(VTZ_DETAIL "the hypercall page to a controlled address\n");
                    }
                }
            }
        } else {
            printf(VTZ_WARN "Hypercall MSR lock NOT supported by this hypervisor\n");
        }
    }

    /* 3. Debug surface */
    printf("\n");
    if (priv_flags & HV_FEATURE_PRIV_DEBUGGING) {
        printf(VTZ_WARN "Debugging privilege is ENABLED\n");
        printf(VTZ_DETAIL "Debug hypercalls (PostDebugData, RetrieveDebugData) are accessible\n");
        printf(VTZ_DETAIL "This may expose hypervisor internal state\n");
    } else {
        printf(VTZ_OK "Debugging privilege is disabled\n");
    }

    /* 4. Extended hypercalls */
    printf("\n");
    if (priv_flags & HV_FEATURE_PRIV_EXTENDED_HYPERCALLS) {
        printf(VTZ_WARN "Extended hypercalls are ENABLED\n");
        printf(VTZ_DETAIL "Additional undocumented hypercalls may be reachable\n");
    } else {
        printf(VTZ_OK "Extended hypercalls not available\n");
    }

    /* 5. Synthetic timer / SynIC attack surface */
    printf("\n");
    if (priv_flags & HV_FEATURE_PRIV_SYNIC_TIMERS) {
        printf(VTZ_INFO "SynIC and synthetic timers are accessible from VTL0\n");
        printf(VTZ_DETAIL "SINT/SIMP/SIEFP MSRs can be configured\n");
        printf(VTZ_DETAIL "Research: Timer callback manipulation, message page corruption\n");
    }

    /* 6. XMM fast hypercall surface */
    printf("\n");
    cpuid_query(HV_CPUID_FEATURE_IDENTIFICATION, &r);
    if (r.ebx & HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL) {
        printf(VTZ_INFO "XMM fast hypercall input is supported\n");
        printf(VTZ_DETAIL "Up to 112 bytes of input via XMM0-XMM5 registers\n");
        printf(VTZ_DETAIL "Research: Register-based input may bypass memory isolation\n");
    }
    if (r.ebx & HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL_OUTPUT) {
        printf(VTZ_INFO "XMM fast hypercall output is supported\n");
        printf(VTZ_DETAIL "Output directly in XMM registers avoids memory mapping\n");
    }

    /* 7. MBEC presence */
    printf("\n");
    if (enlightenments & HV_ENLIGHTEN_USE_INT_MBEC) {
        printf(VTZ_INFO "Mode-Based Execution Control (MBEC) is active\n");
        printf(VTZ_DETAIL "HVCI enforcement is hardware-backed via MBEC\n");
        printf(VTZ_DETAIL "User-mode code pages are non-executable in kernel context\n");
    }

    /* Summary */
    printf("\n");
    printf(VTZ_SECTION "--- Attack Surface Summary ---" VTZ_RESET "\n\n");

    UINT32 attack_points = 0;
    if (priv_flags & HV_FEATURE_PRIV_ACCESS_VSM)        attack_points++;
    if (priv_flags & HV_FEATURE_PRIV_DEBUGGING)          attack_points++;
    if (priv_flags & HV_FEATURE_PRIV_EXTENDED_HYPERCALLS) attack_points++;
    if (priv_flags & HV_FEATURE_PRIV_CREATE_PARTITIONS)   attack_points++;

    if (attack_points == 0) {
        printf(VTZ_OK "Minimal attack surface from VTL0\n");
        printf(VTZ_DETAIL "Standard guest partition with limited hypercall access\n");
    } else {
        printf(VTZ_WARN "Elevated attack surface: %u potential vectors identified\n", attack_points);
    }

    printf(VTZ_DETAIL "Available diagnostic hypercalls: HvCallPerfNop, HvCallEchoIncrement\n");
    printf(VTZ_DETAIL "Available messaging: PostMessage, SignalEvent (if privileged)\n");
    printf(VTZ_DETAIL "Available VTL ops: HvCallVtlCall (if VSM privilege)\n");

    (void)hDriver;
}

/* ================================================================
 * Main Exploration Entry Point
 * ================================================================ */

void vtlzero_hypercall_explore(HANDLE hDriver)
{
    vtlzero_init_console();

    print_banner();

    /* Phase 1: Detect Hyper-V */
    if (!detect_hyperv()) {
        printf("\n" VTZ_FAIL "Hyper-V is not present. Cannot proceed with hypercall exploration.\n");
        printf(VTZ_INFO "This module requires execution inside a Hyper-V partition.\n\n");
        return;
    }

    /* Phase 2: Version identification */
    enumerate_version();

    /* Phase 3: Feature identification */
    enumerate_features();

    /* Phase 4: Enlightenment recommendations */
    enumerate_enlightenments();

    /* Phase 5: Implementation limits */
    enumerate_limits();

    /* Phase 6: Hardware features */
    enumerate_hardware();

    /* Phase 7: Calling convention documentation */
    document_calling_convention();

    /* Phase 8: MSR enumeration (requires driver) */
    enumerate_msrs(hDriver);

    /* Phase 9: Hypercall page analysis (requires driver) */
    analyze_hypercall_page(hDriver);

    /* Phase 10: Known hypercall enumeration */
    enumerate_hypercalls(hDriver);

    /* Phase 11: Attack surface assessment */
    assess_attack_surface(hDriver);

    /* Footer */
    printf("\n" VTZ_BANNER
        "============================================================\n"
        "  Hypercall exploration complete.\n"
        "============================================================\n"
        VTZ_RESET "\n");
}

/* ================================================================
 * Standalone Entry Point (for testing)
 *
 * Compile: cl /W4 /O2 hypercall.c /Fe:vtlzero_hcall.exe
 * Run:     vtlzero_hcall.exe [--with-driver]
 * ================================================================ */

#ifdef VTLZERO_HYPERCALL_STANDALONE

int main(int argc, char *argv[])
{
    HANDLE hDriver = INVALID_HANDLE_VALUE;
    BOOL   use_driver = FALSE;
    int    i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--with-driver") == 0 ||
            strcmp(argv[i], "-d") == 0)
        {
            use_driver = TRUE;
        }
    }

    if (use_driver) {
        printf(VTZ_INFO "Opening VTLZero driver...\n");
        hDriver = CreateFileW(
            VTLZERO_DEVICE_PATH,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

        if (hDriver == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            printf(VTZ_FAIL "Failed to open VTLZero driver (error %lu)\n", err);

            if (err == ERROR_FILE_NOT_FOUND)
                printf(VTZ_DETAIL "Driver not installed. Load vtlzero_drv.sys first.\n");
            else if (err == ERROR_ACCESS_DENIED)
                printf(VTZ_DETAIL "Access denied. Run as Administrator.\n");

            printf(VTZ_INFO "Continuing with CPUID-only enumeration...\n");
        } else {
            printf(VTZ_OK "Driver opened successfully\n");
        }
    }

    vtlzero_hypercall_explore(hDriver);

    if (hDriver != INVALID_HANDLE_VALUE)
        CloseHandle(hDriver);

    return 0;
}

#endif /* VTLZERO_HYPERCALL_STANDALONE */
