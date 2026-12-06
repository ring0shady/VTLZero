/*
 * hypercall.h - Hyper-V Hypercall Interface Exploration Module
 *
 * Complete definitions for Hyper-V CPUID leaves, synthetic MSRs,
 * hypercall numbers, and driver IOCTL interface. All constants
 * sourced from the Microsoft Hypervisor Top-Level Functional
 * Specification (TLFS) and public documentation.
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "hypercall.h"
 *     HANDLE hDrv = open_vtlzero_driver();
 *     vtlzero_hypercall_explore(hDrv);
 */

#ifndef VTLZERO_HYPERCALL_H
#define VTLZERO_HYPERCALL_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * ANSI color output macros
 *
 * Console coloring for structured security-tool output.
 * Call vtlzero_init_console() once before use to enable
 * VT processing on Windows 10+.
 * ================================================================ */

#define VTZ_RESET       "\033[0m"
#define VTZ_BOLD        "\033[1m"
#define VTZ_DIM         "\033[2m"

#define VTZ_RED         "\033[31m"
#define VTZ_GREEN       "\033[32m"
#define VTZ_YELLOW      "\033[33m"
#define VTZ_BLUE        "\033[34m"
#define VTZ_MAGENTA     "\033[35m"
#define VTZ_CYAN        "\033[36m"
#define VTZ_WHITE       "\033[37m"

#define VTZ_BRED        "\033[91m"
#define VTZ_BGREEN      "\033[92m"
#define VTZ_BYELLOW     "\033[93m"
#define VTZ_BBLUE       "\033[94m"
#define VTZ_BMAGENTA    "\033[95m"
#define VTZ_BCYAN       "\033[96m"
#define VTZ_BWHITE      "\033[97m"

/* Status prefixes for structured output */
#define VTZ_OK          VTZ_BGREEN  "[+]" VTZ_RESET " "
#define VTZ_FAIL        VTZ_BRED    "[-]" VTZ_RESET " "
#define VTZ_WARN        VTZ_BYELLOW "[!]" VTZ_RESET " "
#define VTZ_INFO        VTZ_BCYAN   "[*]" VTZ_RESET " "
#define VTZ_DETAIL      VTZ_WHITE   "    " VTZ_RESET

/* Section banner */
#define VTZ_BANNER      VTZ_BCYAN VTZ_BOLD
#define VTZ_SECTION     VTZ_BYELLOW VTZ_BOLD
#define VTZ_LABEL       VTZ_WHITE
#define VTZ_VALUE       VTZ_BGREEN
#define VTZ_VWARN       VTZ_BRED
#define VTZ_VNOTE       VTZ_BMAGENTA

/* ================================================================
 * Hyper-V CPUID Leaf Definitions
 *
 * Leaves 0x40000000 through 0x40000006 as defined in the
 * Microsoft Hypervisor TLFS.
 * ================================================================ */

#define HV_CPUID_VENDOR_AND_MAX_LEAF        0x40000000
#define HV_CPUID_INTERFACE_IDENTIFICATION   0x40000001
#define HV_CPUID_VERSION_IDENTIFICATION     0x40000002
#define HV_CPUID_FEATURE_IDENTIFICATION     0x40000003
#define HV_CPUID_ENLIGHTENMENT_RECS         0x40000004
#define HV_CPUID_IMPLEMENTATION_LIMITS      0x40000005
#define HV_CPUID_IMPLEMENTATION_HARDWARE    0x40000006

/* Expected signature: "Microsoft Hv" in EBX, ECX, EDX */
#define HV_CPUID_SIGNATURE_EBX  0x7263694D   /* "Micr" */
#define HV_CPUID_SIGNATURE_ECX  0x666F736F   /* "osof" */
#define HV_CPUID_SIGNATURE_EDX  0x76482074   /* "t Hv" */

/* Hv#1 interface signature in EAX of leaf 0x40000001 */
#define HV_INTERFACE_SIGNATURE  0x31237648   /* "Hv#1" */

/*
 * Leaf 0x40000003 - Feature Identification
 *
 * EAX: Partition privilege flags (low 32 bits)
 */
#define HV_FEATURE_PRIV_VP_RUNTIME              (1U << 0)
#define HV_FEATURE_PRIV_TIME_REF_COUNT          (1U << 1)
#define HV_FEATURE_PRIV_SYNIC_TIMERS            (1U << 2)
#define HV_FEATURE_PRIV_APIC_FREQUENCY          (1U << 3)
#define HV_FEATURE_PRIV_CREATE_PARTITIONS       (1U << 4)
#define HV_FEATURE_PRIV_ACCESS_PARTITION_ID     (1U << 5)
#define HV_FEATURE_PRIV_ACCESS_MEMORY_POOL      (1U << 6)
#define HV_FEATURE_PRIV_ADJUST_MSG_BUFFERS      (1U << 7)
#define HV_FEATURE_PRIV_POST_MESSAGES           (1U << 8)
#define HV_FEATURE_PRIV_SIGNAL_EVENTS           (1U << 9)
#define HV_FEATURE_PRIV_CREATE_PORT             (1U << 10)
#define HV_FEATURE_PRIV_CONNECT_PORT            (1U << 11)
#define HV_FEATURE_PRIV_ACCESS_STATS            (1U << 12)
#define HV_FEATURE_PRIV_DEBUGGING               (1U << 14)
#define HV_FEATURE_PRIV_CPU_MANAGEMENT          (1U << 15)
#define HV_FEATURE_PRIV_CONFIGURE_PROFILER      (1U << 16)
#define HV_FEATURE_PRIV_ENABLE_EXPANDED_STACKWALK (1U << 17)
#define HV_FEATURE_PRIV_ACCESS_VSM              (1U << 18)
#define HV_FEATURE_PRIV_ACCESS_VP_REGISTERS     (1U << 19)
#define HV_FEATURE_PRIV_EXTENDED_HYPERCALLS     (1U << 20)
#define HV_FEATURE_PRIV_START_VP                (1U << 21)

/*
 * Leaf 0x40000003 - Feature Identification
 *
 * EBX: Flags available to partition
 */
#define HV_FEATURE_FLAG_MWAIT               (1U << 0)
#define HV_FEATURE_FLAG_GUEST_DEBUGGING      (1U << 1)
#define HV_FEATURE_FLAG_PERF_MONITOR         (1U << 2)
#define HV_FEATURE_FLAG_PHYS_CPU_DYN_PART    (1U << 3)
#define HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL  (1U << 4)
#define HV_FEATURE_FLAG_GUEST_IDLE           (1U << 5)
#define HV_FEATURE_FLAG_HYPERVISOR_SLEEP     (1U << 6)
#define HV_FEATURE_FLAG_NUMA_DISTANCE        (1U << 7)
#define HV_FEATURE_FLAG_TIMER_FREQ           (1U << 8)
#define HV_FEATURE_FLAG_INJECT_SYNTH_MC      (1U << 9)
#define HV_FEATURE_FLAG_GUEST_CRASH_MSRS     (1U << 10)
#define HV_FEATURE_FLAG_DEBUG_MSRS           (1U << 11)
#define HV_FEATURE_FLAG_NPIEP                (1U << 12)
#define HV_FEATURE_FLAG_DISABLE_HYPERVISOR   (1U << 13)
#define HV_FEATURE_FLAG_EXTENDED_GVA_RANGES  (1U << 14)
#define HV_FEATURE_FLAG_XMMSUPERFAST_HYPERCALL_OUTPUT (1U << 15)
#define HV_FEATURE_FLAG_SINT_POLLING         (1U << 17)
#define HV_FEATURE_FLAG_HYPERCALL_MSR_LOCK   (1U << 18)
#define HV_FEATURE_FLAG_DIRECT_SYNTH_TIMERS  (1U << 19)
#define HV_FEATURE_FLAG_PAT_REGISTER         (1U << 20)
#define HV_FEATURE_FLAG_BNDCFGS_REGISTER     (1U << 21)
#define HV_FEATURE_FLAG_SYNTH_TIME_UNHALTED  (1U << 23)
#define HV_FEATURE_FLAG_EXTENDED_HYPERCALL_BUF (1U << 22)

/*
 * Leaf 0x40000003 - EDX: CPU management features
 */
#define HV_FEATURE_CPU_MWAIT_DEPRECATED         (1U << 0)
#define HV_FEATURE_CPU_GUEST_DEBUGGING_AVAIL    (1U << 1)
#define HV_FEATURE_CPU_PERFORMANCE_MON          (1U << 2)

/*
 * Leaf 0x40000004 - Enlightenment Recommendations
 *
 * EAX: Recommended enlightenments
 */
#define HV_ENLIGHTEN_USE_HYPERCALL_SWITCHING    (1U << 0)
#define HV_ENLIGHTEN_USE_HCALL_LOCAL_TLB_FLUSH  (1U << 1)
#define HV_ENLIGHTEN_USE_HCALL_REMOTE_TLB_FLUSH (1U << 2)
#define HV_ENLIGHTEN_USE_APIC_MSRS              (1U << 3)
#define HV_ENLIGHTEN_USE_HV_RESET_REG           (1U << 4)
#define HV_ENLIGHTEN_USE_RELAXED_TIMING         (1U << 5)
#define HV_ENLIGHTEN_USE_DMA_REMAPPING          (1U << 6)
#define HV_ENLIGHTEN_USE_INTERRUPT_REMAPPING    (1U << 7)
#define HV_ENLIGHTEN_USE_X2APIC_MSRS            (1U << 8)
#define HV_ENLIGHTEN_DEPRECATE_AUTO_EOI         (1U << 9)
#define HV_ENLIGHTEN_USE_SYNTH_CLUSTER_IPI      (1U << 10)
#define HV_ENLIGHTEN_USE_EX_PROC_MASKS          (1U << 11)
#define HV_ENLIGHTEN_NESTED_HYPERV              (1U << 12)
#define HV_ENLIGHTEN_USE_INT_MBEC               (1U << 13)
#define HV_ENLIGHTEN_USE_VMCS_ENLIGHTENMENTS    (1U << 14)
#define HV_ENLIGHTEN_USE_SYNCED_TIMELINE        (1U << 17)
#define HV_ENLIGHTEN_USE_DIRECT_LOCAL_FLUSH     (1U << 19)

/*
 * Leaf 0x40000006 - Implementation Hardware Features
 *
 * EAX: Hardware features exposed
 */
#define HV_HW_APIC_OVERLAY          (1U << 0)
#define HV_HW_MSR_BITMAPS           (1U << 1)
#define HV_HW_ARCH_PERF_COUNTERS    (1U << 2)
#define HV_HW_SLAT                  (1U << 3)
#define HV_HW_DMA_REMAPPING         (1U << 4)
#define HV_HW_INTERRUPT_REMAPPING   (1U << 5)
#define HV_HW_MEMPATROL_SCRUBBER    (1U << 6)
#define HV_HW_DMA_PROTECTION        (1U << 7)
#define HV_HW_HPET_REQUESTED       (1U << 8)
#define HV_HW_STIMER_VOLATILE       (1U << 9)

/* ================================================================
 * Hyper-V Synthetic MSR Definitions
 *
 * MSR addresses in the 0x40000000 range are reserved for the
 * hypervisor. These are the documented synthetic MSRs.
 * ================================================================ */

/* Guest OS identity */
#define HV_X64_MSR_GUEST_OS_ID              0x40000000

/* Hypercall page enable and GPA */
#define HV_X64_MSR_HYPERCALL                0x40000001

/* Virtual processor index */
#define HV_X64_MSR_VP_INDEX                 0x40000003

/* Partition-wide reset */
#define HV_X64_MSR_RESET                    0x40000003

/* Virtual processor runtime */
#define HV_X64_MSR_VP_RUNTIME               0x40000010

/* Time reference count */
#define HV_X64_MSR_TIME_REF_COUNT           0x40000020

/* Reference TSC page */
#define HV_X64_MSR_REFERENCE_TSC            0x40000021

/* TSC frequency */
#define HV_X64_MSR_TSC_FREQUENCY            0x40000022

/* APIC frequency */
#define HV_X64_MSR_APIC_FREQUENCY           0x40000023

/* SynIC MSRs */
#define HV_X64_MSR_SCONTROL                 0x40000080
#define HV_X64_MSR_SVERSION                 0x40000081
#define HV_X64_MSR_SIEFP                    0x40000082
#define HV_X64_MSR_SIMP                     0x40000083
#define HV_X64_MSR_EOM                      0x40000084
#define HV_X64_MSR_SINT0                    0x40000090
#define HV_X64_MSR_SINT1                    0x40000091
#define HV_X64_MSR_SINT2                    0x40000092
#define HV_X64_MSR_SINT3                    0x40000093
#define HV_X64_MSR_SINT4                    0x40000094
#define HV_X64_MSR_SINT5                    0x40000095
#define HV_X64_MSR_SINT6                    0x40000096
#define HV_X64_MSR_SINT7                    0x40000097
#define HV_X64_MSR_SINT8                    0x40000098
#define HV_X64_MSR_SINT9                    0x40000099
#define HV_X64_MSR_SINT10                   0x4000009A
#define HV_X64_MSR_SINT11                   0x4000009B
#define HV_X64_MSR_SINT12                   0x4000009C
#define HV_X64_MSR_SINT13                   0x4000009D
#define HV_X64_MSR_SINT14                   0x4000009E
#define HV_X64_MSR_SINT15                   0x4000009F

/* Synthetic timer MSRs */
#define HV_X64_MSR_STIMER0_CONFIG           0x400000B0
#define HV_X64_MSR_STIMER0_COUNT            0x400000B1
#define HV_X64_MSR_STIMER1_CONFIG           0x400000B2
#define HV_X64_MSR_STIMER1_COUNT            0x400000B3
#define HV_X64_MSR_STIMER2_CONFIG           0x400000B4
#define HV_X64_MSR_STIMER2_COUNT            0x400000B5
#define HV_X64_MSR_STIMER3_CONFIG           0x400000B6
#define HV_X64_MSR_STIMER3_COUNT            0x400000B7

/* Guest crash notification MSRs */
#define HV_X64_MSR_CRASH_P0                 0x40000100
#define HV_X64_MSR_CRASH_P1                 0x40000101
#define HV_X64_MSR_CRASH_P2                 0x40000102
#define HV_X64_MSR_CRASH_P3                 0x40000103
#define HV_X64_MSR_CRASH_P4                 0x40000104
#define HV_X64_MSR_CRASH_CTL                0x40000105

/* Guest OS reboot MSR */
#define HV_X64_MSR_REENLIGHTENMENT_CONTROL  0x40000106
#define HV_X64_MSR_TSC_EMULATION_CONTROL    0x40000107
#define HV_X64_MSR_TSC_EMULATION_STATUS     0x40000108

/* Nested virtualization MSRs */
#define HV_X64_MSR_NESTED_CONTROL           0x40000200
#define HV_X64_MSR_NESTED_VP_INDEX          0x40000201
#define HV_X64_MSR_NESTED_SCONTROL          0x40000280
#define HV_X64_MSR_NESTED_SVERSION          0x40000281
#define HV_X64_MSR_NESTED_SIEFP             0x40000282
#define HV_X64_MSR_NESTED_SIMP              0x40000283
#define HV_X64_MSR_NESTED_EOM              0x40000284
#define HV_X64_MSR_NESTED_SINT0             0x40000290

/* ================================================================
 * HV_X64_MSR_HYPERCALL bit definitions
 *
 * Bit 0:      Enable hypercall page
 * Bit 1:      Locked (cannot be changed)
 * Bits 12-63: Hypercall page GPA (page-aligned, shifted right 12)
 * ================================================================ */

#define HV_MSR_HYPERCALL_ENABLE             (1ULL << 0)
#define HV_MSR_HYPERCALL_LOCKED             (1ULL << 1)
#define HV_MSR_HYPERCALL_GPA_MASK           0xFFFFFFFFF000ULL

/* ================================================================
 * HV_X64_MSR_GUEST_OS_ID bit layout
 *
 * Bits 63-48: OS ID (vendor)
 * Bits 47-40: OS type (major)
 * Bits 39-32: Major version
 * Bits 31-24: Minor version
 * Bits 23-16: Service version
 * Bits 15-0:  Build number
 * ================================================================ */

#define HV_GUEST_OS_VENDOR_SHIFT    48
#define HV_GUEST_OS_VENDOR_MASK     0xFFFF000000000000ULL
#define HV_GUEST_OS_TYPE_SHIFT      40
#define HV_GUEST_OS_TYPE_MASK       0x0000FF0000000000ULL
#define HV_GUEST_OS_MAJOR_SHIFT     32
#define HV_GUEST_OS_MAJOR_MASK      0x000000FF00000000ULL
#define HV_GUEST_OS_MINOR_SHIFT     24
#define HV_GUEST_OS_MINOR_MASK      0x00000000FF000000ULL
#define HV_GUEST_OS_SERVICE_SHIFT   16
#define HV_GUEST_OS_SERVICE_MASK    0x0000000000FF0000ULL
#define HV_GUEST_OS_BUILD_MASK      0x000000000000FFFFULL

/* Known OS vendor IDs */
#define HV_GUEST_OS_VENDOR_MICROSOFT    0x0001
#define HV_GUEST_OS_VENDOR_HPUX         0x0002
#define HV_GUEST_OS_VENDOR_LINUX        0x0003

/* ================================================================
 * HV_X64_MSR_REFERENCE_TSC bit layout
 *
 * Bit 0:      Enable
 * Bits 12-63: Reference TSC page GPA (page-aligned)
 * ================================================================ */

#define HV_MSR_REFTSC_ENABLE                (1ULL << 0)
#define HV_MSR_REFTSC_GPA_MASK              0xFFFFFFFFF000ULL

/* ================================================================
 * Hypercall Input Value (RCX on x64)
 *
 * The 64-bit hypercall input value encodes the call code, fast
 * flag, variable header size, and rep counts.
 *
 * Bits 15-0:   Call code (hypercall number)
 * Bit  16:     Fast flag (parameters in registers, not memory)
 * Bits 26-17:  Variable header size (in QWORDS)
 * Bit  31:     Nested (is nested hypercall)
 * Bits 43-32:  Rep count
 * Bits 55-48:  Rep start index
 * ================================================================ */

#define HV_HYPERCALL_CODE_MASK              0x000000000000FFFFULL
#define HV_HYPERCALL_FAST_BIT               (1ULL << 16)
#define HV_HYPERCALL_VARHEAD_SHIFT          17
#define HV_HYPERCALL_VARHEAD_MASK           0x0000000003FE0000ULL
#define HV_HYPERCALL_NESTED_BIT             (1ULL << 31)
#define HV_HYPERCALL_REP_COUNT_SHIFT        32
#define HV_HYPERCALL_REP_COUNT_MASK         0x00000FFF00000000ULL
#define HV_HYPERCALL_REP_START_SHIFT        48
#define HV_HYPERCALL_REP_START_MASK         0x0FFF000000000000ULL

/* ================================================================
 * Hypercall Result Value (RAX on return)
 *
 * Bits 15-0:   Status code
 * Bit  16:     Reserved
 * Bits 31-17:  Reserved
 * Bits 43-32:  Reps completed
 * ================================================================ */

#define HV_HYPERCALL_RESULT_MASK            0x000000000000FFFFULL
#define HV_HYPERCALL_REPS_COMPLETE_SHIFT    32
#define HV_HYPERCALL_REPS_COMPLETE_MASK     0x00000FFF00000000ULL

/* Hypercall status codes */
#define HV_STATUS_SUCCESS                   0x0000
#define HV_STATUS_INVALID_HYPERCALL_CODE    0x0002
#define HV_STATUS_INVALID_HYPERCALL_INPUT   0x0003
#define HV_STATUS_INVALID_ALIGNMENT         0x0004
#define HV_STATUS_INVALID_PARAMETER         0x0005
#define HV_STATUS_ACCESS_DENIED             0x0006
#define HV_STATUS_INVALID_PARTITION_STATE   0x0007
#define HV_STATUS_OPERATION_DENIED          0x0008
#define HV_STATUS_UNKNOWN_PROPERTY          0x0009
#define HV_STATUS_PROPERTY_VALUE_OUT_OF_RANGE 0x000A
#define HV_STATUS_INSUFFICIENT_MEMORY       0x000B
#define HV_STATUS_INVALID_PARTITION_ID      0x000D
#define HV_STATUS_INVALID_VP_INDEX          0x000E
#define HV_STATUS_NOT_FOUND                 0x0010
#define HV_STATUS_INVALID_PORT_ID           0x0011
#define HV_STATUS_INVALID_CONNECTION_ID     0x0012
#define HV_STATUS_INSUFFICIENT_BUFFERS      0x0013
#define HV_STATUS_NOT_ACKNOWLEDGED          0x0014
#define HV_STATUS_INVALID_VP_STATE          0x0015
#define HV_STATUS_NO_RESOURCES              0x001D
#define HV_STATUS_PROCESSOR_FEATURE_NOT_SUPPORTED 0x0020
#define HV_STATUS_INVALID_LP_INDEX          0x0041
#define HV_STATUS_INVALID_REGISTER_VALUE    0x0050
#define HV_STATUS_OPERATION_FAILED          0x0071
#define HV_STATUS_VTL_ALREADY_ENABLED       0x0086

/* ================================================================
 * Hypercall Numbers by Category
 *
 * Organized per TLFS categories. Each entry includes the call
 * code and a descriptive comment.
 * ================================================================ */

/* --- VTL Management Hypercalls --- */
#define HvCallModifyVtlProtectionMask       0x000C
#define HvCallEnablePartitionVtl            0x000D
#define HvCallEnableVpVtl                   0x000F
#define HvCallVtlCall                       0x0011
#define HvCallVtlReturn                     0x0012

/* --- Address Space Management --- */
#define HvCallSwitchVirtualAddressSpace     0x0001
#define HvCallFlushVirtualAddressSpace      0x0002
#define HvCallFlushVirtualAddressList       0x0003
#define HvCallFlushVirtualAddressSpaceEx    0x0013
#define HvCallFlushVirtualAddressListEx     0x0014
#define HvCallTranslateVirtualAddress       0x0052

/* --- Memory Management --- */
#define HvCallDepositMemory                 0x0048
#define HvCallWithdrawMemory                0x0049
#define HvCallGetMemoryBalance              0x004A
#define HvCallMapGpaPages                   0x004B
#define HvCallUnmapGpaPages                 0x004C
#define HvCallReadGpa                       0x0053
#define HvCallWriteGpa                      0x0054
#define HvCallMapSparseGpaPages             0x006E
#define HvCallModifySparseGpaPages          0x0091
#define HvCallPinGpaPageRanges              0x00B4
#define HvCallUnpinGpaPageRanges            0x00B5

/* --- Partition Management --- */
#define HvCallCreatePartition               0x0040
#define HvCallInitializePartition           0x0041
#define HvCallFinalizePartition             0x0042
#define HvCallDeletePartition               0x0043
#define HvCallGetPartitionProperty          0x0044
#define HvCallSetPartitionProperty          0x0045
#define HvCallGetPartitionId                0x0046
#define HvCallGetNextChildPartition         0x0047

/* --- Virtual Processor Management --- */
#define HvCallCreateVp                      0x004E
#define HvCallDeleteVp                      0x004F
#define HvCallGetVpRegisters                0x0050
#define HvCallSetVpRegisters                0x0051
#define HvCallStartVirtualProcessor         0x0099
#define HvCallGetVpIndexFromApicId          0x009A

/* --- Interrupt Management --- */
#define HvCallInstallIntercept              0x004D
#define HvCallAssertVirtualInterrupt        0x0094
#define HvCallClearVirtualInterrupt         0x0056
#define HvCallSendSyntheticClusterIpi       0x000B
#define HvCallSendSyntheticClusterIpiEx     0x0015
#define HvCallMapDeviceInterrupt            0x007C
#define HvCallUnmapDeviceInterrupt          0x007D
#define HvCallRetargetDeviceInterrupt       0x007E
#define HvCallAssertDeviceInterrupt         0x0080
#define HvCallReserveDeviceInterrupt        0x0081
#define HvCallCommitDeviceInterrupt         0x0082

/* --- Port and Messaging --- */
#define HvCallCreatePort                    0x0057
#define HvCallDeletePort                    0x0058
#define HvCallConnectPort                   0x0059
#define HvCallGetPortProperty               0x005A
#define HvCallDisconnectPort                0x005B
#define HvCallPostMessage                   0x005C
#define HvCallSignalEvent                   0x005D
#define HvCallSetPortProperty               0x0070

/* --- Scheduler / Runtime --- */
#define HvCallNotifyLongSpinWait            0x0008

/* --- Debugging --- */
#define HvCallPostDebugData                 0x0069
#define HvCallRetrieveDebugData             0x006A
#define HvCallResetDebugSession             0x006B
#define HvCallOutputDebugCharacter          0x0071

/* --- Stats and Diagnostics --- */
#define HvCallMapStatsPage                  0x006C
#define HvCallUnmapStatsPage                0x006D
#define HvCallEchoIncrement                 0x0072
#define HvCallPerfNop                       0x0073
#define HvCallPerfNopInput                  0x0074
#define HvCallPerfNopOutput                 0x0075
#define HvCallCollectLivedump               0x008E
#define HvCallDisableHypervisor             0x008F

/* --- Partition State --- */
#define HvCallSavePartitionState            0x005E
#define HvCallRestorePartitionState         0x005F

/* --- Event Log --- */
#define HvCallInitializeEventLogBufferGroup 0x0060
#define HvCallFinalizeEventLogBufferGroup   0x0061
#define HvCallCreateEventLogBuffer          0x0062
#define HvCallDeleteEventLogBuffer          0x0063
#define HvCallMapEventLogBuffer             0x0064
#define HvCallUnmapEventLogBuffer           0x0065
#define HvCallSetEventLogGroupSources       0x0066
#define HvCallReleaseEventLogBuffer         0x0067
#define HvCallFlushEventLogBuffer           0x0068

/* --- Processor Management --- */
#define HvCallAddLogicalProcessor           0x0076
#define HvCallRemoveLogicalProcessor        0x0077
#define HvCallQueryNumaDistance              0x0078

/* --- Extended Hypercalls (0x0080+) --- */
#define HvCallRegisterInterceptResult       0x0092
#define HvCallQueryVtlProtectionMask        0x009E

/* ================================================================
 * Hypercall Descriptor Table
 *
 * Used by the exploration module to iterate and report on
 * known hypercalls with their category and VTL relevance.
 * ================================================================ */

typedef enum _HV_HYPERCALL_CATEGORY {
    HV_CAT_VTL_MANAGEMENT = 0,
    HV_CAT_ADDRESS_SPACE,
    HV_CAT_MEMORY_MANAGEMENT,
    HV_CAT_PARTITION_MANAGEMENT,
    HV_CAT_VP_MANAGEMENT,
    HV_CAT_INTERRUPT_MANAGEMENT,
    HV_CAT_PORT_MESSAGING,
    HV_CAT_SCHEDULER,
    HV_CAT_DEBUGGING,
    HV_CAT_DIAGNOSTICS,
    HV_CAT_STATE_MANAGEMENT,
    HV_CAT_EVENT_LOG,
    HV_CAT_PROCESSOR,
    HV_CAT_COUNT            /* sentinel */
} HV_HYPERCALL_CATEGORY;

typedef struct _HV_HYPERCALL_DESC {
    UINT16                  call_code;
    const char             *name;
    HV_HYPERCALL_CATEGORY   category;
    BOOLEAN                 vtl_restricted;   /* TRUE = typically VTL1+ only */
    const char             *description;
} HV_HYPERCALL_DESC;

/* ================================================================
 * Hyper-V MSR Descriptor
 *
 * Used for iterating and reporting on synthetic MSRs.
 * ================================================================ */

typedef struct _HV_MSR_DESC {
    UINT32      msr_address;
    const char *name;
    const char *description;
    BOOLEAN     privileged;    /* TRUE if requires elevated VTL or partition privilege */
} HV_MSR_DESC;

/* ================================================================
 * CPUID result structure
 * ================================================================ */

typedef struct _CPUID_RESULT {
    UINT32 eax;
    UINT32 ebx;
    UINT32 ecx;
    UINT32 edx;
} CPUID_RESULT;

/* ================================================================
 * Driver Communication Interface
 *
 * IOCTLs for the VTLZero kernel driver (vtlzero_drv.sys).
 * The driver provides privileged operations: MSR access,
 * hypercall page information, and hypercall invocation.
 * ================================================================ */

#define VTLZERO_DEVICE_TYPE     0x8000  /* custom device type */

/* Device path for CreateFile */
#define VTLZERO_DEVICE_PATH     L"\\\\.\\VTLZero"
#define VTLZERO_DEVICE_NAME     L"\\Device\\VTLZero"
#define VTLZERO_SYMLINK_NAME    L"\\DosDevices\\VTLZero"

/*
 * IOCTL codes:
 *   METHOD_BUFFERED for all, FILE_ANY_ACCESS for research use.
 */
#define IOCTL_VTLZERO_READ_MSR         CTL_CODE(VTLZERO_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_WRITE_MSR        CTL_CODE(VTLZERO_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_GET_HCALL_PAGE   CTL_CODE(VTLZERO_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_INVOKE_HYPERCALL CTL_CODE(VTLZERO_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_GET_VP_INDEX     CTL_CODE(VTLZERO_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*
 * IOCTL_VTLZERO_READ_MSR
 *   Input:  VTLZERO_MSR_REQUEST (msr_address)
 *   Output: VTLZERO_MSR_REQUEST (msr_address + msr_value filled)
 */
typedef struct _VTLZERO_MSR_REQUEST {
    UINT32  msr_address;
    UINT32  _padding;
    UINT64  msr_value;
} VTLZERO_MSR_REQUEST;

/*
 * IOCTL_VTLZERO_GET_HCALL_PAGE
 *   Input:  none
 *   Output: VTLZERO_HCALL_PAGE_INFO
 */
typedef struct _VTLZERO_HCALL_PAGE_INFO {
    UINT64  hypercall_msr_value;    /* raw MSR value */
    UINT64  page_gpa;              /* guest physical address of hypercall page */
    BOOLEAN enabled;               /* is hypercall page enabled? */
    BOOLEAN locked;                /* is MSR locked? */
    UINT8   _padding[6];
} VTLZERO_HCALL_PAGE_INFO;

/*
 * IOCTL_VTLZERO_INVOKE_HYPERCALL
 *   Input:  VTLZERO_HYPERCALL_REQUEST
 *   Output: VTLZERO_HYPERCALL_REQUEST (result filled)
 *
 * WARNING: Invoking arbitrary hypercalls from VTL0 may cause
 * undefined behavior. This is a research interface.
 */
typedef struct _VTLZERO_HYPERCALL_REQUEST {
    UINT64  input_value;        /* RCX: hypercall input value */
    UINT64  input_gpa;          /* RDX: input params GPA */
    UINT64  output_gpa;         /* R8:  output params GPA */
    UINT64  result;             /* RAX: returned result */
    UINT32  status;             /* extracted status code */
    UINT32  reps_completed;     /* extracted reps completed */
} VTLZERO_HYPERCALL_REQUEST;

/*
 * IOCTL_VTLZERO_GET_VP_INDEX
 *   Input:  none
 *   Output: UINT32 (VP index of current processor)
 */

/* ================================================================
 * Calling Convention Documentation (x64)
 *
 * On x64, hypercalls use the following register convention:
 *
 *   RCX = Hypercall Input Value
 *         Encodes call code, fast bit, rep count, etc.
 *
 *   RDX = Input Parameters GPA (or XMM0-XMM5 for XMM fast)
 *         Guest physical address of the input parameter page.
 *         For fast hypercalls, the first two input params go
 *         in RDX and R8 directly.
 *
 *   R8  = Output Parameters GPA
 *         Guest physical address of the output parameter page.
 *         For fast output, results go in XMM0-XMM5.
 *
 *   Instruction: VMCALL (Intel) or VMMCALL (AMD)
 *   The hypercall page contains the correct instruction for the
 *   current processor vendor, so callers jump into the page.
 *
 *   Return: RAX = Hypercall Result Value
 *           Bits 15:0  = status code
 *           Bits 43:32 = reps completed
 * ================================================================ */

/* ================================================================
 * Public API
 * ================================================================ */

/*
 * vtlzero_hypercall_explore
 *
 * Performs comprehensive exploration of the Hyper-V hypercall
 * interface from VTL0. Uses CPUID for feature detection and
 * the kernel driver for privileged MSR reads and hypercall
 * page inspection.
 *
 * Parameters:
 *   hDriver - Handle to the loaded VTLZero kernel driver,
 *             obtained via CreateFile(VTLZERO_DEVICE_PATH).
 *             If INVALID_HANDLE_VALUE, only CPUID-based
 *             enumeration is performed (no MSR/hypercall data).
 *
 * Output is written to stdout with ANSI color coding.
 */
void vtlzero_hypercall_explore(HANDLE hDriver);

/*
 * vtlzero_init_console
 *
 * Enables ANSI VT processing on the Windows console.
 * Call once at program startup. Returns TRUE on success.
 */
BOOL vtlzero_init_console(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_HYPERCALL_H */
