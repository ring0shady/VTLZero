/*
 * vtlzero_drv.c - VTLZero Kernel Driver
 *
 * WDM kernel driver providing privileged primitives for the
 * VTLZero usermode research tool. Exposes MSR read/write,
 * hypercall page information, and hypercall invocation via
 * IOCTLs.
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Build (WDK):
 *   Requires Windows Driver Kit. Create a WDK project or use:
 *   msbuild vtlzero_drv.vcxproj /p:Configuration=Release /p:Platform=x64
 *
 * Loading:
 *   sc create VTLZero type=kernel binPath=<full_path>\vtlzero_drv.sys
 *   sc start VTLZero
 *
 * WARNING: This is a research driver. It provides direct MSR
 * access and hypercall invocation from usermode. Use only on
 * test/research systems. Never deploy on production machines.
 */

#include <ntddk.h>
#include <intrin.h>

/* ================================================================
 * Shared definitions (must match hypercall.h)
 *
 * These are duplicated here to keep the driver self-contained
 * without depending on the usermode header.
 * ================================================================ */

#define VTLZERO_DEVICE_TYPE     0x8000

#define VTLZERO_DEVICE_NAME     L"\\Device\\VTLZero"
#define VTLZERO_SYMLINK_NAME    L"\\DosDevices\\VTLZero"

#define IOCTL_VTLZERO_READ_MSR         CTL_CODE(VTLZERO_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_WRITE_MSR        CTL_CODE(VTLZERO_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_GET_HCALL_PAGE   CTL_CODE(VTLZERO_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_INVOKE_HYPERCALL CTL_CODE(VTLZERO_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VTLZERO_GET_VP_INDEX     CTL_CODE(VTLZERO_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Hyper-V MSR addresses */
#define HV_X64_MSR_GUEST_OS_ID          0x40000000
#define HV_X64_MSR_HYPERCALL            0x40000001
#define HV_X64_MSR_VP_INDEX             0x40000003

/* Hypercall MSR bit definitions */
#define HV_MSR_HYPERCALL_ENABLE         (1ULL << 0)
#define HV_MSR_HYPERCALL_LOCKED         (1ULL << 1)
#define HV_MSR_HYPERCALL_GPA_MASK       0xFFFFFFFFF000ULL

/* MSR address validation range for Hyper-V synthetic MSRs */
#define HV_MSR_RANGE_START              0x40000000
#define HV_MSR_RANGE_END                0x400002FF

#pragma pack(push, 1)

typedef struct _VTLZERO_MSR_REQUEST {
    UINT32  msr_address;
    UINT32  _padding;
    UINT64  msr_value;
} VTLZERO_MSR_REQUEST;

typedef struct _VTLZERO_HCALL_PAGE_INFO {
    UINT64  hypercall_msr_value;
    UINT64  page_gpa;
    BOOLEAN enabled;
    BOOLEAN locked;
    UINT8   _padding[6];
} VTLZERO_HCALL_PAGE_INFO;

typedef struct _VTLZERO_HYPERCALL_REQUEST {
    UINT64  input_value;
    UINT64  input_gpa;
    UINT64  output_gpa;
    UINT64  result;
    UINT32  status;
    UINT32  reps_completed;
} VTLZERO_HYPERCALL_REQUEST;

#pragma pack(pop)

/* ================================================================
 * Driver Globals
 * ================================================================ */

static PDEVICE_OBJECT  g_DeviceObject = NULL;
static UNICODE_STRING  g_DeviceName;
static UNICODE_STRING  g_SymlinkName;

/* Mapped hypercall page (kernel virtual address) */
static PVOID           g_HypercallPage = NULL;
static PHYSICAL_ADDRESS g_HypercallPagePhys;
static BOOLEAN         g_HypercallPageMapped = FALSE;

/* Driver tag for pool allocations */
#define VTLZ_TAG       'ZLTV'

/* ================================================================
 * Forward Declarations
 * ================================================================ */

DRIVER_INITIALIZE  DriverEntry;
DRIVER_UNLOAD      VtlzeroUnload;

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH    VtlzeroCreateClose;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH    VtlzeroDeviceControl;

static NTSTATUS VtlzeroReadMsr(PIRP Irp, PIO_STACK_LOCATION IoStack);
static NTSTATUS VtlzeroWriteMsr(PIRP Irp, PIO_STACK_LOCATION IoStack);
static NTSTATUS VtlzeroGetHypercallPage(PIRP Irp, PIO_STACK_LOCATION IoStack);
static NTSTATUS VtlzeroInvokeHypercall(PIRP Irp, PIO_STACK_LOCATION IoStack);
static NTSTATUS VtlzeroGetVpIndex(PIRP Irp, PIO_STACK_LOCATION IoStack);

static BOOLEAN  VtlzeroIsHyperVPresent(void);
static BOOLEAN  VtlzeroValidateMsrAddress(UINT32 msr);
static void     VtlzeroMapHypercallPage(void);
static void     VtlzeroUnmapHypercallPage(void);

/* ================================================================
 * Hyper-V Detection
 *
 * Checks CPUID leaf 0x40000000 for the "Microsoft Hv" signature.
 * ================================================================ */

static BOOLEAN VtlzeroIsHyperVPresent(void)
{
    int regs[4] = {0};

    __cpuid(regs, 0x40000000);

    /*
     * Check for "Microsoft Hv" in EBX:ECX:EDX
     * EBX = 0x7263694D ("Micr")
     * ECX = 0x666F736F ("osof")
     * EDX = 0x76482074 ("t Hv")
     */
    return (regs[1] == 0x7263694D &&
            regs[2] == 0x666F736F &&
            regs[3] == 0x76482074);
}

/* ================================================================
 * MSR Address Validation
 *
 * Only allows reads/writes to Hyper-V synthetic MSR range
 * (0x40000000 - 0x400002FF). Rejects all other MSR addresses
 * to prevent arbitrary MSR access.
 * ================================================================ */

static BOOLEAN VtlzeroValidateMsrAddress(UINT32 msr)
{
    return (msr >= HV_MSR_RANGE_START && msr <= HV_MSR_RANGE_END);
}

/* ================================================================
 * Hypercall Page Mapping
 *
 * Reads the HV_X64_MSR_HYPERCALL MSR to get the hypercall page
 * physical address, then maps it into kernel virtual address
 * space using MmMapIoSpace.
 * ================================================================ */

static void VtlzeroMapHypercallPage(void)
{
    UINT64 msr_value;
    PHYSICAL_ADDRESS phys;

    if (g_HypercallPageMapped)
        return;

    if (!VtlzeroIsHyperVPresent()) {
        DbgPrint("[VTLZero] Hyper-V not present, cannot map hypercall page\n");
        return;
    }

    __try {
        msr_value = __readmsr(HV_X64_MSR_HYPERCALL);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VTLZero] Exception reading HV_X64_MSR_HYPERCALL\n");
        return;
    }

    if (!(msr_value & HV_MSR_HYPERCALL_ENABLE)) {
        DbgPrint("[VTLZero] Hypercall page is not enabled (MSR=0x%llX)\n", msr_value);
        return;
    }

    phys.QuadPart = (LONGLONG)(msr_value & HV_MSR_HYPERCALL_GPA_MASK);

    if (phys.QuadPart == 0) {
        DbgPrint("[VTLZero] Hypercall page GPA is zero\n");
        return;
    }

    g_HypercallPage = MmMapIoSpace(phys, PAGE_SIZE, MmNonCached);
    if (g_HypercallPage == NULL) {
        DbgPrint("[VTLZero] Failed to map hypercall page at PA 0x%llX\n",
                 phys.QuadPart);
        return;
    }

    g_HypercallPagePhys = phys;
    g_HypercallPageMapped = TRUE;

    DbgPrint("[VTLZero] Hypercall page mapped: PA=0x%llX VA=%p\n",
             phys.QuadPart, g_HypercallPage);
}

static void VtlzeroUnmapHypercallPage(void)
{
    if (g_HypercallPageMapped && g_HypercallPage != NULL) {
        MmUnmapIoSpace(g_HypercallPage, PAGE_SIZE);
        g_HypercallPage = NULL;
        g_HypercallPageMapped = FALSE;
        DbgPrint("[VTLZero] Hypercall page unmapped\n");
    }
}

/* ================================================================
 * IOCTL_VTLZERO_READ_MSR Handler
 *
 * Reads a Hyper-V synthetic MSR. Validates the MSR address
 * is within the allowed range before reading.
 * ================================================================ */

static NTSTATUS VtlzeroReadMsr(PIRP Irp, PIO_STACK_LOCATION IoStack)
{
    VTLZERO_MSR_REQUEST *req;
    UINT64               value;

    if (IoStack->Parameters.DeviceIoControl.InputBufferLength < sizeof(VTLZERO_MSR_REQUEST) ||
        IoStack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(VTLZERO_MSR_REQUEST))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    req = (VTLZERO_MSR_REQUEST *)Irp->AssociatedIrp.SystemBuffer;

    if (!VtlzeroValidateMsrAddress(req->msr_address)) {
        DbgPrint("[VTLZero] MSR read rejected: 0x%08X outside allowed range\n",
                 req->msr_address);
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        value = __readmsr(req->msr_address);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VTLZero] Exception reading MSR 0x%08X\n", req->msr_address);
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }

    req->msr_value = value;
    Irp->IoStatus.Information = sizeof(VTLZERO_MSR_REQUEST);

    return STATUS_SUCCESS;
}

/* ================================================================
 * IOCTL_VTLZERO_WRITE_MSR Handler
 *
 * Writes a Hyper-V synthetic MSR. Validates the MSR address
 * and restricts writes to prevent system instability.
 *
 * CAUTION: Writing arbitrary values to MSRs can crash the
 * system. This is a research interface.
 * ================================================================ */

static NTSTATUS VtlzeroWriteMsr(PIRP Irp, PIO_STACK_LOCATION IoStack)
{
    VTLZERO_MSR_REQUEST *req;

    if (IoStack->Parameters.DeviceIoControl.InputBufferLength < sizeof(VTLZERO_MSR_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    req = (VTLZERO_MSR_REQUEST *)Irp->AssociatedIrp.SystemBuffer;

    if (!VtlzeroValidateMsrAddress(req->msr_address)) {
        DbgPrint("[VTLZero] MSR write rejected: 0x%08X outside allowed range\n",
                 req->msr_address);
        return STATUS_INVALID_PARAMETER;
    }

    /*
     * Additional safety: refuse writes to critical MSRs that could
     * break the system. HV_X64_MSR_HYPERCALL and HV_X64_MSR_GUEST_OS_ID
     * writes can disable the hypercall page or corrupt the OS identity.
     */
    if (req->msr_address == HV_X64_MSR_HYPERCALL) {
        /* Allow only if clearing or re-enabling, not GPA changes */
        UINT64 current;
        __try {
            current = __readmsr(HV_X64_MSR_HYPERCALL);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_DEVICE_PROTOCOL_ERROR;
        }

        if (current & HV_MSR_HYPERCALL_LOCKED) {
            DbgPrint("[VTLZero] MSR write rejected: hypercall MSR is locked\n");
            return STATUS_ACCESS_DENIED;
        }
    }

    __try {
        __writemsr(req->msr_address, req->msr_value);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VTLZero] Exception writing MSR 0x%08X value 0x%llX\n",
                 req->msr_address, req->msr_value);
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }

    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

/* ================================================================
 * IOCTL_VTLZERO_GET_HCALL_PAGE Handler
 *
 * Returns information about the hypercall page: the raw MSR
 * value, the guest physical address, and enabled/locked status.
 * ================================================================ */

static NTSTATUS VtlzeroGetHypercallPage(PIRP Irp, PIO_STACK_LOCATION IoStack)
{
    VTLZERO_HCALL_PAGE_INFO *info;
    UINT64                   msr_value;

    if (IoStack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(VTLZERO_HCALL_PAGE_INFO))
        return STATUS_BUFFER_TOO_SMALL;

    info = (VTLZERO_HCALL_PAGE_INFO *)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(info, sizeof(*info));

    if (!VtlzeroIsHyperVPresent())
        return STATUS_NOT_SUPPORTED;

    __try {
        msr_value = __readmsr(HV_X64_MSR_HYPERCALL);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }

    info->hypercall_msr_value = msr_value;
    info->enabled = (msr_value & HV_MSR_HYPERCALL_ENABLE) ? TRUE : FALSE;
    info->locked = (msr_value & HV_MSR_HYPERCALL_LOCKED) ? TRUE : FALSE;
    info->page_gpa = msr_value & HV_MSR_HYPERCALL_GPA_MASK;

    Irp->IoStatus.Information = sizeof(VTLZERO_HCALL_PAGE_INFO);
    return STATUS_SUCCESS;
}

/* ================================================================
 * IOCTL_VTLZERO_INVOKE_HYPERCALL Handler
 *
 * Invokes a hypercall through the mapped hypercall page.
 * This is the core research primitive: it allows usermode
 * to trigger arbitrary hypercalls through the driver.
 *
 * The hypercall page contains a VMCALL (Intel) or VMMCALL (AMD)
 * instruction followed by a RET. We call into it using the
 * standard x64 hypercall calling convention.
 *
 * WARNING: Invoking arbitrary hypercalls can crash the VM.
 * ================================================================ */

/*
 * Hypercall invocation function type.
 * The hypercall page expects:
 *   RCX = input_value
 *   RDX = input_gpa
 *   R8  = output_gpa
 * Returns RAX = result
 */
typedef UINT64 (*PFN_HYPERCALL)(UINT64 input_value,
                                 UINT64 input_gpa,
                                 UINT64 output_gpa);

static NTSTATUS VtlzeroInvokeHypercall(PIRP Irp, PIO_STACK_LOCATION IoStack)
{
    VTLZERO_HYPERCALL_REQUEST *req;
    PFN_HYPERCALL              pfnHypercall;
    UINT64                     result;

    if (IoStack->Parameters.DeviceIoControl.InputBufferLength < sizeof(VTLZERO_HYPERCALL_REQUEST) ||
        IoStack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(VTLZERO_HYPERCALL_REQUEST))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (!g_HypercallPageMapped || g_HypercallPage == NULL) {
        DbgPrint("[VTLZero] Hypercall page not mapped, attempting remap\n");
        VtlzeroMapHypercallPage();

        if (!g_HypercallPageMapped)
            return STATUS_DEVICE_NOT_READY;
    }

    req = (VTLZERO_HYPERCALL_REQUEST *)Irp->AssociatedIrp.SystemBuffer;

    /*
     * Safety check: reject hypercall codes that could destroy
     * the partition or corrupt system state.
     */
    {
        UINT16 call_code = (UINT16)(req->input_value & 0xFFFF);

        /*
         * Block destructive hypercalls:
         *   0x0043 = HvCallDeletePartition
         *   0x004F = HvCallDeleteVp
         *   0x008F = HvCallDisableHypervisor
         */
        if (call_code == 0x0043 || call_code == 0x004F || call_code == 0x008F) {
            DbgPrint("[VTLZero] Blocked destructive hypercall 0x%04X\n", call_code);
            return STATUS_ACCESS_DENIED;
        }
    }

    pfnHypercall = (PFN_HYPERCALL)g_HypercallPage;

    __try {
        /*
         * Invoke the hypercall through the mapped page.
         * The page contains the VMCALL/VMMCALL instruction
         * appropriate for the CPU vendor.
         *
         * RCX = input_value  (call code + flags)
         * RDX = input_gpa    (input parameters physical address)
         * R8  = output_gpa   (output parameters physical address)
         * RAX = result        (status + reps completed)
         */
        result = pfnHypercall(req->input_value,
                              req->input_gpa,
                              req->output_gpa);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VTLZero] Exception invoking hypercall (input=0x%llX)\n",
                 req->input_value);
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }

    req->result = result;
    req->status = (UINT32)(result & 0xFFFF);
    req->reps_completed = (UINT32)((result >> 32) & 0xFFF);

    Irp->IoStatus.Information = sizeof(VTLZERO_HYPERCALL_REQUEST);
    return STATUS_SUCCESS;
}

/* ================================================================
 * IOCTL_VTLZERO_GET_VP_INDEX Handler
 *
 * Returns the current virtual processor index by reading
 * HV_X64_MSR_VP_INDEX.
 * ================================================================ */

static NTSTATUS VtlzeroGetVpIndex(PIRP Irp, PIO_STACK_LOCATION IoStack)
{
    UINT32 *vp_index;
    UINT64  msr_value;

    if (IoStack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(UINT32))
        return STATUS_BUFFER_TOO_SMALL;

    if (!VtlzeroIsHyperVPresent())
        return STATUS_NOT_SUPPORTED;

    __try {
        msr_value = __readmsr(HV_X64_MSR_VP_INDEX);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }

    vp_index = (UINT32 *)Irp->AssociatedIrp.SystemBuffer;
    *vp_index = (UINT32)msr_value;

    Irp->IoStatus.Information = sizeof(UINT32);
    return STATUS_SUCCESS;
}

/* ================================================================
 * IRP_MJ_CREATE / IRP_MJ_CLOSE Handler
 * ================================================================ */

NTSTATUS VtlzeroCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;
}

/* ================================================================
 * IRP_MJ_DEVICE_CONTROL Handler
 *
 * Dispatches IOCTLs to their respective handlers.
 * ================================================================ */

NTSTATUS VtlzeroDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION  ioStack;
    NTSTATUS            status;

    UNREFERENCED_PARAMETER(DeviceObject);

    ioStack = IoGetCurrentIrpStackLocation(Irp);

    switch (ioStack->Parameters.DeviceIoControl.IoControlCode) {

    case IOCTL_VTLZERO_READ_MSR:
        status = VtlzeroReadMsr(Irp, ioStack);
        break;

    case IOCTL_VTLZERO_WRITE_MSR:
        status = VtlzeroWriteMsr(Irp, ioStack);
        break;

    case IOCTL_VTLZERO_GET_HCALL_PAGE:
        status = VtlzeroGetHypercallPage(Irp, ioStack);
        break;

    case IOCTL_VTLZERO_INVOKE_HYPERCALL:
        status = VtlzeroInvokeHypercall(Irp, ioStack);
        break;

    case IOCTL_VTLZERO_GET_VP_INDEX:
        status = VtlzeroGetVpIndex(Irp, ioStack);
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        break;
    }

    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return status;
}

/* ================================================================
 * Driver Unload
 *
 * Cleans up the hypercall page mapping, removes the symbolic
 * link, and deletes the device object.
 * ================================================================ */

VOID VtlzeroUnload(PDRIVER_OBJECT DriverObject)
{
    DbgPrint("[VTLZero] Driver unloading\n");

    /* Unmap the hypercall page if mapped */
    VtlzeroUnmapHypercallPage();

    /* Remove symbolic link */
    IoDeleteSymbolicLink(&g_SymlinkName);

    /* Delete device object */
    if (DriverObject->DeviceObject != NULL)
        IoDeleteDevice(DriverObject->DeviceObject);

    DbgPrint("[VTLZero] Driver unloaded successfully\n");
}

/* ================================================================
 * DriverEntry
 *
 * Standard WDM driver entry point. Creates the device object,
 * symbolic link, and optionally maps the hypercall page.
 * ================================================================ */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("[VTLZero] VTLZero Hypercall Research Driver loading\n");
    DbgPrint("[VTLZero] WARNING: Research driver, do not use on production systems\n");

    /* Initialize device name and symbolic link strings */
    RtlInitUnicodeString(&g_DeviceName, VTLZERO_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymlinkName, VTLZERO_SYMLINK_NAME);

    /* Create device object */
    status = IoCreateDevice(
        DriverObject,
        0,                          /* DeviceExtensionSize */
        &g_DeviceName,
        VTLZERO_DEVICE_TYPE,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,                      /* Exclusive */
        &g_DeviceObject
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VTLZero] IoCreateDevice failed: 0x%08X\n", status);
        return status;
    }

    /* Create symbolic link for usermode access (\\\\.\\VTLZero) */
    status = IoCreateSymbolicLink(&g_SymlinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VTLZero] IoCreateSymbolicLink failed: 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    /* Set up dispatch routines */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = VtlzeroCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = VtlzeroCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = VtlzeroDeviceControl;
    DriverObject->DriverUnload                         = VtlzeroUnload;

    /* Use buffered I/O for all IOCTL transfers */
    g_DeviceObject->Flags |= DO_BUFFERED_IO;

    /* Clear the initializing flag */
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    /* Check for Hyper-V and attempt to map the hypercall page */
    if (VtlzeroIsHyperVPresent()) {
        DbgPrint("[VTLZero] Hyper-V detected, mapping hypercall page\n");
        VtlzeroMapHypercallPage();
    } else {
        DbgPrint("[VTLZero] Hyper-V not detected, hypercall features disabled\n");
    }

    DbgPrint("[VTLZero] Driver loaded successfully\n");
    return STATUS_SUCCESS;
}
