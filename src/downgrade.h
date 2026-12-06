/*
 * downgrade.h - VBS Downgrade Attack Detection & Disablement Assessment
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "downgrade.h"
 *     vtlzero_downgrade_assess();
 */

#ifndef VTLZERO_DOWNGRADE_H
#define VTLZERO_DOWNGRADE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_downgrade_assess
 *
 * Performs comprehensive VBS downgrade attack detection and
 * disablement feasibility assessment across six phases.
 *
 * Six-phase analysis:
 *
 *   Phase 1 - VBS Configuration Integrity
 *     - Queries Win32_DeviceGuard WMI class (via registry fallback)
 *       for VirtualizationBasedSecurityStatus
 *     - Compares SecurityServicesConfigured vs SecurityServicesRunning
 *       (mismatch indicates tampering or incomplete activation)
 *     - Checks AvailableSecurityProperties for hardware capabilities
 *       versus actual security service utilization
 *     - CRITICAL: Status 1 (configured but not running) is the
 *       strongest tamper indicator
 *
 *   Phase 2 - UEFI Lock and Mandatory Flag Assessment
 *     - Checks DeviceGuard\Locked registry value
 *       (0 or absent = no UEFI lock, vulnerable to registry disable)
 *     - Checks DeviceGuard\Mandatory registry value
 *       (0 or absent = vulnerable to VBS file invalidation even
 *       with UEFI lock present)
 *     - Verifies EnableVirtualizationBasedSecurity = 1
 *     - Checks RequirePlatformSecurityFeatures
 *     - Reports: full mitigation requires BOTH UEFI lock AND
 *       Mandatory flag
 *
 *   Phase 3 - Windows Downdate Indicators
 *     (CVE-2024-21302 / CVE-2024-38202, SafeBreach research)
 *     - Checks PoqexecCmdline registry value for non-standard paths
 *     - Checks COMPONENTS\PendingXmlIdentifier for unexpected values
 *     - Scans for Pending.xml files outside standard WinSxS locations
 *     - Verifies ci.dll version (vulnerable: 10.0.22621.1376, used
 *       for DSE bypass revival)
 *     - Verifies SecureKernel.exe and skci.dll integrity
 *     - Checks for unsigned poqexec.exe in non-standard paths
 *
 *   Phase 4 - BlackLotus Bootkit Indicators (CVE-2022-21894)
 *     - Checks EFI System Partition for grubx64.efi, bootload.efi,
 *       and staging directory ESP:\system32\
 *     - Checks for VbsPolicyDisable NVRAM variable
 *     - Checks MeasuredBoot logs for unexpected boot components
 *     - Checks for "When They Cry CA" certificate in MOK
 *       (serial 570B5D22B723B4A442CC6EEEBC2580E8)
 *     - Checks WdBoot.sys and WdFilter.sys entry point integrity
 *     - Checks HVCI registry for unexpected Enabled=0
 *     - Checks for outbound port 80 connections from winlogon.exe
 *
 *   Phase 5 - KB5042562 Rollback Protection Assessment
 *     - Checks if SkuSiPolicy.p7b is deployed on the EFI System
 *       Partition
 *     - Checks Event Viewer for policy load confirmation events
 *     - Reports deployment status and risk if not deployed
 *
 *   Phase 6 - VBS Disablement Methods Assessment
 *     For each of 9 known disablement methods, determines whether
 *     it would succeed on the assessed system:
 *       1. Registry (DeviceGuard keys) - blocked by UEFI lock
 *       2. bcdedit hypervisorlaunchtype off - check current setting
 *       3. Group Policy disable - check current GP
 *       4. Windows Security toggle - check current HVCI state
 *       5. SecConfig.efi (legitimate UEFI lock removal) - requires
 *          physical presence
 *       6. VBS file invalidation (Downdate method) - blocked by
 *          Mandatory flag
 *       7. BIOS virtualization disable - requires physical access
 *       8. VbsPolicy UEFI variable manipulation - requires Secure
 *          Boot bypass
 *       9. VbsPolicyDisable NVRAM (BlackLotus) - check for
 *          indicators
 *     Outputs a summary table: Method | Reboot Required |
 *       Works with UEFI Lock | Works with Mandatory+Lock
 *
 * Output is written to stdout using the VTLZero output module
 * (print_header, print_status, print_finding, print_table_*).
 * Supports --no-color and --json modes.
 *
 * Requires elevation (admin) for full results; degrades gracefully
 * when running as a standard user.
 * Does NOT require a kernel driver.
 *
 * Libraries required (MSVC):
 *     advapi32.lib kernel32.lib version.lib
 */
void vtlzero_downgrade_assess(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_DOWNGRADE_H */
