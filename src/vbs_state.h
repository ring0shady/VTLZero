/*
 * vbs_state.h - VBS Enumeration Module Public Interface
 *
 * Part of VTLZero - Windows VBS Attack Research Framework
 *
 * Usage:
 *     #include "vbs_state.h"
 *     vtlzero_enumerate();
 */

#ifndef VTLZERO_VBS_STATE_H
#define VTLZERO_VBS_STATE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vtlzero_enumerate
 *
 * Performs comprehensive enumeration of the system's Virtualization-Based
 * Security configuration. Queries NT kernel interfaces, firmware variables,
 * and registry hives to determine the full VBS posture.
 *
 * Checks performed:
 *   - VBS status (enabled / running / not configured)
 *   - HVCI (Hypervisor-Enforced Code Integrity) state
 *   - Credential Guard state
 *   - Secure Boot state
 *   - VTL (Virtual Trust Level) configuration
 *   - Secure Kernel presence (securekernel.exe)
 *   - UEFI lock status
 *   - Test signing mode
 *   - Kernel debugging status
 *   - Driver Signature Enforcement
 *   - Microsoft Vulnerable Driver Blocklist
 *   - Device Guard policy status
 *   - System Guard Runtime Monitor
 *   - VBS required vs. available security properties
 *
 * Output is written to stdout with ANSI color coding.
 * Requires elevation (admin) for full results; degrades gracefully
 * when running as a standard user.
 */
void vtlzero_enumerate(void);

#ifdef __cplusplus
}
#endif

#endif /* VTLZERO_VBS_STATE_H */
