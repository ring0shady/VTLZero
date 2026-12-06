# Advanced Credential Guard Research: Complete Credential Extraction Landscape Under VBS (2024-2026)

**VTLZero Framework R&D Document**
**Last Updated: December 2026**

---

## Table of Contents

1. [DumpGuard: Full Protocol Analysis](#1-dumpguard-full-protocol-analysis)
2. [Pass-the-Challenge Evolution](#2-pass-the-challenge-evolution)
3. [WDigest Bypass Techniques: All Variants](#3-wdigest-bypass-techniques-all-variants)
4. [LSA Whisperer Authentication Package Probing](#4-lsa-whisperer-authentication-package-probing)
5. [DPAPI and Credential Guard Interaction](#5-dpapi-and-credential-guard-interaction)
6. [Kerberos Attacks Under Credential Guard](#6-kerberos-attacks-under-credential-guard)
7. [NTLM Relay and Coercion Under Credential Guard](#7-ntlm-relay-and-coercion-under-credential-guard)
8. [RunAsPPL Bypass Techniques (2024-2026)](#8-runasppl-bypass-techniques-2024-2026)
9. [Remote Credential Guard Security Analysis](#9-remote-credential-guard-security-analysis)
10. [SAM/SECURITY Hive Dumping Under CG](#10-samsecurity-hive-dumping-under-cg)
11. [Credential Guard Protection Matrix](#11-credential-guard-protection-matrix)

---

## 1. DumpGuard: Full Protocol Analysis

**Researcher:** Valdemar Caroe, SpecterOps
**Published:** October 23, 2025
**Source:** https://specterops.io/blog/2025/10/23/catching-credential-guard-off-guard/
**Tool:** https://github.com/bytewreck/DumpGuard
**BOF Port:** https://github.com/0xedh/dumpguard_bof

### 1.1 Core Concept

DumpGuard demonstrates that Remote Credential Guard (RCG), designed to protect credentials during RDP sessions, is itself an attack surface that exposes Credential Guard's isolated interfaces. The tool reimplements the server side of the TS SSP (Terminal Services Security Support Provider) and the CredSSP protocol to intercept credential operations routed through the RCG channel.

### 1.2 Credential Guard Interface Architecture

The research maps the complete interface hierarchy within LSA isolation:

**VTL1 (Isolated LSA / LsaIso.exe) Interfaces:**
- **KerberosIum / NtlmIum**: Support interfaces called by standard LSA at boot. Context handles can only be requested once.
- Functions: `BuildEncryptedAuthData`, `ComputeTgsChecksum`, `CreateApReqAuthenticator`, `UnpackKdcReplyBody`, `KerbIumCreateApReqAuthenticator`, `NtlmCalculateNtResponse`, `NtlmLm20GetNtlm3ChallengeResponse`

**VTL0 (Standard LSA) Credential Isolation Interfaces:**
- **KerbCredIsoIum / NtlmCredIsoIum**: The Credential Guard interfaces, used when CG is enabled. These proxy requests into VTL1.
- **KerbCredIsoInProc / NtlmCredIsoInProc**: Standard (non-CG) interfaces, used when CG is disabled.
- **KerbCredIsoRemote / NtlmCredIsoRemote**: Remote interfaces that RCG uses on the client. They route to either the IUM or InProc interfaces depending on CG state.

**Key Insight:** The Remote interfaces (KerbCredIsoRemote/NtlmCredIsoRemote) route requests to the CG interfaces (KerbCredIsoIum/NtlmCredIsoIum) when CG is enabled, meaning RCG provides a path into CG's isolated operations.

### 1.3 The RCG Abuse Chain

**Protocol Flow (MS-CSSP / MS-RDPEAR):**

1. The client sends redirectable credentials to the remote host over MS-CSSP. The remote host cannot decrypt them directly.
2. When the remote host needs authentication, MS-RDPEAR sends the request back to the client.
3. RCG works whether or not Credential Guard is enabled on the client, so an attacker can reach CG interfaces through RCG without privileges on the client.

**TS SSP Reimplementation Details:**

- `TsPkg.dll` function `SpInitLsaModeContext` only ships redirectable credentials if a flag on the credential handle is set.
- `TSIsLoopback` detects local authentication and blocks credential delegation (client and server cannot be the same host).
- Credentials are parsed through `TSCaptureSuppliedCreds` and `TSUnpackCredEx` (type 0x64, CredsspCredEx).
- The TS SSP wraps its security context over a Negotiate SSP context. The Negotiate context is not directly accessible, so the MS-CSSP payload cannot be encrypted with the TS context alone.

**CREDSSP_FLAG_REDIRECT:**
- The only valid flag on the `CREDSSP_CRED_EX` structure.
- Causes the client to obtain redirectable credentials.
- The attacker sets it in the credential handle passed to `AcquireCredentialsHandle`.
- Nested credential types 50 or 51 make the SSP use the primary credential by default.

**Server-Side Reimplementation:**
- TSRequest fields: Version, NegoTokens, PubKeyAuth, ClientNonce, AuthInfo.
- NegoTokens are handled by a Negotiate/Kerberos handler.
- PubKeyAuth is checked with SHA256 binding hashes using client and server salts plus ClientNonce.
- AuthInfo is decrypted into a TSCredentials structure, yielding the Negotiate context and redirected credentials.
- The Kerberos layer uses U2U TGT exchange, AS-REQ/AP-REQ, and an Acceptor Subkey in the AP-REP.
- Seal/unseal functions for AES were reverse-engineered from scratch.
- The Negotiate layer uses InitialNegToken, MechTypes, and MechListMic.

### 1.4 NTLMv1 Extraction

- DumpGuard extracts NTLMv1 responses using the static challenge `1122334455667788`.
- NTLMv1 responses to this fixed challenge can be cracked using Google's released 8 TiB rainbow tables.
- Using Outflank's GRTB compressed format (~3.99 TB), lookup takes approximately 1 minute on SSD.
- Full NTLMv1-to-NT-hash cracking on consumer GPUs takes roughly 7-23 minutes.
- NTLMv1 has no MIC (Message Integrity Code) protection and no EPA (Extended Protection for Authentication) support.

### 1.5 Kerberos Service Ticket Extraction

- **TGTs are protected** by Credential Guard. The TGT session key is isolated in VTL1 and cannot be extracted.
- **Service tickets (TGS) are NOT protected** by Credential Guard. They can be requested for arbitrary SPNs.
- This is confirmed by Microsoft's own documentation: "Kerberos service tickets are not protected. Only the TGT is protected."
- DumpGuard can request service tickets for services the compromised user has access to.

### 1.6 MsV1_0Lm20GetChallengeResponse Path (SRV02 Scenario)

- For scenarios where the attacker has SYSTEM on a server where admins connect via RCG from CG-enabled clients.
- Direct techniques fail with `0x8009030e` (`SEC_E_NO_CREDENTIALS`) because redirected users have no primary credentials.
- The alternative uses `MsV1_0Lm20GetChallengeResponse` in the Microsoft v1.0 authentication package.
- Requirements: SYSTEM privilege and a LUID (Logon Unique Identifier) for the target session.
- Returns NTLMv1 responses for users who logged on interactively or via RCG.
- Does NOT need an SPN account.
- **Limitation:** Fails on clients where users are logged on interactively with Credential Guard enabled (only works on the server side).

### 1.7 Machine Accounts and SPNs

- The tool creates a machine account (e.g., SRV10) using Powermad.
- Kerberos needs an SPN as the target, and machine accounts have default SPNs.
- Any domain account with a configured SPN can serve as the "remote host."
- Write access to an account object is sufficient, as the attacker can add an SPN.
- By default, users can create up to 10 machine accounts (`ms-DS-MachineAccountQuota`).

### 1.8 Attack Scenarios Summary

| Scenario | Requirements | Mechanism | CG Bypass |
|----------|-------------|-----------|-----------|
| Own credentials via RCG | Account with SPN, no SYSTEM needed | TS SSP reimplementation | Yes |
| All credentials via RCG | SYSTEM + SPN account | TS SSP + session enumeration | Yes |
| All credentials via auth package | SYSTEM, no SPN needed | MsV1_0Lm20GetChallengeResponse | No (server-side only) |

### 1.9 Microsoft's Response

- **Disclosed:** August 21, 2025
- **Reproduced by Microsoft:** September 16, 2025
- **Decision (September 24, 2025):** "Microsoft has concluded that they will not service the issue."
- **Status as of December 2026:** UNPATCHED. No fix planned.

### 1.10 Detection

- EDR vendors should hook `LsaCallAuthenticationPackage` and watch for NTLM responses to the fixed challenge value.
- Monitor Sysmon Event IDs 7, 10; Windows Security Event IDs 4768, 4769.
- The RCG-based path is harder to detect because its payload is encrypted within the RDP channel.
- No EDR products are currently known to monitor LSA authentication package interactions.

### 1.11 VTLZero Implementation Notes

- Primary integration target: implement DumpGuard's RCG abuse chain as a VTLZero module.
- Two operational paths: RCG path (network-based, stealthier) and auth package path (local, requires SYSTEM).
- NTLMv1 cracking pipeline should be integrated (rainbow table lookup).
- The unpatched status makes this the highest-priority credential extraction technique for VTLZero.
- Consider implementing the TS SSP server reimplementation as a standalone library.

---

## 2. Pass-the-Challenge Evolution

**Researcher:** Oliver Lyak (ly4k)
**Published:** December 2022
**Source:** https://github.com/ly4k/PassTheChallenge
**Blog:** research.ifcr.dk

### 2.1 Original PtC Mechanism

- Pass-the-Challenge recovers NTLM hashes from credentials protected by Credential Guard.
- Works by injecting a custom Security Support Provider (`SecurityPackage.dll`) into LSASS.
- The injected SSP establishes a PtC-RPC server within the LSASS process space.
- The RPC server intercepts NTLM challenge-response operations that pass through the CG isolation interfaces.
- The tool (`PtC.exe`) provides commands for injecting the module, pinging the RPC server, and computing/comparing credential values.

### 2.2 Relationship to DumpGuard

- DumpGuard is the direct evolution of Pass-the-Challenge.
- PtC required SSP injection into LSASS (noisy, detectable by EDR).
- DumpGuard achieves the same goal via the RCG protocol path without touching LSASS memory.
- DumpGuard adds Kerberos service ticket extraction, which PtC did not cover.
- The PtC RPC approach was more limited: it could only recover NTLMv1 material.

### 2.3 Current Viability (Windows 11 24H2 / Server 2025)

- Multiple sources report that PtC is "mitigated on Windows 11 and Server 2025."
- The mitigation is attributed to MIC (Message Integrity Code) and EPA (Extended Protection for Authentication) enforcement changes in newer builds.
- SSP injection itself may be blocked or detected by modern EDR solutions.
- **Assessment:** PtC is considered largely obsolete, superseded by DumpGuard's cleaner approach.

### 2.4 VTLZero Implementation Notes

- PtC is primarily of historical interest; DumpGuard supersedes it.
- The SSP injection technique itself may still be useful for other VTLZero modules.
- The PtC-RPC server architecture demonstrates a pattern for in-process interception.

---

## 3. WDigest Bypass Techniques: All Variants

### 3.1 Core Mechanism

All WDigest bypass techniques share the same fundamental approach: patching two global variables in `wdigest.dll` within the LSASS process to re-enable plaintext credential caching.

**Target Variables:**
- `g_IsCredGuardEnabled` (DWORD in `.data` section): Set to 0 to disable CG awareness.
- `g_fParameter_UseLogonCredential` (DWORD in `.data` section): Set to 1 to enable credential caching.

**Effect:** After patching, the next user authentication (e.g., lock/unlock workstation) stores plaintext credentials in LSASS memory, recoverable with standard tools like Mimikatz.

**Key Limitation:** This does NOT bypass Credential Guard's VTL1 isolation of TGTs and NTLM hashes. It only affects WDigest's caching behavior. Credentials cached by WDigest are stored in VTL0 LSASS memory, not in the CG-protected VTL1 trustlet.

### 3.2 itm4n's Dynamic Offset Resolution

**Researcher:** itm4n (Clement Labro)
**Source:** https://itm4n.github.io/credential-guard-bypass/

**Technique:**
- Earlier implementations used hardcoded offsets for each Windows build (fragile, maintenance-heavy).
- itm4n's approach locates the variables at runtime via byte-pattern scanning in the `.text` section.
- Direct searching in `.data` fails because surrounding data is uninitialized/zero-filled.
- Instead, the technique searches for code cross-references in `.text` that reference the target variables.

**SpInitialize Analysis:**
- `SpInitialize` is a WDigest entry point called during security package initialization.
- It receives `SECPKG_PARAMETERS` structure containing `MachineState`.
- The function checks `MachineState` for the `SECPKG_STATE_CRED_ISOLATION_ENABLED` flag (value `0x20`, defined in `ntsecpkg.h`).
- If the flag is set, `g_IsCredGuardEnabled` is set to 1.
- `SpAcceptCredentials` is the other cross-reference point for `g_fParameter_UseLogonCredential`.

**Version Coverage:**
- Tested against WDigest.dll versions from Windows 10 1507 through Windows 11 21H2.
- Uses a single-match safeguard: requires exactly one pattern match to proceed.
- The base address of `wdigest.dll` is the same across processes (ASLR applied per-boot, not per-process), so the address can be obtained from a local `LoadLibrary`.

**Required Privileges:**
- Opens LSASS with `PROCESS_ALL_ACCESS`, implying local administrator + `SeDebugPrivilege`.

### 3.3 EDRSandblast Offset CSV Approach

**Developer:** Wavestone (wavestone-cdt)
**Source:** https://github.com/wavestone-cdt/EDRSandblast

**Technique:**
- Uses pre-computed offset CSV files mapping Windows build numbers to exact offsets.
- Covers WDigest globals, ntoskrnl structures, and CI.dll variables.
- Provides kernel read/write primitives via vulnerable driver exploitation.
- Also patches EDR kernel callbacks and notification routines.

**Advantages:**
- Reliable across known builds (no pattern scanning failures).
- Integrates credential guard bypass with EDR bypass in one tool.

**Disadvantages:**
- Requires constant offset database maintenance for new Windows builds.
- Relies on BYOVD for kernel access.
- Detected by Trend Micro as `HackTool.Win64.EDRSandblast`.

**GodFault Integration:**
- Gabriel Landau created `EDRSandblast-GodFault` (https://github.com/gabriellandau/EDRSandblast-GodFault) combining GodFault's admin-to-kernel primitive with EDRSandblast's patching capabilities.

### 3.4 WdToggle (Outflank) BOF Approach

**Developer:** Outflank (Cornelis de Plaa)
**Source:** https://www.outflank.nl/blog/2020/12/26/direct-syscalls-in-beacon-object-files/

**Technique:**
- Cobalt Strike Beacon Object File (BOF) that patches LSASS process memory.
- Sets `g_fParameter_UseLogonCredential` to 1 to enable WDigest caching.
- Sets `g_IsCredGuardEnabled` to 0 to circumvent Credential Guard awareness.
- Uses hardcoded offsets (varies by Windows build/revision).
- Uses direct system calls via inline assembly (Intel syntax) to bypass API hooking.
- Built with InlineWhispers (converts SysWhispers `.asm` output for BOF use).
- Compiled with Mingw-w64: `x86_64-w64-mingw32-gcc -o bof.o -c bof.c -masm=intel`

**Operational Notes:**
- Patches are NOT reboot-persistent; must be rerun after reboot.
- After patching, requires the user to re-authenticate (e.g., lock/unlock).
- Builds on earlier work by _xpn_ (Adam Chester) and N4kedTurtle (Team Hydra).

**Detection:**
- Sysmon monitoring for processes opening handles to LSASS.
- Windows Defender ATP advanced hunting queries.
- Event ID 4703 (privilege adjustment).

### 3.5 NativeBypassCredGuard (ricardojoserf)

**Developer:** ricardojoserf
**Source:** https://github.com/ricardojoserf/NativeBypassCredGuard

**Technique:**
- C# and C++ implementations targeting 64-bit systems.
- Uses exclusively NTAPI functions exported by `ntdll.dll` (no Win32 API calls).
- NTAPI functions used: enabling `SeDebugPrivilege`, reading DLL from disk, getting LSASS handle, locating WDigest base address, reading/writing process memory.
- Provides `check` (read current values) and `patch` (write new values) modes.

**NTDLL Unhooking:**
- Optional mode that remaps a clean `ntdll.dll` from a suspended process.
- Bypasses user-mode hooks placed by EDR products.

**Advantages over other approaches:**
- Minimal API footprint (NTAPI only).
- No need for external drivers or BOF infrastructure.
- Stealthier than Win32 API-based approaches.

**BOF Port:** Available from a separate developer for C2 framework integration.

### 3.6 Team Hydra / N4kedTurtle (Original Research)

**Source:** https://teamhydra.blog/ (original 2020 research)

**Historical Significance:**
- First public demonstration of WDigest CG bypass via memory patching.
- Established the `g_IsCredGuardEnabled` / `g_fParameter_UseLogonCredential` patching pattern.
- All subsequent WDigest bypass tools derive from this research.

### 3.7 BypassCredGuard (wh0nsq)

**Source:** https://github.com/wh0nsq/BypassCredGuard

Additional implementation of the WDigest patching technique.

### 3.8 Detection Summary for All WDigest Bypasses

| Detection Point | Event ID / Method |
|----------------|-------------------|
| LSASS handle access | Sysmon Event ID 10 |
| Module load in LSASS | Sysmon Event ID 7 |
| Privilege adjustment | Security Event ID 4703 |
| Registry modification | Security Event ID 4657 |
| Memory write to LSASS | EDR kernel callbacks |
| WDigest DLL modification | File integrity monitoring |

### 3.9 VTLZero Implementation Notes

- itm4n's dynamic offset resolution is the preferred approach (no offset maintenance).
- NativeBypassCredGuard's NTAPI-only approach offers the best EDR evasion profile.
- Consider combining: NTAPI-only access + dynamic pattern scanning + NTDLL unhooking.
- WDigest bypass is a "wait for re-auth" technique; pair with session locking or user action triggers.
- **Critical caveat:** This bypasses WDigest's CG awareness, NOT CG's VTL1 isolation. The TGT and primary NTLM hash remain protected.

---

## 4. LSA Whisperer Authentication Package Probing

**Researcher:** Evan McBroom, SpecterOps
**Published:** April 2024
**Source:** https://specterops.io/blog/2024/04/17/lsa-whisperer/
**Tool:** https://github.com/EvanMcBroom/lsa-whisperer
**BOF Port:** https://github.com/dazzyddos/lsawhisper-bof

### 4.1 Core Architecture

LSA Whisperer is a CLI tool that makes "package calls" to Windows authentication packages (APs) through `LsaCallAuthenticationPackage`. Calls go through the SSPI RPC server's local ALPC (Advanced Local Procedure Call) port.

The tool documents the undocumented message protocols for each authentication package, enabling direct interaction without touching LSASS memory.

### 4.2 Per-Package Message Protocols

#### Kerberos Package
- `QueryTicketCache`: List cached Kerberos tickets.
- `RetrieveTicket`: Extract specific tickets (pass-the-ticket).
- `SubmitTicket`: Inject tickets into the cache.
- Selective ticket purging.
- Domain name binding and pinning (`PinKdc`).
- Domain policy queries.

**CG Impact:** TGT session keys are isolated in VTL1. Ticket listing works, but TGT extraction yields encrypted/unusable keys. Service ticket extraction works (service tickets are NOT protected by CG).

#### MSV1_0 Package
- `GetCredentialKey` / `GetStrongCredentialKey`: Retrieve DPAPI credential keys.
- `Lm20GetChallengeResponse`: NTLMv1 response generation with a chosen server challenge.
- `CacheLogon`, `CacheLookup`, `TransferCreds`: Only accept calls from LSASS itself (blocked from external callers).

**CG Impact:** `GetCredentialKey` is blocked by CG. `Lm20GetChallengeResponse` can generate NTLMv1 responses even with CG enabled (this is the foundation of DumpGuard's SRV02 scenario). One DPAPI command still works with CG enabled.

#### CloudAP Package
- Host and logon-session enumeration.
- `CreateSSOCookie` / `CreateDeviceSSOCookie`: Request SSO cookies through the AzureAD (AAD) plugin.
- MSA (Microsoft Account) plugin was not successfully exercised.

**CG Impact:** CloudAP operations are independent of CG's NTLM/Kerberos isolation.

#### Negotiate Package
- 4 documented calls, primarily forwarding.
- `TransferCreds` forwarding to the package behind a negotiated session.

#### PKU2U Package
- 2 documented calls (details not publicly elaborated).

#### Schannel Package
- 2 documented calls (details not publicly elaborated).

### 4.3 Privilege Requirements

- Most operations require impersonating SYSTEM or the target user.
- `SeTcbPrivilege` is mentioned in the context of two LSASS bugs.
- Ticket dumping and user-context calls need an active logon session.
- The remote RPC variant is blocked by a local-only RPC flag.

### 4.4 What CG Blocks vs. Allows via LSA Whisperer

| Operation | CG Status |
|-----------|-----------|
| Kerberos ticket listing | ALLOWED |
| Kerberos TGT extraction (usable) | BLOCKED |
| Kerberos service ticket extraction | ALLOWED |
| Kerberos ticket injection | ALLOWED |
| DPAPI GetCredentialKey | BLOCKED |
| DPAPI GetStrongCredentialKey | PARTIALLY BLOCKED |
| NTLMv1 Lm20GetChallengeResponse | ALLOWED (requires SYSTEM) |
| CloudAP SSO cookie request | ALLOWED |
| MSV1_0 CacheLogon/CacheLookup | BLOCKED (LSASS-only) |

### 4.5 VTLZero Implementation Notes

- LSA Whisperer provides a non-memory-access approach to credential operations.
- The `Lm20GetChallengeResponse` path is directly usable for NTLMv1 extraction under CG.
- CloudAP SSO cookie extraction is valuable for Azure/Entra ID lateral movement.
- Kerberos service ticket extraction supports Kerberoasting under CG.
- Integrate as a VTLZero module for "legitimate API" credential access.

---

## 5. DPAPI and Credential Guard Interaction

### 5.1 DPAPI Architecture Under CG

**What CG Protects (DPAPI-Related):**
- CG's own persistence state (VSM master key, isolated credential blobs) uses DPAPI-NG.
- LsaIso.exe (VTL1) stores isolated NT OWF outputs and Kerberos session keys in DPAPI-NG blobs.
- Protection descriptors bind blobs to the trustlet's identity.
- On TPM 2.0 systems, the VSM master key is TPM-bound.

**What CG Does NOT Protect:**
- User-profile DPAPI master keys (stored on disk under `%APPDATA%\Microsoft\Protect\<SID>\`).
- Chrome/Edge cookies and credentials (DPAPI-encrypted, decryptable by any process running as the user).
- Windows Vault / Credential Manager generic credentials.
- The user-context DPAPI ceiling: code running as the user can call `CryptUnprotectData`.

**Microsoft's Documentation States:**
- CG "protects LSA-isolated secrets only."
- Domain credentials stored in Credential Manager ARE protected by CG.
- Generic credentials (e.g., website username/password) are NOT protected.

### 5.2 Domain DPAPI Backup Key

**Source:** https://specterops.io/blog/2025/07/28/dpapi-backup-key-compromise-pt-1-some-forests-must-burn/

- The MS-BKRP backup key is an RSA key on domain controllers.
- Master keys are dual-wrapped to it at creation time.
- Extraction via `mimikatz lsadump::backupkeys` on a domain controller (requires DA).
- The backup key can decrypt ANY user's master key in the domain/forest.

**Rotation:**
- Microsoft states: "There currently is no officially supported way of changing or rotating these DPAPI backup keys."
- A third-party tool could create a new key and set it as preferred (unsupported).
- Rotation would NOT fix existing exposure: current master keys stay encrypted under the compromised key.
- Microsoft's recommended remediation: build a new domain and migrate users.

**CG's Effect:**
- CG does NOT change the DPAPI backup key exposure.
- CG does NOT block cached master key extraction from LSASS (these are user-context, not CG-isolated).
- The backup key remains a single point of compromise for all DPAPI-protected data in the domain.

### 5.3 DPAPI Attack Paths That Survive CG

| Attack Path | CG Impact | Notes |
|-------------|-----------|-------|
| User DPAPI master key extraction (as user) | NOT BLOCKED | User-context, not CG-isolated |
| Domain backup key extraction (as DA on DC) | NOT BLOCKED | CG not supported on DCs |
| Chrome/Edge credential decryption | NOT BLOCKED | Runs as user, calls CryptUnprotectData |
| Credential Manager (generic) | NOT BLOCKED | Not domain credentials |
| Credential Manager (domain) | BLOCKED | Protected by CG |
| DPAPI-NG trustlet blobs | BLOCKED | VTL1 isolated |

### 5.4 TPM Clearing Impact

- Clearing the TPM permanently loses protected data for all VBS features.
- CG creates a new key and protects new data, but previously protected data is lost.
- Credential Manager Windows credentials are deleted on TPM clear.
- Without DC connectivity after TPM clear, DPAPI recovery fails.

### 5.5 VTLZero Implementation Notes

- DPAPI is a major credential access path that CG largely does NOT protect.
- Implement user-context DPAPI master key extraction as a VTLZero module.
- Domain backup key extraction should be a DC-targeting module.
- Chrome/Edge credential harvesting works unchanged with CG enabled.

---

## 6. Kerberos Attacks Under Credential Guard

### 6.1 What CG Blocks

| Operation | Status |
|-----------|--------|
| TGT extraction (usable session key) | BLOCKED |
| Unconstrained Kerberos delegation | BLOCKED |
| DES encryption | BLOCKED |
| Kerberos PKINIT using RSA (not DH) | BLOCKED (SSO + supplied) |
| Golden Ticket creation (requires krbtgt hash) | BLOCKED (hash isolated) |
| TGT forwarding to services | BLOCKED |

### 6.2 What CG Does NOT Block

| Operation | Status | Notes |
|-----------|--------|-------|
| AS-REP Roasting | WORKS | No TGT needed; targets accounts without pre-auth |
| Kerberoasting | WORKS | Service tickets NOT protected by CG |
| Service ticket extraction | WORKS | Confirmed by DumpGuard research |
| Constrained delegation | WORKS | Compatible with CG per Microsoft |
| RBCD (Resource-Based Constrained Delegation) | WORKS | Recommended by Microsoft as CG-compatible |
| Silver Ticket (requires service account hash) | CONDITIONAL | Service account hash may be obtainable via other means |
| Ticket injection (SubmitTicket) | WORKS | Via LSA Whisperer |
| Domain policy queries | WORKS | Via LSA Whisperer |

### 6.3 AS-REP Roasting Under CG

- Targets accounts with "Do not require Kerberos preauthentication" enabled.
- Does NOT require a TGT or any CG-protected material.
- The AS-REP contains an encrypted part using the user's password-derived key.
- Offline cracking with hashcat (mode 18200) or John.
- **Completely unaffected by Credential Guard.**

### 6.4 Kerberoasting Under CG

- Requests service tickets (TGS) for accounts with SPNs.
- Service tickets are explicitly NOT protected by CG (confirmed by Microsoft and DumpGuard research).
- The service ticket is encrypted with the service account's hash.
- Offline cracking with hashcat (mode 13100) or John.
- **Completely unaffected by Credential Guard.**
- Can be performed via LSA Whisperer's `RetrieveTicket` without touching LSASS memory.

### 6.5 Delegation Attacks

**Unconstrained Delegation:**
- CG "completely blocks Kerberos Unconstrained delegation" (confirmed by SANS ISC).
- Requests to services configured for unconstrained delegation return no TGT in the authenticator.
- Applications relying on unconstrained delegation break.

**Constrained Delegation:**
- Microsoft explicitly lists Kerberos Constrained Delegation as CG-compatible.
- S4U2Self and S4U2Proxy protocols work normally.

**Resource-Based Constrained Delegation (RBCD):**
- Explicitly recommended by Microsoft as a CG-compatible delegation alternative.
- RBCD abuse attacks (creating machine accounts, modifying msDS-AllowedToActOnBehalfOfOtherIdentity) work normally.
- Combined with the default `ms-DS-MachineAccountQuota` of 10, RBCD remains a viable attack path.

### 6.6 Golden/Silver Ticket Viability

**Golden Ticket:**
- Requires the `krbtgt` account NTLM hash.
- With CG enabled on the attacker's workstation, the hash cannot be extracted from local memory.
- However, `krbtgt` hash extraction happens on domain controllers, where CG is not supported.
- If `krbtgt` hash is obtained (e.g., via DCSync from a compromised DA), golden tickets can still be created and used.

**Silver Ticket:**
- Requires a service account's NTLM hash.
- If the hash is obtained through other means (SAM dump, Kerberoasting + cracking, etc.), silver tickets work.
- CG does not protect service account hashes stored outside of CG-isolated memory.

### 6.7 VTLZero Implementation Notes

- Kerberoasting module: fully functional under CG, integrate with LSA Whisperer's ticket extraction.
- AS-REP roasting module: unaffected by CG.
- RBCD abuse module: fully functional, combine with machine account creation.
- Golden/Silver ticket modules: functional if hash material is obtained through non-CG-protected paths.

---

## 7. NTLM Relay and Coercion Under Credential Guard

### 7.1 NTLM Coercion Under CG

**Source:** https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/

Credential Guard protects user NTLM hashes in VTL1 but does NOT prevent NTLM authentication from occurring. Machine account authentication (used by coercion attacks) is a separate path.

**Coercion Primitives Status:**

| Technique | Status Under CG | Notes |
|-----------|----------------|-------|
| PetitPotam (EfsRpcOpenFileRaw) | WORKS | Machine account auth, not user credential |
| PrinterBug (RpcRemoteFindFirstPrinterChangeNotification) | WORKS | Machine account auth |
| DFSCoerce | WORKS | Machine account auth |
| ShadowCoerce | WORKS | Machine account auth |
| WebDAV coercion (@port trick) | WORKS | For LDAP relay scenarios |

**Key Insight:** Coercion attacks force machine account authentication, not user authentication. Machine account credentials are NOT protected by Credential Guard. CG protects signed-in user credentials (NTLM hashes, TGTs) only.

### 7.2 NTLM Relay Viability Under CG (2025 State)

**Relay to SMB:**
- Viable if target does not enforce SMB signing.
- Domain Controllers since Server 2008, Windows 11, and Server 2025 require signing by default.
- Client-side signing settings do not prevent relay.

**Relay to HTTP/ADCS (ESC8):**
- Viable against AD CS web enrollment over HTTP, or HTTPS with EPA disabled.
- EPA is default on Server 2022 and older but NOT on Server 2025.
- The default Machine template exposes every computer in the domain.

**Relay to LDAP/LDAPS:**
- Viable against DCs on Server 2022 or older without LDAP signing.
- Server 2025 DCs enforce sealing on LDAP SASL bind by default (relay no longer viable).
- Requires Web Client running or NTLMv1 enabled on victim.

### 7.3 Protection Status

| Protection | NTLMv2 | NTLMv1 |
|------------|--------|--------|
| MIC (Message Integrity Code) | Protected | NOT Protected |
| EPA (Channel Binding) | Protected | NOT Protected |
| Protected Users group | NTLM blocked | NTLM blocked |
| LDAP signing + channel binding | Relay blocked | Relay blocked |

### 7.4 NTLMv1 and CG

- CG blocks NTLMv1 SSO (users must enter credentials manually for NTLMv1).
- MS-CHAPv2-based Wi-Fi and VPN face similar restrictions.
- However, NTLMv1 can still be generated through the `MsV1_0Lm20GetChallengeResponse` path (DumpGuard).
- NTLMv1 is described as "removed" from Windows 11 24H2+ and Server 2025, but some interfaces can still generate NTLMv1-derived responses.

### 7.5 Microsoft's NTLM Direction

- Microsoft intends to disable NTLM by default (not fully remove it).
- 2028 target reported but likely behind schedule.
- December 2024: Microsoft published mitigating NTLM relay attacks by default (https://msrc.microsoft.com/blog/2024/12/mitigating-ntlm-relay-attacks-by-default).

### 7.6 VTLZero Implementation Notes

- Coercion primitives (PetitPotam, PrinterBug, DFSCoerce, ShadowCoerce) are fully functional under CG.
- Machine account relay is the primary relay path under CG.
- Integrate coercion-to-relay pipeline as VTLZero network module.
- Target selection: prefer Server 2022 and older (less default protections).
- ESC8 (ADCS relay) is high-value under CG since it yields certificates, not NTLM material.

---

## 8. RunAsPPL Bypass Techniques (2024-2026)

RunAsPPL (LSA Protection) is a defense layer complementary to Credential Guard. Bypassing PPL is often a prerequisite for credential extraction techniques that require LSASS memory access.

### 8.1 PPLFault (Gabriel Landau / Elastic Security)

**Researcher:** Gabriel Landau, Principal at Elastic Security
**Published:** Black Hat Asia 2023, later public PoC
**Source:** https://github.com/gabriellandau/PPLFault

**Mechanism:**
- Time-of-check/time-of-use (TOCTOU) vulnerability in Code Integrity.
- Code Integrity validates a DLL's signature at section creation time.
- Page contents are loaded later through demand paging.
- Between the check and the load, the attacker replaces the page content.
- The attack forces paging by purging the system working set and standby lists (requires `SeProfileSingleProcessPrivilege`, held by administrators).
- The payload DLL is loaded over the SMB network redirector.

**Required Privileges:** Administrator

**Targets:**
- `services.exe` (runs as WinTcb-Light, the highest PPL signer level).
- Can dump any process, including PPL-protected LSASS.

**Patch Status:**
- MSRC declined to patch (October 2022, case VULN-074311).
- Windows Insider build 25941 (September 2023) added a check in `MiValidateSectionCreate` that enables page hashes for images on remote devices.
- `CI!CiValidateImagePages` now returns `STATUS_INVALID_IMAGE_HASH` (0xC0000428) for tampered remote DLLs.
- GA rollout timeline unclear; the fix was confirmed in Insider builds but GA status uncertain.

**Mitigations:**
- NoFault driver (released by Landau): blocks PPL DLL loads from network redirectors.
- Elastic Defend 8.9.0+ includes NoFault-based protection.

### 8.2 GodFault (Gabriel Landau / Elastic Security)

**Source:** https://github.com/gabriellandau/GodFault

**Mechanism:**
- Chains PPL code execution (from PPLFault or similar) with an arbitrary kernel decrement in `NtUserHardErrorControl`.
- The decrement lowers the `PreviousMode` flag of a thread from user mode to kernel mode.
- This disables most memory and security checks for that thread.
- Only exploitable from within CSRSS (which runs as WinTcb-PPL).

**Result:** Admin-to-kernel privilege escalation. Can modify any kernel structure, including EPROCESS Protection fields.

**Patch Status:**
- MSRC declined to patch along with PPLFault.
- The PreviousMode mitigation was seen in Insider builds (November 2022) but had not reached GA after at least 10 months.
- NoFault blocks the PPL entry point but does NOT fix the kernel vulnerability.

### 8.3 PPLmedic (itm4n / SCRT)

**Researcher:** itm4n (Clement Labro), SCRT
**Published:** March 2023
**Source:** https://blog.scrt.ch/2023/03/17/bypassing-ppl-in-userland-again/
**Tool:** https://github.com/itm4n/PPLmedic (archived)

**Mechanism:**
- Exploits a type confusion in the `WaaSRemediation` COM object of `WaaSMedicSvc`.
- Redirects the Type Library registry path for the COM object.
- The resulting writes are limited and partly random (probabilistic exploit).
- `WaaSMedicSvc` runs as a PPL with signer type `Windows`.
- Payload delivered by hijacking `TaskSchdPS.dll` via `DllGetClassObject`.
- Overwrites `\KnownDlls` handle in `ntdll!LdrpKnownDllDirectoryHandle` with attacker-controlled object directory.
- DLLs mapped from a Section are not signature-checked, allowing unsigned code to load.

**Elevation to WinTcb:**
- Creates a fake cached signature.
- Injects into `WerFaultSecure.exe` (which runs at WinTcb level).

**Required Privileges:** Administrator (implied, same as PPLdump).

**Patch Status:**
- Archived by the author.
- The technique was mitigated by Microsoft's July 2022 change that stopped PPLs from loading Known DLLs (PPLmedic found a workaround, but future hardening continues).

### 8.4 Kernel Live Dump PPL Bypass (Slowerzs)

**Researcher:** Slowerzs
**Published:** May 2024
**Source:** https://blog.slowerzs.net/posts/pplsystem/

**Mechanism:**
- `NtSystemDebugControl` syscall with `IncludeUserSpaceMemoryPages` flag produces a kernel live dump that includes user-mode pages.
- The dump exposes `services.exe` memory (WinTcb-Light PPL).
- Uses COM remoting to call functions inside the PPL process.
- Builds arbitrary call and write primitives.
- Because Arbitrary Code Guard blocks new executable memory in `services.exe`, the PoC maps an unsigned DLL section through a duplicated handle (signature verification happens only at section creation).

**Required Privileges:** `SeDebugPrivilege` (held by administrators).

**Detection:**
- Monitor Kernel-LiveDump/Operational log: Event IDs 2, 3, 4 (live dump creation).
- This approach avoids the handle-based LSASS access that EDRs typically watch for.

**Patch Status:** No confirmed Microsoft patch for the livedump behavior.

**Windows Support:** Observed on Windows 11 23H2.

### 8.5 KslD.sys Weaponization (Windows Defender's Own Driver)

**Source:** https://blog.fndsec.net/2026/04/16/ksld-sys-weaponizing-windows-defenders-own-signed-driver/
**Tools:** KslKatz (https://github.com/S1lkys/KslKatz), KslDump

**Mechanism:**
- `KslD.sys` is a Microsoft-signed driver shipped with Windows Defender.
- Exposes memory-read access through weakly protected IOCTL interfaces.
- A local administrator can use it to read LSASS memory despite PPL protection.
- Does not require loading a new/vulnerable driver (uses an already-present signed driver).

**Required Privileges:** Local administrator.

**Microsoft's Response:**
- Disclosed; Microsoft's response (April 1, 2026): "This issue does not meet the bar for security servicing."
- **Status: UNPATCHED.**

**Detection:** No specific detection methods documented. Monitor for unexpected admin changes under Defender service registry keys and unusual LSASS access patterns.

### 8.6 BTR Reforged (Check Point Research)

**Source:** https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/

Weaponizes Microsoft Defender's remediation driver as a kernel operation primitive. Details were not fully available at time of research but represents another MS-signed driver abuse path.

### 8.7 BYOVD Approaches (General)

**RTCore64.sys (CVE-2019-16098):**
- MSI Afterburner driver provides kernel read/write.
- Write to LSASS EPROCESS Protection field to remove PPL.
- Still loadable on Windows 11 24H2 because the Vulnerable Driver Blocklist is updated infrequently.

**Other BYOVD targets:**
- `gdrv.sys` (Gigabyte driver)
- `dbutil_2_3.sys` (Dell BIOS utility)
- `ene.sys` (ENE Technology)
- Various other drivers tracked by LOLDrivers project.

### 8.8 Process Cloning/Snapshot Techniques

- `RtlCreateProcessReflection`: Creates a process reflection (snapshot) without direct handle.
- `NtCreateProcessEx`: Creates a clone process.
- `PssNtCaptureSnapshot`: Process snapshot capture.
- Avoids direct LSASS handle access that EDRs monitor.

### 8.9 Windows Downdate LSASS/PPL Impact

**Researcher:** Alon Leviev, SafeBreach Labs
**Published:** August 2024, Black Hat USA 2024 / DEF CON 32
**Source:** https://www.safebreach.com/blog/downgrade-attacks-using-windows-updates/
**CVEs:** CVE-2024-21302, CVE-2024-38202

**Mechanism:**
- Takes over the Windows Update process to install downgraded components.
- The update action list was not protected by Trusted Installer.
- Downgrades VBS components: Secure Kernel (SKCI.dll, CI.dll), Hyper-V hypervisor and loader.
- "No downgrade mitigation in any component of the virtualization stack."
- Downgrades KerbClientShared to a version tied to CVE-2022-34709, allowing VTL0-to-VTL1 escalation.
- Bypasses VBS UEFI lock (OS loader boots normally after VBS files fail validation).
- "No downgrade detection on VTL1 isolated user mode."
- Described as "fully undetectable, invisible, persistent, and irreversible."

**Patch Status:**
- Microsoft issued CVE-2024-21302 and CVE-2024-38202.
- Advisory ADV24216903 published.
- Microsoft stated "actively developing mitigations" but no confirmed full fix as of research date.

**Detection:**
- Administrator-to-Trusted-Installer elevations are typically blocked by EDRs.
- SafeBreach attack content #10341 and #10342 available.

### 8.10 RunAsPPL Bypass Summary Table

| Technique | Researcher | Privileges | Patch Status | Stealth |
|-----------|-----------|------------|--------------|---------|
| PPLFault | Landau/Elastic | Admin | Partial (Insider fix) | Medium |
| GodFault | Landau/Elastic | Admin+PPL | Unpatched kernel vuln | Low |
| PPLmedic | itm4n/SCRT | Admin | Archived/mitigated | Medium |
| Kernel LiveDump | Slowerzs | Admin+SeDebug | Unpatched | High |
| KslD.sys | fndsec | Admin | "Won't fix" | High |
| BTR Reforged | Check Point | Admin | Unknown | Medium |
| BYOVD (various) | Multiple | Admin | Blocklist updates | Medium |
| Windows Downdate | Leviev/SafeBreach | Admin | Partial (CVEs issued) | Very High |

### 8.11 VTLZero Implementation Notes

- KslD.sys is the most practical current approach (no driver loading, Microsoft "won't fix").
- Kernel LiveDump is the stealthiest (avoids handle-based detection).
- PPLFault remains viable on systems without the Insider fix.
- Windows Downdate is the nuclear option: downgrades CG itself, but noisy and persistent.
- Implement a PPL bypass selector module that chooses the best technique based on target OS version and EDR presence.

---

## 9. Remote Credential Guard Security Analysis

### 9.1 RCG Design Intent

Remote Credential Guard is designed to protect credentials during RDP sessions by:
- Keeping user credentials on the client, never sending them to the remote host.
- Using Kerberos-based authentication where the remote host requests authentication via the client.
- The remote host receives delegated authentication responses, not raw credentials.

### 9.2 RCG as an Attack Surface (DumpGuard Discovery)

The DumpGuard research (Section 1) demonstrates that RCG's design creates an attack surface:

**The Fundamental Flaw:**
- RCG provides a protocol path that reaches Credential Guard's isolated interfaces.
- An attacker on the remote host can reimplement the server side of the protocol.
- The client's CG-protected credentials respond to challenges routed through this path.
- The attacker controls the challenge values, enabling NTLMv1 extraction with known challenges.

**Attack Prerequisites:**
- The victim must connect to the attacker-controlled host via RDP with RCG enabled.
- The attacker needs either: (a) a machine account with an SPN, or (b) SYSTEM on a host where admins connect via RCG.

### 9.3 RCG Configuration Mistakes

| Misconfiguration | Risk |
|-----------------|------|
| RCG enabled without monitoring RDP connections | Attacker can intercept via DumpGuard |
| Default `ms-DS-MachineAccountQuota` (10) | Attacker can create machine accounts for SPNs |
| RCG without Restricted Admin fallback | No detection of credential abuse |
| RCG combined with NTLMv1 compatibility | NTLMv1 extraction via static challenge |

### 9.4 Restricted Admin Mode vs. RCG

| Feature | Restricted Admin | Remote Credential Guard |
|---------|-----------------|------------------------|
| Credential exposure | None sent | Delegated (not raw) |
| Attack surface | PTH with machine account | DumpGuard RCG abuse |
| Network authentication | Machine account only | User account (delegated) |
| CG bypass potential | None | YES (DumpGuard) |

### 9.5 VTLZero Implementation Notes

- RCG abuse is the primary CG bypass path; integrate DumpGuard's approach.
- Monitor for RCG connections in the defensive module.
- The RCG attack requires network positioning or social engineering to get the target to connect.

---

## 10. SAM/SECURITY Hive Dumping Under CG

### 10.1 What SAM Contains vs. What CG Protects

**SAM Hive Contains:**
- Local account NTLM hashes (local users, local Administrator).
- Account metadata (SID, RID, flags).

**CG Does NOT Protect:**
- Local SAM account credentials (explicitly stated by Microsoft).
- Machine account passwords.
- Cached domain logon verifiers ("cached credentials" in the registry, controlled by policy "Interactive logon: Number of previous logons to cache").
- LSA Secrets (service account credentials, auto-logon passwords, etc.).

**CG Protects:**
- Domain account NTLM hashes in LSASS memory.
- Kerberos TGTs.
- Signed-in domain credentials.

### 10.2 Extraction Techniques That Survive CG

#### reg save
```
reg save HKLM\SAM sam.hive
reg save HKLM\SECURITY security.hive
reg save HKLM\SYSTEM system.hive
```
- Requires local administrator.
- Completely unaffected by Credential Guard.
- Extracts local account hashes, cached domain credentials, LSA secrets.

#### Volume Shadow Copy
- Create shadow copy, then extract hives from the shadow.
- Requires administrator.
- Can access locked hive files.
- Completely unaffected by CG.

#### NTDS.dit Extraction (Domain Controllers)
- Domain controllers do not support Credential Guard.
- NTDS.dit contains all domain account hashes.
- Extraction via Volume Shadow Copy, `ntdsutil`, or `secretsdump.py`.
- CG is irrelevant on DCs.

#### secretsdump.py (Impacket)
- Remote extraction of SAM, LSA secrets, and cached credentials.
- Uses MS-SAMR and MS-LSAD RPC interfaces.
- Completely unaffected by CG.

### 10.3 Machine Account Password Extraction

- Machine account passwords are stored as LSA Secrets.
- Extractable via `reg save` + offline parsing or `secretsdump.py`.
- Not protected by Credential Guard.
- Machine account NTLM hash enables: Silver tickets, S4U abuse, relay attacks.

### 10.4 Cached Domain Credentials

- Windows caches domain logon verifiers (MS-Cache v2 / DCC2 format).
- Stored in `SECURITY\Cache` registry key.
- Not protected by Credential Guard.
- Crackable offline with hashcat (mode 2100), though computationally expensive.
- Number of cached entries controlled by Group Policy (default: 10).

### 10.5 Detection

| Technique | Detection |
|-----------|-----------|
| `reg save` | Sysmon Event ID 1 (process creation), command-line logging |
| Volume Shadow Copy | Event ID 8222 (VSS creation), Sysmon process monitoring |
| secretsdump remote | Network detection (MS-SAMR/LSAD traffic), Event IDs 4624/4672 |
| SAM file access | File system auditing on `%SystemRoot%\System32\config\` |

### 10.6 VTLZero Implementation Notes

- SAM/SECURITY extraction is CG-agnostic; implement as a baseline credential module.
- Machine account hash extraction is valuable for follow-on attacks (Silver tickets, relay).
- Cached credential extraction provides offline cracking opportunities.
- These techniques complement CG-specific bypasses.

---

## 11. Credential Guard Protection Matrix

### 11.1 Complete "What CG Protects vs. What It Doesn't" Matrix

| Credential Type / Operation | CG Protection Status | Attack Path |
|-----------------------------|---------------------|-------------|
| **Domain user NTLM hash (in LSASS)** | PROTECTED | DumpGuard RCG, WDigest patch + re-auth |
| **Kerberos TGT (session key)** | PROTECTED | Windows Downdate to downgrade CG |
| **Domain Credential Manager entries** | PROTECTED | None direct |
| **Local SAM account hashes** | NOT PROTECTED | reg save, secretsdump |
| **Machine account password** | NOT PROTECTED | LSA Secrets extraction |
| **Cached domain credentials (DCC2)** | NOT PROTECTED | reg save SECURITY hive |
| **LSA Secrets** | NOT PROTECTED | reg save, secretsdump |
| **Kerberos service tickets (TGS)** | NOT PROTECTED | Kerberoasting, LSA Whisperer |
| **DPAPI user master keys** | NOT PROTECTED | User-context extraction |
| **DPAPI domain backup key** | NOT PROTECTED | DC extraction (no CG on DC) |
| **Generic Credential Manager entries** | NOT PROTECTED | Direct API access |
| **Chrome/Edge DPAPI-encrypted creds** | NOT PROTECTED | CryptUnprotectData as user |
| **Azure/Entra ID SSO cookies** | NOT PROTECTED | CloudAP via LSA Whisperer |
| **NTLMv1 responses** | PARTIALLY PROTECTED | DumpGuard (RCG path), Lm20GetChallengeResponse |
| **WDigest plaintext credentials** | BYPASSED (re-auth) | WDigest memory patching |
| **Machine NTLM authentication (coercion)** | NOT PROTECTED | PetitPotam, PrinterBug, etc. |

### 11.2 Attack Decision Tree Under CG

```
Target has Credential Guard enabled
|
+-- Need domain user NTLM hash?
|   +-- DumpGuard (RCG path, if RDP available) [UNPATCHED]
|   +-- DumpGuard (Lm20GetChallengeResponse, needs SYSTEM) [UNPATCHED]
|   +-- WDigest patch + wait for re-auth [DETECTED by modern EDR]
|   +-- Windows Downdate (downgrade CG entirely) [PARTIAL FIX]
|
+-- Need Kerberos tickets?
|   +-- Service tickets: Kerberoasting [CG-IMMUNE]
|   +-- AS-REP Roasting [CG-IMMUNE]
|   +-- RBCD abuse [CG-COMPATIBLE]
|   +-- Constrained delegation abuse [CG-COMPATIBLE]
|
+-- Need local credentials?
|   +-- SAM hive dump [CG-IMMUNE]
|   +-- LSA Secrets [CG-IMMUNE]
|   +-- Cached domain creds [CG-IMMUNE]
|
+-- Need lateral movement?
|   +-- NTLM relay (coercion + relay) [CG-IMMUNE for machine auth]
|   +-- ADCS ESC8 relay [CG-IMMUNE]
|   +-- DPAPI abuse [LARGELY CG-IMMUNE]
|   +-- Silver ticket (from service hash) [CG-IMMUNE if hash obtained]
|
+-- Need to bypass PPL first?
    +-- KslD.sys [UNPATCHED, MS "won't fix"]
    +-- Kernel LiveDump [UNPATCHED, stealthy]
    +-- PPLFault [PARTIAL FIX in Insider]
    +-- BYOVD [BLOCKLIST DEPENDENT]
    +-- Windows Downdate [PARTIAL FIX]
```

### 11.3 Priority Ranking for VTLZero Implementation

| Priority | Technique | Reason |
|----------|-----------|--------|
| P0 (Critical) | DumpGuard RCG abuse | Unpatched, Microsoft "won't fix", directly bypasses CG |
| P0 (Critical) | Kerberoasting under CG | CG-immune, high-value credential access |
| P1 (High) | SAM/LSA Secrets extraction | CG-immune, foundational capability |
| P1 (High) | NTLM relay (coercion pipeline) | CG-immune, enables lateral movement |
| P1 (High) | KslD.sys PPL bypass | Unpatched, MS "won't fix", no driver loading needed |
| P2 (Medium) | WDigest patching (NativeBypassCredGuard pattern) | Well-understood, requires re-auth |
| P2 (Medium) | DPAPI extraction | CG-immune for user-context, high-value data |
| P2 (Medium) | RBCD/delegation abuse | CG-compatible, enables privilege escalation |
| P3 (Lower) | Windows Downdate | Nuclear option, partially patched |
| P3 (Lower) | PPLFault/GodFault | Partially mitigated, but still viable |
| P3 (Lower) | AS-REP Roasting | CG-immune but requires specific account config |

---

## Appendix A: Tool and Reference Index

| Tool | Author | Purpose | URL |
|------|--------|---------|-----|
| DumpGuard | Valdemar Caroe / SpecterOps | CG bypass via RCG abuse | https://github.com/bytewreck/DumpGuard |
| DumpGuard BOF | 0xedh | BOF port of DumpGuard | https://github.com/0xedh/dumpguard_bof |
| PassTheChallenge | Oliver Lyak (ly4k) | CG bypass via NTLM challenge interception | https://github.com/ly4k/PassTheChallenge |
| LSA Whisperer | Evan McBroom / SpecterOps | Auth package probing | https://github.com/EvanMcBroom/lsa-whisperer |
| LSA Whisperer BOF | dazzyddos | BOF port of LSA Whisperer | https://github.com/dazzyddos/lsawhisper-bof |
| NativeBypassCredGuard | ricardojoserf | NTAPI-only WDigest CG bypass | https://github.com/ricardojoserf/NativeBypassCredGuard |
| BypassCredGuard | wh0nsq | WDigest CG bypass | https://github.com/wh0nsq/BypassCredGuard |
| EDRSandblast | Wavestone | EDR + CG bypass via offsets | https://github.com/wavestone-cdt/EDRSandblast |
| EDRSandblast-GodFault | Gabriel Landau | EDRSandblast + GodFault | https://github.com/gabriellandau/EDRSandblast-GodFault |
| PPLFault | Gabriel Landau | Admin-to-PPL exploit | https://github.com/gabriellandau/PPLFault |
| GodFault | Gabriel Landau | Admin-to-kernel exploit | (same repo context) |
| PPLmedic | itm4n | Userland PPL bypass | https://github.com/itm4n/PPLmedic |
| KslKatz | S1lkys | LSASS dump via KslD.sys | https://github.com/S1lkys/KslKatz |
| NoFault | Gabriel Landau | PPLFault mitigation driver | (released with PPLFault) |
| WindowsDowndate | Alon Leviev / SafeBreach | VBS downgrade attack | (presented at BH USA 2024) |
| WdToggle | Outflank | WDigest BOF | Outflank C2 Tool Collection |
| itm4n CredGuardBypassOffsets | itm4n | Dynamic offset resolver | https://github.com/itm4n/Pentest-Windows/tree/main/CredGuardBypassOffsets |

## Appendix B: Detection Event ID Reference

| Event Source | Event ID | What It Detects |
|-------------|----------|-----------------|
| Sysmon | 7 | Module loaded in LSASS |
| Sysmon | 10 | Process access (LSASS handle) |
| Security | 4656 | Object handle requested |
| Security | 4657 | Registry value modified |
| Security | 4663 | Object access attempt |
| Security | 4703 | Privilege adjusted (SeDebugPrivilege) |
| Security | 4741 | Computer account created |
| Security | 4768 | Kerberos TGT requested |
| Security | 4769 | Kerberos service ticket requested |
| Security | 4624 | Logon event |
| Security | 4672 | Special privileges assigned |
| DeviceGuard | 14 | CG policy change |
| NTLM Operational | 4013 | NTLMv1 blocked by CG |
| NTLM Operational | 4014 | Credential key request blocked by CG |
| Kernel-LiveDump | 2, 3, 4 | Live dump creation |

## Appendix C: Windows Version-Specific Notes

| Windows Version | CG Default | Notable Changes |
|----------------|------------|-----------------|
| Windows 10 (all) | Disabled | Manual enablement only |
| Windows 11 21H2 | Disabled | Manual enablement |
| Windows 11 22H2+ | ENABLED by default (eligible hardware) | Auto-enablement on Enterprise/Education |
| Windows Server 2022 | Disabled | Manual enablement |
| Windows Server 2025 | ENABLED by default (domain-joined, non-DC) | Major change; breaks CredSSP Live Migration |
| Domain Controllers | NOT SUPPORTED | CG cannot run on DCs |

---

*This document is for authorized security research purposes within the VTLZero framework. All techniques should only be tested in authorized environments.*
