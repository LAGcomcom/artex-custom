---
name: windows-privesc
description: "Invoke this skill when a Windows foothold must be raised to SYSTEM or Administrator: token privileges, service misconfiguration, unquoted paths, DLL hijacking, UAC bypass and credential exposure. Applies to a host already accessed."
phase: [post]
kinds: [host]
technologies: [windows, active-directory]
keywords: [windows privesc, privilege escalation, seimpersonate, potato, uac bypass, unquoted service path, dll hijack, token, system]
requires_tools: []
success_check: "a command runs as NT AUTHORITY\\SYSTEM or a higher-privileged account than the foothold"
---

# Windows privilege escalation

A foothold is a user. The goal is SYSTEM, or an account with the rights the
engagement actually needs. Enumerate first, exploit second: most "privesc tools"
fail because the privilege they need is not present.

## Boundaries

- One escalation path per host; do not stack exploits.
- Do not reboot, do not change services permanently, do not disable AV/EDR.
- Credentials found during enumeration go to task_credentials, hashes to loot.
- Leave the host as you found it: remove dropped binaries and scheduled tasks.

## Checklist

### 1. Baseline

    whoami /all
    systeminfo
    wmic service get name,displayname,pathname,startmode | findstr /i "auto"

whoami /all is the highest-value command: SeImpersonatePrivilege,
SeAssignPrimaryTokenPrivilege, SeDebugPrivilege and group membership decide which
branches are even possible.

### 2. Enumerate with a tool, then verify manually

    winpeas.exe quiet
    PowerUp.ps1; Invoke-AllChecks

Treat tool output as leads: an unquoted service path is only exploitable if the
directory is writable by the current user.

### 3. Branches, in order of reliability

- SeImpersonate / SeAssignPrimaryToken: Potato family (GodPotato, PrintSpoofer,
  JuicyPotatoNG depending on Windows version).
- Service misconfiguration: writable service binary or directory, then restart
  the service.
- Unquoted service path: write to the earlier path segment, restart.
- DLL hijacking: writable directory in a service's DLL search order.
- UAC bypass only if the user is in the Administrators group but filtered.
- Credential exposure: unattended files, GPP cpassword, saved RDP/WiFi creds,
  DPAPI blobs (hand off to credential-access).

### 4. Prove it

    whoami
    whoami /priv

A SYSTEM shell or the target account's token is the proof. Record the session
(proto=smb/winrm with the new identity) and the privilege entity.

## Evidence

The enumeration output that named the weakness, the exploit command, and the
post-exploitation whoami. A screenshot of winpeas is not proof; the actual
escalated command output is.

## Stop conditions

- No privilege and no writable service path: stop; do not run every exploit.
- EDR blocks the payload: record the block as a fact, do not retry variants.
- SYSTEM obtained but nothing in scope needs it: record and stop.
