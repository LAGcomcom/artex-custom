---
name: lateral-movement
description: "Invoke this skill when a valid credential, hash or ticket must be used to reach another host: SMB/WinRM/WMI/SSH execution, pass-the-hash, pass-the-ticket, and choosing the quietest method that proves access."
phase: [exploit, post]
kinds: [host, service]
technologies: [active-directory, smb, winrm, wmi, ssh]
keywords: [lateral movement, psexec, smbexec, wmiexec, winrm, pass-the-hash, pass-the-ticket, ssh, netexec, remote execution]
requires_commands: [impacket, smbclient, sshpass]
success_check: "a command runs on the remote host as the target identity and its output is captured"
---

# Lateral movement

The question is not "can I run a command" — five tools can. It is "which method
leaves the least trace, uses the credential I actually hold, and produces output
I can cite". Pick by credential type first, then by noise.

## Boundaries

- One successful command per host is enough to prove access. Do not run a full
  post-exploitation suite from every host you touch.
- psexec creates a service (event 7045) and drops a binary: it is the loudest
  option. Prefer wmiexec or winrm when they work.
- Never reuse a credential on more than the hosts in scope; a lockout or a
  honey account ends the engagement.
- SSH keys and passwords go to task_credentials; hashes and tickets to loot.

## Checklist

### 1. Match the credential to the method

- Plaintext password: smbclient, winrm, ssh, psexec.
- NT hash: pass-the-hash with impacket (wmiexec.py -hashes :HASH) or nxc --hash.
- Kerberos ticket: export KRB5CCNAME, then -k.
- SSH key: ssh -i key user@host.

### 2. Verify before executing

    nxc smb HOST -u user -p 'PASSWORD'
    nxc winrm HOST -u user -p 'PASSWORD'

A successful login check tells you the credential is valid there before you
spend a noisy execution method on it.

### 3. Execute and capture output

    wmiexec.py corp.local/user:'PASSWORD'@HOST 'whoami /all'
    nxc winrm HOST -u user -p 'PASSWORD' -x 'whoami /all'
    sshpass -p 'PASSWORD' ssh user@HOST 'id; hostname'

Capture the full output to the run directory; the command plus output is the
evidence.

### 4. Record the foothold

- task_session: proto=smb|winrm|ssh, host, identity, how it was obtained.
- attack edge: authenticates_as + has_session.
- If the account is local admin, record holds_privilege; that is what unlocks
  credential-access (SAM/LSASS) on that host.

## Evidence

Command, target, identity, output. A successful auth check with no command output
is a lead, not access. For pass-the-hash, never print the hash; reference the
loot id.

## Stop conditions

- Lockout threshold close: stop password-based attempts on that account.
- EDR alerts ( Defender, CrowdStrike) visible in output: stop using that host.
- Access confirmed but no in-scope objective beyond it: record and stop; lateral
  movement is a means, not a goal.
