---
name: linux-privesc
description: "Invoke this skill when a Linux foothold must be raised to root: SUID/SGID, capabilities, sudo rules, cron and systemd timers, kernel and container escape paths. Enumerate against the actual kernel and distro before choosing a branch."
phase: [post]
kinds: [host]
technologies: [linux]
keywords: [linux privesc, privilege escalation, suid, sgid, capabilities, sudo, cron, systemd, container escape, linpeas]
requires_tools: []
success_check: "a command runs as uid 0 on the foothold host"
---

# Linux privilege escalation

Linux privesc is an enumeration problem with a small exploit surface. The kernel
version matters less than a misconfigured sudo rule or a world-writable cron
script.

## Boundaries

- Read-only enumeration first: id, uname -a, /etc/os-release, sudo -l, find
  -perm -4000, getcap -r /.
- Do not modify system files; a sudo rule that allows editing is proof when you
  read the file, not when you overwrite it.
- Kernel exploits can panic the host: only run one when the version is a known
  match and the operator accepts the risk.
- Container escape is only in scope when the foothold is a container and the
  engagement covers the host.

## Checklist

### 1. Identity and baseline

    id; uname -a; cat /etc/os-release
    sudo -l
    find / -xdev -perm -4000 -type f 2>/dev/null
    getcap -r / 2>/dev/null

### 2. High-yield branches

- sudo NOPASSWD on any binary: check GTFOBins for that binary.
- SUID binary with a shell escape: GTFOBins again; verify with the actual binary
  path, not the name.
- Writable cron/systemd unit: read the file, confirm the write, then wait for the
  timer or trigger the service.
- Writable /etc/passwd or shadow: append a root user (record the original file
  hash first).
- Docker group / mounted docker.sock: immediate root equivalent.

### 3. Container checks (only if containerized)

    cat /proc/1/cgroup; ls -la /.dockerenv
    mount | grep -E 'overlay|proc'
    capsh --print

Privileged container, hostPath mounts or CAP_SYS_ADMIN are the real escapes;
a kernel exploit inside a container is usually the wrong branch.

### 4. Prove it

    id

uid=0(root) is the proof. Record the session and privilege entity.

## Evidence

The enumeration line that named the weakness, the exact command, and id output.
A linpeas screenshot is a lead; the actual root command output is the finding.

## Stop conditions

- No sudo, no SUID, no writable service: stop; do not run kernel exploits by
  guess.
- Kernel exploit attempt fails once: do not retry a variant.
- Root obtained: record and stop.
