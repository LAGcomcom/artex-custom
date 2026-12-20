---
name: kerberos
description: "Invoke this skill when testing Kerberos in an AD environment: Kerberoasting, AS-REP roasting, delegation abuse, ticket forging and ticket passing. Produces crackable material and, when a cracked or forged ticket is used, a session."
phase: [vuln, exploit]
kinds: [host, service]
technologies: [active-directory, kerberos]
keywords: [kerberos, kerberoast, kerberoasting, as-rep, asreproast, spn, golden ticket, silver ticket, delegation, unconstrained, constrained, rbcd, ticket, tgt]
requires_commands: [impacket]
success_check: "a service ticket or TGT is cracked or forged and used to access a resource as another principal"
---

# Kerberos attacks

Kerberos gives you two kinds of output: crackable material (roast hashes) and
usable tickets. The first is a lead until cracked; the second is access the
moment it is used.

## Boundaries

- Roasting requests tickets from the KDC: it is read-only, but noisy in volume.
  One request per account, never a loop over every SPN.
- Do not forge a golden ticket unless you hold krbtgt — and say explicitly in the
  finding that the krbtgt hash was obtained, because that is the real impact.
- Ticket files are credentials: store them as loot (sealed), never paste them
  into a fact summary.

## Checklist

### 1. Kerberoast (any domain user)

    GetUserSPNs.py -dc-ip DC_IP corp.local/user:'PASSWORD' -request -outputfile spns.txt

Each hash line is a lead. Crack offline:

    hashcat -m 13100 spns.txt WORDLIST -r /usr/share/hashcat/rules/best64.rule

A cracked service account password becomes a credential (task_credentials) and a
session candidate.

### 2. AS-REP roast (accounts without pre-auth)

    GetNPUsers.py -dc-ip DC_IP corp.local/ -usersfile users.txt -no-pass -format hashcat -outputfile asrep.txt
    hashcat -m 18200 asrep.txt WORDLIST

### 3. Delegation

- Unconstrained: any service ticket presented to the host is cached; with admin
  on that host, extract tickets (secretsdump or Rubeus dump) and reuse.
- Constrained: request a ticket for the allowed service with S4U2Self/S4U2Proxy
  (getST.py).
- RBCD: write msDS-AllowedToActOnBehalfOfOtherIdentity on a computer you control
  (requires write access to that object) then S4U.

### 4. Pass-the-ticket

    export KRB5CCNAME=ticket.ccache
    smbclient //HOST/share -k -N

A successful listing as the ticket's principal is the proof. Record session
(kind=smb/winrm) in the attack state with the ticket as loot.

## Evidence

For roasting: the requested ticket hash + the cracked plaintext (stored as
credential, not printed) + the service/resource accessed. For delegation: the
delegation configuration (LDAP attribute), the S4U ticket, the resource access.
For forged tickets: the krbtgt hash provenance is mandatory.

## Stop conditions

- Password policy lockout applies to online guessing only; roasting is offline
  and safe, but stop after the first crackable account unless the goal needs more.
- No krbtgt hash: do not claim golden ticket; silver ticket only against a
  service whose account hash you hold.
- Ticket works for authentication but the principal has no in-scope access:
  record, do not chase.
