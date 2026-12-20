---
name: ad-cs
description: "Invoke this skill when Active Directory Certificate Services is present: enumerating certificate templates and CAs, and testing ESC1-ESC8 for a certificate that authenticates as another principal. A finding exists only when an issued certificate is used to obtain a ticket for a different identity."
phase: [vuln, exploit]
kinds: [host, service]
technologies: [active-directory, ad-cs, kerberos]
keywords: [ad cs, adcs, esc1, esc2, esc3, esc4, esc6, esc8, certipy, certificate template, pki, ca]
requires_commands: [ldapsearch, certipy]
success_check: "a certificate issued for another principal is used to get a TGT and access that principal's resource"
---

# AD CS abuse (ESC1-ESC8)

AD CS is the highest-yield AD target in most environments: one misconfigured
template turns a plain domain user into Domain Admin. But "the template looks
vulnerable" is a lead; only an issued certificate used as another principal is a
finding.

## Boundaries

- Requesting a certificate is a write to the CA. One certificate per template is
  enough to prove the issue; do not fill the CA database.
- Never use an ESC technique against a principal outside the engagement's
  identity scope (no DA account unless the RoE names it).
- Do not revoke or delete certificates; leave the environment as found.
- ESC8 (relay to HTTP enrollment) needs coercion traffic. Confirm with the
  operator before touching a production CA.

## Checklist

### 1. Find the CA and templates

    certipy find -u user@corp.local -p 'PASSWORD' -dc-ip DC_IP -vulnerable -stdout

The -vulnerable flag filters to templates Certipy already judges exploitable.
Save the full JSON (without -stdout) as the evidence artifact; the stdout view is
a summary.

### 2. Read each hit carefully

For every ESC candidate record: template name, CA name, required EKUs, whether
the enrollee supplies subject (ESC1), whether any user can enroll, whether manager
approval is required, and which groups can enroll.

    certipy req -u user@corp.local -p 'PASSWORD' -ca 'CA-NAME' -template 'TEMPLATE' -upn 'administrator@corp.local' -dc-ip DC_IP

### 3. Use the certificate

    certipy auth -pfx administrator.pfx -dc-ip DC_IP

A TGT for administrator is the proof. Immediately write:
- loot: kind=certificate, the pfx path and its password;
- session/credential: the TGT (kind=ticket) bound to identity id:CORP\administrator;
- fact: template name, CA, the exact request, and the resulting principal.

### 4. ESC8 (only with operator approval)

    certipy relay -ca CA_HOST -template 'TEMPLATE'

Requires a coerced authentication (PrinterBug/PetitPotam) from a machine account
you control. The proof is a certificate for the coerced machine account, not a
successful relay alone.

## Evidence

The chain is: template configuration (Certipy JSON) -> certificate request ->
issued certificate -> TGT/access. Store all four. A screenshot of a template
setting with no issued certificate is a lead, not a finding.

## Stop conditions

- CA approval queue: a pending request that a human must approve is not an
  exploit; report it as a configuration finding with the request id.
- Any sign the CA is monitored (event 4886/4887 alerts): stop requesting.
- Certificate works but the principal has no access to anything in scope: record
  the fact, do not escalate further.
