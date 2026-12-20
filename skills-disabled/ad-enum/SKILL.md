---
name: ad-enum
description: "Invoke this skill when a task touches Active Directory: discovering domains, domain controllers, users, groups, trusts, ACLs and delegation, and collecting the data BloodHound needs. Produces identity entities and attack-path leads, not findings."
phase: [recon, surface]
kinds: [host, service]
technologies: [active-directory, smb, ldap, kerberos]
keywords: [active directory, ad, bloodhound, sharphound, ldap, domain controller, trust, acl, delegation, netexec]
requires_commands: [ldapsearch, smbclient]
success_check: "the domain name, at least one DC, and a user/group map are recorded as attack-state entities"
---

# Active Directory enumeration

This is the map-making skill. Nothing here proves a vulnerability; it produces the
identities, hosts and relationships the later skills (kerberos, ad-cs, ntlm-relay,
lateral-movement) plan against. Every result goes into the attack state, not into
findings.

## Boundaries

- Read-only queries only: LDAP search, SMB listing, DNS, Kerberos ticket requests
  that do not modify state. No account creation, no password reset, no GPO edit.
- Lockout policy first: read the domain lockout threshold before any password
  attempt. Three bad passwords against a 5-attempt policy can lock the account
  you need.
- One collector per domain per task. Running SharpHound repeatedly from the same
  host is the fastest way to get caught.
- Do not dump the full directory. Enumerate what the attack path needs: admins,
  service accounts, computers with unconstrained delegation, trusts, ACL edges
  from owned principals.

## Checklist

### 1. Find the domain and its controllers

    nslookup -type=SRV _ldap._tcp.dc._msdcs.DOMAIN
    nslookup -type=SRV _kerberos._tcp.DOMAIN
    nmap -sT -Pn -p 53,88,135,139,389,445,464,636,3268,3269,5985 DC_HOST

Ports 88 + 389 + 445 together are the AD signature. Record each DC as host:<ip>
and svc:<ip>:445/tcp in the attack state.

### 2. Anonymous / null session first

    smbclient -L //DC_HOST -N
    ldapsearch -x -H ldap://DC_HOST -b "DC=corp,DC=local" -s base namingContexts
    ldapsearch -x -H ldap://DC_HOST -b "DC=corp,DC=local" "(objectClass=user)" sAMAccountName

If anonymous LDAP works, the directory is open; that is a finding-shaped fact
(record it as a fact, with the response as evidence), not a shortcut to skip the
rest of the checklist.

### 3. Authenticated enumeration

With any domain account (task credential or one obtained later):

    ldapsearch -x -H ldap://DC_HOST -D "user@corp.local" -w 'PASSWORD' \
      -b "DC=corp,DC=local" "(objectClass=user)" sAMAccountName memberOf description
    ldapsearch -x -H ldap://DC_HOST -D "user@corp.local" -w 'PASSWORD' \
      -b "DC=corp,DC=local" "(objectClass=computer)" dNSHostName operatingSystem
    ldapsearch -x -H ldap://DC_HOST -D "user@corp.local" -w 'PASSWORD' \
      -b "DC=corp,DC=local" "(userAccountControl:1.2.840.113556.1.4.803:=524288)" cn

The last query lists accounts with unconstrained delegation — a direct lead for
the kerberos and lateral-movement skills.

### 4. SMB / NetExec sweep

    smbclient -L //HOST -U 'DOMAIN\user%PASSWORD'
    nxc smb HOSTS -u user -p 'PASSWORD' --shares --sessions --loggedon-users

Record every host where the account is local admin as an edge
authenticates_as + holds_privilege; that is the lateral-movement frontier.

### 5. BloodHound collection

    bloodhound-python -u user -p 'PASSWORD' -d corp.local -ns DC_IP -c All --zip

If bloodhound-python is unavailable, SharpHound.exe on a Windows foothold with
-c All. Import the zip into the operator's BloodHound instance outside the task
container. From the task's point of view the deliverable is the JSON/zip path
recorded as a fact, plus the top ACL edges copied into attack state.

### 6. What to write back

- identity entities: id:DOMAIN\user for every privileged account found.
- host entities: host:<dc-ip>, host:<member-ip>.
- edges: member_of, trusts, authenticates_as (only when actually verified),
  reachable_from.
- facts: "domain corp.local has 2 DCs; lockout threshold 5; anonymous LDAP
  allowed/denied; N accounts with unconstrained delegation".

## Evidence

An enumeration claim needs the command and its output. Save the raw output
(ldapsearch LDIF, nxc text, BloodHound zip) under the run directory and record a
fact whose summary names the query and the count. A screenshot of BloodHound is
not evidence of a vulnerability; it is a lead.

## Stop conditions

- Lockout threshold reached minus one attempt on any account: stop password work.
- Directory returns sizeLimitExceeded: narrow the filter, do not page the whole
  directory.
- BloodHound collection has run once from this host: do not run it again.
