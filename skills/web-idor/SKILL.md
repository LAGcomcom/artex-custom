---
name: web-idor
description: "Invoke this skill when testing object-level and function-level authorization: identifier enumeration and prediction, horizontal and vertical escalation, mass assignment, indirect references, and proving the boundary with a second identity rather than a single-account guess."
phase: [vuln, exploit]
keywords: [idor, bola, broken object level authorization, object reference]

---

# IDOR and Broken Object Authorization

An access-control bug is proven by two identities, not by one. A request that returns another user's object when made with your account is a finding only if the same request made with the owner's account returns the same object and the server had no other check. Keep both transcripts.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-idor` (MIT).

## Boundaries

- Two accounts you control: an attacker account and a victim account created for the test. Never enumerate real users' objects beyond the single record needed to prove the boundary.
- One object per finding. No bulk harvesting.
- Write operations (mass assignment, role change) only on test records, and revert when the platform allows it.

## Checklist

### 1. Map the object surface

- REST paths with identifiers: `/api/users/{id}`, `/orders/{id}`, `/invoices/{id}/pdf`.
- GraphQL object fields and node IDs.
- Indirect references: numeric IDs in cookies, JWT claims, hidden form fields, signed URLs, `X-User-Id` headers.
- Batch endpoints: `/api/users?ids=1,2,3` and bulk export jobs — one request, many objects.

### 2. Classify the reference

- Sequential integers: trivially enumerable.
- UUIDv1: time-ordered, often predictable from one sample.
- Hashes: check whether the hash is unsalted and of a guessable value (`md5(id)`, `md5(email)`).
- Encoded blobs: base64 of a structure you can edit, or a JWT claim you can read.

### 3. Prove horizontal escalation

- Authenticate as attacker, request victim's object by ID, and confirm the response body is the victim's data (a field only the victim set).
- Repeat with the victim's own session to prove the object exists and is normally restricted.
- Try the same object through a second route (`/api/v2/users/{id}`, export, search) — one protected route does not protect the resource.

### 4. Prove vertical escalation

- Low-privilege account calling admin endpoints, admin GraphQL mutations, or admin-only fields.
- Role and permission fields in the profile update payload (`role`, `is_admin`, `tenant_id`, `org_id`).
- Function-level checks that exist in the UI but not the API: hidden buttons, disabled menu entries, client-side guards.

### 5. Bypass the checks that do exist

- Identifier confusion: change type (`1` vs `"1"`), add a second parameter (`?id=1&id=2`), duplicate JSON keys.
- Path tricks: `/api/users/1/../2`, encoded slashes, trailing dots, case changes.
- Method switching: `GET` protected, `POST`/`PATCH`/`DELETE` not.
- Header trust: `X-Original-URL`, `X-Rewrite-URL`, `X-User-Id`, `X-Forwarded-For` when the gateway routes on them.
- Ownership checks that compare a client-supplied owner field rather than the session.

### 6. Chain for impact

- IDOR plus mass assignment: read a victim object, then write to it by adding the owner field.
- IDOR on file download plus predictable storage paths: read uploaded documents.
- IDOR on tenant-scoped endpoints: cross-tenant read, which is usually the highest severity in SaaS.

## Evidence gate

- Attacker request and response, victim request and response, and the field that proves the data belongs to the victim.
- The authorization context (session, token claims, role).
- For vertical: the low-privilege account's role and the admin-only action that succeeded.

## Stop conditions

- Response differs only in envelope (empty body, 403 after the data was fetched): treat as unproven until the body actually contains the victim's values.
- The object is public by design (shared links, published posts): record as intended behaviour, not a finding.
