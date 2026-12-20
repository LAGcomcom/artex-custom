---
name: web-parameter-pollution
description: "Invoke this skill when duplicate parameters can change meaning: server-side and client-side parameter pollution, framework parsing differences between proxy and app, WAF bypass, and auth or filter confusion caused by the duplicate."
phase: [vuln, exploit]
keywords: [parameter pollution, hpp, duplicate parameter]

---

# HTTP Parameter Pollution

When a request carries the same parameter twice, every layer may pick a different one: the WAF inspects the first, the framework binds the last, the business logic reads the array. The bug is that disagreement.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-parameter-pollution` (MIT).

## Boundaries

- Prove the parsing difference with a benign parameter first (a value you can see reflected), then move to the security-relevant one.
- Do not use HPP to poison caches or other users' requests without explicit scope.

## Checklist

### 1. Establish the parsing rules

- Send `?a=1&a=2` and observe which value the app uses: response body, redirect target, database effect.
- Try `a=1&a=2` versus `a[]=1&a[]=2` versus `a=1,2` versus `a=1%26a=2`.
- Note the stack: PHP takes the last, ASP.NET the comma-joined, Node/Express the array, Python `parse_qs` the list, Java `getParameter` the first.

### 2. Find security-relevant duplicates

- Authorization: `user_id=me&user_id=victim` when the check reads one and the query the other.
- Filtering: `role=user&role=admin`, `status=active&status=all`.
- Redirect and URL building: the first value used in validation, the second in the `Location` header.
- SSRF allowlists: the checker validates one URL parameter, the fetcher takes the other.

### 3. Exploit the disagreement

- WAF bypass: put the benign value first and the payload second when the WAF only inspects the first occurrence.
- Auth bypass: duplicate the identity parameter so the middleware and the handler disagree.
- Mass assignment through duplicate keys in JSON (`{"role":"user","role":"admin"}`), which many parsers resolve to the last key.

### 4. Client-side pollution

- DOM APIs that read `location.search` and take the first or last occurrence differently from the server.
- Frameworks that merge query strings into state; duplicate keys become arrays that later reach sinks.

## Reference

| Layer | Behaviour |
|---|---|
| PHP | last value wins |
| ASP.NET | comma-joined |
| Node/Express | array |
| Python parse_qs | list |
| Java servlet | first value |
| JSON duplicate key | last wins (most parsers) |

## Evidence gate

- Both requests (single value, duplicated value) and the differing responses or state changes.
- The layer that resolved the duplicate differently from the layer that validated it.
- For WAF bypass: the blocked payload alone and the same payload smuggled as the second occurrence.

## Stop conditions

- The app rejects duplicate parameters outright: record the normalization and stop.
- The difference is cosmetic (both values echoed): not a finding.
