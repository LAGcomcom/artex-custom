---
name: web-waf-bypass
description: "Invoke this skill when a payload is blocked and the block is the only obstacle: WAF fingerprinting, encoding and normalization gaps, chunked and parameter-pollution tricks, rule-set-specific shaping, and verifying that the bypass reached the origin rather than a cached error."
phase: [exploit]
keywords: [waf, bypass, encoding, obfuscation]

---

# WAF Identification and Bypass

Bypass is not "make the payload weird until it passes". It is finding the gap between what the WAF normalizes and what the origin executes, then proving the origin saw the payload.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-waf-bypass` (MIT).

## Boundaries

- Bypass testing targets the rules, not the capacity: no floods, no slowloris.
- Stop when the payload reaches the origin; do not then exploit it against production data.
- Do not disable or tamper with the WAF itself.

## Checklist

### 1. Fingerprint the WAF

- Response headers: `server`, `cf-ray`, `x-akamai-*`, `x-sucuri-id`, `x-waf-*`.
- Block page: status, body text, request id format, TLS/JA3 behaviour.
- `nuclei -t waf-detect`, `wafw00f`, or a known-bad request to compare responses. These are optional: when either binary is missing, use the `waf_fingerprint` tool and a known-bad request (curl) — do not treat the skill as unusable because a scanner is absent.
- Distinguish a WAF block from an origin error: blocked responses are usually identical across payloads.
- Platform primitive: `waf_fingerprint` makes one passive request and matches headers, cookies and block-page text to a vendor (Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, F5, ModSecurity, DataDome, PerimeterX, Aliyun/Tencent/SafeDog/360/Baidu) without sending a bypass payload.

### 2. Find the normalization gap

- Body encoding: chunked transfer, gzip body, multipart with a different boundary.
- Content-Type confusion: a JSON body sent as `text/plain`, or form-encoded JSON.
- Unicode and overlong UTF-8, full-width characters, homoglyphs.
- JSON duplicate keys, deep nesting, and `\u` escapes that the WAF does not decode.
- Path normalization: `//`, `/./`, `%2e`, trailing semicolons, case changes for IIS.

### 3. Rule-specific shaping

- SQLi: comment injection between keywords, `/*!50000*/`, alternate whitespace.
- XSS: broken tags, event handlers the rule set misses, `<svg>` variants.
- Command injection: `${IFS}`, newline separators, `$()` versus backticks.
- Path traversal: `....//`, `%2e%2e%2f`, double encoding.
- SSRF: decimal IP, IPv6 mapped addresses, redirects through allowlisted hosts.

### 4. Move the payload out of the inspected field

- Header instead of body (`X-Forwarded-For`, cookie, filename).
- Parameter pollution: benign first, payload second (see web-parameter-pollution).
- Multipart filename or a filename parameter when the body is inspected but not the metadata.
- JSON keys the WAF does not model (nested objects, arrays of objects).

### 5. Verify the bypass

- The origin's response must differ from the WAF's block page: timing, body, status.
- Use a payload that produces a unique, harmless marker at the origin (a 404 path, a time delay).
- Record both responses — blocked and passed — in the finding.

## Reference

| Target | Bypass |
|---|---|
| SQLi | `/*!50000UNION*/`, `UN/**/ION` |
| XSS | `<svg onload=alert(1)>`, broken tags |
| Cmd | `;cat${IFS}/etc/passwd` |
| Traversal | `....//....//etc/passwd` |
| SSRF | decimal IP, allowlisted redirect |

## Evidence gate

- The blocked request, the bypassed request, and the origin response that proves execution.
- The WAF vendor and the rule class that was bypassed.
- Note the encoding or placement that produced the gap.

## Stop conditions

- Every encoding fails and the block page is identical: record the rule set as effective for that class and stop.
- The bypass works only by exploiting a parser bug in the WAF itself (request smuggling): hand off to web-request-smuggling.
