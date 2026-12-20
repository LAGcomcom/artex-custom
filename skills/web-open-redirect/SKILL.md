---
name: web-open-redirect
description: "Invoke this skill when a redirect target, return URL, callback or next parameter is user-controlled: allowlist bypass with userinfo, scheme and path tricks, normalization quirks, and chaining a redirect into SSRF, token theft or XSS."
phase: [vuln, exploit]
keywords: [open redirect, url redirect, oauth redirect]

---

# Open Redirect and URL Parsing Abuse

A redirect is only interesting when it changes what a victim's browser trusts: an allowlisted domain that actually points elsewhere, a token delivered to an attacker, or a JavaScript URL that executes in the target origin.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-open-redirect` (MIT).

## Boundaries

- Point redirects at a domain you control, never at a third party.
- Do not use a redirect to deliver a phishing page to real users; the finding is the redirect primitive.
- OAuth code interception is proven with accounts you own on both sides.

## Checklist

### 1. Find the parameters

- `next`, `return`, `returnUrl`, `redirect`, `redirect_uri`, `callback`, `continue`, `url`, `target`, `dest`, `goto`, `checkout_url`.
- Post-login and post-logout jumps, SSO callbacks, payment returns, password-reset landing pages.
- Path-based: `/redirect/https://evil`, `/out?u=...`.

### 2. Test the allowlist

- Absolute: `https://evil.tld`.
- Scheme-relative: `//evil.tld`, `///evil.tld`, `////evil.tld`.
- Userinfo confusion: `https://target.tld@evil.tld`, `https://evil.tld#@target.tld`.
- Backslash: `https:\\evil.tld`, `/\evil.tld`.
- Subdomain tricks: `https://target.tld.evil.tld`, `https://evil-target.tld`.
- Suffix checks: `https://evil.tld/?target.tld`, `https://evil.tld#target.tld`.
- Encoding: `%2f%2fevil.tld`, double-encoded, `%00`, CRLF in the parameter.

### 3. Check the JavaScript schemes

- `javascript:alert(1)`, `data:text/html,...`, `vbscript:` when the value reaches `location`.
- Whether the redirect is server-side (`Location`) or client-side (`window.location`); the latter is XSS-adjacent.

### 4. Chain for impact

- OAuth: `redirect_uri` bypass steals the authorization code; check exact-match versus prefix-match.
- SSRF: internal fetchers that follow redirects (see web-ssrf for the redirect-hop trick).
- XSS: `javascript:` in a redirect that runs on the target origin.
- Token leakage: reset links that bounce through the attacker's host and carry the token in the query.

## Reference

| Bypass | Value |
|---|---|
| Userinfo | `https://target.tld@evil.tld` |
| Scheme-relative | `//evil.tld` |
| Backslash | `https:\\evil.tld` |
| Suffix check | `https://evil.tld/?target.tld` |
| Encoding | `%2f%2fevil.tld` |
| JS scheme | `javascript:alert(1)` |

## Evidence gate

- The request with the parameter, the `Location` header or client-side navigation, and the final URL.
- For OAuth: the full authorize request, the redirect, and the code landing on your host.
- State whether the redirect is server-side or client-side.

## Stop conditions

- Every value is normalized to a relative path or rejected: record the normalization and stop.
- The redirect only works to allowlisted subdomains you cannot control: not a finding without a takeover.
