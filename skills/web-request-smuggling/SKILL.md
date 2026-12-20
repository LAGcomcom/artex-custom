---
name: web-request-smuggling
description: "Invoke this skill when a reverse proxy or CDN sits in front of the origin: CL.TE, TE.CL, TE.TE and HTTP/2 downgrade desync, detection by timing and differential responses, cache poisoning impact, and proxy-specific parsing quirks."
phase: [vuln, exploit]
keywords: [request smuggling, desync, cl.te, te.cl, h2]

---

# HTTP Request Smuggling

Two parsers disagree about where a request ends. That disagreement is the bug; the impact is whatever the front end does with the second, smuggled request — poison the next user's response, bypass auth, or reach an internal endpoint.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-request-smuggling` (MIT).

## Boundaries

- Smuggling tests can poison other users' responses. Only run them when the engagement permits it, and stop as soon as a desync is proven rather than exploiting it across users.
- Never leave a poisoned cache or a dangling smuggled request; a follow-up benign request confirms cleanliness.
- Payload volume stays at single-digit requests per probe.

### Checklist

### 1. Establish the topology

- Identify the edge: Cloudflare, Akamai, Fastly, nginx, HAProxy, AWS ALB, Envoy, Varnish.
- Check whether HTTP/2 is offered and whether the origin speaks HTTP/1.1 behind it (`h2c` upgrade, `Connection: Upgrade`).
- Note keep-alive behaviour and timeouts; both change the detection method.

### 2. Detect the desync

- Timing: send a request whose body is incomplete under one parser and complete under the other; a delayed response indicates the backend is waiting for the rest.
- Differential: compare responses to a benign request sent immediately after the probe; the smuggled prefix appears in the next response.
- CL.TE: front end uses Content-Length, backend uses Transfer-Encoding.
- TE.CL: front end uses Transfer-Encoding, backend uses Content-Length.
- TE.TE: both use TE but one is fooled by an obfuscated header (`Transfer-Encoding: xchunked`, `Transfer-encoding : chunked`).

### 3. Confirm with a controlled prefix

- Smuggle a request to a path that returns a known marker (`/404-MARKER`), then send a normal request and look for the marker in its response.
- Use `GET / HTTP/1.1` prefixes rather than state-changing requests.
- Record the exact byte sequence; a screenshot of a Burp repeater tab is not reproducible.

### 4. HTTP/2 variants

- H2.CL and H2.TE: content-length or transfer-encoding inside HTTP/2 frames that the downgrade path honours.
- CRLF injection into header values that the HTTP/2-to-1.1 translation does not sanitise.
- Request tunnelling through `h2c` upgrade.

### 5. Impact paths

- Cache poisoning: the smuggled prefix becomes part of the next response, served to another user.
- Auth bypass: smuggle a request to an admin path that the front end would have blocked.
- Request hijacking: capture another user's request body when it is appended to yours.

## Reference

| Variant | Shape |
|---|---|
| CL.TE | `Content-Length: 13` + `Transfer-Encoding: chunked` with `0\r\n\r\nSMUGGLED` |
| TE.CL | chunked body terminating early, then the smuggled request |
| TE.TE | `Transfer-Encoding: chunked` + `Transfer-Encoding: x` |
| H2.CL | `content-length` header inside HTTP/2 with a shorter body |
| Detection | incomplete body + timeout, then differential response |

## Evidence gate

- The raw byte sequence (hex or escaped) of the probe, the timing measurement, and the response that contains the smuggled prefix.
- The topology: which component parsed which header.
- Impact statement names the affected users or the bypassed control.

## Stop conditions

- No timing difference and no differential response after both CL.TE and TE.CL probes: record the edge as consistent and stop.
- A desync is proven but exploiting it would poison live traffic: report the primitive, do not weaponise it.
