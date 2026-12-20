---
name: web-ssrf
description: "Invoke this skill when a parameter, webhook, image fetcher, PDF renderer or URL import feature can be made to request an attacker-chosen destination: internal service discovery, cloud metadata access, protocol smuggling, DNS rebinding and blind OOB confirmation."
phase: [vuln, exploit]
keywords: [ssrf, server-side request forgery, metadata, gopher]

---

# Server-Side Request Forgery

SSRF is a request the server makes on your behalf. The finding is not "the parameter accepted a URL"; it is proof of where the request went and what came back — an internal page, a cloud metadata document, a service banner, or a collaborator hit.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-ssrf` (MIT).

## Boundaries

- Read-only destinations first. Metadata documents and internal index pages prove reach; do not use SSRF to call a state-changing internal API.
- Do not use the target as a proxy for scanning unrelated networks; stay inside the engagement's address plan.
- Cloud metadata endpoints are in scope only when the engagement names the cloud tenant.

## Checklist

### 1. Find the fetchers

- URL parameters: `url`, `uri`, `link`, `src`, `dest`, `callback`, `image`, `avatar`, `feed`, `webhook`, `import`, `fetch`, `proxy`, `preview`.
- Features that fetch server-side: PDF and screenshot generators, link previews, RSS import, OAuth callbacks, payment webhooks, SSO metadata pull, "test connection" buttons.
- Hidden fields: `X-Forwarded-Host`, `Host`, `Referer` used for absolute-URL construction.
- File formats that embed remote references: SVG with `<image href>`, Office documents with external relationships, XML with external DTDs.

### 2. Establish the primitive

- Point at your own collaborator host and confirm the inbound request: method, headers, source IP, user agent.
- `http://127.0.0.1:PORT`, `http://localhost`, `http://[::1]`, `http://0.0.0.0`.
- Try a decimal, octal or hex IP (`2130706433`, `0177.0.0.1`, `0x7f000001`) and a DNS name that resolves to loopback.
- Check redirects: your host returns `302` to an internal address; many filters check only the first hop.

### 3. Reach what matters

- Cloud metadata: `http://169.254.169.254/latest/meta-data/` (AWS), `http://metadata.google.internal/computeMetadata/v1/` with `Metadata-Flavor: Google`, `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with `Metadata: true` (Azure).
- Internal services: Redis `6379`, Elasticsearch `9200`, Docker API `2375`, Kubernetes `10250`, admin ports on `127.0.0.1`.
- Protocol smuggling: `gopher://` for raw TCP, `dict://` for service banners, `file://` for local files where the client allows it.
- Credential-bearing endpoints: instance identity documents, `/latest/api/token` on AWS IMDSv2.

### 4. Blind and semi-blind techniques

- Full-blind: only the collaborator records the hit; use response timing and error text to infer port state.
- DNS rebinding for allowlist bypass: resolve your hostname to an allowed IP at check time, then to `127.0.0.1` at fetch time.
- Redirect chains through an allowed host to an internal target.
- `file://` and `jar://` handlers when the fetch library accepts arbitrary schemes.

### 5. Confirm impact

- Read a metadata document that includes an IAM role name, then show the role's permissions only if the engagement authorises it.
- Fetch an internal admin page that returns data the public cannot see.
- Record the request/response pair and the collaborator log side by side.

## Reference

| Target | URL shape |
|---|---|
| AWS metadata | `http://169.254.169.254/latest/meta-data/iam/security-credentials/` |
| GCP metadata | `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/` |
| Azure metadata | `http://169.254.169.254/metadata/identity/oauth2/token` |
| Redis via gopher | `gopher://127.0.0.1:6379/_INFO` |
| Local file | `file:///etc/passwd` |
| Loopback bypass | `http://2130706433:PORT/` |

## Evidence gate

- The request that carried the URL, the fetched content (or the collaborator hit), and the proof that the response reached the requester.
- For blind: the OAST record plus the timing/port inference that identifies the internal service.
- Cloud findings name the credential path (`iam/security-credentials/ROLE`) without printing the secret.

## Stop conditions

- The fetcher exists but blocks every internal address and protocol: record the blocked classes and the filter behaviour as a negative fact.
- Reach confirmed with no data return and no OOB channel: stop at "reachability proven", do not escalate to "credentials obtained".
