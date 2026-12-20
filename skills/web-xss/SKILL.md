---
name: web-xss
description: "Invoke this skill when testing reflected, stored or DOM-based cross-site scripting: output-context analysis, filter and CSP bypass, sink-to-source tracing in JavaScript, and proving execution with a replayable payload and screenshot."
phase: [vuln, exploit]
keywords: [xss, cross-site scripting, dom, stored, reflected, csp]

---

# Cross-Site Scripting

Three different bugs share the name: reflection (the server echoes the input), storage (the value is persisted and rendered later) and DOM (client-side JavaScript moves input into a sink). Each needs its own confirmation; a payload that fires in your own console is not evidence of a vulnerability in the target.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-xss` (MIT).

## Boundaries

- Use a harmless marker (`alert(1)`, `console.log`, a unique string in the DOM). Never deploy a hook that captures other users' cookies or keystrokes.
- Stored payloads go on records you created; do not plant scripts in admin-visible fields of real users.
- CSP bypass is proven by the console record, not by disabling the browser's protections.

## Checklist

### 1. Find where input lands

- Every reflection point: search results, error messages, `returnUrl`, `next`, `callback`, breadcrumbs, 404 path echo.
- Stored surfaces: profile fields, comments, support tickets, file names, invoice notes, admin dashboards that render user data.
- DOM surfaces: `location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` handlers.
- SPA routes that render from the URL without server templating.

### 2. Determine the output context

- HTML body, attribute value, `<script>` block, JS string, URL attribute (`href`/`src`), CSS, JSON embedded in a script tag.
- The context decides the payload: `<img src=x onerror=alert(1)>` in HTML, `" onmouseover="alert(1)` in an attribute, `</script><script>alert(1)</script>` in a script block.
- Check the exact escaping: HTML entities, backslash escaping inside JS strings, or JSON encoding with quotes preserved.

### 3. Trace the DOM sink

- Sources: `location`, `document.referrer`, `window.name`, `postMessage`, `localStorage`, `history.state`.
- Sinks: `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval`, `setTimeout(string)`, `Function`, jQuery `.html()`, Angular `bypassSecurityTrustHtml`, React `dangerouslySetInnerHTML`.
- Follow framework sanitizers: React escapes by default, so look for `dangerouslySetInnerHTML` and `href="javascript:"`; Vue `v-html`; Angular template injection via `{{ }}`.

### 4. Bypass the filters that are clearly present

- Tag and attribute casing, duplicate attributes, unclosed tags, `<svg onload>`, `<details open ontoggle>`.
- JavaScript URL forms: `javascript:alert(1)`, `java\tscript:...`, entity-encoded variants.
- HTML-entity decoding inside attributes, and UTF-7 or overlong encodings for legacy pages.
- CSP: identify the policy, then look for JSONP endpoints, `unsafe-inline`, a permissive `script-src` host, or a DOM gadget on an allowlisted origin.

### 5. Prove execution

- Reproduce in a clean browser profile with the payload as the only variable.
- Capture the console output, the DOM state after execution, and the exact request that delivered the payload.
- Stored: show the write request, the read request, and the execution in the rendering page.

## Payload quick reference

| Context | Payload |
|---|---|
| HTML body | `<img src=x onerror=alert(1)>` |
| Attribute | `" onmouseover="alert(1)` |
| Script block | `</script><script>alert(1)</script>` |
| href/src | `javascript:alert(1)` |
| SVG | `<svg onload=alert(1)>` |
| Filter dodging | `<img src=x onerror=alert``(1)>` with HTML entities |

## Evidence gate

- The exact request, the response that reflects or stores the payload, and a screenshot of execution.
- For CSP bypasses: the policy header, the bypassed directive, and the console record.
- Note whether the payload needs user interaction (click, hover) — that changes severity.

## Stop conditions

- Reflection exists but every context is correctly encoded and no DOM sink consumes it: record as a negative finding with the contexts tested.
- Stored payload does not render for any account you can read: record where it is stored and who would see it, then stop.
