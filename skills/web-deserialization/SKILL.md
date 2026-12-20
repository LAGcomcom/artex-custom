---
name: web-deserialization
description: "Invoke this skill when an application deserializes user-controlled data in Java, PHP, .NET, Python, Node or Ruby: recognizing serialized blobs, choosing gadget chains, running ysoserial/phpggc safely, and proving impact with a benign command."
phase: [vuln, exploit]
keywords: [deserialization, gadget chain, ysoserial, pickle]

---

# Insecure Deserialization

> **Tool availability gate:** `ysoserial`, `ysoserial.net`, and `phpggc` are not
> guaranteed in the worker image. Check each with `command -v` before use. If it
> is missing or the runtime capability block has no coverage, continue with
> format recognition, manual payload construction, and `needs_follow_up`; do not
> run `pip install`, do not fabricate command output, and do not claim a gadget
> chain executed.

The vulnerability is the `readObject`/`unserialize`/type-resolving call on attacker data, not the format. Recognition comes first: a base64 blob starting with `rO0` is Java, `a:2:{` is PHP, `AAEAAAD` is .NET BinaryFormatter.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-deserialization` (MIT).

## Boundaries

- Gadget execution proves the class with `id` or a marker; no reverse shells on production.
- Chain selection must match the libraries actually present; a failed chain says nothing about the target.
- PHAR and ViewState payloads modify server state — use them only on test instances.

## Checklist

### 1. Recognize the format

- Java: base64 `rO0AB` (`AC ED 00 05`), or a raw stream starting with those bytes; also `H4sI` for gzip-wrapped Java.
- PHP: `O:8:"stdClass"`, `a:2:{`, or a PHAR file with a serialized manifest.
- .NET: `AAEAAAD`, `/wEPDw` (ViewState), `__type` in JSON (JavaScriptSerializer / Json.NET TypeNameHandling).
- Python: pickle `\x80\x04`, `c__builtin__`, or yaml `!!python/object`.
- Node: `_$$ND_FUNC$$` (node-serialize), `rO0` never, but `__proto__` pollution in JSON merges.
- Ruby: `\x04\x08` Marshal header, or YAML `!ruby/object:`.

### 2. Find the sink

- Cookies, hidden form fields, `viewstate`, `__VIEWSTATE`, session blobs.
- API bodies with a `data` or `payload` field that is base64.
- Cache keys, message queues, RMI/JNDI lookups, JMX, Spring remoting.
- File imports (serialized session dumps, .NET `BinaryFormatter` blobs inside documents).

### 3. Build the chain

- Java: `ysoserial` **if present** with the library present (CommonsCollections 3/4/5/6/7, CommonsBeanutils, Spring, Hibernate, JRMPClient for OOB). URLDNS confirms deserialization without RCE. If absent, analyze the classpath and build/test a benign manual payload or record the gap.
- PHP: `phpggc` **if present** for Laravel, Symfony, Monolog, Guzzle, WordPress; PHAR variant when only a file path is controllable. If absent, do manual serialization/gadget analysis.
- .NET: `ysoserial.net` **if present** (TypeConfuseDelegate, TextFormattingRunProperties, WindowsIdentity), ViewState when the machine key is known; otherwise manual analysis.
- Python: pickle `__reduce__`, yaml `!!python/object/apply:os.system`.
- Node: prototype pollution reaching `child_process` in a gadget library.
- Ruby: Marshal with a `Gem::Requirement` chain on old rubygems.

### 4. Deliver and confirm

- Cookie or body field: replace wholesale, keep the encoding the app expects.
- ViewState: sign with the leaked or default machine key.
- Confirm with a benign command and, when blind, an OAST callback.
- Check WAF behaviour: split the blob, re-encode, or use a different entry point.

### 5. Assess the blast radius

- Which libraries are present (from error traces, JS bundles, headers).
- Whether the deserialization happens before or after authentication.
- Whether the same parser exists in an internal service reachable through SSRF.

## Reference

| Stack | Tool | Detector |
|---|---|---|
| Java | `ysoserial` (if present) | `rO0` prefix, URLDNS |
| PHP | `phpggc` (if present) | `O:` / `a:` prefix |
| .NET | `ysoserial.net` | `AAEAAAD` / `/wEPDw` |
| Python | pickle | `\x80\x04` |
| Node | node-serialize | `_$$ND_FUNC$$` |

## Evidence gate

- The serialized payload (hashed or truncated in the report), the deserialization point, and the command output or OAST hit.
- The library and version that made the chain work.
- For blind: the timing or callback record plus the chain used.

## Stop conditions

- A blob is recognized but no gadget library is present and URLDNS is blocked: record "deserialization sink, no chain" and stop.
- The only sink is behind authentication you do not hold: record the location and move on.
