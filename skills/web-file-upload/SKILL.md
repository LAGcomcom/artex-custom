---
name: web-file-upload
description: "Invoke this skill when an endpoint accepts a file: extension and content-type handling, magic-byte and polyglot tricks, filename path traversal, archive and image-processor chains, and proving server-side execution or arbitrary file write."
phase: [vuln, exploit]
keywords: [file upload, webshell, content-type, extension bypass]

---

# File Upload

Upload bugs come in layers: what the server accepts, where it stores the file, whether the file is served with an executable handler, and what downstream component parses it. Prove the deepest layer you can reach without harming the host.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-file-upload` (MIT).

## Boundaries

- Never upload a live backdoor to a production target. A file that writes a marker (`<?php echo "MARKER"; ?>`, a JSP that prints a string) is enough to prove execution.
- Do not overwrite existing files; use randomised filenames inside a directory you created.
- Archive bombs and zip-slip against real data are out of scope unless the engagement explicitly allows them on a test tenant.

## Checklist

### 1. Understand the pipeline

- Where does the file land: same host, object storage, CDN, worker node?
- How is it served: static handler, application route, signed URL, download endpoint with `Content-Disposition`?
- Who parses it: image resizer, PDF renderer, AV scanner, office converter, ffmpeg, ImageMagick.
- Is the stored name user-controlled, randomised, or hashed?

### 2. Test the validation layers

- Extension: `.php`, `.php5`, `.phtml`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.svg`, double extension `.php.jpg`, trailing dot, trailing space, null byte (legacy PHP).
- Content-Type header versus actual bytes; try `image/png` with PHP content and vice versa.
- Magic bytes: prepend `GIF89a` or a valid JPEG header to the payload and check whether the parser strips it.
- Size and dimension limits: zero-byte files, oversized files, huge dimensions for image libraries.
- Case: `.PhP`, `.pHp5`, mixed-case handler mappings on IIS.
- Platform primitive: `upload_probe` sends plain / double-extension / MIME-spoof / GIF-magic / comment-only .htaccess variants with a unique marker; pass `verify_url` with `{filename}` to fetch the stored file and check the marker.

### 3. Attack the storage path

- Filename traversal: `../../../../var/www/html/x.php`, encoded variants, Windows separators.
- Filename with shell metacharacters when the backend calls a shell (`;id;#`, `$(id)`).
- Archive extraction: zip-slip entries, symlinks inside tar, nested archives.
- Overwrite: upload to a path that the app later serves as its own config or template.

### 4. Chain through a parser

- ImageMagick / Ghostscript: known delegate abuses; a crafted MVG or PS file proves command execution.
- SVG: script inside `<svg onload>`, external entity, or `<image href="file:///...">`.
- Office/PDF converters: embedded objects, external relationships, macros reaching a renderer.
- AV bypass is only in scope to prove the scanner is not a control; do not use it to persist.

### 5. Prove execution

- Request the uploaded file through its public URL and capture the marker output.
- If the handler renames or blocks direct execution, look for an include path, template loader, or log file that renders the content.
- Record: upload request, stored path, retrieval request, executed output.

## Reference

| Layer | Probe |
|---|---|
| Extension filter | `.php.jpg`, `.phtml`, trailing dot/space |
| Content-Type | send `image/png` with PHP body |
| Magic bytes | `GIF89a` + payload |
| Path traversal | `../../../../tmp/x.php` |
| Zip slip | entry name `../../x` |
| SVG script | `<svg onload=alert(1)>` |

## Evidence gate

- The upload request, the server's stored path or URL, and the retrieval that shows the marker.
- For parser chains: the exact file and the command output or file read that resulted.
- A successful upload with no execution path is "arbitrary file write at best" — label it that way.

## Stop conditions

- Every type is re-encoded by an image library and served from a separate origin: record the pipeline and stop.
- Execution requires overwriting a production file: stop and report the write primitive instead.
