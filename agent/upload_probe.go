package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// upload_probe is deliberately bounded and harmless: it uploads only marker
// files, one request per selected variant, and optionally fetches a verification
// URL to see whether the uploaded file is reachable and still contains the
// marker. A successful upload response is not proof of execution; the verify
// step is what turns it into evidence.
const (
	uploadProbeDefaultField = "file"
	uploadProbeMaxVariants  = 5
	uploadProbeMaxCandidate = 10
)

type uploadVariant struct {
	Name        string
	Filename    string
	ContentType string
	Content     []byte
}

var uploadProbeURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)

func uploadProbeMarker() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "ARTEX_UPLOAD_PROBE_000000000000"
	}
	return "ARTEX_UPLOAD_PROBE_" + strings.ToUpper(hex.EncodeToString(b[:]))
}

func uploadProbeSafeBase(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.Trim(name, "._-")
	if name == "" {
		return "artex_probe"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	return name
}

func uploadProbeVariant(name, base, marker string) (uploadVariant, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "plain":
		return uploadVariant{
			Name: "plain", Filename: base + ".txt", ContentType: "text/plain",
			Content: []byte(marker + "\n"),
		}, nil
	case "double_ext":
		return uploadVariant{
			Name: "double_ext", Filename: base + ".php.jpg", ContentType: "image/jpeg",
			Content: []byte("<?php echo '" + marker + "'; ?>\n"),
		}, nil
	case "mime_spoof":
		return uploadVariant{
			Name: "mime_spoof", Filename: base + ".php", ContentType: "image/jpeg",
			Content: []byte("<?php echo '" + marker + "'; ?>\n"),
		}, nil
	case "image_magic":
		return uploadVariant{
			Name: "image_magic", Filename: base + ".gif", ContentType: "image/gif",
			Content: append([]byte("GIF89a"), []byte("<?php echo '"+marker+"'; ?>\n")...),
		}, nil
	case "htaccess":
		return uploadVariant{
			Name: "htaccess", Filename: ".htaccess", ContentType: "text/plain",
			Content: []byte("# ARTEX upload probe " + marker + "\n"),
		}, nil
	default:
		return uploadVariant{}, fmt.Errorf("unknown variant %q (use plain, double_ext, mime_spoof, image_magic or htaccess)", name)
	}
}

func uploadProbeMultipart(field string, v uploadVariant, fields map[string]string) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, val := range fields {
		if err := w.WriteField(k, val); err != nil {
			return nil, "", err
		}
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`,
		uploadProbeQuote(field), uploadProbeQuote(v.Filename)))
	h.Set("Content-Type", v.ContentType)
	part, err := w.CreatePart(h)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(v.Content); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

func uploadProbeQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "\"", "\\\"")
}

func uploadProbeCandidateURLs(resp *webResponse) []string {
	seen := map[string]bool{}
	out := make([]string, 0)
	base, _ := url.Parse(resp.URL)
	add := func(raw string) {
		raw = strings.TrimSpace(strings.TrimRight(raw, ".,);"))
		if raw == "" || seen[raw] || len(out) >= uploadProbeMaxCandidate {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		if u.Host == "" && base != nil {
			u = base.ResolveReference(u)
		}
		if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		raw = u.String()
		if seen[raw] {
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}
	if loc := resp.Headers["Location"]; loc != "" {
		add(loc)
	}
	for _, m := range uploadProbeURLPattern.FindAllString(resp.Body, uploadProbeMaxCandidate) {
		add(m)
	}
	return out
}

func uploadProbeVerifyURL(template, filename string) string {
	template = strings.TrimSpace(template)
	if template == "" {
		return ""
	}
	if strings.Contains(template, "{filename}") {
		return strings.ReplaceAll(template, "{filename}", url.PathEscape(filename))
	}
	if strings.HasSuffix(template, "/") {
		return template + url.PathEscape(filename)
	}
	return template
}

func (t *ToolSet) uploadProbe() actool.CoreTool {
	return writeTool("upload_probe",
		"Test a multipart upload endpoint with a small set of harmless marker files. Each selected variant is uploaded once with a unique marker and a deliberate filename/Content-Type combination (plain; double extension .php.jpg; MIME spoof .php as image/jpeg; GIF magic bytes before a PHP marker; comment-only .htaccess). Returns the upload status, response digest, any candidate URLs found in the response, and, when verify_url is given, fetches that URL to check whether the marker is reachable. A 200 upload response is not proof: use the verify result or a separate request as evidence.",
		obj(map[string]any{
			"url":              str("absolute http:// or https:// upload endpoint"),
			"identity":         str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in"),
			"file_field":       str("multipart file field name; default file"),
			"filename":         str("base filename for generated probe files; default artex_probe"),
			"fields":           map[string]any{"type": "object", "description": "additional multipart form fields", "additionalProperties": map[string]any{"type": "string"}},
			"headers":          map[string]any{"type": "object", "description": "request headers", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":          map[string]any{"type": "object", "description": "request cookies", "additionalProperties": map[string]any{"type": "string"}},
			"variants":         map[string]any{"type": "array", "description": "variants to upload; default plain; max 5", "items": map[string]any{"type": "string", "enum": []any{"plain", "double_ext", "mime_spoof", "image_magic", "htaccess"}}},
			"verify_url":       str("optional URL to fetch after each upload; {filename} is replaced with the uploaded filename, or a trailing / gets the filename appended"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx for the upload request (default false; verify always follows)"},
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes per request; default 1048576, max 5242880"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string            `json:"url"`
				Identity        string            `json:"identity"`
				FileField       string            `json:"file_field"`
				Filename        string            `json:"filename"`
				Fields          map[string]string `json:"fields"`
				Headers         map[string]string `json:"headers"`
				Cookies         map[string]string `json:"cookies"`
				Variants        []string          `json:"variants"`
				VerifyURL       string            `json:"verify_url"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutMS       int               `json:"timeout_ms"`
				MaxBodyBytes    int64             `json:"max_body_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			field := strings.TrimSpace(a.FileField)
			if field == "" {
				field = uploadProbeDefaultField
			}
			base := uploadProbeSafeBase(a.Filename)
			variants := a.Variants
			if len(variants) == 0 {
				variants = []string{"plain"}
			}
			if len(variants) > uploadProbeMaxVariants {
				variants = variants[:uploadProbeMaxVariants]
			}
			headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, a.Cookies)
			if ierr != nil {
				return actool.Errorf(ierr.Error()), nil
			}
			marker := uploadProbeMarker()
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			uploads := make([]map[string]any, 0, len(variants))
			for _, name := range variants {
				v, err := uploadProbeVariant(name, base, marker)
				if err != nil {
					uploads = append(uploads, map[string]any{"variant": name, "error": err.Error()})
					continue
				}
				body, contentType, err := uploadProbeMultipart(field, v, a.Fields)
				if err != nil {
					uploads = append(uploads, map[string]any{"variant": v.Name, "error": err.Error()})
					continue
				}
				reqHeaders := webToolMergeStringMap(headers, map[string]string{"Content-Type": contentType})
				resp, err := t.executeWebRequest(ctx, "upload_probe", webRequestSpec{
					URL: a.URL, Method: "POST", Headers: reqHeaders, Cookies: cookies, Body: string(body),
					FollowRedirects: a.FollowRedirects, Timeout: timeout, MaxBody: a.MaxBodyBytes,
				})
				if err != nil {
					uploads = append(uploads, map[string]any{"variant": v.Name, "filename": v.Filename, "content_type": v.ContentType, "error": err.Error()})
					continue
				}
				item := map[string]any{
					"variant": v.Name, "filename": v.Filename, "content_type": v.ContentType,
					"status": resp.Status, "body_bytes": resp.BodyBytes, "body_sha256": resp.BodySHA256,
					"body_preview": webToolPreview(resp.Body, 300), "duration_ms": resp.DurationMS,
					"candidate_urls": uploadProbeCandidateURLs(resp),
				}
				if loc := resp.Headers["Location"]; loc != "" {
					item["location"] = loc
				}
				if verifyURL := uploadProbeVerifyURL(a.VerifyURL, v.Filename); verifyURL != "" {
					verifyHeaders, verifyCookies := headers, cookies
					if strings.TrimSpace(a.Identity) != "" {
						vh, vc, vserr := t.resolveWebIdentityFor(ctx, a.Identity, verifyURL, a.Headers, a.Cookies)
						if vserr != nil {
							item["verify"] = map[string]any{"url": verifyURL, "error": vserr.Error()}
							uploads = append(uploads, item)
							continue
						}
						verifyHeaders, verifyCookies = vh, vc
					}
					vr, verr := t.executeWebRequest(ctx, "upload_probe", webRequestSpec{
						URL: verifyURL, Method: "GET", Headers: verifyHeaders, Cookies: verifyCookies,
						FollowRedirects: true, Timeout: timeout, MaxBody: a.MaxBodyBytes,
					})
					if verr != nil {
						item["verify"] = map[string]any{"url": verifyURL, "error": verr.Error()}
					} else {
						item["verify"] = map[string]any{
							"url": verifyURL, "status": vr.Status, "body_bytes": vr.BodyBytes,
							"marker_found": strings.Contains(vr.Body, marker),
							"body_preview": webToolPreview(vr.Body, 300),
						}
					}
				}
				uploads = append(uploads, item)
			}
			return jsonResult(map[string]any{
				"marker":  marker,
				"uploads": uploads,
				"note":    "Only marker files were uploaded. An upload status alone is not proof: verify that the file is reachable and still contains the marker, or that the response shows server-side execution; then record the traffic as evidence.",
			})
		})
}
