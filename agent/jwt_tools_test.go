package agent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func makeTestJWT(t *testing.T, header, payload map[string]any, secret string) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	if secret == "" {
		return signing + "."
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(m.Sum(nil))
}

func hasJWTRisk(out *jwtInspection, code string) bool {
	for _, r := range out.Risks {
		if r.Code == code {
			return true
		}
	}
	return false
}

func TestInspectJWTDetectsWeakSecret(t *testing.T) {
	token := makeTestJWT(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "user-1", "exp": 4102444800}, "secret")
	out, err := inspectJWT(token, nil)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if out.WeakSecret != "secret" || !hasJWTRisk(out, "weak_hmac_secret") {
		t.Fatalf("weak secret not found: %+v", out)
	}
	if out.Algorithm != "HS256" || out.SignatureBytes != 32 {
		t.Fatalf("algorithm/signature = %s/%d", out.Algorithm, out.SignatureBytes)
	}
}

func TestInspectJWTDetectsAlgNoneAndKIDTraversal(t *testing.T) {
	none := makeTestJWT(t, map[string]any{"alg": "none"}, map[string]any{"sub": "admin"}, "")
	out, err := inspectJWT(none, nil)
	if err != nil {
		t.Fatalf("inspect none: %v", err)
	}
	if !hasJWTRisk(out, "alg_none") || !hasJWTRisk(out, "missing_exp") {
		t.Fatalf("none risks = %+v", out.Risks)
	}

	kid := makeTestJWT(t, map[string]any{"alg": "HS256", "kid": "../../etc/passwd"}, map[string]any{"sub": "user"}, "not-in-the-dictionary-xyz")
	out, err = inspectJWT(kid, nil)
	if err != nil {
		t.Fatalf("inspect kid: %v", err)
	}
	if !hasJWTRisk(out, "kid_path_traversal") {
		t.Fatalf("kid risks = %+v", out.Risks)
	}
	if out.WeakSecret != "" {
		t.Fatalf("unexpected weak secret %q", out.WeakSecret)
	}
}

func TestInspectJWTRejectsMalformedToken(t *testing.T) {
	if _, err := inspectJWT("not.a.jwt", nil); err == nil {
		t.Fatal("a non-base64 token must be refused")
	}
	if _, err := inspectJWT("onlyonesegment", nil); err == nil {
		t.Fatal("a one-segment token must be refused")
	}
}

func TestJWTInspectRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["jwt_inspect"] {
		t.Fatal("WorkerTools missing jwt_inspect")
	}
	seeded := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "jwt_inspect" {
			seeded = true
			break
		}
	}
	if !seeded {
		t.Fatal("BuiltinToolSeeds missing jwt_inspect")
	}
}
