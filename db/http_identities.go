package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// HTTPIdentity is one named set of HTTP authentication material for a task:
// headers (Authorization, X-Api-Key, ...) and cookies. It is the identity the
// Web attack tools reference by name instead of retyping Cookie headers on
// every call.
//
// The material is sealed at rest as one JSON value
// ({"headers":{...},"cookies":{...}}) with the same secret box as a credential
// password (db/secrets.go).
type HTTPIdentity struct {
	ID      int64             `json:"id"`
	TaskID  int64             `json:"task_id"`
	Name    string            `json:"name"`
	BaseURL string            `json:"base_url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	Source  string            `json:"source"`
	Note    string            `json:"note,omitempty"`
	// MaterialSet reports that sealed headers/cookies exist without carrying them.
	// A metadata read (ListMeta) sets it from the column and never decrypts.
	MaterialSet bool      `json:"material_set,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// HTTPIdentityInput is one upsert request. Replace=false merges the supplied
// headers/cookies into the existing row (the login flow refreshes cookies that
// way); Replace=true swaps the whole material.
type HTTPIdentityInput struct {
	Name    string            `json:"name"`
	BaseURL string            `json:"base_url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	Source  string            `json:"source,omitempty"`
	Note    string            `json:"note,omitempty"`
	Replace bool              `json:"replace,omitempty"`
}

type httpIdentityMaterial struct {
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
}

// HTTPIdentityStore operates on one task's named HTTP identities.
type HTTPIdentityStore struct {
	db     *DB
	taskID int64
}

func (d *DB) HTTPIdentities(taskID int64) *HTTPIdentityStore {
	return &HTTPIdentityStore{db: d, taskID: taskID}
}

// HTTPIdentities mirrors the loot/credential thin-wrapper pattern: the ToolSet
// already holds the task's exploration store, so no extra server wiring is needed.
func (s *ExplorationStore) HTTPIdentities(taskID int64) *HTTPIdentityStore {
	return s.db.HTTPIdentities(taskID)
}

func (s *HTTPIdentityStore) TaskID() int64 { return s.taskID }

var httpIdentityNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

const (
	httpIdentityMaxHeaders = 64
	httpIdentityMaxCookies = 128
	httpIdentityMaxValue   = 8 << 10
)

func normalizeHTTPIdentityName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("name is required, e.g. anon, user_a, admin")
	}
	if !httpIdentityNameRE.MatchString(name) {
		return "", errors.New("name must start with a letter/digit and contain only letters, digits, _, . or - (max 64)")
	}
	return name, nil
}

// normalizeHTTPIdentityBaseURL validates and canonicalizes an identity's
// origin binding. Empty means unbound. A non-empty value must be an absolute
// http(s) URL; it is stored as lowercase scheme://host[:port] with the default
// port and any path/trailing slash removed, so equality with a request origin
// is a string comparison.
func normalizeHTTPIdentityBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("base_url must be an absolute http:// or https:// URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", errors.New("base_url must be an absolute http:// or https:// URL")
	}
	if u.User != nil {
		return "", errors.New("base_url must not contain user information")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", errors.New("base_url must be an absolute http:// or https:// URL with a host")
	}
	port := u.Port()
	def := "80"
	if scheme == "https" {
		def = "443"
	}
	if port == "" || port == def {
		if strings.Contains(host, ":") {
			return scheme + "://[" + host + "]", nil
		}
		return scheme + "://" + host, nil
	}
	return scheme + "://" + net.JoinHostPort(host, port), nil
}

func normalizeHTTPIdentityMap(kind string, in map[string]string, max int) (map[string]string, error) {
	if len(in) > max {
		return nil, fmt.Errorf("too many %s: %d (max %d)", kind, len(in), max)
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		k = strings.TrimSpace(k)
		if k == "" {
			return nil, fmt.Errorf("%s name must not be empty", kind)
		}
		if len(v) > httpIdentityMaxValue {
			return nil, fmt.Errorf("%s %q value is over %d bytes", kind, k, httpIdentityMaxValue)
		}
		out[k] = v
	}
	return out, nil
}

// Upsert stores or merges one identity. The same (task, name) updates in place.
func (s *HTTPIdentityStore) Upsert(ctx context.Context, in HTTPIdentityInput) (*HTTPIdentity, error) {
	if s.taskID <= 0 {
		return nil, errors.New("http identity requires a task id")
	}
	name, err := normalizeHTTPIdentityName(in.Name)
	if err != nil {
		return nil, err
	}
	baseURL, err := normalizeHTTPIdentityBaseURL(in.BaseURL)
	if err != nil {
		return nil, err
	}
	headers, err := normalizeHTTPIdentityMap("header", in.Headers, httpIdentityMaxHeaders)
	if err != nil {
		return nil, err
	}
	cookies, err := normalizeHTTPIdentityMap("cookie", in.Cookies, httpIdentityMaxCookies)
	if err != nil {
		return nil, err
	}
	if in.Source != "user" {
		in.Source = "agent"
	}
	material := httpIdentityMaterial{Headers: headers, Cookies: cookies}
	if !in.Replace {
		var existing string
		err := s.db.QueryRowContext(ctx, `SELECT material FROM task_http_identities WHERE task_id=$1 AND name=$2`, s.taskID, name).Scan(&existing)
		switch {
		case err == nil:
			plain, oerr := openSecret(colHTTPIdentityMaterial, existing)
			if oerr != nil {
				return nil, oerr
			}
			var old httpIdentityMaterial
			if jerr := json.Unmarshal([]byte(plain), &old); jerr == nil {
				for k, v := range old.Headers {
					if _, ok := headers[k]; !ok {
						headers[k] = v
					}
				}
				for k, v := range old.Cookies {
					if _, ok := cookies[k]; !ok {
						cookies[k] = v
					}
				}
			}
			material = httpIdentityMaterial{Headers: headers, Cookies: cookies}
		case errors.Is(err, sql.ErrNoRows):
			// new identity
		default:
			return nil, err
		}
	}
	raw, err := json.Marshal(material)
	if err != nil {
		return nil, err
	}
	sealed, err := sealSecret(colHTTPIdentityMaterial, string(raw))
	if err != nil {
		return nil, err
	}
	var out HTTPIdentity
	var stored string
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_http_identities (task_id, name, base_url, material, source, note)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (task_id, name) DO UPDATE
		SET base_url = CASE WHEN EXCLUDED.base_url = '' THEN task_http_identities.base_url ELSE EXCLUDED.base_url END,
		    material = EXCLUDED.material,
		    note = CASE WHEN EXCLUDED.note = '' THEN task_http_identities.note ELSE EXCLUDED.note END,
		    source = EXCLUDED.source,
		    updated_at = now()
		RETURNING id, task_id, name, base_url, material, source, note, created_at, updated_at`,
		s.taskID, name, baseURL, sealed, in.Source, strings.TrimSpace(in.Note)).
		Scan(&out.ID, &out.TaskID, &out.Name, &out.BaseURL, &stored, &out.Source, &out.Note, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.Headers, out.Cookies = headers, cookies
	return &out, nil
}

// List returns the task's identities, newest first, with material decrypted.
func (s *HTTPIdentityStore) List(ctx context.Context) ([]HTTPIdentity, error) {
	if s.taskID <= 0 {
		return nil, errors.New("http identity requires a task id")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, task_id, name, base_url, material, source, note, created_at, updated_at
		FROM task_http_identities WHERE task_id=$1 ORDER BY name`, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HTTPIdentity{}
	for rows.Next() {
		var it HTTPIdentity
		var stored string
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Name, &it.BaseURL, &stored, &it.Source, &it.Note, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		if err := decodeHTTPIdentityMaterial(&it, stored); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// ListMeta returns the task's identities without reading or decrypting their
// material: only non-secret metadata columns are selected. List views use this
// so listing identities never opens the secret box.
func (s *HTTPIdentityStore) ListMeta(ctx context.Context) ([]HTTPIdentity, error) {
	if s.taskID <= 0 {
		return nil, errors.New("http identity requires a task id")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, task_id, name, base_url, source, note, (material IS NOT NULL AND material <> '') AS material_set, created_at, updated_at
		FROM task_http_identities WHERE task_id=$1 ORDER BY name`, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HTTPIdentity{}
	for rows.Next() {
		var it HTTPIdentity
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Name, &it.BaseURL, &it.Source, &it.Note, &it.MaterialSet, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Get reads one identity by name, scoped to this task.
func (s *HTTPIdentityStore) Get(ctx context.Context, name string) (*HTTPIdentity, error) {
	name, err := normalizeHTTPIdentityName(name)
	if err != nil {
		return nil, err
	}
	var it HTTPIdentity
	var stored string
	err = s.db.QueryRowContext(ctx, `
		SELECT id, task_id, name, base_url, material, source, note, created_at, updated_at
		FROM task_http_identities WHERE task_id=$1 AND name=$2`, s.taskID, name).
		Scan(&it.ID, &it.TaskID, &it.Name, &it.BaseURL, &stored, &it.Source, &it.Note, &it.CreatedAt, &it.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("http identity %q not found", name)
	}
	if err != nil {
		return nil, err
	}
	if err := decodeHTTPIdentityMaterial(&it, stored); err != nil {
		return nil, err
	}
	return &it, nil
}

// Delete removes one identity; taskID scopes the delete.
func (s *HTTPIdentityStore) Delete(ctx context.Context, name string) error {
	name, err := normalizeHTTPIdentityName(name)
	if err != nil {
		return err
	}
	tag, err := s.db.ExecContext(ctx, `DELETE FROM task_http_identities WHERE task_id=$1 AND name=$2`, s.taskID, name)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return fmt.Errorf("http identity %q not found", name)
	}
	return nil
}

func decodeHTTPIdentityMaterial(it *HTTPIdentity, stored string) error {
	if strings.TrimSpace(stored) == "" {
		return nil
	}
	plain, err := openSecret(colHTTPIdentityMaterial, stored)
	if err != nil {
		return err
	}
	var m httpIdentityMaterial
	if err := json.Unmarshal([]byte(plain), &m); err != nil {
		return fmt.Errorf("decode http identity %q: %w", it.Name, err)
	}
	it.Headers, it.Cookies = m.Headers, m.Cookies
	return nil
}
