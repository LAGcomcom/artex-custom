package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// Asset sync (FOFA data source).
//
// FOFA is a cyberspace-mapping search engine. Unlike ScopeSentry (an MCP row),
// FOFA is a direct REST search API: the operator stores an email + API key, runs
// FOFA syntax, previews the rows, then imports them into the asset graph and
// freezes the batch as an asset collection (task_scope kind='collection').
//
// The key is a secret setting (settings.fofa_key, AES-GCM at rest like every
// other credential): it is never echoed back, and a masked value or an empty
// one means "keep the stored key". FOFA calls go through the global egress
// proxy (Manager.GlobalProxy) and never through the MITM capture proxy — it is a
// data source, not a target.

const (
	fofaAPIBase       = "https://fofa.info"
	fofaFields        = "host,ip,port,protocol,domain,title,server" // fixed order, parsed by index (rowToFofaRow)
	fofaMaxResults    = 5000
	fofaPreviewMax    = 100
	fofaDefaultPage   = 100
	settingFofaEmail  = "fofa_email"
	settingFofaKey    = "fofa_key"
	fofaClientTimeout = 25 * time.Second
)

// fofaRow is one preview row returned to the browser.
type fofaRow struct {
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Domain   string `json:"domain"`
	Title    string `json:"title"`
	Server   string `json:"server"`
}

// fofaSearchResp is the /api/v1/search/all response; results is a row-major
// string matrix because several fields are requested at once.
type fofaSearchResp struct {
	Error   bool       `json:"error"`
	Errmsg  string     `json:"errmsg"`
	Mode    string     `json:"mode"`
	Size    int        `json:"size"`
	Results [][]string `json:"results"`
}

// fofaCreds reads the stored FOFA email + key.
func (s *Server) fofaCreds() (email, key string) {
	email, _, _ = s.m.pg.GetSetting(settingFofaEmail)
	key, _, _ = s.m.pg.GetSetting(settingFofaKey)
	return strings.TrimSpace(email), strings.TrimSpace(key)
}

// fofaClient builds an outbound client honoring the global egress proxy
// (empty = direct). TLS verification stays on: fofa.info has a valid cert.
func (s *Server) fofaClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		Proxy: func(*http.Request) (*url.URL, error) {
			p := strings.TrimSpace(s.m.GlobalProxy())
			if p == "" {
				return nil, nil
			}
			return url.Parse(p)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// fofaGet issues a GET against a FOFA API path with email/key + extra params.
func (s *Server) fofaGet(ctx context.Context, email, key, path string, extra url.Values, out any) error {
	q := url.Values{}
	if email != "" {
		q.Set("email", email)
	}
	q.Set("key", key)
	for k, vs := range extra {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u := fofaAPIBase + path + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := s.fofaClient(fofaClientTimeout).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("FOFA rejected the credentials (HTTP %d); check email / API key", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("FOFA returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// fofaSearch runs one page of search/all. size is the page size, page is 1-based.
func (s *Server) fofaSearch(ctx context.Context, email, key, query string, size, page int) (fofaSearchResp, error) {
	var out fofaSearchResp
	extra := url.Values{}
	extra.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	extra.Set("fields", fofaFields)
	extra.Set("size", strconv.Itoa(size))
	extra.Set("page", strconv.Itoa(page))
	if err := s.fofaGet(ctx, email, key, "/api/v1/search/all", extra, &out); err != nil {
		return out, err
	}
	if out.Error {
		msg := strings.TrimSpace(out.Errmsg)
		if msg == "" {
			msg = "FOFA query failed"
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

// fofaProbe validates the account via /api/v1/info/my.
func (s *Server) fofaProbe(ctx context.Context, email, key string) error {
	var out struct {
		Error  bool   `json:"error"`
		Errmsg string `json:"errmsg"`
	}
	if err := s.fofaGet(ctx, email, key, "/api/v1/info/my", url.Values{}, &out); err != nil {
		return err
	}
	if out.Error {
		msg := strings.TrimSpace(out.Errmsg)
		if msg == "" {
			msg = "FOFA account check failed"
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// ---------- GET /api/sync/fofa/status ----------

func (s *Server) syncFofaStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	email, key := s.fofaCreds()
	configured := key != ""
	reachable := false
	probeErr := ""
	if configured {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if err := s.fofaProbe(ctx, email, key); err != nil {
			probeErr = err.Error()
		} else {
			reachable = true
		}
	}
	masked := ""
	if configured {
		masked = notify.MaskedValue(key)
	}
	writeJSON(w, 200, map[string]any{
		"configured": configured,
		"reachable":  reachable,
		"error":      probeErr,
		"email":      email,
		"key_hint":   masked,
	})
}

// ---------- POST /api/sync/fofa/datasource ----------

func (s *Server) syncFofaDatasource(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Email string `json:"email"`
		Key   string `json:"key"`
		// ClearKey deletes the stored key. An empty or masked key means "keep the
		// stored one", so without this flag a saved key could never be removed.
		ClearKey bool `json:"clear_key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	curEmail, curKey := s.fofaCreds()

	newEmail := curEmail
	if e := strings.TrimSpace(body.Email); e != "" {
		newEmail = e
	}
	// An empty or masked key keeps the stored one (the echo convention every
	// other credential in this console follows).
	newKey := curKey
	if body.ClearKey {
		newKey = ""
	} else if k := strings.TrimSpace(body.Key); k != "" && !notify.IsMasked(k) {
		newKey = k
	}
	if newEmail != curEmail {
		if err := s.m.pg.SetSetting(settingFofaEmail, newEmail); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if newKey != curKey {
		if err := s.m.pg.SetSetting(settingFofaKey, newKey); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	hint := ""
	if newKey != "" {
		hint = notify.MaskedValue(newKey)
	}
	writeJSON(w, 200, map[string]any{
		"configured": newKey != "",
		"email":      newEmail,
		"key_hint":   hint,
	})
}

// ---------- POST /api/sync/fofa/query ---------- (preview only, no writes)

func (s *Server) syncFofaQuery(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Query string `json:"query"`
		Size  int    `json:"size"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(body.Query)
	if query == "" {
		writeErr(w, 400, "query is required")
		return
	}
	email, key := s.fofaCreds()
	if key == "" {
		writeErr(w, 400, "FOFA API key is not configured; save the account first")
		return
	}
	size := body.Size
	if size <= 0 || size > fofaPreviewMax {
		size = fofaPreviewMax
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	resp, err := s.fofaSearch(ctx, email, key, query, size, 1)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	rows := make([]fofaRow, 0, len(resp.Results))
	for _, row := range resp.Results {
		rows = append(rows, rowToFofaRow(row))
	}
	writeJSON(w, 200, map[string]any{
		"total": resp.Size,
		"mode":  resp.Mode,
		"rows":  rows,
	})
}

// ---------- POST /api/sync/fofa/sync ---------- (import + freeze a collection)

func (s *Server) syncFofaRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Query          string `json:"query"`
		Size           int    `json:"size"`
		CollectionName string `json:"collection_name"`
		PageSize       int    `json:"page_size"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(req.Query)
	if query == "" {
		writeErr(w, 400, "query is required")
		return
	}
	email, key := s.fofaCreds()
	if key == "" {
		writeErr(w, 400, "FOFA API key is not configured; save the account first")
		return
	}
	name := strings.TrimSpace(req.CollectionName)
	if name == "" {
		name = query
	}
	target := req.Size
	if target <= 0 || target > fofaMaxResults {
		target = fofaMaxResults
	}
	pageSize := req.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = fofaDefaultPage
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	synced := map[string]int{"service": 0, "ip": 0, "subdomain": 0, "domain": 0}
	var warnings, errs []string
	memberSet := map[int64]struct{}{}
	// rowsProcessed counts FOFA rows handed to the ingest; assetsImported counts
	// the distinct asset ids those rows actually produced. They differ whenever a
	// row fails to upsert or maps onto an asset an earlier row already made, which
	// is why the response carries both instead of one "imported".
	rowsProcessed := 0
	fofaTotal := 0
	truncated := false
	pageCap := target/pageSize + 2 // safety net; FOFA caps the page size itself

	for page := 1; page <= pageCap; page++ {
		if err := ctx.Err(); err != nil {
			errs = append(errs, fmt.Sprintf("stopped before page %d: %v", page, err))
			break
		}
		resp, err := s.fofaSearch(ctx, email, key, query, pageSize, page)
		if err != nil {
			errs = append(errs, fmt.Sprintf("page %d: %v", page, err))
			break
		}
		if page == 1 {
			fofaTotal = resp.Size
		}
		if len(resp.Results) == 0 {
			break
		}
		for _, row := range resp.Results {
			if rowsProcessed >= target {
				break
			}
			ids, rowErrs := fofaIngest(as, row, synced)
			errs = append(errs, rowErrs...)
			for _, id := range ids {
				memberSet[id] = struct{}{}
			}
			rowsProcessed++
		}
		if rowsProcessed >= target {
			// More results exist than the caller asked for: only a partial batch.
			truncated = fofaTotal > rowsProcessed
			break
		}
		// A short page is NOT the end: FOFA may cap the page size below what we
		// asked for. Only an empty page proves the result set is exhausted.
	}

	// Freeze the batch as a collection named after the query (or the operator's
	// name) in one transaction: upsert + members + read-back total. Re-running
	// the same name merges membership; attribution untouched.
	memberIDs := make([]int64, 0, len(memberSet))
	for id := range memberSet {
		memberIDs = append(memberIDs, id)
	}
	var collection map[string]any
	membersTotal := 0
	if len(memberIDs) == 0 {
		// A failed first page (bad key, network) must not leave an empty
		// collection behind that looks like a completed import.
		warnings = append(warnings, "no assets were imported; no collection was created")
	} else if cid, members, prevQuery, err := pg.SaveCollectionBatch(name, query, "fofa", memberIDs); err != nil {
		errs = append(errs, "write collection: "+err.Error())
	} else {
		membersTotal = members
		if prevQuery != "" && prevQuery != query {
			warnings = append(warnings, fmt.Sprintf(
				"collection %q already existed with a different query; its query was replaced and its earlier members were kept (%d members now)",
				name, members))
		}
		collection = map[string]any{"id": cid, "name": name, "members": members}
	}
	// complete=false means the collection is a partial batch: a page failed, or
	// the caller's size limit stopped the run before the result set ended.
	complete := len(errs) == 0 && !truncated
	if !complete && len(memberIDs) > 0 {
		warnings = append(warnings, "partial import: the collection holds only the rows fetched so far")
	}

	writeJSON(w, 200, map[string]any{
		"synced":          synced,
		"fofa_total":      fofaTotal,
		"total":           fofaTotal, // deprecated alias
		"rows_processed":  rowsProcessed,
		"assets_imported": len(memberIDs),
		"members_total":   membersTotal,
		"complete":        complete,
		"truncated":       truncated,
		"imported":        rowsProcessed, // deprecated alias
		"collection":      collection,
		"warnings":        warnings,
		"errors":          errs,
	})
}

// fofaIngest maps one FOFA result row into asset-graph upserts and returns the
// ids it created or updated (the collection membership) plus one message per
// failed upsert. Every failure is reported, including the root-domain and
// subdomain ones: swallowing those made a row that only produced an IP look
// like a clean import.
func fofaIngest(as *db.AssetStore, row []string, synced map[string]int) (assetIDs []int64, errs []string) {
	at := func(i int) string {
		if i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	host := at(0)
	ip := at(1)
	portStr := at(2)
	protocol := strings.ToLower(at(3))
	domain := at(4)
	title := at(5)

	scheme, hostname, hostPort := splitFofaHost(host)
	if portStr == "" {
		portStr = hostPort
	}
	add := func(id int64) {
		if id > 0 {
			assetIDs = append(assetIDs, id)
		}
	}

	if net.ParseIP(ip) != nil {
		bound := domain
		if bound == "" {
			bound = hostname
		}
		var boundList []string
		if bound != "" {
			boundList = []string{bound}
		}
		if id, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: boundList}); err == nil {
			synced["ip"]++
			add(id)
		} else {
			errs = append(errs, "IP "+ip+": "+err.Error())
		}
	}

	if domain != "" {
		if id, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); err == nil {
			synced["domain"]++
			add(id)
		} else {
			errs = append(errs, "root domain "+domain+": "+err.Error())
		}
		if hostname != "" && hostname != domain && net.ParseIP(hostname) == nil {
			if id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hostname}); err == nil {
				synced["subdomain"]++
				add(id)
			} else {
				errs = append(errs, "subdomain "+hostname+": "+err.Error())
			}
		}
	}

	isHTTP := protocol == "http" || protocol == "https" || scheme == "http" || scheme == "https"
	if isHTTP {
		u := buildFofaURL(scheme, protocol, hostname, hostPort)
		if u != "" {
			if id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, PageTitle: title, IP: ip}); err == nil {
				synced["service"]++
				add(id)
			} else {
				errs = append(errs, "HTTP service "+u+": "+err.Error())
			}
		}
	} else if protocol != "" && portStr != "" {
		port, perr := strconv.Atoi(portStr)
		switch {
		case perr != nil || port <= 0 || port > 65535:
			errs = append(errs, "service "+protocol+": unusable port "+portStr)
		default:
			d := domain
			if d == "" && net.ParseIP(hostname) == nil {
				d = hostname
			}
			if id, err := as.UpsertOtherService(db.UpsertOtherServiceReq{Domain: d, IP: ip, Port: port, ServiceName: protocol}); err == nil {
				synced["service"]++
				add(id)
			} else {
				errs = append(errs, "service "+protocol+":"+portStr+": "+err.Error())
			}
		}
	}
	return assetIDs, errs
}

// rowToFofaRow maps one results row (ordered by fofaFields) into the preview struct.
func rowToFofaRow(row []string) fofaRow {
	at := func(i int) string {
		if i < len(row) {
			return row[i]
		}
		return ""
	}
	return fofaRow{
		Host: at(0), IP: at(1), Port: at(2), Protocol: at(3),
		Domain: at(4), Title: at(5), Server: at(6),
	}
}

// splitFofaHost parses a FOFA host field into (scheme, hostname, port).
func splitFofaHost(host string) (scheme, hostname, port string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			return strings.ToLower(u.Scheme), u.Hostname(), u.Port()
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		return "", h, p
	}
	return "", host, ""
}

// buildFofaURL constructs a normalized http(s) URL from the parsed host parts.
func buildFofaURL(scheme, protocol, hostname, port string) string {
	if hostname == "" {
		return ""
	}
	sc := scheme
	if sc == "" {
		sc = protocol
	}
	if sc != "http" && sc != "https" {
		if port == "443" {
			sc = "https"
		} else {
			sc = "http"
		}
	}
	hostpart := hostname
	if port != "" {
		defaultPort := (sc == "http" && port == "80") || (sc == "https" && port == "443")
		if !defaultPort {
			hostpart = net.JoinHostPort(hostname, port)
		}
	}
	return sc + "://" + hostpart
}
