package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// MinDiscoveryWordlistEntries enforces a real wordlist run (at least 50 entries)
// so a trivial 1-entry run cannot satisfy criterion (a) of DiscoveryArtifact.
const MinDiscoveryWordlistEntries = 50

// DiscoveryWordlistRun captures criterion (a): at least one curated/real
// wordlist run (such as skills/api-recon/wordlists/api.txt).
type DiscoveryWordlistRun struct {
	Wordlist      string   `json:"wordlist"`
	EntriesTested int      `json:"entries_tested"`
	Discovered    []string `json:"discovered,omitempty"`
	// RunID and ArtifactPath cite a real wordlist_run artifact in the task
	// workspace. Either one is required: a bare wordlist string plus an integer
	// is a self-report and is rejected.
	RunID          string `json:"run_id,omitempty"`
	ArtifactPath   string `json:"artifact_path,omitempty"`
	WordlistSHA256 string `json:"wordlist_sha256,omitempty"`
	Target         string `json:"target,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	FinishedAt     string `json:"finished_at,omitempty"`
}

// DiscoveryArtifact captures the 5 mandatory quality checks before a route space
// may be declared exhausted. A shallow 404 on N root nouns is never sufficient.
type DiscoveryArtifact struct {
	WordlistRun          DiscoveryWordlistRun `json:"wordlist_run"`            // (a) real wordlist run
	NestedPaths          []string             `json:"nested_paths"`            // (b) nested path discovery under discovered routes
	ParametersTested     []string             `json:"parameters_tested"`       // (c) parameter discovery
	MethodMatrix         []string             `json:"method_matrix"`           // (d) HTTP method matrix (GET/POST/PUT/PATCH/DELETE/OPTIONS)
	StaticDocsJSReviewed []string             `json:"static_docs_js_reviewed"` // (e) static docs/JS review
}

func (a DiscoveryArtifact) MissingChecks() []string {
	var missing []string
	if strings.TrimSpace(a.WordlistRun.RunID) == "" && strings.TrimSpace(a.WordlistRun.ArtifactPath) == "" {
		missing = append(missing, "(a) wordlist_run must cite a real run_id or artifact_path from the wordlist_run tool; a wordlist string plus entries_tested alone is self-reported and is not accepted")
	} else if strings.TrimSpace(a.WordlistRun.Wordlist) == "" || a.WordlistRun.EntriesTested < MinDiscoveryWordlistEntries {
		missing = append(missing, fmt.Sprintf("(a) wordlist_run with non-empty wordlist and entries_tested >= %d", MinDiscoveryWordlistEntries))
	}
	if len(nonEmptyTrimmed(a.NestedPaths)) == 0 {
		missing = append(missing, "(b) nested_paths under discovered routes")
	}
	if len(nonEmptyTrimmed(a.ParametersTested)) == 0 {
		missing = append(missing, "(c) parameters_tested (parameter discovery)")
	}
	if len(nonEmptyTrimmed(a.MethodMatrix)) == 0 {
		missing = append(missing, "(d) method_matrix (HTTP method matrix)")
	}
	if len(nonEmptyTrimmed(a.StaticDocsJSReviewed)) == 0 {
		missing = append(missing, "(e) static_docs_js_reviewed (static docs/JS review)")
	}
	return missing
}

func nonEmptyTrimmed(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (a DiscoveryArtifact) CompactSummary() string {
	return fmt.Sprintf("wordlist=%s(%d) run=%s nested=%d params=%d methods=%s docs_js=%d",
		strings.TrimSpace(a.WordlistRun.Wordlist),
		a.WordlistRun.EntriesTested,
		firstNonEmpty(a.WordlistRun.RunID, a.WordlistRun.ArtifactPath),
		len(nonEmptyTrimmed(a.NestedPaths)),
		len(nonEmptyTrimmed(a.ParametersTested)),
		strings.Join(nonEmptyTrimmed(a.MethodMatrix), ","),
		len(nonEmptyTrimmed(a.StaticDocsJSReviewed)),
	)
}

var (
	routeExhaustionClaimRe = regexp.MustCompile(`(?i)(\b(route(?:\s+space)?\s+exhaust(?:ed|ion)?|exhaust(?:ed|ion)\s+(?:all\s+)?routes|no\s+(?:more\s+)?(?:api\s+)?routes|endpoint(?:\s+space)?\s+exhaust(?:ed|ion)?|(?:all|404)\s+(?:on\s+)?\d+\s+root\s+nouns?|wordlist\s+exhaust(?:ed|ion)?|surface\s+exhaust(?:ed|ion)?)\b|路由空间(?:已|被)?穷尽|路由(?:已|被)?穷尽|(?:所有|全部)(?:的)?(?:API)?路由(?:都)?(?:已|被)?(?:穷尽|枚举完|测完)|没有更多(?:的)?(?:API)?路由|穷尽(?:所有|全部)?(?:的)?(?:API)?路由|(?:路由|接口|端点|路径)(?:已|被)?(?:枚举完|测完|穷尽)|(?:枚举|测试|扫描)完(?:所有|全部)?(?:的)?(?:API)?路由|接口(?:空间)?(?:已|被)?穷尽|端点(?:空间)?(?:已|被)?穷尽|路径(?:空间)?(?:已|被)?穷尽|面(?:已|被)?穷尽|根(?:名词|路径)(?:都)?(?:已|被)?(?:测完|穷尽)|wordlist(?:已|被)?(?:耗尽|穷尽)|(?:目录|字典)(?:已|被)?(?:扫完|穷尽))`)
	dottedHostTokenRe      = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	discoveryArtifactIDRe  = regexp.MustCompile(`(?i)(?:discovery[_ -]?artifact|coverage[_ -]?artifact|record_coverage)(?:[ _-]*(?:id|#))?\s*[:=#]?\s*([0-9]+)`)
)

func isRouteExhaustionClaim(text string) bool {
	return routeExhaustionClaimRe.MatchString(text)
}

func isRouteDiscoveryRiskArea(riskArea string) bool {
	r := strings.ToLower(strings.TrimSpace(riskArea))
	switch r {
	case "route_discovery", "api_routes", "routes", "endpoints", "surface_discovery", "route_enumeration", "endpoint_enumeration":
		return true
	default:
		return strings.Contains(r, "route_discovery") || strings.Contains(r, "endpoint_discovery") || strings.Contains(r, "surface_discovery")
	}
}

func normalizeDiscoverySurfaceHost(surface string) string {
	s := strings.TrimSpace(strings.ToLower(surface))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			return s[1:end]
		}
	}
	if strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":")
	}
	return strings.TrimSuffix(s, ".")
}

func isLikelyNonHostFilename(tok string) bool {
	for _, ext := range []string{
		".txt", ".js", ".mjs", ".ts", ".json", ".yaml", ".yml", ".xml",
		".html", ".htm", ".css", ".png", ".jpg", ".svg", ".go", ".py",
		".sh", ".md", ".csv", ".log", ".pdf",
	} {
		if strings.HasSuffix(tok, ext) {
			return true
		}
	}
	return false
}

func isLikelyVersionOrNumericToken(tok string) bool {
	tok = strings.TrimSpace(strings.ToLower(tok))
	if tok == "" {
		return true
	}
	labels := strings.Split(tok, ".")
	allNumeric := true
	for _, label := range labels {
		label = strings.TrimPrefix(label, "v")
		if label == "" {
			return true
		}
		if _, err := strconv.Atoi(label); err != nil {
			allNumeric = false
			break
		}
	}
	if allNumeric {
		return true
	}
	if _, err := strconv.ParseFloat(tok, 64); err == nil {
		return true
	}
	if strings.HasPrefix(tok, "v") && len(tok) > 1 && tok[1] >= '0' && tok[1] <= '9' {
		return true
	}
	return false
}

func isLikelyNonHostToken(tok string) bool {
	tok = strings.TrimSpace(strings.ToLower(tok))
	if tok == "" || isLikelyNonHostFilename(tok) {
		return true
	}
	// Dotted numbers are IP addresses or versions, never extra hostnames.
	if net.ParseIP(tok) != nil {
		return true
	}
	return isLikelyVersionOrNumericToken(tok)
}

func extractDiscoveryClaimHosts(text string) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] || isLikelyNonHostToken(h) {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, raw := range probeURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, m := range dottedHostTokenRe.FindAllStringSubmatch(text, 16) {
		if len(m) == 2 {
			add(strings.ToLower(m[1]))
		}
	}
	return hosts
}

// extractDiscoveryScopeTokens is used only when a claim has no domain host. It
// permits an IP as the task declared surface (an IP target is common), while
// still rejecting versions and bare numeric tokens as extra hosts.
func extractDiscoveryScopeTokens(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tok string) {
		tok = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(tok), "."))
		if tok == "" || seen[tok] || isLikelyNonHostFilename(tok) {
			return
		}
		if net.ParseIP(tok) == nil && isLikelyVersionOrNumericToken(tok) {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	for _, raw := range probeURLRe.FindAllString(text, 16) {
		clean := strings.TrimRight(raw, ".,;:'\")")
		if u, err := url.Parse(clean); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, m := range dottedHostTokenRe.FindAllStringSubmatch(text, 16) {
		if len(m) == 2 {
			add(m[1])
		}
	}
	return out
}

type storedDiscoveryCoverage struct {
	id      int64
	surface string
	host    string
	art     DiscoveryArtifact
}

func decodeDiscoveryCoverageNode(n *db.Node) (storedDiscoveryCoverage, bool) {
	if n == nil || n.Kind != db.KindFact {
		return storedDiscoveryCoverage{}, false
	}
	var p struct {
		Subtype  string             `json:"subtype"`
		Surface  string             `json:"surface"`
		Host     string             `json:"host"`
		Artifact *DiscoveryArtifact `json:"artifact"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeDiscoveryCoverage || p.Artifact == nil {
		return storedDiscoveryCoverage{}, false
	}
	host := strings.ToLower(strings.TrimSpace(p.Host))
	if host == "" {
		host = normalizeDiscoverySurfaceHost(p.Surface)
	}
	return storedDiscoveryCoverage{
		id:      n.ID,
		surface: strings.ToLower(strings.TrimSpace(p.Surface)),
		host:    host,
		art:     *p.Artifact,
	}, true
}

func hasCompleteDiscoveryCoverageForClaim(ts *db.ExplorationStore, claimText string) bool {
	if ts == nil {
		return false
	}
	claimHosts := extractDiscoveryClaimHosts(claimText)
	claimTargets := claimHosts
	if len(claimTargets) == 0 {
		claimTargets = extractDiscoveryScopeTokens(claimText)
	}
	if len(claimTargets) == 0 {
		desc, goal, _ := ts.Root()
		claimHosts = extractDiscoveryClaimHosts(desc + " " + goal)
		claimTargets = claimHosts
		if len(claimTargets) == 0 {
			claimTargets = extractDiscoveryScopeTokens(desc + " " + goal)
		}
	}
	// No host/surface in the claim and no task scope is not permission to use
	// "any" complete coverage. It is an unbound exhaustion claim: fail closed.
	if len(claimTargets) == 0 {
		return false
	}

	// An explicit record_coverage artifact id is the strongest binding. Accept it
	// only when that node is a complete discovery coverage fact for the claimed
	// host/surface.
	if id := discoveryArtifactIDFromClaim(claimText); id > 0 {
		n, err := ts.GetNode(id)
		if err != nil {
			return false
		}
		sc, ok := decodeDiscoveryCoverageNode(n)
		if !ok || len(sc.art.MissingChecks()) > 0 {
			return false
		}
		for _, targetHost := range claimTargets {
			if sc.host != "" && sc.host == targetHost {
				continue
			}
			if sc.surface != "" && (sc.surface == targetHost || strings.Contains(strings.ToLower(claimText), sc.surface)) {
				continue
			}
			return false
		}
		return true
	}

	nodes, err := db.CollectKindPages(func(before int64) ([]*db.Node, bool, error) {
		return ts.ListByKindPage(db.KindFact, before, 500)
	})
	if err != nil {
		return false
	}
	var complete []storedDiscoveryCoverage
	for _, n := range nodes {
		if sc, ok := decodeDiscoveryCoverageNode(n); ok && len(sc.art.MissingChecks()) == 0 {
			complete = append(complete, sc)
		}
	}
	if len(complete) == 0 {
		return false
	}

	claimLower := strings.ToLower(strings.TrimSpace(claimText))
	for _, targetHost := range claimTargets {
		var matched bool
		for _, sc := range complete {
			if sc.host != "" && sc.host == targetHost {
				matched = true
				break
			}
			if sc.surface != "" && (sc.surface == targetHost || strings.Contains(claimLower, sc.surface)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func discoveryArtifactIDFromClaim(text string) int64 {
	m := discoveryArtifactIDRe.FindStringSubmatch(text)
	if len(m) != 2 {
		return 0
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

func recordDiscoveryCoverageFact(ts *db.ExplorationStore, intentID int64, surface string, art DiscoveryArtifact) (int64, error) {
	if ts == nil {
		return 0, nil
	}
	host := normalizeDiscoverySurfaceHost(surface)
	payload := map[string]any{
		"subtype":    db.FactSubtypeDiscoveryCoverage,
		"surface":    surface,
		"host":       host,
		"artifact":   art,
		"summary":    fmt.Sprintf("Discovery quality coverage complete for %s (%s)", surface, art.CompactSummary()),
		"source":     "tool_output",
		"confidence": "observed",
		"evidence":   art.CompactSummary(),
	}
	id, err := ts.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return 0, err
	}
	if intentID > 0 {
		_ = ts.Link(intentID, db.RelYields, id)
	}
	return id, nil
}

func missingDiscoveryCoverageError(ts *db.ExplorationStore) error {
	return missingDiscoveryCoverageErrorForClaim(ts, "")
}

func missingDiscoveryCoverageErrorForClaim(ts *db.ExplorationStore, claimText string) error {
	if hasCompleteDiscoveryCoverageForClaim(ts, claimText) {
		return nil
	}
	hosts := extractDiscoveryClaimHosts(claimText)
	if len(hosts) == 0 {
		hosts = extractDiscoveryScopeTokens(claimText)
	}
	scopeNote := ""
	if len(hosts) > 0 {
		scopeNote = fmt.Sprintf(" matching target host/surface %s", strings.Join(hosts, ", "))
	}
	return fmt.Errorf("route space cannot be declared exhausted without a complete record_coverage discovery_artifact%s covering all 5 checks: (a) wordlist_run with a real run_id or artifact_path from the wordlist_run tool (entries_tested >= %d), (b) nested_paths under discovered routes, (c) parameters_tested, (d) method_matrix, (e) static_docs_js_reviewed; a shallow 404 on root nouns is not exhaustive. Cite the returned discovery_artifact_id=<id> (or record_coverage #<id>) when making the exhaustion claim, or name the explicit host/surface. If this worker has no readable wordlist, do not invent one — record the missing wordlist as needs_follow_up and use native enumeration instead", scopeNote, MinDiscoveryWordlistEntries)
}
