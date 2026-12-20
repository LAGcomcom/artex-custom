package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Deterministic parsers for the output of the offensive tools a worker runs.
//
// The rule is the scanner-ingest rule (agent/scan_ingest.go): typed fields only,
// free text the target shapes is kept inside one Go-quoted fact detail, and the
// parser never decides that a lead is a finding. What these parsers add is the
// campaign layer: a recovered credential becomes loot, a successful
// authentication becomes a session, and a vulnerable template becomes an attack
// entity - without the model having to retype them (and mistype the hash).
//
// Every parser is line-oriented and bounded, so a 200 MB log cannot turn into an
// unbounded slice.

// campaignParseMax bounds the entries one file may yield per category.
const campaignParseMax = 2000

// campaignLootItem is one piece of material a parser recognised.
type campaignLootItem struct {
	Kind      string
	Host      string
	Domain    string
	Username  string
	Value     string
	UsableFor string
	Note      string
}

// campaignSessionItem is one authentication a parser recognised as successful.
// AuthKind records what the success line proved (password or NTLM hash): when an
// account has both kinds of loot on the same host, the session binds to the one
// the tool actually used instead of staying unlinked.
type campaignSessionItem struct {
	Proto     string
	Host      string
	Port      int
	Identity  string
	AuthKind  string
	Privilege string
	Note      string
}

// campaignEntityItem is one attack-state entity a parser recognised (a host that
// answered, a service that was found, an identity that exists).
type campaignEntityItem struct {
	Kind  string
	Key   string
	Label string
	Props map[string]any
}

// campaignParseResult is what one file yields.
type campaignParseResult struct {
	Loot      []campaignLootItem
	Sessions  []campaignSessionItem
	Entities  []campaignEntityItem
	Facts     []factItem
	Skipped   int
	Truncated bool
}

func (r *campaignParseResult) full() bool {
	if len(r.Loot)+len(r.Sessions)+len(r.Entities)+len(r.Facts) < campaignParseMax {
		return false
	}
	r.Truncated = true
	return true
}

func (r *campaignParseResult) fact(summary string, detail any) {
	b, _ := json.Marshal(detail)
	q, _ := json.Marshal(string(b))
	r.Facts = append(r.Facts, factItem{Summary: summary, Detail: string(q), Source: factSourceToolOutput})
}

// ---- NetExec / CrackMapExec ----

// nxcLine matches the one-line result format:
//
//	SMB   10.0.0.5  445  DC01  [+] CORP\svc_backup:Passw0rd! (Pwn3d!)
//	LDAP  10.0.0.5  389  DC01  [+] CORP\svc_backup:Passw0rd!
//
// The protocol, host, port, optional hostname, and the success marker are typed;
// everything after the colon is the credential the tool proved.
var nxcLine = regexp.MustCompile(`^(SMB|LDAP|WINRM|MSSQL|SSH|RDP|FTP|VNC|WMI)\s+(\S+)\s+(\d+)\s+(\S*)\s+\[([+-])\]\s+(.*)$`)

var nxcPrivRe = regexp.MustCompile(`\((?i)(Pwn3d!|admin!|root)\)`)

// parseNetExecLog reads NetExec / CrackMapExec output. Only [+] lines that carry
// a user:secret pair become loot and a session; a [+] line without a colon is an
// observation about the host, kept as a fact. A [-] line is a failed
// authentication: a fact that bounds the credential, never a session.
func parseNetExecLog(r io.Reader, res *campaignParseResult) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		m := nxcLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if res.full() {
			return nil
		}
		proto, hostRaw, portStr, hostname, mark, rest := m[1], m[2], m[3], m[4], m[5], strings.TrimSpace(m[6])
		if mark != "+" {
			res.fact(fmt.Sprintf("%s: authentication to %s:%s failed", strings.ToLower(proto), hostRaw, portStr),
				map[string]any{"line": truncOutput(line, 240)})
			continue
		}
		port := atoiSafe(portStr)
		host := scanHost(hostRaw)
		if host == "" {
			res.Skipped++
			continue
		}
		priv := ""
		if pm := nxcPrivRe.FindStringSubmatch(rest); pm != nil {
			priv = strings.ToLower(strings.Trim(pm[1], "!"))
			if priv == "pwn3d" {
				priv = "admin"
			}
		}
		userPart, secret, hasSecret := strings.Cut(rest, ":")
		if !hasSecret || strings.TrimSpace(secret) == "" {
			res.Entities = append(res.Entities, campaignEntityItem{
				Kind: "host", Key: "host:" + host, Label: hostname,
				Props: map[string]any{"proto": strings.ToLower(proto), "port": port, "note": truncOutput(rest, 120)},
			})
			continue
		}
		secret = strings.TrimSpace(strings.SplitN(secret, " (", 2)[0])
		domain, username := splitDomainUser(strings.TrimSpace(userPart))
		if username == "" {
			res.Skipped++
			continue
		}
		kind := "password"
		if looksLikeNTLM(secret) {
			kind = "ntlm"
		}
		res.Loot = append(res.Loot, campaignLootItem{
			Kind: kind, Host: host, Domain: domain, Username: username, Value: secret,
			UsableFor: strings.ToLower(proto) + " authentication on " + host,
			Note:      "netexec",
		})
		res.Sessions = append(res.Sessions, campaignSessionItem{
			Proto: nxcProto(strings.ToLower(proto)), Host: host, Port: port,
			Identity: identityOf(domain, username), AuthKind: kind, Privilege: priv, Note: "netexec success line",
		})
		res.Entities = append(res.Entities, campaignEntityItem{
			Kind: "host", Key: "host:" + host, Label: hostname,
			Props: map[string]any{"proto": strings.ToLower(proto), "port": port},
		})
	}
	return sc.Err()
}

func nxcProto(p string) string {
	switch p {
	case "winrm":
		return "winrm"
	case "mssql":
		return "mssql"
	case "ldap":
		return "ldap"
	case "ssh":
		return "ssh"
	case "rdp":
		return "rdp"
	case "vnc":
		return "vnc"
	default:
		return "smb"
	}
}

func splitDomainUser(s string) (domain, user string) {
	if i := strings.IndexAny(s, `\`); i > 0 && i < len(s)-1 {
		return s[:i], s[i+1:]
	}
	return "", s
}

func identityOf(domain, user string) string {
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

// ntlmRe matches a bare 32-hex NT hash.
var ntlmRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func looksLikeNTLM(s string) bool { return ntlmRe.MatchString(s) }

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return 0
		}
	}
	return n
}

// ---- sqlmap ----

var (
	sqlmapParamRe = regexp.MustCompile(`^Parameter:\s+(.+?)\s+\((GET|POST|COOKIE|URI|HEADER)\)`)
	sqlmapVulnRe  = regexp.MustCompile(`(?i)^(Type|Title):\s+(.+)$`)
	sqlmapDBMSRe  = regexp.MustCompile(`(?i)back-end DBMS:\s+(.+)$`)
	sqlmapHostRe  = regexp.MustCompile(`(?i)^\s*(?:GET|POST)\s+https?://([^/\s]+)`)
)

// parseSqlmapLog reads sqlmap's stdout. A "Parameter: x (GET)" followed by a
// "Type:" line is an injection point sqlmap verified; it becomes one fact (the
// planner judges it, the parser does not report a finding) plus the host as an
// attack entity carrying the parameter and the back-end DBMS.
func parseSqlmapLog(r io.Reader, res *campaignParseResult) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var host, param, location, dbms string
	var types []string
	flush := func() {
		if param == "" || len(types) == 0 {
			param, location, types, dbms = "", "", nil, ""
			return
		}
		if !res.full() {
			res.fact(fmt.Sprintf("sqlmap confirmed injection on parameter %q (%s) of %s: %s",
				param, location, host, strings.Join(types, "; ")),
				map[string]any{"host": host, "parameter": param, "location": location, "types": types, "dbms": dbms})
			if host != "" {
				res.Entities = append(res.Entities, campaignEntityItem{
					Kind: "host", Key: "host:" + host,
					Props: map[string]any{"injection": param, "dbms": dbms},
				})
			}
		}
		param, location, types, dbms = "", "", nil, ""
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if m := sqlmapHostRe.FindStringSubmatch(line); m != nil {
			host = scanHost(m[1])
		}
		if m := sqlmapParamRe.FindStringSubmatch(line); m != nil {
			flush()
			param, location = strings.TrimSpace(m[1]), m[2]
			continue
		}
		if m := sqlmapVulnRe.FindStringSubmatch(line); m != nil && param != "" {
			types = append(types, truncOutput(strings.TrimSpace(m[2]), 120))
			continue
		}
		if m := sqlmapDBMSRe.FindStringSubmatch(line); m != nil {
			dbms = truncOutput(strings.TrimSpace(m[1]), 60)
		}
	}
	flush()
	return sc.Err()
}

// ---- hashcat potfile ----

// parseHashcatPot reads "hash:plaintext" lines, the only shape a potfile has.
// The hash kind cannot be inferred from a bare hex string, so the entry lands as
// kind=password with the hash kept in the note.
func parseHashcatPot(r io.Reader, res *campaignParseResult) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hash, plain, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(plain) == "" {
			res.Skipped++
			continue
		}
		if res.full() {
			return nil
		}
		res.Loot = append(res.Loot, campaignLootItem{
			Kind: "password", Value: strings.TrimSpace(plain),
			UsableFor: "cracked from a captured hash",
			Note:      "hashcat potfile, hash " + truncOutput(hash, 64),
		})
	}
	return sc.Err()
}

// ---- certipy ----

var (
	certipyTemplateRe = regexp.MustCompile(`(?i)Template Name\s*:\s*(\S+)`)
	certipyEscRe      = regexp.MustCompile(`(?i)\b(ESC[1-9][0-9]?)\b`)
	certipyCARe       = regexp.MustCompile(`(?i)Certificate Authorit(?:y|ies)\s*:?\s*(\S+)`)
)

// parseCertipyLog reads certipy's text output. A template flagged with an ESC
// identifier is a privilege-escalation lead: an identity entity carrying the
// template and the ESC class, plus one fact. It is never a finding by itself.
//
// certipy prints the ESC flag either on the "Template Name" line (as part of the
// name, e.g. "Template Name : ESC1") or on an indented "ESC1 : ..." line below
// it, so the parser buffers one template until the next one starts.
func parseCertipyLog(r io.Reader, res *campaignParseResult) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var ca, template, esc string
	flush := func() {
		if template == "" {
			return
		}
		if res.full() {
			template, esc = "", ""
			return
		}
		props := map[string]any{"template": template, "ca": ca}
		if esc != "" {
			props["esc"] = esc
		}
		res.Entities = append(res.Entities, campaignEntityItem{
			Kind: "identity", Key: "id:" + template, Label: "certificate template " + template, Props: props,
		})
		if esc != "" {
			res.fact(fmt.Sprintf("certipy: certificate template %q is vulnerable to %s (%s)", template, esc, ca),
				map[string]any{"template": template, "esc": esc, "ca": ca})
		}
		template, esc = "", ""
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if m := certipyCARe.FindStringSubmatch(line); m != nil {
			ca = truncOutput(strings.TrimSpace(m[1]), 80)
		}
		if tm := certipyTemplateRe.FindStringSubmatch(line); tm != nil {
			flush()
			template = truncOutput(strings.TrimSpace(tm[1]), 80)
			if em := certipyEscRe.FindStringSubmatch(template); em != nil {
				esc = strings.ToUpper(em[1])
			}
			continue
		}
		// A template is open: an ESC line inside its block belongs to it.
		if template != "" && esc == "" {
			if em := certipyEscRe.FindStringSubmatch(line); em != nil {
				esc = strings.ToUpper(em[1])
			}
		}
	}
	flush()
	return sc.Err()
}

// ---- BloodHound users/computers JSON ----

// bhObject is the subset of a BloodHound export this parser reads: typed
// properties only, never the free-text description.
type bhObject struct {
	Properties struct {
		Name                  string   `json:"name"`
		Domain                string   `json:"domain"`
		Enabled               *bool    `json:"enabled"`
		AdminCount            *bool    `json:"admincount"`
		ServicePrincipalNames []string `json:"serviceprincipalnames"`
	} `json:"Properties"`
	ObjectType string `json:"ObjectType"`
}

// parseBloodHoundJSON reads the {"data":[{...}]} envelope or a bare array. Users
// become identity entities (kerberoastable when they carry an SPN), computers
// become host entities with the domain in props; nothing is called a finding.
func parseBloodHoundJSON(r io.Reader, res *campaignParseResult) error {
	var envelope struct {
		Data  []bhObject `json:"data"`
		Users []bhObject `json:"users"`
	}
	raw, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return err
	}
	var objs []bhObject
	if json.Unmarshal(raw, &envelope) == nil && (len(envelope.Data) > 0 || len(envelope.Users) > 0) {
		objs = append(envelope.Data, envelope.Users...)
	} else if json.Unmarshal(raw, &objs) != nil {
		return errors.New("not a BloodHound JSON export")
	}
	for _, o := range objs {
		if res.full() {
			return nil
		}
		name := strings.TrimSpace(o.Properties.Name)
		if name == "" {
			res.Skipped++
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(o.Properties.Domain))
		if strings.EqualFold(o.ObjectType, "COMPUTER") {
			host := scanHost(strings.SplitN(name, ".", 2)[0])
			if host == "" {
				res.Skipped++
				continue
			}
			res.Entities = append(res.Entities, campaignEntityItem{
				Kind: "host", Key: "host:" + host, Label: name,
				Props: map[string]any{"domain": domain, "fqdn": name},
			})
			continue
		}
		props := map[string]any{"domain": domain}
		if o.Properties.Enabled != nil {
			props["enabled"] = *o.Properties.Enabled
		}
		if o.Properties.AdminCount != nil && *o.Properties.AdminCount {
			props["admin_count"] = true
		}
		if len(o.Properties.ServicePrincipalNames) > 0 {
			props["spn_count"] = len(o.Properties.ServicePrincipalNames)
			props["kerberoastable"] = true
		}
		res.Entities = append(res.Entities, campaignEntityItem{
			Kind: "identity", Key: "id:" + identityOf(domain, name), Label: name, Props: props,
		})
	}
	return nil
}

// ---- ldapsearch (LDIF) ----

// parseLdapLDIF reads the output of ldapsearch (default LDIF, one record per
// blank-line-separated block). It extracts users (sAMAccountName) and computers
// (dNSHostName), plus group membership and SPNs when present. Values that are
// base64-encoded are skipped: decoding an attacker-chosen blob is not worth the
// surface, and the account name is normally plain ASCII.
func parseLdapLDIF(r io.Reader, res *campaignParseResult) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	users, computers := 0, 0
	var rec map[string][]string
	flush := func() {
		if rec == nil {
			return
		}
		name := firstLDIF(rec, "sAMAccountName")
		dn := firstLDIF(rec, "dn")
		if dn == "" {
			dn = firstLDIF(rec, "distinguishedName")
		}
		if name != "" && dn != "" {
			props := map[string]any{"dn": dn}
			if desc := firstLDIF(rec, "description"); desc != "" {
				props["description"] = desc
			}
			if spns := rec["serviceprincipalname"]; len(spns) > 0 {
				props["spn_count"] = len(spns)
				props["kerberoastable"] = true
			}
			if uac := firstLDIF(rec, "userAccountControl"); uac != "" {
				props["user_account_control"] = uac
			}
			if groups := rec["memberof"]; len(groups) > 0 {
				props["member_of_count"] = len(groups)
			}
			res.Entities = append(res.Entities, campaignEntityItem{
				Kind: "identity", Key: "id:" + strings.ToLower(name), Label: name, Props: props,
			})
			users++
			return
		}
		if host := firstLDIF(rec, "dNSHostName"); host != "" {
			props := map[string]any{"fqdn": host, "dn": dn}
			if os := firstLDIF(rec, "operatingSystem"); os != "" {
				props["os"] = os
			}
			res.Entities = append(res.Entities, campaignEntityItem{
				Kind: "host", Key: "host:" + strings.ToLower(host), Label: host, Props: props,
			})
			computers++
		}
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			rec = nil
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, " ") {
			continue // comment or folded continuation: not needed for identity keys
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if strings.HasPrefix(val, ":") { // base64 form "attr:: <b64>"
			continue
		}
		if rec == nil {
			rec = map[string][]string{}
		}
		k := strings.ToLower(strings.TrimSpace(key))
		rec[k] = append(rec[k], val)
	}
	flush()
	if err := sc.Err(); err != nil {
		return err
	}
	if users+computers > 0 {
		res.fact(fmt.Sprintf("ldapsearch: %d user(s), %d computer(s) parsed from LDIF", users, computers), map[string]any{
			"users": users, "computers": computers,
		})
	}
	return nil
}

func firstLDIF(rec map[string][]string, key string) string {
	if v := rec[strings.ToLower(key)]; len(v) > 0 {
		return strings.TrimSpace(v[0])
	}
	return ""
}

// campaignReaders is the format table the ingest tool exposes.
var campaignReaders = map[string]func(io.Reader, *campaignParseResult) error{
	"netexec":         parseNetExecLog,
	"sqlmap":          parseSqlmapLog,
	"hashcat-pot":     parseHashcatPot,
	"certipy":         parseCertipyLog,
	"bloodhound-json": parseBloodHoundJSON,
	"ldap-ldif":       parseLdapLDIF,
}
