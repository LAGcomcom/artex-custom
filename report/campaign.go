package report

import (
	"fmt"
	"sort"
	"strings"
)

// Campaign is the engagement's execution state as the deliverable reports it:
// the material it collected (by kind, never by value), the footholds it held,
// the networks it reached, and how much of the authorization matrix it covered.
//
// The report is a client-facing document, so a hash, a ticket or a cookie value
// never appears here: only counts, hosts, identities and verdicts. The values
// stay in the campaign tools for the operator.
type Campaign struct {
	Loot       []LootLine
	LootByKind map[string]int
	Sessions   []SessionLine
	Pivots     []PivotLine
	Authz      *AuthzCoverage
	// ProtocolEvidence lists the non-HTTP captures behind the findings. Only the
	// tool, command and target are printed: a transcript can carry a bind
	// password or a session key, and the report leaves the task on export.
	ProtocolEvidence []ProtocolEvidenceLine
}

// ProtocolEvidenceLine is one capture as the report shows it.
type ProtocolEvidenceLine struct {
	Proto   string
	Host    string
	Port    int
	Tool    string
	Command string
}

// LootLine is one piece of collected material, without its value.
type LootLine struct {
	Kind      string
	Host      string
	Domain    string
	Username  string
	UsableFor string
}

// SessionLine is one foothold.
type SessionLine struct {
	Proto     string
	Host      string
	Port      int
	Identity  string
	Privilege string
	Status    string
}

// PivotLine is one reachability record.
type PivotLine struct {
	FromHost string
	ToCIDR   string
	Method   string
	Status   string
}

// AuthzCoverage summarises the authorization matrix.
type AuthzCoverage struct {
	Total      int
	URLs       int
	Identities int
	ByVerdict  map[string]int
	// Different lists the cells whose responses differed: leads a reader must
	// see, because "we tested access control and these differed" is a finding
	// candidate, not a coverage number.
	Different []AuthzLead
}

// AuthzLead is one differing cell.
type AuthzLead struct {
	Identity    string
	Method      string
	URL         string
	Status      int
	ObjectOwner string
	HasFinding  bool
}

// campaignMaxLines caps each list so a large engagement does not turn the
// report into an inventory dump; the remainder is counted.
const campaignMaxLines = 40

// writeCampaign renders the campaign section. It writes nothing when the task
// never reached the campaign layer, so a pure-web engagement's report is
// unchanged.
func writeCampaign(b *strings.Builder, c *Campaign) {
	if c == nil {
		return
	}
	has := len(c.Loot) > 0 || len(c.Sessions) > 0 || len(c.Pivots) > 0 ||
		len(c.ProtocolEvidence) > 0 || (c.Authz != nil && c.Authz.Total > 0)
	if !has {
		return
	}
	b.WriteString("## Campaign state\n\n")
	b.WriteString("_What the engagement obtained, as opposed to what it tried. Secret values are omitted; they are held in the task's loot store._\n\n")

	if len(c.Loot) > 0 {
		kinds := make([]string, 0, len(c.LootByKind))
		for k := range c.LootByKind {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		parts := make([]string, 0, len(kinds))
		for _, k := range kinds {
			parts = append(parts, fmt.Sprintf("%s %d", k, c.LootByKind[k]))
		}
		fmt.Fprintf(b, "### Collected material (%d)\n\n", len(c.Loot))
		fmt.Fprintf(b, "By kind: %s\n\n", strings.Join(parts, ", "))
		for i, l := range c.Loot {
			if i == campaignMaxLines {
				fmt.Fprintf(b, "- and %d more\n", len(c.Loot)-campaignMaxLines)
				break
			}
			fmt.Fprintf(b, "- %s%s%s%s\n", l.Kind, hostSuffix(l.Host), identitySuffix(l.Domain, l.Username), usableSuffix(l.UsableFor))
		}
		b.WriteString("\n")
	}

	if len(c.Sessions) > 0 {
		fmt.Fprintf(b, "### Footholds (%d)\n\n", len(c.Sessions))
		for i, s := range c.Sessions {
			if i == campaignMaxLines {
				fmt.Fprintf(b, "- and %d more\n", len(c.Sessions)-campaignMaxLines)
				break
			}
			target := s.Host
			if s.Port > 0 {
				target = fmt.Sprintf("%s:%d", s.Host, s.Port)
			}
			line := fmt.Sprintf("- %s %s", strings.ToUpper(s.Proto), target)
			if s.Identity != "" {
				line += " as " + s.Identity
			}
			if s.Privilege != "" {
				line += " (" + s.Privilege + ")"
			}
			if s.Status != "" && s.Status != "open" {
				line += " - " + s.Status
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}

	if len(c.Pivots) > 0 {
		fmt.Fprintf(b, "### Reachability (%d)\n\n", len(c.Pivots))
		for i, p := range c.Pivots {
			if i == campaignMaxLines {
				fmt.Fprintf(b, "- and %d more\n", len(c.Pivots)-campaignMaxLines)
				break
			}
			fmt.Fprintf(b, "- %s via %s from %s\n", p.ToCIDR, p.Method, p.FromHost)
		}
		b.WriteString("\n")
	}

	if len(c.ProtocolEvidence) > 0 {
		fmt.Fprintf(b, "### Protocol evidence (%d)\n\n", len(c.ProtocolEvidence))
		b.WriteString("_Non-HTTP captures behind the findings. The transcripts are held in the task's evidence store, not printed here._\n\n")
		for i, e := range c.ProtocolEvidence {
			if i == campaignMaxLines {
				fmt.Fprintf(b, "- and %d more\n", len(c.ProtocolEvidence)-campaignMaxLines)
				break
			}
			target := e.Host
			if e.Port > 0 {
				target = fmt.Sprintf("%s:%d", e.Host, e.Port)
			}
			line := fmt.Sprintf("- %s %s", strings.ToUpper(e.Proto), target)
			if e.Tool != "" {
				line += " via " + e.Tool
			}
			if e.Command != "" {
				line += fmt.Sprintf(" (%s)", e.Command)
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}

	if a := c.Authz; a != nil && a.Total > 0 {
		b.WriteString("### Access-control coverage\n\n")
		fmt.Fprintf(b, "- Cells tested: %d (%d URLs x %d identities)\n", a.Total, a.URLs, a.Identities)
		verdicts := make([]string, 0, len(a.ByVerdict))
		for v := range a.ByVerdict {
			verdicts = append(verdicts, v)
		}
		sort.Strings(verdicts)
		parts := make([]string, 0, len(verdicts))
		for _, v := range verdicts {
			parts = append(parts, fmt.Sprintf("%s %d", v, a.ByVerdict[v]))
		}
		if len(parts) > 0 {
			fmt.Fprintf(b, "- By verdict: %s\n", strings.Join(parts, ", "))
		}
		b.WriteString("\n")
		if len(a.Different) > 0 {
			b.WriteString("Responses that differed between identities (leads; each is a finding only once its impact is proven):\n\n")
			for i, l := range a.Different {
				if i == campaignMaxLines {
					fmt.Fprintf(b, "- and %d more\n", len(a.Different)-campaignMaxLines)
					break
				}
				line := fmt.Sprintf("- %s %s as %s", l.Method, l.URL, l.Identity)
				if l.Status > 0 {
					line += fmt.Sprintf(" (HTTP %d)", l.Status)
				}
				if l.ObjectOwner != "" {
					line += " - object owned by " + l.ObjectOwner
				}
				if l.HasFinding {
					line += " - reported as a finding"
				}
				b.WriteString(line + "\n")
			}
			b.WriteString("\n")
		}
	}
}

func hostSuffix(host string) string {
	if host == "" {
		return ""
	}
	return " on " + host
}

func identitySuffix(domain, user string) string {
	if user == "" {
		return ""
	}
	if domain == "" {
		return " for " + user
	}
	return " for " + domain + "\\" + user
}

func usableSuffix(usable string) string {
	if usable == "" {
		return ""
	}
	return " (" + usable + ")"
}
