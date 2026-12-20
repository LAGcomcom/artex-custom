package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// perceiveAttackStateChains derives next-hop leads from the third graph: the
// access the engagement already owns. These are deliberately separate from the
// fact/finding rules above — an SSRF finding is a hypothesis, a session is an
// asset we can act from now. The rules never read secrets: credential entities
// carry only the task_credentials id and non-secret metadata.
func perceiveAttackStateChains(state *db.AttackOverview) []UnlockedChain {
	if state == nil || len(state.Entities) == 0 {
		return nil
	}
	var chains []UnlockedChain
	evidence := func(e db.AttackEntity) []int64 {
		if e.EvidenceNodeID != nil {
			return []int64{*e.EvidenceNodeID}
		}
		return nil
	}
	serviceHostPort := func(key string) (host string, port string, ok bool) {
		rest, found := strings.CutPrefix(strings.ToLower(key), "svc:")
		if !found {
			return "", "", false
		}
		i := strings.LastIndex(rest, ":")
		if i <= 0 || i == len(rest)-1 {
			return "", "", false
		}
		host = rest[:i]
		portProto := rest[i+1:]
		j := strings.Index(portProto, "/")
		if j <= 0 {
			return "", "", false
		}
		return host, portProto[:j], true
	}
	servicesByHost := map[string][]db.AttackEntity{}
	for _, e := range state.Entities {
		if e.Kind != db.AttackKindService {
			continue
		}
		if h, _, ok := serviceHostPort(e.Key); ok {
			servicesByHost[h] = append(servicesByHost[h], e)
		}
	}
	credentialHosts := map[string][]db.AttackEntity{}
	for _, e := range state.Entities {
		if e.Kind != db.AttackKindCredential {
			continue
		}
		host := ""
		if v, ok := e.Props["host"].(string); ok {
			host = strings.ToLower(strings.TrimSpace(v))
		}
		if host != "" {
			credentialHosts[host] = append(credentialHosts[host], e)
		}
	}
	for host, creds := range credentialHosts {
		for _, cred := range creds {
			for _, svc := range servicesByHost[host] {
				_, port, ok := serviceHostPort(svc.Key)
				if !ok {
					continue
				}
				switch port {
				case "22", "445", "5985", "3389", "1433", "5432":
					chains = append(chains, UnlockedChain{
						RuleID:          "credential_reuse",
						Priority:        96,
						Host:            host,
						Preconditions:   []string{fmt.Sprintf("attack_entity(%s)", cred.Key), fmt.Sprintf("attack_entity(%s)", svc.Key)},
						NextAction:      fmt.Sprintf("use credential %q to authenticate to %s over %s and verify the resulting privilege before any further exploitation", cred.Key, host, svc.Key),
						EvidenceNodeIDs: append(evidence(cred), evidence(svc)...),
					})
				}
			}
		}
	}
	for _, e := range state.Entities {
		switch e.Kind {
		case db.AttackKindSession:
			chains = append(chains, UnlockedChain{
				RuleID:          "session_reuse",
				Priority:        92,
				Host:            attackEntityHost(e),
				Preconditions:   []string{fmt.Sprintf("attack_entity(%s)", e.Key)},
				NextAction:      fmt.Sprintf("reuse existing session %q to enumerate local privilege, reachable hosts, and credential material before opening a new foothold", e.Key),
				EvidenceNodeIDs: evidence(e),
			})
		case db.AttackKindPivot:
			chains = append(chains, UnlockedChain{
				RuleID:          "pivot_scan",
				Priority:        86,
				Host:            attackEntityHost(e),
				Preconditions:   []string{fmt.Sprintf("attack_entity(%s)", e.Key)},
				NextAction:      fmt.Sprintf("enumerate the network reachable through pivot %q: live hosts, open services, and any identity material before expanding the path", e.Key),
				EvidenceNodeIDs: evidence(e),
			})
		case db.AttackKindPrivilege:
			verb := strings.ToLower(strings.TrimSpace(fmt.Sprint(e.Props["verb"])))
			if verb == "admin" || verb == "local_admin" || verb == "domain_admin" || verb == "root" {
				chains = append(chains, UnlockedChain{
					RuleID:          "privilege_escalation",
					Priority:        94,
					Host:            attackEntityHost(e),
					Preconditions:   []string{fmt.Sprintf("attack_entity(%s)", e.Key)},
					NextAction:      fmt.Sprintf("you already hold %q; collect credentials/hashes and test lateral reach before spending more work on initial access", e.Key),
					EvidenceNodeIDs: evidence(e),
				})
			}
		}
	}
	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Priority != chains[j].Priority {
			return chains[i].Priority > chains[j].Priority
		}
		if chains[i].RuleID != chains[j].RuleID {
			return chains[i].RuleID < chains[j].RuleID
		}
		return chains[i].Host < chains[j].Host
	})
	return chains
}

// attackEntityHost extracts a host from an entity key. It is best-effort and
// exists only to label a chain for the planner; the entity key remains the
// authoritative identifier.
func attackEntityHost(e db.AttackEntity) string {
	k := strings.ToLower(strings.TrimSpace(e.Key))
	if rest, ok := strings.CutPrefix(k, "sess:"); ok {
		parts := strings.Split(rest, ":")
		if len(parts) >= 2 {
			return parts[1]
		}
	}
	if rest, ok := strings.CutPrefix(k, "priv:"); ok {
		parts := strings.Split(rest, ":")
		if len(parts) >= 1 {
			return parts[0]
		}
	}
	if rest, ok := strings.CutPrefix(k, "pivot:"); ok {
		if from, _, ok := strings.Cut(rest, "->"); ok {
			return from
		}
	}
	return ""
}
