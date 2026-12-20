package sandbox

import (
	"os"
	"strings"
)

// EnvEgressOpenAll switches a deployment to an unrestricted task-egress posture.
//
// With it on, the per-task scope allowlist stops being an allowlist: any public
// destination is reachable for every task, whether or not the task declared it,
// so an agent no longer waits for an operator to add a domain to Task Scope and
// the "domain is not in task scope" refusal never fires. What still applies is
// the safety floor that is not a scope decision:
//
//   - asset block rules (exact_domain, domain_suffix, exact_ip, cidr) still deny;
//   - the protected management network and the default-denied prefixes
//     (loopback, RFC1918, link-local/metadata 169.254.169.254, etc.) still deny;
//   - a name that resolves to a private/metadata address is still refused.
//
// The per-task scope rows keep their coverage meaning; this only removes their
// gate on worker egress and on the target gate.
const EnvEgressOpenAll = "ARTEX_EGRESS_OPEN_ALL"

// EgressOpenAll reports whether unrestricted egress is enabled for this process.
// It is read once per call so the runner's proxy gets the same posture as the
// panel that spawned it; the panel passes it down as ARTEX_EGRESS_OPEN_ALL.
func EgressOpenAll() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvEgressOpenAll))) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

// boolFlag renders a bool the way the proxy's env parser reads it.
func boolFlag(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
