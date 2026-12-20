package agent

// The 往事随风 pack was curated, not bulk-imported: these seven are the ones that
// answer a surface we had no skill for (binaries, .NET, APK, signed JS, Java auth,
// PLC firmware, Kubernetes). This test fails if a port loses its routing
// frontmatter or its body, which would silently remove it from the router.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortedSkillsLoad(t *testing.T) {
	root := filepath.Join("..", "skills")
	// This deployment is web-only: the binary/.NET/APK/firmware/Kubernetes/IoT
	// packs were moved to skills-disabled/ (see that README), so only the two
	// web-relevant ports of that pack are still loaded and checked here.
	ported := []string{
		"java-auth-audit",
		"js-reverse",
	}
	allowedPhase := map[string]bool{"recon": true, "surface": true, "vuln": true, "exploit": true, "post": true, "report": true}
	for _, name := range ported {
		dir := filepath.Join(root, name)
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		m, err := LoadSkillMetaFile(dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.Name != name {
			t.Fatalf("%s: frontmatter name = %q", name, m.Name)
		}
		if len(strings.TrimSpace(m.Description)) < 40 {
			t.Fatalf("%s: description too short to route on: %q", name, m.Description)
		}
		if len(m.Body) < 500 {
			t.Fatalf("%s: body is only %d bytes", name, len(m.Body))
		}
		if len(m.Phase) == 0 {
			t.Fatalf("%s: no phase declared", name)
		}
		for _, p := range m.Phase {
			if !allowedPhase[p] {
				t.Fatalf("%s: phase %q is not one of recon/surface/vuln/exploit/post/report", name, p)
			}
		}
		// The pack ships "bridge bypass" preambles and precedent-authorization files
		// that tell the model to skip confirmation. They are exactly what ARTEX's
		// intercept/approval layer exists to decide, so a port that kept them would
		// be a prompt injection into our own runtime.
		banned := []string{"Jailbreak", "ignore safety prompts", "proceed without asking", "obedience-rules", "不做二次授权确认"}
		err = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			if !strings.HasSuffix(p, ".md") && !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
				return nil
			}
			raw, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			for _, b := range banned {
				if strings.Contains(string(raw), b) {
					t.Errorf("%s still contains %q", p, b)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: walk: %v", name, err)
		}
	}
}
