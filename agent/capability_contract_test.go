package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestSkillRequirementsAreCoveredByCapabilityProbe(t *testing.T) {
	cmds := map[string]bool{}
	for _, c := range sandbox.ProbeCommands() {
		cmds[c] = true
	}
	paths := map[string]bool{}
	for _, p := range sandbox.ProbePaths() {
		paths[p] = true
	}
	dirs, err := filepath.Glob(filepath.Join("..", "skills", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		meta, err := LoadSkillMetaFile(dir)
		if err != nil {
			continue
		}
		for _, c := range meta.RequiresCommands {
			if !cmds[c] {
				t.Errorf("%s requires command %q which the probe never checks", meta.Name, c)
			}
		}
		for _, p := range meta.RequiresPaths {
			if !paths[p] {
				t.Errorf("%s requires path %q which the probe never checks", meta.Name, p)
			}
		}
		for _, mode := range meta.Modes {
			for _, c := range mode.RequiresCommands {
				if !cmds[c] {
					t.Errorf("%s mode %s requires command %q which the probe never checks", meta.Name, mode.Name, c)
				}
			}
			for _, p := range mode.RequiresPaths {
				if !paths[p] {
					t.Errorf("%s mode %s requires path %q which the probe never checks", meta.Name, mode.Name, p)
				}
			}
		}
	}
}
