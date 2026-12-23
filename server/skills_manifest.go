package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/internal/skillpack"
)

// fsSkillManifest returns the skills lock file. If the operator has not created
// one yet, it returns a generated manifest instead of failing the page; that
// lets the UI show what a lock would contain before it is committed.
func (s *Server) fsSkillManifest(w http.ResponseWriter, _ *http.Request) {
	path := filepath.Join(s.skillDir, skillpack.ManifestName)
	if _, err := os.Stat(path); err == nil {
		m, err := skillpack.ReadFile(path)
		if err != nil {
			writeErr(w, 500, "failed to read "+skillpack.ManifestName+": "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"manifest": m, "source": "lock"})
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		writeErr(w, 500, err.Error())
		return
	}
	m, err := skillpack.Build(s.skillDir)
	if err != nil {
		writeErr(w, 500, "failed to build skill manifest: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"manifest": m, "source": "generated"})
}

// fsVerifySkills compares the installed tree with skills.lock.json. It is a
// read-only operation: a drift report never rewrites a skill. Regenerating the
// lock is an explicit CLI action (artex-skills manifest).
func (s *Server) fsVerifySkills(w http.ResponseWriter, _ *http.Request) {
	path := filepath.Join(s.skillDir, skillpack.ManifestName)
	report, err := skillpack.VerifyFile(s.skillDir, path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, skillpack.ManifestName+" not found; generate it with artex-skills manifest")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}
