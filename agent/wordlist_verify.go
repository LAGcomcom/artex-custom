package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// verifyWordlistRun checks that the artifact cited by record_coverage is the
// output of a real wordlist_run for THIS task/worker: the manifest belongs to the
// task, the JSONL file exists inside the workspace, its actual line count equals
// entries_tested, the output hash matches, and target/timestamps agree.
func (t *ToolSet) verifyWordlistRun(art DiscoveryWordlistRun, surface string) error {
	runDir := t.runDirFor(nil)
	if runDir == "" {
		return fmt.Errorf("wordlist_run artifact cannot be verified: no task workspace")
	}
	runID := strings.TrimSpace(art.RunID)
	artifact := strings.TrimSpace(art.ArtifactPath)
	var manifestPath string
	switch {
	case runID != "":
		manifestPath = filepath.Join(runDir, "wordlist-runs", runID+".json")
	case artifact != "":
		clean := filepath.Clean(filepath.FromSlash(artifact))
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
			return fmt.Errorf("wordlist_run artifact_path must be relative to the task workspace")
		}
		if strings.HasSuffix(strings.ToLower(clean), ".json") {
			manifestPath = filepath.Join(runDir, clean)
		} else {
			base := strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
			runID = base
			manifestPath = filepath.Join(runDir, "wordlist-runs", base+".json")
		}
	default:
		return fmt.Errorf("wordlist_run requires a real run_id or artifact_path from the wordlist_run tool")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("wordlist_run artifact %q not found in the task workspace: %v", manifestPath, err)
	}
	var m wordlistRunManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("wordlist_run manifest is unreadable: %v", err)
	}
	if m.TaskID != t.taskID {
		return fmt.Errorf("wordlist_run %s belongs to task %d, not this task %d", m.RunID, m.TaskID, t.taskID)
	}
	if m.Worker != "" && t.worker != "" && m.Worker != t.worker {
		return fmt.Errorf("wordlist_run %s belongs to worker %q, not %q", m.RunID, m.Worker, t.worker)
	}
	if runID != "" && m.RunID != runID {
		return fmt.Errorf("wordlist_run manifest run_id %q does not match cited %q", m.RunID, runID)
	}
	if m.EntriesTested < MinDiscoveryWordlistEntries {
		return fmt.Errorf("wordlist_run %s tested only %d entries (minimum %d)", m.RunID, m.EntriesTested, MinDiscoveryWordlistEntries)
	}
	if art.EntriesTested > 0 && art.EntriesTested != m.EntriesTested {
		return fmt.Errorf("wordlist_run entries_tested=%d does not match the real artifact (%d)", art.EntriesTested, m.EntriesTested)
	}
	if art.Wordlist != "" && filepath.Clean(art.Wordlist) != filepath.Clean(m.Wordlist) {
		return fmt.Errorf("wordlist_run wordlist %q does not match the recorded %q", art.Wordlist, m.Wordlist)
	}
	if art.WordlistSHA256 != "" && art.WordlistSHA256 != m.WordlistSHA256 {
		return fmt.Errorf("wordlist_run wordlist_sha256 does not match the recorded wordlist")
	}
	if art.Target != "" && normalizeTargetForCompare(art.Target) != normalizeTargetForCompare(m.Target) {
		return fmt.Errorf("wordlist_run target %q does not match the recorded %q", art.Target, m.Target)
	}
	if host := normalizeDiscoverySurfaceHost(surface); host != "" {
		if uh := normalizeDiscoverySurfaceHost(m.Target); uh != "" && uh != host {
			return fmt.Errorf("wordlist_run target %q does not cover surface %q", m.Target, surface)
		}
	}
	if m.StartedAt.IsZero() || m.FinishedAt.IsZero() || m.FinishedAt.Before(m.StartedAt) {
		return fmt.Errorf("wordlist_run %s has invalid timestamps", m.RunID)
	}
	if art.StartedAt != "" && art.StartedAt != m.StartedAt.Format(time.RFC3339Nano) {
		return fmt.Errorf("wordlist_run started_at does not match the recorded run")
	}
	if art.FinishedAt != "" && art.FinishedAt != m.FinishedAt.Format(time.RFC3339Nano) {
		return fmt.Errorf("wordlist_run finished_at does not match the recorded run")
	}
	outputRel := filepath.Clean(filepath.FromSlash(m.OutputPath))
	if filepath.IsAbs(outputRel) || strings.HasPrefix(outputRel, "..") {
		return fmt.Errorf("wordlist_run output_path is outside the task workspace")
	}
	outputPath := filepath.Join(runDir, outputRel)
	f, err := os.Open(outputPath)
	if err != nil {
		return fmt.Errorf("wordlist_run output %q is missing from the task workspace: %v", m.OutputPath, err)
	}
	sum := sha256.New()
	lines := 0
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 1<<20)
	for s.Scan() {
		if strings.TrimSpace(s.Text()) == "" {
			continue
		}
		lines++
		sum.Write([]byte(s.Text()))
		sum.Write([]byte("\n"))
	}
	f.Close()
	if err := s.Err(); err != nil {
		return fmt.Errorf("wordlist_run output unreadable: %v", err)
	}
	if lines != m.EntriesTested {
		return fmt.Errorf("wordlist_run output has %d lines but the manifest claims %d entries", lines, m.EntriesTested)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != m.OutputSHA256 {
		return fmt.Errorf("wordlist_run output hash %s does not match the recorded %s", got, m.OutputSHA256)
	}
	return nil
}

func normalizeTargetForCompare(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimRight(s, "/")
	return s
}
