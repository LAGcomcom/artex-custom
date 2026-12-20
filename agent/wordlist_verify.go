package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// verifyWordlistRun checks that the artifact cited by record_coverage is the
// output of a real wordlist_run for THIS task/intent/worker. The manifest must
// carry the panel-side HMAC signature, so a worker cannot forge a self-consistent
// manifest in its writable run directory. It also requires real HTTP responses:
// a run whose every request failed with a network error is not evidence of route
// coverage and must not unlock the discovery gate.
func (t *ToolSet) verifyWordlistRun(art DiscoveryWordlistRun, surface string) error {
	runDir := t.runDirFor(nil)
	if runDir == "" {
		return fmt.Errorf("wordlist_run artifact cannot be verified: no task workspace")
	}
	runID, manifestPath, err := resolveWordlistManifestPath(runDir, art)
	if err != nil {
		return err
	}
	resolvedManifest, err := filepath.EvalSymlinks(manifestPath)
	if err != nil {
		return fmt.Errorf("wordlist_run artifact %q not found in the task workspace: %v", manifestPath, err)
	}
	if !withinDir(runDir, resolvedManifest) {
		return fmt.Errorf("wordlist_run manifest path resolves outside the task workspace")
	}
	raw, err := os.ReadFile(resolvedManifest)
	if err != nil {
		return fmt.Errorf("wordlist_run artifact %q not found in the task workspace: %v", manifestPath, err)
	}
	var m wordlistRunManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("wordlist_run manifest is unreadable: %v", err)
	}
	if !verifyWordlistManifestSignature(m) {
		return fmt.Errorf("wordlist_run manifest %q has no valid server signature; the manifest was not produced by wordlist_run or was modified", m.RunID)
	}
	if err := validateWordlistRunID(m.RunID, t.taskID); err != nil {
		return err
	}
	if runID != "" && m.RunID != runID {
		return fmt.Errorf("wordlist_run manifest run_id %q does not match cited %q", m.RunID, runID)
	}
	if m.TaskID != t.taskID {
		return fmt.Errorf("wordlist_run %s belongs to task %d, not this task %d", m.RunID, m.TaskID, t.taskID)
	}
	if t.ownerNode <= 0 {
		return fmt.Errorf("wordlist_run %s cannot be verified without an intent context", m.RunID)
	}
	if m.IntentID != t.ownerNode {
		return fmt.Errorf("wordlist_run %s belongs to intent %d, not this intent %d", m.RunID, m.IntentID, t.ownerNode)
	}
	if m.Worker != "" && t.worker != "" && m.Worker != t.worker {
		return fmt.Errorf("wordlist_run %s belongs to worker %q, not %q", m.RunID, m.Worker, t.worker)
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
	if m.OutputPath != filepath.ToSlash(filepath.Join("wordlist-runs", m.RunID+".jsonl")) {
		return fmt.Errorf("wordlist_run output_path %q is not the artifact path for run %s", m.OutputPath, m.RunID)
	}
	outputPath, err := safeWordlistWorkspacePath(runDir, m.OutputPath)
	if err != nil {
		return fmt.Errorf("wordlist_run output_path: %w", err)
	}
	resolvedOutput, err := filepath.EvalSymlinks(outputPath)
	if err != nil {
		return fmt.Errorf("wordlist_run output %q is missing from the task workspace: %v", m.OutputPath, err)
	}
	if !withinDir(runDir, resolvedOutput) {
		return fmt.Errorf("wordlist_run output_path resolves outside the task workspace")
	}
	f, err := os.Open(resolvedOutput)
	if err != nil {
		return fmt.Errorf("wordlist_run output %q is missing from the task workspace: %v", m.OutputPath, err)
	}
	defer f.Close()
	sum := sha256.New()
	lines := 0
	responses := 0
	errorsCount := 0
	actualStatus := map[string]int{}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 1<<20)
	for s.Scan() {
		text := strings.TrimSpace(s.Text())
		if text == "" {
			continue
		}
		var line wordlistResultLine
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			return fmt.Errorf("wordlist_run output contains an unreadable JSONL line: %v", err)
		}
		lines++
		sum.Write([]byte(text))
		sum.Write([]byte("\n"))
		if strings.TrimSpace(line.URL) == "" {
			errorsCount++
			actualStatus["error"]++
			continue
		}
		if line.Error != "" {
			errorsCount++
			actualStatus["error"]++
			continue
		}
		if line.Status <= 0 {
			errorsCount++
			actualStatus["error"]++
			continue
		}
		responses++
		actualStatus[strconv.Itoa(line.Status)]++
	}
	if err := s.Err(); err != nil {
		return fmt.Errorf("wordlist_run output unreadable: %v", err)
	}
	if lines != m.EntriesTested {
		return fmt.Errorf("wordlist_run output has %d lines but the manifest claims %d entries", lines, m.EntriesTested)
	}
	if responses == 0 {
		return fmt.Errorf("wordlist_run %s has no non-error HTTP responses (%d network errors); an all-failed run is not route evidence", m.RunID, errorsCount)
	}
	if m.ResponseCount != responses || m.ErrorCount != errorsCount {
		return fmt.Errorf("wordlist_run response_count/error_count do not match the actual output (responses=%d errors=%d)", responses, errorsCount)
	}
	if !reflect.DeepEqual(m.StatusCounts, actualStatus) {
		return fmt.Errorf("wordlist_run status_counts do not match the actual output")
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != m.OutputSHA256 {
		return fmt.Errorf("wordlist_run output hash %s does not match the recorded %s", got, m.OutputSHA256)
	}
	return nil
}

var wordlistRunIDRe = regexp.MustCompile(`^wl-([1-9][0-9]*)-[0-9]{10,20}-[0-9a-f]{12}$`)

func validateWordlistRunID(runID string, taskID int64) error {
	m := wordlistRunIDRe.FindStringSubmatch(strings.TrimSpace(runID))
	if m == nil {
		return fmt.Errorf("wordlist_run run_id %q is not a valid wordlist_run id", runID)
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return fmt.Errorf("wordlist_run run_id %q has an invalid task id", runID)
	}
	if taskID > 0 && id != taskID {
		return fmt.Errorf("wordlist_run run_id %q belongs to task %s, not this task %d", runID, m[1], taskID)
	}
	return nil
}

func safeWordlistWorkspacePath(runDir, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", fmt.Errorf("empty workspace path")
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside the task workspace", rel)
	}
	full := filepath.Join(runDir, clean)
	if !withinDir(runDir, full) {
		return "", fmt.Errorf("path %q is outside the task workspace", rel)
	}
	return full, nil
}

func resolveWordlistManifestPath(runDir string, art DiscoveryWordlistRun) (string, string, error) {
	runID := strings.TrimSpace(art.RunID)
	artifact := strings.TrimSpace(art.ArtifactPath)
	var manifestPath string
	switch {
	case runID != "":
		if err := validateWordlistRunID(runID, 0); err != nil {
			// Task-id validation happens after the manifest is read; here only
			// validate the shape so no traversal reaches the filesystem.
			return "", "", err
		}
		manifestPath = filepath.Join(runDir, "wordlist-runs", runID+".json")
	case artifact != "":
		clean := filepath.Clean(filepath.FromSlash(artifact))
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("wordlist_run artifact_path must be relative to the task workspace")
		}
		if !strings.HasPrefix(filepath.ToSlash(clean), "wordlist-runs/") {
			return "", "", fmt.Errorf("wordlist_run artifact_path must point at wordlist-runs/")
		}
		ext := strings.ToLower(filepath.Ext(clean))
		if ext != ".json" && ext != ".jsonl" {
			return "", "", fmt.Errorf("wordlist_run artifact_path must be a .json manifest or .jsonl output")
		}
		base := strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
		if err := validateWordlistRunID(base, 0); err != nil {
			return "", "", err
		}
		runID = base
		manifestPath = filepath.Join(runDir, "wordlist-runs", base+".json")
	default:
		return "", "", fmt.Errorf("wordlist_run requires a real run_id or artifact_path from the wordlist_run tool")
	}
	if !withinDir(runDir, manifestPath) {
		return "", "", fmt.Errorf("wordlist_run manifest path is outside the task workspace")
	}
	return runID, manifestPath, nil
}

func normalizeTargetForCompare(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimRight(s, "/")
	return s
}
