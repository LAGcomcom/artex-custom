// Package skillpack implements deterministic skill manifests and transactional
// skill installation for ARTEX.
//
// The design is intentionally close to a small package manager rather than a
// UI upload helper: a manifest records every file in every skill with its
// SHA-256, verification reports drift without mutating anything, and Commit
// swaps a staged skill directory into place with a rollback copy. It does not
// execute skill content and it does not fetch remote sources; those stay
// operator-controlled concerns.
package skillpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// ManifestName is the conventional lock file stored at the skills root.
	ManifestName = "skills.lock.json"
	// ManifestSchema is the current on-disk manifest schema.
	ManifestSchema = 1
	// ManifestVersion is the human-readable format version.
	ManifestVersion = "artex-skills/1"
)

var (
	// ErrExists means Commit was asked to install over an existing skill
	// without Overwrite.
	ErrExists = errors.New("skill already exists")
	// ErrInvalidName means a skill name cannot safely be used as a directory.
	ErrInvalidName = errors.New("invalid skill name")
	// ErrInvalidManifest means the manifest is malformed or internally
	// inconsistent.
	ErrInvalidManifest = errors.New("invalid skill manifest")
)

// Manifest is the on-disk skills.lock.json shape.
type Manifest struct {
	Schema  int     `json:"schema"`
	Version string  `json:"version"`
	Skills  []Skill `json:"skills"`
}

// Skill is one locked skill directory.
type Skill struct {
	Name    string `json:"name"`
	Source  string `json:"source,omitempty"`
	Version string `json:"version,omitempty"`
	Commit  string `json:"commit,omitempty"`
	License string `json:"license,omitempty"`
	Files   []File `json:"files"`
}

// File is one hashed regular file inside a skill directory. Path is relative
// to the skill directory and always uses forward slashes.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// IssueKind classifies verification drift.
type IssueKind string

const (
	IssueBuildError    IssueKind = "build_error"
	IssueMissingSkill  IssueKind = "missing_skill"
	IssueExtraSkill    IssueKind = "extra_skill"
	IssueMissingFile   IssueKind = "missing_file"
	IssueExtraFile     IssueKind = "extra_file"
	IssueHashMismatch  IssueKind = "hash_mismatch"
	IssueInvalidEntry  IssueKind = "invalid_entry"
	IssueDuplicateName IssueKind = "duplicate_name"
)

// Issue is one verification finding.
type Issue struct {
	Kind   IssueKind `json:"kind"`
	Skill  string    `json:"skill,omitempty"`
	Path   string    `json:"path,omitempty"`
	Detail string    `json:"detail"`
}

// Report is the result of Verify. OK is true only when there are no issues.
type Report struct {
	OK            bool    `json:"ok"`
	CheckedSkills int     `json:"checked_skills"`
	CheckedFiles  int     `json:"checked_files"`
	Issues        []Issue `json:"issues,omitempty"`
}

// Build scans root for skill directories (immediate children that contain a
// SKILL.md) and returns a deterministic manifest. It never follows symlinks:
// a symlink in a skill tree is rejected because its content would not be
// covered by the hash in a portable way.
func Build(root string) (Manifest, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return Manifest{}, err
	}
	info, err := os.Stat(rootAbs)
	if err != nil {
		return Manifest{}, err
	}
	if !info.IsDir() {
		return Manifest{}, fmt.Errorf("skill root %q is not a directory", root)
	}
	entries, err := os.ReadDir(rootAbs)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{Schema: ManifestSchema, Version: ManifestVersion}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		dir := filepath.Join(rootAbs, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return Manifest{}, fmt.Errorf("skill %q: %w", entry.Name(), err)
		}
		skill, err := HashSkill(dir)
		if err != nil {
			return Manifest{}, fmt.Errorf("skill %q: %w", entry.Name(), err)
		}
		m.Skills = append(m.Skills, skill)
	}
	sort.Slice(m.Skills, func(i, j int) bool { return m.Skills[i].Name < m.Skills[j].Name })
	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// HashSkill hashes one skill directory. SKILL.md is required.
func HashSkill(dir string) (Skill, error) {
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return Skill{}, err
	}
	info, err := os.Stat(dirAbs)
	if err != nil {
		return Skill{}, err
	}
	if !info.IsDir() {
		return Skill{}, fmt.Errorf("%q is not a directory", dir)
	}
	skill := Skill{Name: filepath.Base(dirAbs)}
	err = filepath.WalkDir(dirAbs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == dirAbs {
			return nil
		}
		rel, err := filepath.Rel(dirAbs, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is not allowed in a skill", rel)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular file %q is not allowed in a skill", rel)
		}
		file, err := hashFile(dirAbs, p, rel)
		if err != nil {
			return err
		}
		skill.Files = append(skill.Files, file)
		return nil
	})
	if err != nil {
		return Skill{}, err
	}
	if _, err := os.Stat(filepath.Join(dirAbs, "SKILL.md")); err != nil {
		return Skill{}, fmt.Errorf("SKILL.md: %w", err)
	}
	sort.Slice(skill.Files, func(i, j int) bool { return skill.Files[i].Path < skill.Files[j].Path })
	return skill, nil
}

func hashFile(root, fullPath, rel string) (File, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return File{}, err
	}
	return File{Path: rel, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

// Verify compares the manifest with the current tree. It never mutates the
// tree and reports both directions of drift: files in the manifest missing
// from disk, and files on disk absent from the manifest.
func Verify(root string, want Manifest) Report {
	got, err := Build(root)
	if err != nil {
		return Report{OK: false, Issues: []Issue{{Kind: IssueBuildError, Detail: err.Error()}}}
	}
	return Compare(want, got)
}

// VerifyFile reads a manifest and verifies root against it.
func VerifyFile(root, manifestPath string) (Report, error) {
	m, err := ReadFile(manifestPath)
	if err != nil {
		return Report{}, err
	}
	return Verify(root, m), nil
}

// VerifySkill checks one staged skill directory against one manifest entry.
// It is used before upload commit, where the archive may carry a complete
// skills.lock.json but only one skill is being installed.
func VerifySkill(dir string, want Skill) Report {
	actual, err := HashSkill(dir)
	if err != nil {
		return Report{OK: false, Issues: []Issue{{Kind: IssueBuildError, Detail: err.Error()}}}
	}
	// A staged upload is extracted into a random .upload-* directory, so the
	// directory basename is not the skill name. Compare under the manifest name
	// while keeping every file path and hash relative to the staged directory.
	actual.Name = want.Name
	return Compare(
		Manifest{Schema: ManifestSchema, Skills: []Skill{want}},
		Manifest{Schema: ManifestSchema, Skills: []Skill{actual}},
	)
}

// Find returns the named skill entry.
func Find(m Manifest, name string) (Skill, bool) {
	for _, s := range m.Skills {
		if s.Name == name {
			return s, true
		}
	}
	return Skill{}, false
}

// Compare reports drift between want and got. Both manifests are normalized
// first, so ordering differences are not drift.
func Compare(want, got Manifest) Report {
	if err := validateManifest(want); err != nil {
		return Report{OK: false, Issues: []Issue{{Kind: IssueInvalidEntry, Detail: err.Error()}}}
	}
	if err := validateManifest(got); err != nil {
		return Report{OK: false, Issues: []Issue{{Kind: IssueInvalidEntry, Detail: err.Error()}}}
	}
	wantSkills := skillMap(want)
	gotSkills := skillMap(got)
	report := Report{OK: true, CheckedSkills: len(got.Skills)}
	for _, s := range got.Skills {
		report.CheckedFiles += len(s.Files)
	}
	for name, ws := range wantSkills {
		gs, ok := gotSkills[name]
		if !ok {
			report.Issues = append(report.Issues, Issue{Kind: IssueMissingSkill, Skill: name, Detail: "skill directory is missing"})
			continue
		}
		wantFiles := fileMap(ws)
		gotFiles := fileMap(gs)
		for p, wf := range wantFiles {
			gf, ok := gotFiles[p]
			if !ok {
				report.Issues = append(report.Issues, Issue{Kind: IssueMissingFile, Skill: name, Path: p, Detail: "file is missing"})
				continue
			}
			if wf.SHA256 != gf.SHA256 || wf.Size != gf.Size {
				detail := fmt.Sprintf("expected sha256=%s size=%d, got sha256=%s size=%d", wf.SHA256, wf.Size, gf.SHA256, gf.Size)
				report.Issues = append(report.Issues, Issue{Kind: IssueHashMismatch, Skill: name, Path: p, Detail: detail})
			}
		}
		for p := range gotFiles {
			if _, ok := wantFiles[p]; !ok {
				report.Issues = append(report.Issues, Issue{Kind: IssueExtraFile, Skill: name, Path: p, Detail: "file is not in the manifest"})
			}
		}
	}
	for name := range gotSkills {
		if _, ok := wantSkills[name]; !ok {
			report.Issues = append(report.Issues, Issue{Kind: IssueExtraSkill, Skill: name, Detail: "skill directory is not in the manifest"})
		}
	}
	sort.Slice(report.Issues, func(i, j int) bool {
		if report.Issues[i].Skill != report.Issues[j].Skill {
			return report.Issues[i].Skill < report.Issues[j].Skill
		}
		if report.Issues[i].Path != report.Issues[j].Path {
			return report.Issues[i].Path < report.Issues[j].Path
		}
		return report.Issues[i].Kind < report.Issues[j].Kind
	})
	report.OK = len(report.Issues) == 0
	return report
}

func skillMap(m Manifest) map[string]Skill {
	out := make(map[string]Skill, len(m.Skills))
	for _, s := range m.Skills {
		out[s.Name] = s
	}
	return out
}

func fileMap(s Skill) map[string]File {
	out := make(map[string]File, len(s.Files))
	for _, f := range s.Files {
		out[f.Path] = f
	}
	return out
}

func validateManifest(m Manifest) error {
	if m.Schema != 0 && m.Schema != ManifestSchema {
		return fmt.Errorf("%w: unsupported schema %d", ErrInvalidManifest, m.Schema)
	}
	seenSkill := make(map[string]bool, len(m.Skills))
	for _, s := range m.Skills {
		if err := ValidateName(s.Name); err != nil {
			return fmt.Errorf("%w: skill %q: %v", ErrInvalidManifest, s.Name, err)
		}
		if seenSkill[s.Name] {
			return fmt.Errorf("%w: duplicate skill %q", ErrInvalidManifest, s.Name)
		}
		seenSkill[s.Name] = true
		seenFile := make(map[string]bool, len(s.Files))
		for _, f := range s.Files {
			if err := ValidateRelativePath(f.Path); err != nil {
				return fmt.Errorf("%w: skill %q file %q: %v", ErrInvalidManifest, s.Name, f.Path, err)
			}
			if seenFile[f.Path] {
				return fmt.Errorf("%w: skill %q duplicate file %q", ErrInvalidManifest, s.Name, f.Path)
			}
			seenFile[f.Path] = true
			if len(f.SHA256) != sha256.Size*2 {
				return fmt.Errorf("%w: skill %q file %q has invalid sha256 %q", ErrInvalidManifest, s.Name, f.Path, f.SHA256)
			}
			if _, err := hex.DecodeString(f.SHA256); err != nil {
				return fmt.Errorf("%w: skill %q file %q has invalid sha256 %q", ErrInvalidManifest, s.Name, f.Path, f.SHA256)
			}
			if f.Size < 0 {
				return fmt.Errorf("%w: skill %q file %q has negative size", ErrInvalidManifest, s.Name, f.Path)
			}
		}
	}
	return nil
}

// ValidateName checks a skill directory name. It deliberately accepts Unicode
// letters (the panel supports Chinese skill names) while rejecting every path
// separator, control byte, volume prefix and dot-directory.
func ValidateName(name string) error {
	if name == "" || name != strings.TrimSpace(name) || name == "." || name == ".." {
		return ErrInvalidName
	}
	if strings.ContainsAny(name, "/\\") || strings.ContainsRune(name, 0) || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return ErrInvalidName
	}
	if strings.ContainsRune(name, ':') {
		return ErrInvalidName
	}
	if filepath.Base(name) != name {
		return ErrInvalidName
	}
	return nil
}

// ValidateRelativePath checks a manifest path. It accepts forward-slash paths
// only; this is intentional, because a manifest must be portable across the
// Linux worker and a Windows development host.
func ValidateRelativePath(p string) error {
	if p == "" || strings.ContainsAny(p, "\\") || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "/") {
		return fmt.Errorf("invalid relative path")
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != p {
		return fmt.Errorf("path escapes or is not clean")
	}
	return nil
}

// WriteFile writes a manifest atomically. It creates parent directories.
func WriteFile(manifestPath string, m Manifest) error {
	if err := validateManifest(m); err != nil {
		return err
	}
	if m.Schema == 0 {
		m.Schema = ManifestSchema
	}
	if m.Version == "" {
		m.Version = ManifestVersion
	}
	dir := filepath.Dir(manifestPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".skills-lock-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp.Name())
		}
	}()
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), manifestPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ReadFile reads and validates a manifest.
func ReadFile(manifestPath string) (Manifest, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return Manifest{}, err
	}
	return Parse(raw)
}

// Parse parses and validates manifest bytes.
func Parse(raw []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if m.Schema == 0 {
		m.Schema = ManifestSchema
	}
	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// CommitOptions controls Commit.
type CommitOptions struct {
	Overwrite bool
}

// CommitResult reports a successful install.
type CommitResult struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Replaced bool     `json:"replaced"`
	Warnings []string `json:"warnings,omitempty"`
}

// Commit atomically moves a staged skill directory under root/name. When the
// target exists and Overwrite is true, the old directory is first moved to a
// sibling backup; a failed rename restores it. The staged directory is moved,
// not copied, so callers should build it in a temporary directory on the same
// filesystem as root.
func Commit(root, name, staged string, opts CommitOptions) (CommitResult, error) {
	if err := ValidateName(name); err != nil {
		return CommitResult{}, err
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return CommitResult{}, err
	}
	stagedAbs, err := filepath.Abs(staged)
	if err != nil {
		return CommitResult{}, err
	}
	info, err := os.Stat(stagedAbs)
	if err != nil {
		return CommitResult{}, err
	}
	if !info.IsDir() {
		return CommitResult{}, fmt.Errorf("staged skill %q is not a directory", staged)
	}
	if _, err := os.Stat(filepath.Join(stagedAbs, "SKILL.md")); err != nil {
		return CommitResult{}, fmt.Errorf("staged skill is missing SKILL.md: %w", err)
	}
	if err := os.MkdirAll(rootAbs, 0o755); err != nil {
		return CommitResult{}, err
	}
	target := filepath.Join(rootAbs, name)
	if samePath(stagedAbs, target) {
		return CommitResult{}, fmt.Errorf("staged skill is already the target")
	}

	result := CommitResult{Name: name, Path: target}
	var backup string
	if _, err := os.Lstat(target); err == nil {
		if !opts.Overwrite {
			return CommitResult{}, fmt.Errorf("%w: %s", ErrExists, name)
		}
		backup, err = os.MkdirTemp(rootAbs, "."+backupPrefix(name)+".backup-*")
		if err != nil {
			return CommitResult{}, err
		}
		// MkdirTemp creates a directory; rename needs the path to be absent.
		if err := os.Remove(backup); err != nil {
			return CommitResult{}, err
		}
		if err := os.Rename(target, backup); err != nil {
			return CommitResult{}, fmt.Errorf("back up existing skill: %w", err)
		}
		result.Replaced = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return CommitResult{}, err
	}

	rollback := func() error {
		if backup == "" {
			return nil
		}
		if err := os.Rename(backup, target); err != nil {
			return err
		}
		return nil
	}
	if err := os.Rename(stagedAbs, target); err != nil {
		if rollbackErr := rollback(); rollbackErr != nil {
			return CommitResult{}, fmt.Errorf("install failed: %w (rollback also failed: %v)", err, rollbackErr)
		}
		return CommitResult{}, fmt.Errorf("install failed: %w", err)
	}
	if backup != "" {
		if err := os.RemoveAll(backup); err != nil {
			result.Warnings = append(result.Warnings, "old skill backup left behind: "+err.Error())
		}
	}
	syncDir(rootAbs)
	return result, nil
}

func backupPrefix(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "skill"
	}
	return b.String()
}

func samePath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}
