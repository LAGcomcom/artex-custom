package agent

import (
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// SkillMeta is the router-visible metadata of one skill: the standard
// name/description plus the optional routing fields a SKILL.md may declare in its
// frontmatter. Every field beyond Description is optional: a skill that declares
// none still routes on name+description.
//
// The frontmatter is parsed here rather than in norma's skill loader because
// norma treats unknown keys as noise; ARTEX needs them as routing input.
type SkillMeta struct {
	Name          string   `yaml:"name"`
	Description   string   `yaml:"description"`
	Phase         []string `yaml:"phase"`          // recon|surface|vuln|exploit|post|report; empty = any
	Kinds         []string `yaml:"kinds"`          // asset kinds this skill applies to
	Technologies  []string `yaml:"technologies"`   // technologies this skill applies to
	Keywords      []string `yaml:"keywords"`       // extra query terms (synonyms, tool names)
	RequiresTools []string `yaml:"requires_tools"` // actool names (bash, read, write, ...); empty = none
	// RequiresCommands are worker executables that must exist (certipy, kubectl,
	// mosquitto_sub, ...). A separate field from RequiresTools on purpose: the
	// two namespaces are different, and mixing them silently filtered every skill
	// that declared a binary out of the router.
	RequiresCommands []string `yaml:"requires_commands"`
	// RequiresPaths are worker-visible files/directories the skill mainline reads.
	RequiresPaths []string `yaml:"requires_paths"`
	// RequiresMCPs names MCP servers or tools the skill cannot work without.
	RequiresMCPs []string `yaml:"requires_mcps"`
	// Modes are conditional branches (source vs jar, static vs depth).
	Modes        []SkillModeRequirement `yaml:"modes"`
	Produces     []string               `yaml:"produces"`      // finding|fact|asset|loot|session
	SuccessCheck string                 `yaml:"success_check"` // one-line "what counts as proof"

	Body string `yaml:"-"` // full instructions, injected for the top match
	Dir  string `yaml:"-"` // skill directory, for ${SKILL_DIR} expansion
}

// skillMetaFile is the YAML shape a SKILL.md frontmatter may use. applies_to is
// the structured form; the flat kinds/technologies/keywords keys are accepted as
// a shorthand so a skill author does not need to nest three lists.
type skillMetaFile struct {
	Name             string                 `yaml:"name"`
	Description      string                 `yaml:"description"`
	Phase            []string               `yaml:"phase"`
	Kinds            []string               `yaml:"kinds"`
	Technologies     []string               `yaml:"technologies"`
	Keywords         []string               `yaml:"keywords"`
	RequiresTools    []string               `yaml:"requires_tools"`
	RequiresCommands []string               `yaml:"requires_commands"`
	RequiresPaths    []string               `yaml:"requires_paths"`
	RequiresMCPs     []string               `yaml:"requires_mcps"`
	Modes            []SkillModeRequirement `yaml:"modes"`
	Produces         []string               `yaml:"produces"`
	SuccessCheck     string                 `yaml:"success_check"`
	AppliesTo        struct {
		Kinds        []string `yaml:"kinds"`
		Technologies []string `yaml:"technologies"`
		Keywords     []string `yaml:"keywords"`
	} `yaml:"applies_to"`
}

// ParseSkillMeta parses one SKILL.md's frontmatter. Body is the markdown after the
// closing fence.
func ParseSkillMeta(dir, raw string) SkillMeta {
	m := SkillMeta{Dir: dir}
	body := raw
	if strings.HasPrefix(raw, "---") {
		rest := raw
		if i := strings.Index(rest, "\n"); i >= 0 {
			rest = rest[i+1:]
		}
		if end := strings.Index(rest, "\n---"); end >= 0 {
			fm := rest[:end]
			body = rest[end+4:]
			var f skillMetaFile
			if err := yaml.Unmarshal([]byte(fm), &f); err == nil {
				m.Name, m.Description = f.Name, f.Description
				m.Phase, m.RequiresTools, m.Produces = f.Phase, f.RequiresTools, f.Produces
				m.RequiresCommands = f.RequiresCommands
				m.RequiresPaths = f.RequiresPaths
				m.RequiresMCPs = f.RequiresMCPs
				m.Modes = f.Modes
				m.SuccessCheck = f.SuccessCheck
				m.Kinds = append(append([]string(nil), f.Kinds...), f.AppliesTo.Kinds...)
				m.Technologies = append(append([]string(nil), f.Technologies...), f.AppliesTo.Technologies...)
				m.Keywords = append(append([]string(nil), f.Keywords...), f.AppliesTo.Keywords...)
			}
		}
	}
	m.Body = strings.TrimSpace(body)
	if m.Name == "" {
		m.Name = filepath.Base(dir)
	}
	return m
}

// LoadSkillMetaFile reads <dir>/SKILL.md and parses it.
func LoadSkillMetaFile(dir string) (SkillMeta, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		return SkillMeta{}, err
	}
	return ParseSkillMeta(dir, string(raw)), nil
}

// HasPhase reports whether the skill is allowed in phase; an unset phase list means
// "any phase" (backward compatible with skills that predate routing metadata).
func (m SkillMeta) HasPhase(phase string) bool {
	if len(m.Phase) == 0 || strings.TrimSpace(phase) == "" {
		return true
	}
	for _, p := range m.Phase {
		if strings.EqualFold(strings.TrimSpace(p), phase) {
			return true
		}
	}
	return false
}
