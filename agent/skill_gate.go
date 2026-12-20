package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// GateSkillTool wraps the norma Skill tool with the same capability preflight the
// SkillRouter uses. It runs BEFORE the inner tool returns instructions, so a
// skill whose hard requirements are missing injects no body at all — checking in
// OnInvoke would be too late (the instructions are already in the conversation).
func GateSkillTool(inner actool.CoreTool, metas []SkillMeta, caps CapabilityView) actool.CoreTool {
	byName := make(map[string]SkillMeta, len(metas)*2)
	for _, m := range metas {
		byName[m.Name] = m
		if m.Dir != "" {
			byName[filepath.Base(m.Dir)] = m
		}
	}
	return &gatedSkillTool{CoreTool: inner, metas: byName, caps: caps}
}

type gatedSkillTool struct {
	actool.CoreTool
	metas map[string]SkillMeta
	caps  CapabilityView
}

func (g *gatedSkillTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	_ = json.Unmarshal(input, &in)
	if m, ok := g.metas[strings.TrimSpace(in.Name)]; ok {
		caps := g.caps
		if live, ok := WorkerCapabilitiesFromContext(ctx); ok {
			caps = live
		}
		ev := EvaluateSkill(m, caps, in.Args)
		if !ev.OK {
			missing := strings.Join(ev.Missing, "; ")
			log.Printf("[skill] blocked %s: missing %s", m.Name, missing)
			return actool.Errorf(fmt.Sprintf("Skill %q is not available in this worker: missing %s. The skill body was NOT loaded. Do not follow its procedure; use the native tools, or record the missing capability as needs_follow_up.", m.Name, missing)), nil
		}
		res, err := g.CoreTool.Call(ctx, input, tc)
		if err != nil || !ev.OK {
			return res, err
		}
		if len(ev.Notes) > 0 && !res.IsError {
			note := "\n\n[Mode availability] " + strings.Join(ev.Notes, "; ") + ". Do not enter an unavailable mode; use an available mode or record a needs_follow_up capability gap."
			res.Content = append(res.Content, llm.TextBlock(note))
		}
		return res, nil
	}
	return g.CoreTool.Call(ctx, input, tc)
}
