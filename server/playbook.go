package server

import (
	"log"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbook"
)

var (
	playbookOnce  sync.Once
	playbookIndex *playbook.Index
)

// playbookPack loads the embedded field playbook once. A malformed pack is a
// build error, so the failure is logged once and the layer stays off rather than
// failing every run.
func playbookPack() *playbook.Index {
	playbookOnce.Do(func() {
		ix, err := playbook.Load()
		if err != nil {
			log.Printf("[playbook] disabled: %v", err)
			return
		}
		playbookIndex = ix
	})
	return playbookIndex
}

// playbookForIntent renders the prior-art block for one work item from what the
// intent itself names plus the labels of the assets it targets.
//
// Matching on the intent alone is not enough: an intent often says "confirm the
// login flow" while the asset it points at is /actuator/health?page=1, and the
// product path is the specific hint. Both are fed to the matcher, weighted only
// by hint length.
//
// Returns "" when nothing matches — the common case, and the reason this costs
// nothing on a target whose stack the pack does not know.
func (e *Engine) playbookForIntent(intent *db.Node) (string, []string) {
	ix := playbookPack()
	if ix == nil || intent == nil {
		return "", nil
	}
	text := string(intent.Payload)
	if _, surfaces := e.intentFrontierTargets(intent); len(surfaces) > 0 {
		for _, s := range surfaces {
			text += " " + s
		}
	}
	return ix.Block(text, playbook.DefaultLimit, playbook.DefaultBudget)
}
