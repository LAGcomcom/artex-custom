package agent

import "context"

// The playbook block is the operator-side prior art handed to ONE work item (see
// package playbook). Unlike the lessons block it is per run, not per task: a
// task's intents touch different technologies, and a block computed at task
// build time would sit in every worker prompt whether or not it applies.
//
// It travels on the context rather than on the Worker because the Worker is built
// once per task and reused by every concurrent intent; setting a field on it per
// run would race.
type playbookBlockKey struct{}

// WithPlaybookBlock attaches the rendered playbook block to ctx.
func WithPlaybookBlock(ctx context.Context, block string) context.Context {
	if block == "" {
		return ctx
	}
	return context.WithValue(ctx, playbookBlockKey{}, block)
}

// playbookBlockFrom returns the block attached to ctx, or "".
func playbookBlockFrom(ctx context.Context) string {
	block, _ := ctx.Value(playbookBlockKey{}).(string)
	return block
}

// framePlaybookBlock wraps the block as a code-owned data envelope. The entries
// are prior art written by an operator, but the block also names target-shape
// hints, so it gets the same data framing as the lessons block (field=playbook).
func framePlaybookBlock(block string) string {
	if block == "" {
		return ""
	}
	env := newDataEnvelope()
	return env.intro() + "\n\n" + env.wrap("playbook", block)
}
