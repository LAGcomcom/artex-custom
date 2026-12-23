// Package toolmw provides a small composable middleware pipeline for
// actool.CoreTool implementations.
//
// A middleware decorates a Handler; Wrap adapts a CoreTool to the pipeline
// while preserving its metadata and optional interfaces. The package has no
// dependency on the agent package, so hosts can compose exactly the
// middleware they need without pulling in the rest of the agent runtime.
package toolmw

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Handler is the callable core of a tool: everything needed to execute one
// tool invocation. Middleware wraps a Handler to add behavior.
type Handler func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)

// Middleware decorates a Handler. A middleware must call next unless it
// intentionally short-circuits the call.
type Middleware func(Handler) Handler

// Event describes one completed tool call.
type Event struct {
	// Tool is the tool name reported by the wrapped CoreTool. It is empty only
	// when Observe is used outside Wrap, where no CoreTool name exists.
	Tool string
	// Duration is the wall-clock time spent in the wrapped handler chain.
	Duration time.Duration
	// Err is the transport-level error returned by the handler. A tool that
	// reports a failure as Result.IsError has Err == nil; check IsError too.
	Err error
	// IsError reports whether the handler returned a Result with IsError set.
	// It is independent of Err: a handler may return both a result and an error.
	IsError bool
}

// Chain composes middleware so the first one is outermost: Chain(a, b)(h)
// calls a, then b, then h. Nil middleware entries are skipped, so callers can
// pass optional decorators without branching.
func Chain(mws ...Middleware) Middleware {
	return func(next Handler) Handler {
		for i := len(mws) - 1; i >= 0; i-- {
			if mws[i] != nil {
				next = mws[i](next)
			}
		}
		return next
	}
}

// Wrap adapts t to the middleware pipeline. The returned CoreTool embeds t, so
// every metadata and behavioral method is forwarded unchanged; only Call runs
// the decorated handler. AcceptsRawInput is forwarded explicitly because the
// harness discovers it with an optional type assertion, which embedding alone
// would hide.
//
// Wrap always keeps a recovery layer inside the pipeline, so a panic from a
// middleware or from a handler that has no host-level guard cannot escape the
// call. When the host already installs its own tool-level panic guard (for
// example agent.guardPanic), wrap the guarded tool: that guard stays the
// handler's recovery boundary and keeps its existing result semantics, while
// Wrap's recovery only protects the middleware chain around it.
func Wrap(t actool.CoreTool, mws ...Middleware) actool.CoreTool {
	if t == nil {
		return nil
	}
	chain := make([]Middleware, 0, len(mws)+2)
	// Name first, so Observe sees Event.Tool regardless of where the caller put
	// it in mws. Recovery next, so it encloses every user middleware.
	chain = append(chain, withToolName(t.Name()), Recover())
	chain = append(chain, mws...)
	return &wrappedTool{CoreTool: t, handler: Chain(chain...)(t.Call)}
}

type wrappedTool struct {
	actool.CoreTool
	handler Handler
}

func (w *wrappedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return w.handler(ctx, in, tc)
}

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema
// check. A tool that does not implement the optional method reports false.
func (w *wrappedTool) AcceptsRawInput() bool {
	r, ok := w.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

// Observe reports every completed call to fn. The callback runs after the
// handler returns, with the tool name, elapsed time, and the handler's error.
// It cannot change the result: its return values are discarded and a panic in
// the callback is contained. A nil callback makes Observe a no-op.
func Observe(fn func(Event)) Middleware {
	return func(next Handler) Handler {
		return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
			start := time.Now()
			defer func() {
				if fn == nil {
					return
				}
				ev := Event{
					Tool:     toolName(ctx),
					Duration: time.Since(start),
					Err:      err,
					IsError:  res.IsError,
				}
				if r := recover(); r != nil {
					// Surface the panic to the observer without swallowing it:
					// the recovery layer above still turns it into a tool error.
					ev.Err = fmt.Errorf("panic: %v", r)
					notify(fn, ev)
					panic(r)
				}
				notify(fn, ev)
			}()
			return next(ctx, in, tc)
		}
	}
}

// notify runs an observer without letting it interfere with the tool call.
func notify(fn func(Event), ev Event) {
	defer func() { _ = recover() }()
	fn(ev)
}

// Timeout bounds each call with context.WithTimeout. A non-positive duration
// disables the bound. Timeout only derives a child context; it does not rewrite
// the handler's result or invent a timeout error when the handler ignores the
// context.
func Timeout(d time.Duration) Middleware {
	return func(next Handler) Handler {
		return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if d <= 0 {
				return next(ctx, in, tc)
			}
			tctx, cancel := context.WithTimeout(ctx, d)
			defer cancel()
			return next(tctx, in, tc)
		}
	}
}

// Recover turns a panic inside the handler chain into an ordinary tool error
// result, matching the shape of a host-level guard. Wrap already installs it;
// it is exported for callers that compose Handlers directly.
func Recover() Middleware {
	return func(next Handler) Handler {
		return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
			defer func() {
				if r := recover(); r != nil {
					name := toolName(ctx)
					if name == "" {
						name = "unknown"
					}
					res = actool.Errorf(fmt.Sprintf("internal error in tool %s: %v (this call has failed; try different arguments or another tool)", name, r))
					err = nil
				}
			}()
			return next(ctx, in, tc)
		}
	}
}

// toolNameKey carries the CoreTool name from Wrap into Observe without adding a
// name parameter to the Handler signature.
type toolNameKey struct{}

func withToolName(name string) Middleware {
	return func(next Handler) Handler {
		return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return next(context.WithValue(ctx, toolNameKey{}, name), in, tc)
		}
	}
}

func toolName(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	name, _ := ctx.Value(toolNameKey{}).(string)
	return name
}
