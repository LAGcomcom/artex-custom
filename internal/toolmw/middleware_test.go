package toolmw

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func toolWithName(name string, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "description of " + name,
		Prompt:      "prompt of " + name,
		Schema:      map[string]any{"type": "object"},
		Run:         run,
	})
}

func TestWrapForwardsCoreToolMetadata(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"value": map[string]any{"type": "string"},
		},
	}
	base := actool.Build(actool.Spec{
		Name:        "meta_tool",
		Description: "meta description",
		Prompt:      "meta prompt",
		Schema:      schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("meta ok"), nil
		},
	})

	wrapped := Wrap(base, Observe(func(Event) {}))

	if got, want := wrapped.Name(), "meta_tool"; got != want {
		t.Fatalf("Name = %q, want %q", got, want)
	}
	if got, want := wrapped.Description(), "meta description"; got != want {
		t.Fatalf("Description = %q, want %q", got, want)
	}
	if got, want := wrapped.Prompt(), "meta prompt"; got != want {
		t.Fatalf("Prompt = %q, want %q", got, want)
	}
	if got := wrapped.InputSchema(); !reflect.DeepEqual(got, schema) {
		t.Fatalf("InputSchema = %#v, want %#v", got, schema)
	}
	if !wrapped.IsReadOnly(nil) {
		t.Fatal("IsReadOnly was not forwarded")
	}
	if !wrapped.IsConcurrencySafe(nil) {
		t.Fatal("IsConcurrencySafe was not forwarded")
	}
	if got := wrapped.CheckPermissions(context.Background(), nil, permission.Context{}); got.Behavior != permission.Allow {
		t.Fatalf("CheckPermissions.Behavior = %q, want %q", got.Behavior, permission.Allow)
	}

	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "meta ok" {
		t.Fatalf("Call result = %q, want %q", got, "meta ok")
	}
}

func TestWrapForwardsAcceptsRawInput(t *testing.T) {
	for _, raw := range []bool{true, false} {
		base := actool.Build(actool.Spec{Name: "raw_probe", RawInput: raw})

		wrapped := Wrap(base, Observe(nil))
		probe, ok := wrapped.(interface{ AcceptsRawInput() bool })
		if !ok {
			t.Fatalf("RawInput=%v: wrapped tool does not expose AcceptsRawInput", raw)
		}
		if got := probe.AcceptsRawInput(); got != raw {
			t.Fatalf("RawInput=%v: AcceptsRawInput = %v, want %v", raw, got, raw)
		}

		double := Wrap(wrapped)
		probe, ok = double.(interface{ AcceptsRawInput() bool })
		if !ok {
			t.Fatalf("RawInput=%v: double-wrapped tool does not expose AcceptsRawInput", raw)
		}
		if got := probe.AcceptsRawInput(); got != raw {
			t.Fatalf("RawInput=%v: double-wrapped AcceptsRawInput = %v, want %v", raw, got, raw)
		}
	}
}

func TestObserveReportsSuccess(t *testing.T) {
	var events []Event
	wrapped := Wrap(
		toolWithName("ok_tool", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			time.Sleep(10 * time.Millisecond)
			return actool.Text("ok"), nil
		}),
		Observe(func(ev Event) { events = append(events, ev) }),
	)

	res, err := wrapped.Call(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "ok" {
		t.Fatalf("result = %q, want %q", got, "ok")
	}
	if len(events) != 1 {
		t.Fatalf("observe events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Tool != "ok_tool" {
		t.Fatalf("Event.Tool = %q, want %q", ev.Tool, "ok_tool")
	}
	if ev.Duration < 5*time.Millisecond {
		t.Fatalf("Event.Duration = %v, want >= 5ms", ev.Duration)
	}
	if ev.Err != nil {
		t.Fatalf("Event.Err = %v, want nil", ev.Err)
	}
	if ev.IsError {
		t.Fatal("Event.IsError = true, want false")
	}
}

func TestObserveReportsFailure(t *testing.T) {
	boom := errors.New("boom")
	var events []Event
	wrapped := Wrap(
		toolWithName("fail_tool", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, boom
		}),
		Observe(func(ev Event) { events = append(events, ev) }),
	)

	if _, err := wrapped.Call(context.Background(), nil, nil); !errors.Is(err, boom) {
		t.Fatalf("Call error = %v, want %v", err, boom)
	}
	if len(events) != 1 {
		t.Fatalf("observe events = %d, want 1", len(events))
	}
	if !errors.Is(events[0].Err, boom) {
		t.Fatalf("Event.Err = %v, want %v", events[0].Err, boom)
	}
	if events[0].Tool != "fail_tool" {
		t.Fatalf("Event.Tool = %q, want %q", events[0].Tool, "fail_tool")
	}
	if events[0].IsError {
		t.Fatal("Event.IsError = true, want false for a transport error")
	}
}

func TestObserveReportsToolErrorResult(t *testing.T) {
	var events []Event
	wrapped := Wrap(
		toolWithName("error_result_tool", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf("bad input"), nil
		}),
		Observe(func(ev Event) { events = append(events, ev) }),
	)

	res, err := wrapped.Call(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if !res.IsError {
		t.Fatal("result.IsError = false, want true")
	}
	if len(events) != 1 {
		t.Fatalf("observe events = %d, want 1", len(events))
	}
	if events[0].Err != nil {
		t.Fatalf("Event.Err = %v, want nil", events[0].Err)
	}
	if !events[0].IsError {
		t.Fatal("Event.IsError = false, want true")
	}
}

func TestObserveNilCallbackIsSafe(t *testing.T) {
	wrapped := Wrap(
		toolWithName("nil_observer", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		}),
		Observe(nil),
	)
	if _, err := wrapped.Call(context.Background(), nil, nil); err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
}

func TestObserveCallbackPanicDoesNotChangeResult(t *testing.T) {
	wrapped := Wrap(
		toolWithName("observer_panic", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("untouched"), nil
		}),
		Observe(func(Event) { panic("observer panic") }),
	)

	res, err := wrapped.Call(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "untouched" {
		t.Fatalf("result = %q, want %q", got, "untouched")
	}
}

func TestChainOrder(t *testing.T) {
	var order []string
	record := func(tag string) Middleware {
		return func(next Handler) Handler {
			return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				order = append(order, tag+":before")
				res, err := next(ctx, in, tc)
				order = append(order, tag+":after")
				return res, err
			}
		}
	}
	final := Handler(func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		order = append(order, "handler")
		return actool.Text("ok"), nil
	})

	res, err := Chain(record("a"), record("b"))(final)(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "ok" {
		t.Fatalf("result = %q, want %q", got, "ok")
	}
	want := []string{"a:before", "b:before", "handler", "b:after", "a:after"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("chain order = %v, want %v", order, want)
	}
}

func TestChainSkipsNilAndShortCircuits(t *testing.T) {
	var order []string
	short := func(Handler) Handler {
		return func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			order = append(order, "short")
			return actool.Text("short-circuited"), nil
		}
	}
	never := func(next Handler) Handler {
		return func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			order = append(order, "never")
			return next(ctx, in, tc)
		}
	}
	final := Handler(func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		order = append(order, "handler")
		return actool.Text("handler"), nil
	})

	res, err := Chain(nil, short, never)(final)(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "short-circuited" {
		t.Fatalf("result = %q, want %q", got, "short-circuited")
	}
	want := []string{"short"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want %v (nil skipped and downstream not called)", order, want)
	}
}

func TestTimeoutBoundsHandler(t *testing.T) {
	var hadDeadline bool
	wrapped := Wrap(
		toolWithName("slow_tool", func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			_, hadDeadline = ctx.Deadline()
			<-ctx.Done()
			return actool.Result{}, ctx.Err()
		}),
		Timeout(20*time.Millisecond),
	)

	start := time.Now()
	_, err := wrapped.Call(context.Background(), nil, nil)
	elapsed := time.Since(start)

	if !hadDeadline {
		t.Fatal("handler context had no deadline; Timeout did not derive one")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Call error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Call took %v, timeout did not bound it", elapsed)
	}
}

func TestTimeoutLeavesFastCallAlone(t *testing.T) {
	wrapped := Wrap(
		toolWithName("fast_tool", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("fast"), nil
		}),
		Timeout(time.Second),
	)
	res, err := wrapped.Call(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if got := res.Flatten(); got != "fast" {
		t.Fatalf("result = %q, want %q", got, "fast")
	}
}

func TestTimeoutNonPositiveIsDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	wrapped := Wrap(
		toolWithName("cancel_tool", func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			<-ctx.Done()
			return actool.Result{}, ctx.Err()
		}),
		Timeout(0),
	)
	if _, err := wrapped.Call(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Call error = %v, want context.Canceled (Timeout(0) must not create a deadline)", err)
	}
}

func TestWrapContainsPanic(t *testing.T) {
	var events []Event
	wrapped := Wrap(
		toolWithName("panic_tool", func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			panic("kaboom")
		}),
		Observe(func(ev Event) { events = append(events, ev) }),
	)

	res, err := wrapped.Call(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if !res.IsError {
		t.Fatal("result.IsError = false, want true")
	}
	if got := res.Flatten(); !strings.Contains(got, "kaboom") {
		t.Fatalf("result = %q, want it to mention the panic", got)
	}
	if len(events) != 1 {
		t.Fatalf("observe events = %d, want 1", len(events))
	}
	if events[0].Err == nil || !strings.Contains(events[0].Err.Error(), "kaboom") {
		t.Fatalf("Event.Err = %v, want a panic error", events[0].Err)
	}
}

func TestWrapNilTool(t *testing.T) {
	if got := Wrap(nil); got != nil {
		t.Fatalf("Wrap(nil) = %#v, want nil", got)
	}
}
