package db

import (
	"context"
	"testing"
)

func TestAttackPathCreateListAndUpdateStep(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("attack path fixture", "reach the admin panel", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id = $1`, task.ID)

	store := d.AttackPaths(task.ID)
	p, err := store.Create(context.Background(), AttackPathInput{
		Name:      "SSRF to internal admin",
		Objective: "reach the internal admin API",
		Priority:  8,
		Steps: []AttackStepInput{
			{Title: "confirm SSRF", Action: "probe the url parameter and bind a traffic proof", Effects: []string{"finding:ssrf"}},
			{Title: "reach admin", Action: "use SSRF to call the internal admin endpoint", Preconditions: []string{"finding:ssrf"}, Effects: []string{"host:10.0.1.10"}},
			{Title: "login", Action: "use the leaked credential to log in", Preconditions: []string{"host:10.0.1.10"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == 0 || len(p.Steps) != 3 || p.Steps[0].Seq != 1 || p.Steps[2].Seq != 3 {
		t.Fatalf("created path = %+v", p)
	}
	list, err := store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "SSRF to internal admin" {
		t.Fatalf("list = %+v", list)
	}
	if err := store.UpdateStep(context.Background(), p.Steps[0].ID, "done", nil, nil, "ssrf confirmed"); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Steps[0].Status != "done" || got.Steps[0].Notes != "ssrf confirmed" {
		t.Fatalf("updated step = %+v", got.Steps[0])
	}
	if err := store.SetStatus(context.Background(), p.ID, "abandoned", "no viable route from the exposed edge"); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(context.Background(), p.ID); got.Status != "abandoned" || got.Notes == "" {
		t.Fatalf("path status = %q notes = %q", got.Status, got.Notes)
	}
	if err := store.SetStatus(context.Background(), p.ID, "bogus"); err == nil {
		t.Fatal("invalid path status accepted")
	}
}
