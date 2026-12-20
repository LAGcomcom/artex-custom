package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The reachability map is derived, not stored. These tests pin the derivation:
// every node comes from a campaign row, every hint of drift between the map and
// the tables would be a bug here first.

func TestBuildTopologyDerivesEveryKind(t *testing.T) {
	sessions := []db.TaskSession{
		{ID: 1, Proto: "ssh", Host: "10.0.0.5", Port: 22, Privilege: "root", Status: "open"},
		{ID: 2, Proto: "smb", Host: "10.0.0.6", Status: "lost"},
	}
	pivots := []db.TaskPivot{
		{ID: 1, FromHost: "10.0.0.5", ToCIDR: "172.16.0.0/16", Method: "socks", Status: "active"},
	}
	loot := []db.TaskLoot{
		{ID: 7, Kind: "ntlm", Host: "10.0.0.6", UsableFor: "pass-the-hash on 445"},
		{ID: 8, Kind: "token", UsableFor: "no host"},
	}
	shells := []db.TaskWebshell{
		{ID: 3, URL: "http://10.0.0.9/x.jsp", ShellType: "antsword", Status: "alive"},
	}

	nodes, edges := BuildTopology(sessions, pivots, loot, shells)

	ids := map[string]TopologyNode{}
	for _, n := range nodes {
		ids[n.ID] = n
	}
	// 2 footholds + 1 web shell + 1 network + 2 loot entries.
	if got := len(nodes); got != 6 {
		t.Fatalf("nodes = %d (%v), want 6", got, nodes)
	}
	if n := ids["host:10.0.0.5"]; n.Kind != "foothold" || n.Label != "10.0.0.5:22" || !strings.Contains(n.Detail, "ssh") || !strings.Contains(n.Detail, "root") {
		t.Fatalf("foothold node = %+v", n)
	}
	if n := ids["host:10.0.0.6"]; n.State != "lost" {
		t.Fatalf("lost foothold = %+v", n)
	}
	if n := ids["net:172.16.0.0/16"]; n.Kind != "network" || n.Detail != "socks" {
		t.Fatalf("network node = %+v", n)
	}
	if n := ids["ws:3"]; n.Kind != "webshell" || n.Label != "http://10.0.0.9/x.jsp" {
		t.Fatalf("webshell node = %+v", n)
	}
	if n := ids["loot:8"]; n.Kind != "loot" || n.Label != "token" {
		t.Fatalf("hostless loot node = %+v", n)
	}

	// Every edge points at a node that exists, or the map has a dangling line.
	for _, e := range edges {
		if _, ok := ids[e.From]; !ok {
			t.Fatalf("edge from unknown node %q", e.From)
		}
		if _, ok := ids[e.To]; !ok {
			t.Fatalf("edge to unknown node %q", e.To)
		}
	}
	if len(edges) != 2 {
		t.Fatalf("edges = %+v, want the pivot and the loot held on a host", edges)
	}
}

// Two sessions on one host are one node: a foothold is a place, not a protocol.
func TestBuildTopologyFoldsSessionsPerHost(t *testing.T) {
	sessions := []db.TaskSession{
		{ID: 1, Proto: "ssh", Host: "10.0.0.5", Status: "open"},
		{ID: 2, Proto: "ldap", Host: "10.0.0.5", Status: "open"},
	}
	nodes, _ := BuildTopology(sessions, nil, nil, nil)
	if len(nodes) != 1 {
		t.Fatalf("nodes = %+v, want one per host", nodes)
	}
}

func TestBuildTopologyEmpty(t *testing.T) {
	nodes, edges := BuildTopology(nil, nil, nil, nil)
	if len(nodes) != 0 || len(edges) != 0 {
		t.Fatalf("empty input produced %v / %v", nodes, edges)
	}
	// A JSON [] rather than null keeps the console's reducers from special-casing absence.
	if nodes == nil || edges == nil {
		t.Fatal("nil slices would marshal as null")
	}
}

// Without reveal the password/key must be absent from the row, not empty: the
// console distinguishes "not shown" from "stored blank".
func TestCampaignWebshellRowRedaction(t *testing.T) {
	ws := &db.TaskWebshell{ID: 1, URL: "http://h/a.jsp", ShellType: "godzilla", Password: "pw", Key: "k", Status: "alive"}
	hidden := campaignWebshellRow(ws, false)
	if _, ok := hidden["password"]; ok {
		t.Fatal("redacted row carries a password key")
	}
	if _, ok := hidden["key"]; ok {
		t.Fatal("redacted row carries a key")
	}
	if hidden["url"] != "http://h/a.jsp" {
		t.Fatalf("redaction dropped the endpoint: %v", hidden)
	}
	shown := campaignWebshellRow(ws, true)
	if shown["password"] != "pw" || shown["key"] != "k" {
		t.Fatalf("reveal = %v", shown)
	}
}
