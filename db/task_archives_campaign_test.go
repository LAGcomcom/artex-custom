package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// campaignCounts is the per-table row count the round-trip test seeds.
type campaignCounts map[string]int

// seedCampaignRows writes one row into every campaign table the archive package
// must carry, and returns the counts plus the credential/asset ids the restore
// assertions compare against.
func seedCampaignRows(t *testing.T, d *DB, task *Task, assetID int64) (campaignCounts, int64, int64) {
	t.Helper()
	counts := campaignCounts{}
	exec := func(table, query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		counts[table]++
	}

	exec("task_plan_todos", `INSERT INTO task_plan_todos(exploration_id,items) VALUES($1,'[{"text":"map the lab"}]'::jsonb)`, task.ExplorationID)
	// Creation seeds all six phases, so the fixture mutates the seeded row: the
	// archive still carries six rows and the count assertion stays meaningful.
	if _, err := d.Exec(`UPDATE task_phases SET status='done', completed_at=now() WHERE task_id=$1 AND phase='recon'`, task.ID); err != nil {
		t.Fatalf("task_phases: %v", err)
	}
	counts["task_phases"] = len(TaskPhaseOrder)

	var credentialID int64
	if err := d.QueryRow(`INSERT INTO task_credentials(task_id,domain,username,password,note) VALUES($1,'lab.test','svc','s3cret','seeded') RETURNING id`, task.ID).Scan(&credentialID); err != nil {
		t.Fatalf("task_credentials: %v", err)
	}
	counts["task_credentials"]++

	var hostEntityID, serviceEntityID int64
	if err := d.QueryRow(`INSERT INTO task_attack_entities(task_id,kind,entity_key,label,asset_id)
VALUES($1,'host',$2,'lab host',$3) RETURNING id`, task.ID, fmt.Sprintf("host-%d", task.ID), assetID).Scan(&hostEntityID); err != nil {
		t.Fatalf("task_attack_entities host: %v", err)
	}
	counts["task_attack_entities"]++
	if err := d.QueryRow(`INSERT INTO task_attack_entities(task_id,kind,entity_key,label,credential_id)
VALUES($1,'credential',$2,'svc credential',$3) RETURNING id`, task.ID, fmt.Sprintf("cred-%d", task.ID), credentialID).Scan(&serviceEntityID); err != nil {
		t.Fatalf("task_attack_entities credential: %v", err)
	}
	counts["task_attack_entities"]++

	exec("task_attack_edges", `INSERT INTO task_attack_edges(task_id,src_id,dst_id,rel) VALUES($1,$2,$3,'authenticates_as')`, task.ID, serviceEntityID, hostEntityID)

	var pathID int64
	if err := d.QueryRow(`INSERT INTO task_attack_paths(task_id,name,objective) VALUES($1,'lab path','own the lab') RETURNING id`, task.ID).Scan(&pathID); err != nil {
		t.Fatalf("task_attack_paths: %v", err)
	}
	counts["task_attack_paths"]++
	exec("task_attack_steps", `INSERT INTO task_attack_steps(path_id,seq,title,action) VALUES($1,1,'reuse svc','ssh svc@lab.test')`, pathID)

	var lootID int64
	if err := d.QueryRow(`INSERT INTO task_loot(task_id,kind,host,username,value,value_hash) VALUES($1,'password','lab.test','svc','s3cret','h1') RETURNING id`, task.ID).Scan(&lootID); err != nil {
		t.Fatalf("task_loot: %v", err)
	}
	counts["task_loot"]++

	var sessionID int64
	if err := d.QueryRow(`INSERT INTO task_sessions(task_id,proto,host,port,identity,credential_id,loot_id)
VALUES($1,'ssh','lab.test',22,'svc',$2,$3) RETURNING id`, task.ID, credentialID, lootID).Scan(&sessionID); err != nil {
		t.Fatalf("task_sessions: %v", err)
	}
	counts["task_sessions"]++
	exec("task_pivots", `INSERT INTO task_pivots(task_id,from_host,to_cidr,method,via_session_id) VALUES($1,'lab.test','10.9.0.0/24','ssh',$2)`, task.ID, sessionID)

	var evidenceID int64
	if err := d.QueryRow(`INSERT INTO task_protocol_evidence(task_id,proto,host,port,tool,command,transcript)
VALUES($1,'smb','lab.test',445,'nxc','nxc smb lab.test','STATUS: authenticated') RETURNING id`, task.ID).Scan(&evidenceID); err != nil {
		t.Fatalf("task_protocol_evidence: %v", err)
	}
	counts["task_protocol_evidence"]++

	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,severity,summary,evidence) VALUES($1,'high','campaign finding','proof') RETURNING id`, task.ID).Scan(&findingID); err != nil {
		t.Fatalf("findings: %v", err)
	}
	counts["findings"]++
	exec("finding_protocol_bindings", `INSERT INTO finding_protocol_bindings(finding_id,evidence_id,role) VALUES($1,$2,'supporting')`, findingID, evidenceID)

	exec("task_authz_matrix", `INSERT INTO task_authz_matrix(task_id,identity,method,url,status,verdict) VALUES($1,'svc','GET','https://lab.test/admin',200,'allowed')`, task.ID)
	exec("task_http_identities", `INSERT INTO task_http_identities(task_id,name,base_url,material) VALUES($1,'svc-session','https://lab.test','sid=1')`, task.ID)
	exec("task_webshells", `INSERT INTO task_webshells(task_id,url,shell_type,host,status) VALUES($1,'https://lab.test/x.php','antsword','lab.test','alive')`, task.ID)
	exec("task_arsenal_hits", `INSERT INTO task_arsenal_hits(task_id,arsenal_id,name,target,result) VALUES($1,'CVE-2024-1','lab rce','lab.test','worked')`, task.ID)
	exec("task_chain_vars", `INSERT INTO task_chain_vars(task_id,chain_id,target,name,value) VALUES($1,'chain-1','lab.test','token','abc')`, task.ID)

	return counts, credentialID, hostEntityID
}

func campaignCountSQL(table string) string {
	if table == "task_plan_todos" {
		return `SELECT count(*) FROM task_plan_todos WHERE exploration_id=$1`
	}
	if table == "finding_protocol_bindings" {
		return `SELECT count(*) FROM finding_protocol_bindings b JOIN task_protocol_evidence e ON e.id=b.evidence_id WHERE e.task_id=$1`
	}
	if table == "task_attack_steps" {
		return `SELECT count(*) FROM task_attack_steps s JOIN task_attack_paths p ON p.id=s.path_id WHERE p.task_id=$1`
	}
	return "SELECT count(*) FROM " + table + " WHERE task_id=$1"
}

func countCampaignRows(t *testing.T, d *DB, task *Task, counts campaignCounts) map[string]int {
	t.Helper()
	got := map[string]int{}
	for table := range counts {
		arg := any(task.ID)
		if table == "task_plan_todos" {
			arg = task.ExplorationID
		}
		var n int
		if err := d.QueryRow(campaignCountSQL(table), arg).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		got[table] = n
	}
	return got
}

// A format-4 package must carry every campaign table: archive deletes them from
// the hot store, restore puts them back with the same counts and the same
// cross-references (asset id, credential id, evidence -> finding binding).
func TestCampaignTablesArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("campaign roundtrip", "archive the campaign tables", TaskCreateOptions{Name: "campaign task"})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("campaign-%d.test", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}

	counts, credentialID, hostEntityID := seedCampaignRows(t, d, task, assetID)

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.FormatVersion != 4 {
		t.Fatalf("format version = %d, want 4", snapshot.FormatVersion)
	}
	for table, want := range counts {
		if got := snapshot.DataCounts[table]; got != int64(want) {
			t.Fatalf("manifest %s = %d, want %d", table, got, want)
		}
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/campaign.tar.zst", "sha", 100, 50); err != nil {
		t.Fatal(err)
	}
	for table, want := range counts {
		got := countCampaignRows(t, d, task, campaignCounts{table: want})
		if got[table] != 0 {
			t.Fatalf("hot compaction left %s=%d", table, got[table])
		}
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings on a complete package: %v", warnings)
	}
	got := countCampaignRows(t, d, task, counts)
	for table, want := range counts {
		if got[table] != want {
			t.Fatalf("restored %s = %d, want %d", table, got[table], want)
		}
	}

	var restoredAssetID, restoredCredentialID, restoredBinding int
	if err := d.QueryRow(`SELECT count(*) FROM task_attack_entities WHERE id=$1 AND asset_id=$2`, hostEntityID, assetID).Scan(&restoredAssetID); err != nil {
		t.Fatal(err)
	}
	if restoredAssetID != 1 {
		t.Fatalf("entity asset_id did not survive the asset remap")
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_attack_entities WHERE credential_id=$1`, credentialID).Scan(&restoredCredentialID); err != nil {
		t.Fatal(err)
	}
	if restoredCredentialID != 1 {
		t.Fatalf("entity credential_id lost its credential")
	}
	if err := d.QueryRow(`SELECT count(*) FROM finding_protocol_bindings b
JOIN task_protocol_evidence e ON e.id=b.evidence_id JOIN findings f ON f.id=b.finding_id
WHERE e.task_id=$1 AND f.task_id=$1`, task.ID).Scan(&restoredBinding); err != nil {
		t.Fatal(err)
	}
	if restoredBinding != 1 {
		t.Fatalf("protocol evidence binding lost its finding link")
	}
	var sessionLinks int
	if err := d.QueryRow(`SELECT count(*) FROM task_sessions s JOIN task_pivots p ON p.via_session_id=s.id WHERE s.task_id=$1 AND p.task_id=$1`, task.ID).Scan(&sessionLinks); err != nil {
		t.Fatal(err)
	}
	if sessionLinks != 1 {
		t.Fatalf("pivot lost its session link")
	}
}

// A format-3 package predates the campaign tables entirely. Restoring it must
// succeed and say which tables it could not restore.
func TestLegacyFormat3ArchiveWithoutCampaignTables(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("legacy campaign", "restore a v3 package", TaskCreateOptions{Name: "legacy task"})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("legacy-%d.test", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	seedCampaignRows(t, d, task, assetID)

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy.tar.zst", "sha", 100, 50); err != nil {
		t.Fatal(err)
	}

	// Rewrite the manifest as a v3 package: the campaign tables never existed.
	for _, table := range append(append(append([]string{}, campaignArchiveTables...), campaignFindingTables...), campaignTailTables...) {
		delete(snapshot.Tables, table)
		delete(snapshot.DataCounts, table)
	}
	snapshot.FormatVersion = 3

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("legacy restore failed instead of skipping: %v", err)
	}
	skipped := 0
	for _, warning := range warnings {
		if strings.Contains(warning, "is not in this archive") {
			skipped++
		}
	}
	if skipped != len(snapshotMissingTables) {
		t.Fatalf("skipped-table warnings = %d, want %d: %v", skipped, len(snapshotMissingTables), warnings)
	}
}

// snapshotMissingTables mirrors the campaign groups for the legacy assertions.
var snapshotMissingTables = append(append(append([]string{}, campaignArchiveTables...), campaignFindingTables...), campaignTailTables...)

// useTestSecretKey makes the suite's fixed key active for the test and restores
// the box that was active before it, so a key-switch test cannot leak into the
// rest of the package.
func useTestSecretKey(t *testing.T) {
	t.Helper()
	prev := activeSecretBox.Load()
	box, err := newSecretBox(testSecretKey)
	if err != nil {
		t.Fatalf("newSecretBox(testSecretKey): %v", err)
	}
	activeSecretBox.Store(box)
	t.Cleanup(func() { activeSecretBox.Store(prev) })
}

// archiveTaskForSecretKeyTest creates a paused task, seals password with
// sealSecret when it is not empty (never a plaintext insert), archives the task,
// and returns the task, the ready archive id and the exported manifest.
func archiveTaskForSecretKeyTest(t *testing.T, d *DB, label, password string) (*Task, int64, *TaskArchiveSnapshot) {
	t.Helper()
	task, err := d.CreateTaskWithOptions("archive sealed secret "+label, "restore keeps sealed secrets readable", TaskCreateOptions{Name: "sealed task"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec("DELETE FROM task_archives WHERE task_id=$1", task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if password != "" {
		sealed, err := sealSecret(colCredPass, password)
		if err != nil {
			t.Fatalf("sealSecret: %v", err)
		}
		if !isEncrypted(sealed) || strings.Contains(sealed, password) {
			t.Fatalf("sealSecret produced %q, want enc:v1: ciphertext", sealed)
		}
		if _, err := d.Exec("INSERT INTO task_credentials(task_id,domain,username,password,note) VALUES($1,'sealed.test','svc',$2,'sealed archive fixture')", task.ID, sealed); err != nil {
			t.Fatal(err)
		}
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("archive claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/sealed-secret-test.tar.zst", "sealed-fixture", 128, 64); err != nil {
		t.Fatal(err)
	}
	return task, archive.ID, snapshot
}

// claimArchiveRestore queues and claims the restore job of archiveID.
func claimArchiveRestore(t *testing.T, d *DB, archiveID int64) {
	t.Helper()
	if _, err := d.QueueTaskArchiveRestore(archiveID); err != nil {
		t.Fatalf("queue restore: %v", err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archiveID || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
}

// archiveHotRowCount totals the task-owned rows a restore inserts. After the
// archive compacts the hot store it must be zero, and a refused restore must
// leave it unchanged.
func archiveHotRowCount(t *testing.T, d *DB, task *Task) int64 {
	t.Helper()
	queries := []struct {
		table string
		query string
		args  []any
	}{
		{"task_credentials", "SELECT count(*) FROM task_credentials WHERE task_id=$1", []any{task.ID}},
		{"task_http_identities", "SELECT count(*) FROM task_http_identities WHERE task_id=$1", []any{task.ID}},
		{"task_loot", "SELECT count(*) FROM task_loot WHERE task_id=$1", []any{task.ID}},
		{"task_webshells", "SELECT count(*) FROM task_webshells WHERE task_id=$1", []any{task.ID}},
		{"task_pivots", "SELECT count(*) FROM task_pivots WHERE task_id=$1", []any{task.ID}},
		{"task_protocol_evidence", "SELECT count(*) FROM task_protocol_evidence WHERE task_id=$1", []any{task.ID}},
		{"task_attack_entities", "SELECT count(*) FROM task_attack_entities WHERE task_id=$1", []any{task.ID}},
		{"task_attack_paths", "SELECT count(*) FROM task_attack_paths WHERE task_id=$1", []any{task.ID}},
		{"task_attack_steps", "SELECT count(*) FROM task_attack_steps s JOIN task_attack_paths p ON p.id=s.path_id WHERE p.task_id=$1", []any{task.ID}},
		{"task_sessions", "SELECT count(*) FROM task_sessions WHERE task_id=$1", []any{task.ID}},
		{"task_phases", "SELECT count(*) FROM task_phases WHERE task_id=$1", []any{task.ID}},
		{"task_plan_todos", "SELECT count(*) FROM task_plan_todos WHERE exploration_id=$1", []any{task.ExplorationID}},
		{"findings", "SELECT count(*) FROM findings WHERE task_id=$1", []any{task.ID}},
		{"exploration_nodes", "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1", []any{task.ExplorationID}},
		{"activity", "SELECT count(*) FROM activity WHERE exploration_id=$1", []any{task.ExplorationID}},
		{"task_asset_links", "SELECT count(*) FROM task_asset_links WHERE task_id=$1", []any{task.ID}},
		{"task_llm_profiles", "SELECT count(*) FROM task_llm_profiles WHERE task_id=$1", []any{task.ID}},
		{"llm_records", "SELECT count(*) FROM llm_records WHERE COALESCE(task_id,'')=$1", []any{fmt.Sprint(task.ID)}},
		{"llm_usage", "SELECT count(*) FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2", []any{fmt.Sprint(task.ID), task.ExplorationID}},
		{"skill_usage", "SELECT count(*) FROM skill_usage WHERE task_id=$1 OR exploration_id=$2", []any{task.ID, task.ExplorationID}},
		{"tool_usage", "SELECT count(*) FROM tool_usage WHERE task_id=$1 OR exploration_id=$2", []any{task.ID, task.ExplorationID}},
		{"task_dreamer_state", "SELECT count(*) FROM task_dreamer_state WHERE task_id=$1", []any{task.ID}},
	}
	var total int64
	for _, q := range queries {
		var n int64
		if err := d.QueryRow(q.query, q.args...).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", q.table, err)
		}
		total += n
	}
	return total
}

// legacyArchiveManifest rewrites an exported manifest the way a format-4
// package written before secret_key_id existed looks: the field is absent from
// JSON and the sealed values are still in the tables.
func legacyArchiveManifest(t *testing.T, snapshot *TaskArchiveSnapshot) *TaskArchiveSnapshot {
	t.Helper()
	snapshot.SecretKeyID = ""
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret_key_id") {
		t.Fatalf("legacy manifest must omit secret_key_id: %s", raw)
	}
	var legacy TaskArchiveSnapshot
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.FormatVersion != TaskArchiveFormatVersion || legacy.SecretKeyID != "" {
		t.Fatalf("legacy manifest = format %d key id %q", legacy.FormatVersion, legacy.SecretKeyID)
	}
	return &legacy
}

// A package sealed with sealSecret round-trips under the same key and its secret
// is readable again; the manifest names the key that sealed it.
func TestArchiveSealedSecretRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	useTestSecretKey(t)

	sum := sha256.Sum256(testSecretKey)
	wantKeyID := hex.EncodeToString(sum[:8])
	if got := SecretKeyID(); got != wantKeyID {
		t.Fatalf("SecretKeyID() = %q, want %q", got, wantKeyID)
	}

	const password = "sealed-roundtrip-password"
	task, archiveID, snapshot := archiveTaskForSecretKeyTest(t, d, "roundtrip", password)
	if snapshot.FormatVersion != TaskArchiveFormatVersion {
		t.Fatalf("format version = %d, want %d", snapshot.FormatVersion, TaskArchiveFormatVersion)
	}
	if snapshot.SecretKeyID != wantKeyID || len(snapshot.SecretKeyID) != 16 {
		t.Fatalf("manifest secret key id = %q, want %q", snapshot.SecretKeyID, wantKeyID)
	}
	var archivedRows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["task_credentials"], &archivedRows); err != nil || len(archivedRows) != 1 {
		t.Fatalf("archived credentials = %d rows, %v", len(archivedRows), err)
	}
	archivedRaw, _ := archivedRows[0]["password"].(string)
	if !isEncrypted(archivedRaw) || strings.Contains(archivedRaw, password) {
		t.Fatalf("archive stored %q, want sealed ciphertext", archivedRaw)
	}
	if hot := archiveHotRowCount(t, d, task); hot != 0 {
		t.Fatalf("hot store after compaction holds %d task rows", hot)
	}

	claimArchiveRestore(t, d, archiveID)
	if _, err := d.RestoreTaskArchive(archiveID, snapshot, 0); err != nil {
		t.Fatalf("restore under the sealing key: %v", err)
	}
	creds, err := d.TaskCredentials(task.ID)
	if err != nil || len(creds) != 1 || creds[0].Password != password {
		t.Fatalf("restored credentials = %+v, %v", creds, err)
	}
	var stored string
	if err := d.QueryRow("SELECT password FROM task_credentials WHERE task_id=$1", task.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(stored) {
		t.Fatalf("restored password is stored in clear: %q", stored)
	}
	if opened, err := openSecret(colCredPass, stored); err != nil || opened != password {
		t.Fatalf("restored ciphertext opens to %q, %v; want %q", opened, err, password)
	}
}

// Restoring a package sealed with another key fails with the sentinel before any
// row is inserted, leaving the archived stub untouched.
func TestArchiveRestoreRefusesDifferentSecretKey(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	useTestSecretKey(t)

	task, archiveID, snapshot := archiveTaskForSecretKeyTest(t, d, "different-key", "sealed-different-key")
	before := archiveHotRowCount(t, d, task)
	if before != 0 {
		t.Fatalf("hot store after compaction holds %d task rows", before)
	}

	other, err := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatalf("newSecretBox(other): %v", err)
	}
	prev := activeSecretBox.Load()
	activeSecretBox.Store(other)
	t.Cleanup(func() { activeSecretBox.Store(prev) })
	if SecretKeyID() == snapshot.SecretKeyID {
		t.Fatalf("key switch did not change SecretKeyID: %q", SecretKeyID())
	}

	claimArchiveRestore(t, d, archiveID)
	_, err = d.RestoreTaskArchive(archiveID, snapshot, 0)
	if !errors.Is(err, ErrTaskArchiveSecretKeyMismatch) {
		t.Fatalf("restore under another key = %v, want ErrTaskArchiveSecretKeyMismatch", err)
	}
	if !strings.Contains(err.Error(), "archive sealed with a different secret key; restore with the original ARTEX_SECRET_KEY or re-export") {
		t.Fatalf("mismatch error lacks the remedy: %v", err)
	}
	if after := archiveHotRowCount(t, d, task); after != before {
		t.Fatalf("refused restore inserted rows: %d -> %d", before, after)
	}
	var archived bool
	if err := d.QueryRow("SELECT archived_at IS NOT NULL AND deleted_at IS NOT NULL FROM tasks WHERE id=$1", task.ID).Scan(&archived); err != nil || !archived {
		t.Fatalf("task after refused restore = archived %v, %v", archived, err)
	}
}

// A format-4 manifest written before secret_key_id existed is probed through its
// first sealed value: the original key restores it, another key is refused.
func TestArchiveLegacyManifestSecretKeyCheck(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	useTestSecretKey(t)

	t.Run("same key restores", func(t *testing.T) {
		const password = "legacy-sealed-same-key"
		task, archiveID, snapshot := archiveTaskForSecretKeyTest(t, d, "legacy-same", password)
		legacy := legacyArchiveManifest(t, snapshot)
		claimArchiveRestore(t, d, archiveID)
		if _, err := d.RestoreTaskArchive(archiveID, legacy, 0); err != nil {
			t.Fatalf("legacy restore with the sealing key: %v", err)
		}
		creds, err := d.TaskCredentials(task.ID)
		if err != nil || len(creds) != 1 || creds[0].Password != password {
			t.Fatalf("restored credentials = %+v, %v", creds, err)
		}
	})

	t.Run("different key is refused", func(t *testing.T) {
		task, archiveID, snapshot := archiveTaskForSecretKeyTest(t, d, "legacy-other", "legacy-sealed-other-key")
		legacy := legacyArchiveManifest(t, snapshot)
		before := archiveHotRowCount(t, d, task)

		other, err := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
		if err != nil {
			t.Fatalf("newSecretBox(other): %v", err)
		}
		prev := activeSecretBox.Load()
		activeSecretBox.Store(other)
		t.Cleanup(func() { activeSecretBox.Store(prev) })

		claimArchiveRestore(t, d, archiveID)
		_, err = d.RestoreTaskArchive(archiveID, legacy, 0)
		if !errors.Is(err, ErrTaskArchiveSecretKeyMismatch) {
			t.Fatalf("legacy restore under another key = %v, want ErrTaskArchiveSecretKeyMismatch", err)
		}
		if after := archiveHotRowCount(t, d, task); after != before {
			t.Fatalf("refused legacy restore inserted rows: %d -> %d", before, after)
		}
	})
}

// An archive without any sealed secret carries nothing the key can corrupt, so
// a legacy manifest restores even under another key.
func TestArchiveLegacyManifestWithoutSealedValues(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	useTestSecretKey(t)

	task, archiveID, snapshot := archiveTaskForSecretKeyTest(t, d, "legacy-clear", "")
	legacy := legacyArchiveManifest(t, snapshot)
	other, err := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatalf("newSecretBox(other): %v", err)
	}
	prev := activeSecretBox.Load()
	activeSecretBox.Store(other)
	t.Cleanup(func() { activeSecretBox.Store(prev) })

	claimArchiveRestore(t, d, archiveID)
	if _, err := d.RestoreTaskArchive(archiveID, legacy, 0); err != nil {
		t.Fatalf("legacy restore without sealed values: %v", err)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil || live.Name != "sealed task" {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	var phases int
	if err := d.QueryRow("SELECT count(*) FROM task_phases WHERE task_id=$1", task.ID).Scan(&phases); err != nil || phases == 0 {
		t.Fatalf("restored task phases = %d, %v; want the archived set", phases, err)
	}
}

var _ = errors.Is
