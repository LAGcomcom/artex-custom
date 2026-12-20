package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// campaign_ingest: turn the raw output of the offensive tools a worker already
// ran into campaign-layer state, without the model retyping hashes.
//
// The scanner ingest (ingest_scan_output) writes assets and facts. This one
// writes what the campaign layer owns: loot (a proven credential or a cracked
// hash), sessions (a successful authentication), attack-state entities (a host
// that answered, a template that is ESC-vulnerable) and one fact per notable
// observation. The parsers are deterministic (agent/campaign_parsers.go): the
// model supplies a path and a format, never the values.

// lootMatchKey is the join key between a parsed session and the loot it
// authenticated with: lowercase host plus the bare account name, so
// "CORP\\svc_backup", "corp\\SVC_BACKUP" and "svc_backup" all match.
func lootMatchKey(host, identity string) string {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	id := strings.TrimSpace(identity)
	if i := strings.LastIndexAny(id, "\\"); i >= 0 {
		id = id[i+1:]
	}
	return h + "|" + strings.ToLower(id)
}

// campaignLootRef is one loot row written by the current ingest, kept so a
// session can point at the exact credential it authenticated with.
type campaignLootRef struct {
	id   int64
	kind string
}

// selectLootRef chooses the loot a parsed session authenticates with. A unique
// account match is enough; when one account has several credentials (a password
// and its NTLM hash), only a row of the kind the success line proved is used.
// Repeated success lines for the same value collapse onto one loot id, so a
// duplicate line cannot make an otherwise unique match look ambiguous.
// Anything still ambiguous stays unlinked rather than guessing.
func selectLootRef(refs []campaignLootRef, authKind string) (int64, bool) {
	ids := map[int64]struct{}{}
	for _, ref := range refs {
		if authKind != "" && ref.kind != authKind {
			continue
		}
		ids[ref.id] = struct{}{}
	}
	if len(ids) != 1 {
		return 0, false
	}
	for id := range ids {
		return id, true
	}
	return 0, false
}

func (t *ToolSet) campaignIngestTool() actool.CoreTool {
	const name = "campaign_ingest"
	formats := []string{"netexec", "sqlmap", "hashcat-pot", "certipy", "bloodhound-json", "ldap-ldif"}
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Ingest the output file of an offensive tool into this task's campaign state, without reading or retyping its content. Redirect the tool's output to a file, then call campaign_ingest with the format and path. " +
			"formats: netexec (NetExec/CrackMapExec log: [+] user:secret lines become loot plus a session, [-] lines become a fact), sqlmap (stdout: a confirmed parameter/Type pair becomes a fact plus a host entity carrying the injection and DBMS), hashcat-pot (hash:plaintext lines become loot), certipy (text output: ESC-flagged certificate templates become identity entities plus a fact), bloodhound-json (users/computers export: users become identity entities, computers become host entities), ldap-ldif (ldapsearch default output: sAMAccountName users become identity entities, dNSHostName computers become host entities, SPNs are flagged). " +
			"path is relative to your working directory; a path outside it, or a symlink leading outside, is refused. Files over 256 MiB are refused. One file yields at most 2000 entries; the rest are counted in truncated. " +
			"A parser never reports a finding: a sqlmap confirmation or an ESC template is a lead you must still verify and report with report_finding. " +
			"Returns: {format, loot_written, sessions_written, entities_written, facts_written, facts_existing, skipped, truncated, errors}",
		Schema: obj(map[string]any{
			"format": map[string]any{"type": "string", "enum": formats, "description": "which tool produced the file"},
			"path":   str("path of the output file, relative to your working directory"),
		}, "format", "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runCampaignIngest(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runCampaignIngest(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		Format string `json:"format"`
		Path   string `json:"path"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	read := campaignReaders[a.Format]
	if read == nil {
		return actool.Errorf("format must be one of netexec, sqlmap, hashcat-pot, certipy, bloodhound-json, ldap-ldif"), nil
	}
	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	f, err := openScanOutputInBase(t.workBase, root, a.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer f.Close()

	res := &campaignParseResult{}
	if err := read(io.LimitReader(f, scanMaxFileBytes), res); err != nil {
		// The parser error can quote the file; it is not returned.
		return actool.Errorf("the file could not be read as " + a.Format + " output"), nil
	}

	taskID, terr := t.campaignTaskID()
	if terr != nil {
		return actool.Errorf(terr.Error()), nil
	}

	out := map[string]any{
		"format": a.Format, "skipped": res.Skipped, "truncated": res.Truncated,
	}
	errs := []string{}
	addErr := func(what string, err error) {
		if len(errs) < 10 {
			errs = append(errs, what+": "+err.Error())
		}
	}

	lootWritten := 0
	// lootByKey is the match table for session -> loot linking: host (lower) +
	// the bare account name (DOMAIN\\user and user are the same account), plus
	// the loot kind. A session binds to a loot row only when the match is unique.
	lootByKey := map[string][]campaignLootRef{}
	for _, it := range res.Loot {
		l, uerr := t.ts.Loot(taskID).Upsert(ctx, db.TaskLootInput{
			Kind: it.Kind, Host: it.Host, Domain: it.Domain, Username: it.Username,
			Value: it.Value, UsableFor: it.UsableFor, Note: it.Note, Source: "agent",
		})
		if uerr != nil {
			addErr("loot "+it.Kind, uerr)
			continue
		}
		lootWritten++
		if l != nil {
			key := lootMatchKey(it.Host, it.Username)
			lootByKey[key] = append(lootByKey[key], campaignLootRef{id: l.ID, kind: it.Kind})
		}
	}
	out["loot_written"] = lootWritten

	sessionsWritten := 0
	for _, it := range res.Sessions {
		in := db.TaskSessionInput{
			Proto: it.Proto, Host: it.Host, Port: it.Port, Identity: it.Identity,
			Privilege: it.Privilege, Notes: it.Note, Status: "open",
		}
		// Link the session to the loot it authenticated with. The success line
		// names the kind it proved, so a password and its NTLM hash on one account
		// no longer cancel each other out.
		if id, ok := selectLootRef(lootByKey[lootMatchKey(it.Host, it.Identity)], it.AuthKind); ok {
			in.LootID = &id
		}
		if _, serr := t.ts.Sessions(taskID).Upsert(ctx, in); serr != nil {
			addErr("session "+it.Proto, serr)
			continue
		}
		sessionsWritten++
	}
	out["sessions_written"] = sessionsWritten

	entitiesWritten := 0
	if len(res.Entities) > 0 {
		inputs := make([]db.AttackEntityInput, 0, len(res.Entities))
		for _, e := range res.Entities {
			inputs = append(inputs, db.AttackEntityInput{Kind: e.Kind, Key: e.Key, Label: e.Label, Props: e.Props})
		}
		if n, _, uerr := t.ts.AttackState(taskID).Upsert(ctx, inputs, nil); uerr != nil {
			addErr("entities", uerr)
		} else {
			entitiesWritten = n
		}
	}
	out["entities_written"] = entitiesWritten

	factsWritten, factsExisting := 0, 0
	if len(res.Facts) > 0 {
		w, ex, ferrs, ferr := t.recordScanFacts(res.Facts)
		if ferr != nil {
			addErr("facts", ferr)
		}
		factsWritten, factsExisting = w, ex
		for _, e := range ferrs {
			addErr("fact", fmt.Errorf("%s", e))
		}
	}
	out["facts_written"], out["facts_existing"] = factsWritten, factsExisting
	if len(errs) > 0 {
		out["errors"] = errs
	}
	if lootWritten == 0 && sessionsWritten == 0 && entitiesWritten == 0 && factsWritten == 0 && res.Skipped == 0 {
		out["note"] = "the file parsed but yielded nothing: check the format matches the tool (netexec log vs sqlmap stdout), or the run produced no success lines"
	}
	return jsonResult(out)
}
