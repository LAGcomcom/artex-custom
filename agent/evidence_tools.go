package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Protocol evidence tools: the non-HTTP sibling of the traffic evidence tools.
//
// prove_goal and report_finding can cite a captured HTTP exchange. Everything the
// campaign layer obtains off-web -- an SMB session, an LDAP bind, a Kerberos
// ticket, a MySQL login, a WinRM shell -- produces no HTTP exchange, so before
// these tools a finding resting on one could cite only a fact, and a fact is a
// claim. evidence_record stores the tool, the exact command and the transcript
// (sealed at rest); evidence_bind attaches it to a finding the way
// bind_finding_traffic attaches a snapshot.

func (t *ToolSet) evidenceStore() (*db.EvidenceStore, int64, error) {
	taskID, err := t.campaignTaskID()
	if err != nil {
		return nil, 0, err
	}
	return t.ts.ProtocolEvidence(taskID), taskID, nil
}

func (t *ToolSet) evidenceRecord() actool.CoreTool {
	return t.writeExpTool("evidence_record",
		"Record one non-HTTP capture as evidence: the tool, the exact command, and the transcript it printed. Use it whenever a claim rests on something other than an HTTP exchange -- an SMB session that authenticated, an LDAP bind that succeeded, a Kerberos ticket you requested, a MySQL login, a WinRM shell, a DNS zone transfer, a raw TCP banner. "+
			"Without this, a finding about an internal service can only cite a fact, and a fact is your claim, not a capture. The transcript is encrypted at rest (it may carry a bind password or a session key) and is returned decrypted to you. "+
			"The identical capture recorded twice returns the existing row instead of a duplicate. "+
			"Returns: {evidence:{id, proto, host, port, tool, command, exit_code, captured_at}}.",
		obj(map[string]any{
			"proto":            map[string]any{"type": "string", "enum": db.ProtocolEvidenceKinds(), "description": "the protocol the capture speaks"},
			"command":          str("the exact command/invocation that produced the transcript"),
			"transcript":       str("the captured output itself, verbatim (not a summary). Include the line that proves the claim."),
			"host":             str("optional target host"),
			"port":             intp("optional target port"),
			"tool":             str("optional tool name, e.g. netexec, impacket, ldapsearch, certipy"),
			"exit_code":        intp("optional exit status of the command"),
			"notes":            str("optional note: what this capture is meant to prove"),
			"evidence_node_id": idp("optional fact node id that this capture backs"),
		}, "proto", "command", "transcript"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.ProtocolEvidenceInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			store, _, err := t.evidenceStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e, err := store.Record(ctx, a)
			if err != nil {
				return actool.Errorf("evidence_record failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"evidence": protocolEvidenceView(e, false)})
		})
}

func (t *ToolSet) evidenceList() actool.CoreTool {
	return t.readExpTool("evidence_list",
		"List this task's non-HTTP captures, newest first, with the tool and command that produced each. Pass with_transcript=true only when you need to re-read the output; the list itself is enough to know what evidence exists for a claim.",
		obj(map[string]any{
			"proto":           map[string]any{"type": "string", "description": "optional proto filter", "enum": append([]string{"all"}, db.ProtocolEvidenceKinds()...)},
			"with_transcript": map[string]any{"type": "boolean", "description": "include the captured output (default false)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Proto          string `json:"proto"`
				WithTranscript bool   `json:"with_transcript"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			store, _, err := t.evidenceStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items, err := store.List(ctx, a.Proto, a.WithTranscript)
			if err != nil {
				return actool.Errorf("evidence_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, protocolEvidenceView(&items[i], !a.WithTranscript))
			}
			return jsonResult(map[string]any{"count": len(out), "evidence": out})
		})
}

func (t *ToolSet) evidenceBind() actool.CoreTool {
	return t.writeExpTool("evidence_bind",
		"Attach a recorded capture to a finding, the way bind_finding_traffic attaches an HTTP snapshot. role says what the capture does for the claim: proof (it is the demonstration), supporting (it corroborates), counterevidence (it bounds the claim). Bind at least one proof capture before reporting a finding whose impact was demonstrated over a non-HTTP protocol.",
		obj(map[string]any{
			"finding_id":  idp("the finding id (report_finding returns it)"),
			"evidence_id": idp("the capture id (evidence_record / evidence_list returns it)"),
			"role":        map[string]any{"type": "string", "enum": []string{"proof", "supporting", "counterevidence"}, "description": "default supporting"},
			"note":        str("optional note: which line of the transcript proves what"),
		}, "finding_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Role       string          `json:"role"`
				Note       string          `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			findingID, evidenceID := pid(a.FindingID), pid(a.EvidenceID)
			if findingID == 0 || evidenceID == 0 {
				return actool.Errorf("finding_id and evidence_id are required"), nil
			}
			store, _, err := t.evidenceStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := store.Bind(ctx, findingID, evidenceID, a.Role, a.Note); err != nil {
				return actool.Errorf("evidence_bind failed: " + err.Error()), nil
			}
			bound, _ := store.BoundForFinding(ctx, findingID)
			out := make([]map[string]any, 0, len(bound))
			for i := range bound {
				out = append(out, protocolEvidenceView(&bound[i], true))
			}
			return jsonResult(map[string]any{"finding_id": findingID, "bound": out})
		})
}

// protocolEvidenceView renders one capture. redact drops the transcript body,
// keeping its size, so an overview can say "we have a capture" without pulling a
// password-bearing transcript into the prompt.
func protocolEvidenceView(e *db.ProtocolEvidence, redact bool) map[string]any {
	if e == nil {
		return nil
	}
	m := map[string]any{
		"id":          e.ID,
		"proto":       e.Proto,
		"captured_at": e.CapturedAt,
	}
	if e.Host != "" {
		m["host"] = e.Host
	}
	if e.Port > 0 {
		m["port"] = e.Port
	}
	if e.Tool != "" {
		m["tool"] = e.Tool
	}
	if e.Command != "" {
		m["command"] = truncOutput(e.Command, 300)
	}
	if e.ExitCode != nil {
		m["exit_code"] = *e.ExitCode
	}
	if e.Notes != "" {
		m["notes"] = e.Notes
	}
	if e.EvidenceNodeID != nil {
		m["evidence_node_id"] = *e.EvidenceNodeID
	}
	if redact {
		m["transcript_bytes"] = len(e.Transcript)
	} else {
		m["transcript"] = e.Transcript
	}
	return m
}
