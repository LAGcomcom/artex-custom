package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Web shell ledger tools.
//
// A web shell is the one foothold a web-only engagement actually holds, and before
// this ledger it existed only in the transcript: a worker uploaded a shell, the run
// ended, and the next run could not find the URL or the password again. These three
// tools make it a row — record it when it lands, read it back with its material, and
// record whether it is still alive.

func (t *ToolSet) webshellAdd() actool.CoreTool {
	return t.writeExpTool("webshell_add",
		"Record a web shell the engagement obtained, as soon as it answers. "+
			"url is the exact address that executes (including the extension the uploader produced). shell_type says which client speaks it, so a later round knows how to drive it. "+
			"password and key are the connection material — for antsword/behinder that is usually the password, for godzilla the key plus an optional password; store them here, not in a note. "+
			"The same (url, shell_type) is one entry: re-uploading over a dead shell updates it instead of adding a second. "+
			"Returns: {webshell:{id, url, shell_type, status}}.",
		obj(map[string]any{
			"url":              str("the URL that executes the shell, e.g. http://host/upload/x.jsp"),
			"shell_type":       map[string]any{"type": "string", "enum": db.TaskWebshellTypes(), "description": "which client/protocol the shell speaks (default webshell)"},
			"password":         str("optional connection password"),
			"key":              str("optional connection key (godzilla)"),
			"param_name":       str("optional request parameter that carries the payload, when it is not the client default"),
			"host":             str("optional host the shell is on (defaults to the URL host when omitted)"),
			"privilege":        str("optional: what the shell runs as, e.g. 'www-data', 'root', 'SYSTEM'"),
			"status":           map[string]any{"type": "string", "enum": []string{"alive", "dead", "untested"}, "description": "default untested"},
			"notes":            str("optional note: how it was uploaded, what it can reach"),
			"evidence_node_id": idp("optional fact node id proving the upload (record_fact returns it)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.TaskWebshellInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ws, err := t.ts.Webshells(taskID).Upsert(ctx, a)
			if err != nil {
				return actool.Errorf("webshell_add failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"webshell": webshellView(ws, true)})
		})
}

func (t *ToolSet) webshellList() actool.CoreTool {
	return t.readExpTool("webshell_list",
		"List the web shells this task holds (alive first). Read it before uploading another one: re-uploading over an existing shell wastes the foothold you already have. "+
			"Material (password/key) is omitted unless with_material is true — ask for it only when you are about to use the shell.",
		obj(map[string]any{
			"status":        map[string]any{"type": "string", "enum": []string{"all", "alive", "dead", "untested"}, "description": "default all"},
			"with_material": map[string]any{"type": "boolean", "description": "include password/key (default false)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status       string `json:"status"`
				WithMaterial bool   `json:"with_material"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items, err := t.ts.Webshells(taskID).List(ctx, a.Status, a.WithMaterial)
			if err != nil {
				return actool.Errorf("webshell_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, webshellView(&items[i], !a.WithMaterial))
			}
			return jsonResult(map[string]any{"count": len(out), "webshells": out})
		})
}

func (t *ToolSet) webshellStatus() actool.CoreTool {
	return t.writeExpTool("webshell_status",
		"Record whether a web shell still answers: alive when a request to its URL returned the shell's expected response, dead when it 404/403'd or the file was removed. "+
			"The check timestamp is stored, so a shell nobody has touched does not keep claiming to be alive. "+
			"Returns: {webshell:{id, url, status, last_checked_at}}.",
		obj(map[string]any{
			"id":     intp("the webshell id from webshell_add / webshell_list"),
			"status": map[string]any{"type": "string", "enum": []string{"alive", "dead", "untested"}, "description": "the result of the check"},
			"notes":  str("optional: what the check returned"),
		}, "id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID     int64  `json:"id"`
				Status string `json:"status"`
				Notes  string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.ts.Webshells(taskID).SetStatus(ctx, a.ID, a.Status, a.Notes, true); err != nil {
				return actool.Errorf("webshell_status failed: " + err.Error()), nil
			}
			ws, err := t.ts.Webshells(taskID).Get(ctx, a.ID)
			if err != nil {
				return actool.Errorf("webshell_status failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"webshell": webshellView(ws, true)})
		})
}

// webshellView renders one entry. redact drops the password/key so an inventory
// read does not pull secrets into the model context.
func webshellView(ws *db.TaskWebshell, redact bool) map[string]any {
	if ws == nil {
		return nil
	}
	m := map[string]any{
		"id":         ws.ID,
		"url":        ws.URL,
		"shell_type": ws.ShellType,
		"status":     ws.Status,
	}
	if ws.Host != "" {
		m["host"] = ws.Host
	}
	if ws.Privilege != "" {
		m["privilege"] = ws.Privilege
	}
	if ws.ParamName != "" {
		m["param_name"] = ws.ParamName
	}
	if ws.Notes != "" {
		m["notes"] = ws.Notes
	}
	if ws.LastCheckedAt != nil {
		m["last_checked_at"] = ws.LastCheckedAt
	}
	if !redact {
		if ws.Password != "" {
			m["password"] = ws.Password
		}
		if ws.Key != "" {
			m["key"] = ws.Key
		}
	}
	return m
}
