package server

import (
	"context"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// campaignReportData builds the report's campaign section from the task's own
// stores. It never reads a secret: loot values stay in task_loot, and the report
// only carries the kind, host and identity of what was collected.
//
// A read failure degrades to "that section is absent" rather than failing the
// whole report: the findings are the deliverable, the campaign section is
// context. The one exception is a nil pg, where there is no campaign layer at
// all and the section is simply omitted.
func campaignReportData(pg *db.DB, taskID int64) *report.Campaign {
	if pg == nil || taskID <= 0 {
		return nil
	}
	ctx := context.Background()
	out := &report.Campaign{LootByKind: map[string]int{}}

	loot, err := pg.Loot(taskID).List(ctx, "", "")
	if err == nil {
		for i := range loot {
			l := &loot[i]
			out.LootByKind[l.Kind]++
			out.Loot = append(out.Loot, report.LootLine{
				Kind: l.Kind, Host: l.Host, Domain: l.Domain,
				Username: l.Username, UsableFor: l.UsableFor,
			})
		}
	}
	if sessions, serr := pg.Sessions(taskID).List(ctx, "all"); serr == nil {
		for i := range sessions {
			s := &sessions[i]
			out.Sessions = append(out.Sessions, report.SessionLine{
				Proto: s.Proto, Host: s.Host, Port: s.Port,
				Identity: s.Identity, Privilege: s.Privilege, Status: s.Status,
			})
		}
	}
	if pivots, perr := pg.Pivots(taskID).List(ctx, "all"); perr == nil {
		for i := range pivots {
			p := &pivots[i]
			out.Pivots = append(out.Pivots, report.PivotLine{
				FromHost: p.FromHost, ToCIDR: p.ToCIDR, Method: p.Method, Status: p.Status,
			})
		}
	}
	if evidence, eerr := pg.ProtocolEvidence(taskID).List(ctx, "", false); eerr == nil {
		for i := range evidence {
			e := &evidence[i]
			out.ProtocolEvidence = append(out.ProtocolEvidence, report.ProtocolEvidenceLine{
				Proto: e.Proto, Host: e.Host, Port: e.Port, Tool: e.Tool, Command: e.Command,
			})
		}
	}
	if sum, aerr := pg.AuthzMatrix(taskID).Summary(ctx); aerr == nil && sum.Total > 0 {
		cov := &report.AuthzCoverage{
			Total: sum.Total, URLs: sum.URLs, Identities: sum.Identities,
			ByVerdict: sum.ByVerdict,
		}
		for i := range sum.Different {
			d := &sum.Different[i]
			cov.Different = append(cov.Different, report.AuthzLead{
				Identity: d.Identity, Method: d.Method, URL: d.URL, Status: d.Status,
				ObjectOwner: d.ObjectOwner, HasFinding: d.FindingNodeID != nil,
			})
		}
		out.Authz = cov
	}
	if len(out.Loot) == 0 && len(out.Sessions) == 0 && len(out.Pivots) == 0 &&
		len(out.ProtocolEvidence) == 0 && out.Authz == nil {
		return nil
	}
	return out
}
