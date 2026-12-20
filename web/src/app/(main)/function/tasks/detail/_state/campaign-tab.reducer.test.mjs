import { activeRowCount, authzLeadCount, campaignTabReducer, initialCampaignTabState } from "./campaign-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an unchanged poll keeps the state object", () => {
  const rows = [{ id: 1, kind: "password", source: "agent", created_at: "", updated_at: "", value_len: 12 }];
  const s = campaignTabReducer(initialCampaignTabState, { type: "lootLoaded", loot: rows });
  assert.equal(campaignTabReducer(s, { type: "lootLoaded", loot: structuredClone(rows) }), s);
  assert.notEqual(campaignTabReducer(s, { type: "lootLoaded", loot: [] }), s);
});

test("a successful load clears the error banner", () => {
  const failed = campaignTabReducer(initialCampaignTabState, { type: "failed", error: "offline" });
  assert.equal(campaignTabReducer(failed, { type: "lootLoaded", loot: [] }).error, "");
});

test("reveal is per view, so showing loot does not unmask pivots", () => {
  let s = campaignTabReducer(initialCampaignTabState, { type: "revealChanged", key: "loot", on: true });
  assert.deepEqual(s.revealed, {
  loot: true,
  pivots: false,
  evidence: false,
  identities: false,
  webshells: false,
});
  s = campaignTabReducer(s, { type: "revealChanged", key: "loot", on: false });
  assert.equal(s.revealed.loot, false);
});

test("filters are kept per view and survive a view switch", () => {
  let s = campaignTabReducer(initialCampaignTabState, { type: "filterChanged", patch: { lootKind: "ntlm" } });
  s = campaignTabReducer(s, { type: "viewChanged", view: "pivots" });
  s = campaignTabReducer(s, { type: "filterChanged", patch: { pivotStatus: "active" } });
  assert.equal(s.lootKind, "ntlm");
  assert.equal(s.pivotStatus, "active");
});

test("the row count follows the current view and is 0 before it loads", () => {
  let s = campaignTabReducer(initialCampaignTabState, { type: "lootLoaded", loot: [{ id: 1 }, { id: 2 }] });
  assert.equal(activeRowCount(s), 2);
  s = campaignTabReducer(s, { type: "viewChanged", view: "evidence" });
  assert.equal(activeRowCount(s), 0);
});

test("authz leads count the differing cells, not every cell", () => {
  const cells = [
    { id: 1, identity: "a", method: "GET", url: "/x", verdict: "allowed", observed_at: "" },
    { id: 2, identity: "b", method: "GET", url: "/x", verdict: "different", observed_at: "" },
  ];
  const summary = { total: 2, by_verdict: { allowed: 1, different: 1 }, urls: 1, identities: 2, different: [cells[1]] };
  let s = campaignTabReducer(initialCampaignTabState, { type: "authzLoaded", cells, summary });
  s = campaignTabReducer(s, { type: "viewChanged", view: "authz" });
  assert.equal(activeRowCount(s), 2);
  assert.equal(authzLeadCount(s), 1);
  assert.equal(authzLeadCount(initialCampaignTabState), 0);
});
