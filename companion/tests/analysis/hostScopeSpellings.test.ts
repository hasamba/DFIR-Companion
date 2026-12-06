// #3344: the spellings a forensic-timeline "Hide out-of-scope" toggle may hide. Built from the SAME
// alias index as the ledger, and only for hosts whose out-of-scope decision still holds: a stale
// decision or a host a finding links to stays visible, because hiding it would put attacker activity
// behind a flag nobody re-reads.
import { describe, expect, it } from "vitest";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";
import { outOfScopeView } from "../../src/analysis/hostScopeSpellings.js";
import type { HostScopeStatus } from "../../src/analysis/hostScopeStore.js";

function row(
  name: string,
  effectiveStatus: HostScopeStatus,
  over: { derived?: HostScopeStatus; stale?: string } = {},
) {
  return {
    name,
    effectiveStatus,
    derivedStatus: over.derived ?? "unknown",
    ...(over.stale ? { stale: over.stale } : {}),
  };
}

describe("outOfScopeView", () => {
  it("lists only out-of-scope hosts, with every spelling the fleet links to them", () => {
    const index = buildHostAliasIndex(
      [{ clientId: "C.1234", hostname: "ws-042", fqdn: "ws-042.example.test" }],
      {},
    );
    const view = outOfScopeView(
      {
        hosts: [
          row("ws-042.example.test", "out-of-scope"),
          row("ws-001", "cleared"),
          row("ws-002", "unknown"),
        ],
      },
      index,
    );
    expect(view.outOfScopeSpellings).toEqual(["c.1234", "ws-042", "ws-042.example.test"]);
    expect(view.outOfScopeShownForReview).toBe(0);
  });

  it("includes a spelling an analyst merge folded into the host", () => {
    const index = buildHostAliasIndex([], { legacy: "ws-042" });
    const view = outOfScopeView({ hosts: [row("ws-042", "out-of-scope")] }, index);
    expect(view.outOfScopeSpellings).toEqual(["legacy", "ws-042"]);
  });

  it("never hides a raw spelling that resolves to a different machine", () => {
    // Fleet links web -> web.example.test; a merge folds legacy into `web`. The `web` row carries legacy's
    // events, but a raw `web` event belongs to web.example.test and must stay visible.
    const index = buildHostAliasIndex([{ hostname: "web", fqdn: "web.example.test" }], { legacy: "web" });
    const view = outOfScopeView(
      { hosts: [row("web", "out-of-scope"), row("web.example.test", "unknown")] },
      index,
    );
    expect(view.outOfScopeSpellings).toEqual(["legacy"]);
  });

  it("keeps stale and finding-linked out-of-scope hosts visible, and counts them for review", () => {
    const index = buildHostAliasIndex([], {});
    const view = outOfScopeView(
      {
        hosts: [
          row("ws-1", "out-of-scope", { stale: "new evidence since the decision" }),
          row("ws-2", "out-of-scope", { derived: "confirmed" }),
          row("ws-3", "out-of-scope", { derived: "suspected" }),
        ],
      },
      index,
    );
    expect(view.outOfScopeSpellings).toEqual(["ws-3"]);
    expect(view.outOfScopeShownForReview).toBe(2);
  });

  it("drops a reopened host (its effective status is back to derived)", () => {
    const index = buildHostAliasIndex([], {});
    const view = outOfScopeView({ hosts: [row("ws-1", "unknown"), row("ws-2", "suspected")] }, index);
    expect(view).toEqual({ outOfScopeSpellings: [], outOfScopeShownForReview: 0 });
  });
});
