import { describe, it, expect } from "vitest";
import { buildContainmentSummary } from "../../src/analysis/containment.js";
import { renderContainmentSection } from "../../src/reports/containmentSection.js";
import { countsOnlyContainment, renderScopeSection } from "../../src/reports/scopeSection.js";
import type { ContainmentChange } from "../../src/analysis/containmentStore.js";
import type { HostScopeLedger } from "../../src/analysis/hostScope.js";

const change = (over: Partial<ContainmentChange>): ContainmentChange => ({
  id: "c1",
  kind: "host",
  name: "ws-042",
  from: "not-contained",
  to: "network-isolated",
  note: "",
  analyst: "alice",
  at: "2026-03-01T12:00:00.000Z",
  ...over,
});

const ledger = (over: Partial<HostScopeLedger> = {}): HostScopeLedger => ({
  hosts: [],
  counts: { unknown: 0, suspected: 0, confirmed: 2, cleared: 0, "out-of-scope": 0 },
  referencedNeverCollected: 0,
  fleet: null,
  nearDuplicates: [],
  ...over,
});

describe("renderContainmentSection", () => {
  it("states counts of tracked subjects and a row per subject with its proof", () => {
    const md = renderContainmentSection(
      buildContainmentSummary({
        changes: [
          change({ proof: { kind: "velociraptor-flow", ref: "F.ABC" } }),
          change({ id: "c2", kind: "account", name: "CORP\\jdoe", from: "at-risk", to: "password-reset" }),
        ],
      }),
    );
    expect(md).toContain("### Containment (analyst-recorded)");
    expect(md).toContain("1 tracked host: 1 network isolated.");
    expect(md).toContain("1 tracked account: 1 password reset.");
    expect(md).toContain("Velociraptor flow: F.ABC");
    expect(md).toContain("does not isolate hosts or reset accounts");
  });

  it("escapes adversary-shaped names so they cannot forge table structure", () => {
    const md = renderContainmentSection(
      buildContainmentSummary({ changes: [change({ name: "evil|host\n## Forged" })] }),
    );
    const row = md.split("\n").find((l) => l.includes("evil"))!;
    expect(row).toContain("evil\\|host");
    expect(md).not.toMatch(/^## Forged/m);
  });

  it("is appended under Scope and clearance only when containment is attached", () => {
    expect(renderScopeSection(ledger())).not.toContain("Containment");
    const summary = buildContainmentSummary({ changes: [change({})] });
    expect(renderScopeSection(ledger({ containment: summary }))).toContain(
      "### Containment (analyst-recorded)",
    );
  });

  it("withholds every row from the redacted export but keeps the counts", () => {
    const summary = buildContainmentSummary({
      changes: [
        change({
          name: "secret-host",
          analyst: "Real Person",
          note: "private",
          proof: { kind: "note", ref: "private ref" },
        }),
      ],
    });
    const md = renderScopeSection(countsOnlyContainment(ledger({ containment: summary }))!);
    expect(md).toContain("1 tracked host: 1 network isolated.");
    expect(md).toContain("withheld from this redacted export");
    for (const leak of ["secret-host", "Real Person", "private"]) expect(md).not.toContain(leak);
  });
});
