import { describe, it, expect } from "vitest";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { buildLateralPaths } from "../../src/analysis/evidenceGraph.js";
import { collectRawHostEvidence } from "../../src/analysis/hostScopeAggregate.js";
import { readHuntField } from "../../src/analysis/huntQueryFields.js";
import { rosterOf } from "../../src/analysis/ai/watson/superRoster.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3091: a 4648's TargetServerName is now stored as network.destination.hostname. These pin what
// that field reaches beyond the lateral-path rule: the host-scope references, the hunt field and
// Watson's masking roster — and the whole importer → lateral path seam. Synthetic hosts only.

const sec = (computer: string, event_id: number, at: string, event_data: Record<string, string>) => ({
  "@timestamp": `2026-06-01T${at}:00Z`,
  log_name: "Security",
  computer_name: computer,
  event_id,
  level: "Information",
  event_data,
});

const elastic = (...sources: object[]): string =>
  JSON.stringify({ data: sources.map((s) => ({ _index: "win", _type: "winevtx", _source: s })) });

const toForensic = (e: SiemEvent): ForensicEvent => ({
  ...e,
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const CRED_4648 = sec("HOST-SRC", 4648, "08:00", {
  SubjectUserName: "jdoe",
  SubjectDomainName: "CORP",
  TargetUserName: "opsadmin",
  TargetDomainName: "CORP",
  TargetServerName: "HOST-DST",
  IpAddress: "192.0.2.20",
});
// The target's own record: Workstation Name "-" and an address no record binds to a workstation.
const LOGON_4624 = sec("HOST-DST", 4624, "08:01", {
  TargetUserName: "opsadmin",
  TargetDomainName: "CORP",
  LogonType: "3",
  WorkstationName: "-",
  IpAddress: "192.0.2.50",
});

const imported = (...rows: object[]) => parseSiemExport(elastic(...rows)).events.map(toForensic);

describe("4648 TargetServerName side effects (#3091)", () => {
  it("host scope lists the target as a host the source references", () => {
    const raw = collectRawHostEvidence(imported(CRED_4648));
    expect([...(raw.references.get("HOST-SRC") ?? [])]).toContain("HOST-DST");
  });

  it("the hunt field destination.hostname matches the 4648 by its target", () => {
    const [e] = imported(CRED_4648);
    expect(readHuntField(e, "destination.hostname")).toBe("HOST-DST");
  });

  it("Watson's masking roster lists the target host", () => {
    expect(rosterOf(imported(CRED_4648)).hosts).toContain("HOST-DST");
  });
});

describe("importer → lateral movement path (#3091)", () => {
  it("a 4648 on the source plus the target's unattributed network logon draw one path", () => {
    const s = emptyState("c1");
    s.forensicTimeline.push(...imported(CRED_4648, LOGON_4624));
    const hops = buildLateralPaths(s).flatMap((p) => p.hops);
    expect(hops).toHaveLength(1);
    expect(hops[0]).toMatchObject({
      from: "host:host-src",
      to: "host:host-dst",
      rule: "explicit-credential",
      confidence: "medium",
    });
  });

  it("the 4648 alone draws no path", () => {
    const s = emptyState("c1");
    s.forensicTimeline.push(
      ...imported(CRED_4648, sec("HOST-DST", 4688, "07:00", { NewProcessName: "C:\\x.exe" })),
    );
    expect(buildLateralPaths(s)).toEqual([]);
  });
});
