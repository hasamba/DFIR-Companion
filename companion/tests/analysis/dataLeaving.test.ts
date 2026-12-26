import { describe, it, expect } from "vitest";
import { buildDataLeaving } from "../../src/analysis/dataLeaving.js";
import { projectByteRow, isByteRow } from "../../src/analysis/dataLeavingRows.js";
import type { ByteRow, LegacyByteRow } from "../../src/analysis/dataLeavingTypes.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { TransferVolume } from "../../src/analysis/transferVolume.js";

// Synthetic only: 10.x internal, 198.51.100.x / 203.0.113.x external, made-up hosts.
const EXT = "198.51.100.7";

function ev(id: string, over: Partial<ForensicEvent>): ForensicEvent {
  return {
    id,
    timestamp: "2026-03-01T10:00:00Z",
    description: `event ${id}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

function flow(
  id: string,
  src: string,
  dst: string,
  transfer: Omit<TransferVolume, "kind">,
  over: Partial<ForensicEvent> = {},
): ForensicEvent {
  return ev(id, {
    srcIp: src,
    dstIp: dst,
    port: 443,
    sources: ["Zeek"],
    transfer: { kind: "flow", ...transfer },
    ...over,
  });
}

function split(events: ForensicEvent[], inForensic = false): { rows: ByteRow[]; legacy: LegacyByteRow[] } {
  const rows: ByteRow[] = [];
  const legacy: LegacyByteRow[] = [];
  for (const e of events) {
    const p = projectByteRow(e, inForensic);
    if (!p) continue;
    if (isByteRow(p)) rows.push(p);
    else legacy.push(p);
  }
  return { rows, legacy };
}

const resolve = (map: Record<string, string>) => (ip: string) => map[ip];

describe("buildDataLeaving — acceptance fixture (#3235)", () => {
  const stage = ev("f-stage", {
    timestamp: "2026-03-01T09:40:00Z",
    asset: "WS-07",
    severity: "Medium",
    mitreTechniques: ["T1560.001"],
    processName: "7z.exe",
    description: "Sysmon Process create - 7z.exe a C:\\Users\\Public\\p.7z D:\\Share",
  });
  const rcloneRun = ev("f-rclone", {
    timestamp: "2026-03-01T09:58:00Z",
    asset: "WS-07",
    severity: "High",
    processName: "rclone.exe",
    mitreTechniques: ["T1567.002"],
    description: "Sysmon Process create - rclone.exe copy C:\\Users\\Public\\p.7z remote:bucket",
  });
  const upload = ev("f-upload", {
    timestamp: "2026-03-01T10:05:00Z",
    asset: "WS-07",
    severity: "High",
    mitreTechniques: ["T1041"],
    dstIp: EXT,
    description:
      "upload to https://203.0.113.50/u [confirmed exfiltration: preceded by archive staging on WS-07]",
  });
  const zeek = flow(
    "r-zeek",
    "10.0.5.20",
    EXT,
    { sent: 5_000_000, received: 20_000 },
    {
      timestamp: "2026-03-01T10:01:00Z",
    },
  );
  const aws = flow(
    "r-aws",
    "10.0.5.20",
    EXT,
    { sent: 4_900_000 },
    {
      timestamp: "2026-03-01T10:02:00Z",
      sources: ["AWS VPC Flow Logs"],
    },
  );

  const forensic = [stage, rcloneRun, upload];
  const { rows, legacy } = split([zeek, aws]);
  const summary = buildDataLeaving({
    rows,
    legacy,
    hosts: ["WS-07"],
    forensic,
    resolveHost: resolve({ "10.0.5.20": "WS-07" }),
  });

  it("shows the destination total once, not the sum of two sources measuring one path", () => {
    expect(summary.destinations).toHaveLength(1);
    expect(summary.destinations[0].destination).toBe(EXT);
    expect(summary.destinations[0].bytes).toBe(5_000_000);
    expect(summary.totalOut).toBe(5_000_000);
  });

  it("names the host, both sources, and opens both supporting events", () => {
    const row = summary.rows[0];
    expect(row.host).toBe("WS-07");
    expect(row.hostBasis).toBe("name");
    expect(row.bySource.map((s) => s.source).sort()).toEqual(["AWS VPC Flow Logs", "Zeek"]);
    expect(row.evidence.map((e) => e.id).sort()).toEqual(["r-aws", "r-zeek"]);
    expect(row.first).toBe("2026-03-01T10:01:00Z");
    expect(row.last).toBe("2026-03-01T10:02:00Z");
  });

  it("links the staged archive the staging pass used to the upload", () => {
    expect(summary.staging).toHaveLength(1);
    expect(summary.staging[0].archive.id).toBe("f-stage");
    expect(summary.staging[0].upload.id).toBe("f-upload");
    expect(summary.staging[0].minutesBetween).toBe(25);
  });

  it("reports the host as outbound with its total", () => {
    expect(summary.hosts.find((h) => h.host === "WS-07")).toMatchObject({
      state: "outbound",
      bytesOut: 5_000_000,
    });
  });
});

describe("buildDataLeaving — combining", () => {
  it("adds disjoint hosts sending to the same destination", () => {
    const { rows } = split([
      flow("a", "10.0.0.1", EXT, { sent: 100 }),
      flow("b", "10.0.0.2", EXT, { sent: 60 }, { sources: ["AWS VPC Flow Logs"] }),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.destinations[0].bytes).toBe(160);
    expect(s.destinations[0].hosts.sort()).toEqual(["10.0.0.1", "10.0.0.2"]);
  });

  it("counts a re-imported record once even under a new id", () => {
    const one = flow("a", "10.0.0.1", EXT, { sent: 100 });
    const again = { ...one, id: "a-reimport" };
    const { rows } = split([one, again]);
    expect(buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] }).totalOut).toBe(100);
  });

  it("does not count internal destinations, and says the host has internal-only telemetry", () => {
    const { rows } = split([flow("a", "10.0.5.20", "10.0.9.9", { sent: 1_000_000_000 })]);
    const s = buildDataLeaving({
      rows,
      legacy: [],
      hosts: ["WS-07"],
      forensic: [],
      resolveHost: resolve({ "10.0.5.20": "WS-07" }),
    });
    expect(s.destinations).toHaveLength(0);
    expect(s.totalOut).toBe(0);
    expect(s.hosts.find((h) => h.host === "WS-07")?.state).toBe("internal-only");
  });

  it("reads the reply counter when the outside opened the connection", () => {
    const { rows } = split([flow("a", "203.0.113.9", "10.0.5.30", { sent: 10, received: 777 })]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.rows[0]).toMatchObject({
      host: "10.0.5.30",
      hostBasis: "address",
      destination: "203.0.113.9",
      bytes: 777,
    });
  });

  it("marks an estimate and keeps the row's process", () => {
    const { rows } = split([
      flow(
        "g",
        "10.0.0.3",
        EXT,
        { sent: 50, estimate: true },
        { sources: ["GCP VPC Flow Logs"], processName: "curl" },
      ),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.rows[0].estimate).toBe(true);
    expect(s.rows[0].process).toBe("curl");
    expect(s.destinations[0].estimate).toBe(true);
  });

  it("names the host from the event when the counter was kept on the host", () => {
    const { rows } = split([
      flow(
        "v",
        "10.0.0.4",
        EXT,
        { sent: 9, onHost: true },
        { asset: "lnx-app-02", sources: ["VMConnection"] },
      ),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: ["lnx-app-02"], forensic: [] });
    expect(s.rows[0]).toMatchObject({ host: "lnx-app-02", hostBasis: "name" });
  });
});

describe("buildDataLeaving — SRUM intervals", () => {
  const srum = (id: string, intervals: { end: string; sent: number; row?: string }[], asset?: string) =>
    ev(id, {
      ...(asset ? { asset } : {}),
      processName: "backup.exe",
      sources: ["SRUM"],
      transfer: {
        kind: "app",
        onHost: true,
        sent: intervals.reduce((n, i) => n + i.sent, 0),
        intervals: intervals.map((i) => ({ ...i, scope: "s1" })),
      },
    });

  it("adds hourly rows without counting the same interval twice across imports", () => {
    const { rows } = split([
      srum(
        "s-a",
        [
          { end: "2026-03-01T10:00:00Z", sent: 100 },
          { end: "2026-03-01T11:00:00Z", sent: 200 },
        ],
        "FS-01",
      ),
      srum(
        "s-b",
        [
          { end: "2026-03-01T11:00:00Z", sent: 200 },
          { end: "2026-03-01T12:00:00Z", sent: 50 },
        ],
        "FS-01",
      ),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: ["FS-01"], forensic: [] });
    expect(s.undirected).toHaveLength(1);
    expect(s.undirected[0]).toMatchObject({ host: "FS-01", bytes: 350, intervals: 3, source: "SRUM" });
    expect(s.undirected[0].first).toBe("2026-03-01T10:00:00Z");
    expect(s.undirected[0].last).toBe("2026-03-01T12:00:00Z");
    expect(s.totalOut).toBe(0); // no destination, so never added to "leaving"
    expect(s.hosts.find((h) => h.host === "FS-01")?.state).toBe("undirected");
  });

  it("keeps the larger of two snapshots of one interval rather than adding them", () => {
    const { rows } = split([
      srum("s-a", [{ end: "2026-03-01T10:00:00Z", sent: 100, row: "1" }], "FS-01"),
      srum("s-b", [{ end: "2026-03-01T10:00:00Z", sent: 140, row: "9" }], "FS-01"),
    ]);
    expect(buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] }).undirected[0].bytes).toBe(140);
  });

  it("does not merge two hostless databases whose rows share an interval", () => {
    const { rows } = split([
      srum("s-a", [{ end: "2026-03-01T10:00:00Z", sent: 100, row: "1" }]),
      srum("s-b", [{ end: "2026-03-01T10:00:00Z", sent: 70, row: "1" }]),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.undirected[0]).toMatchObject({ hostBasis: "not-recorded", bytes: 170 });
  });

  it("lists an rclone run summary as volume with no recorded destination", () => {
    const { rows } = split([
      ev("rc", {
        asset: "WS-07",
        sources: ["rclone log"],
        severity: "High",
        transfer: { kind: "app", sent: 4_968_000_000 },
      }),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: ["WS-07"], forensic: [] });
    expect(s.undirected[0]).toMatchObject({
      host: "WS-07",
      source: "rclone log",
      bytes: 4_968_000_000,
      intervals: 0,
    });
  });
});

describe("buildDataLeaving — hosts without byte telemetry", () => {
  it("says volume unknown, never 0 B, for a host with no byte telemetry", () => {
    const s = buildDataLeaving({ rows: [], legacy: [], hosts: ["DC-01"], forensic: [] });
    const h = s.hosts.find((x) => x.host === "DC-01");
    expect(h?.state).toBe("none");
    expect(h?.bytesOut).toBeUndefined();
    expect(h?.note).toBe("volume unknown, no byte telemetry imported");
  });

  it("qualifies the claim when internal addresses with bytes could not be matched to a host", () => {
    const { rows } = split([flow("a", "10.0.0.8", EXT, { sent: 5 })]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: ["DC-01"], forensic: [] });
    expect(s.counts.unmatchedAddresses).toBe(1);
    expect(s.hosts.find((x) => x.host === "DC-01")?.note).toMatch(/not matched to a host name/);
  });

  it("names a host whose only byte rows predate the counters", () => {
    const legacyRow = ev("old", {
      asset: "WS-09",
      sources: ["VMConnection"],
      description:
        "VMConnection: curl outbound 10.0.0.9 -> 198.51.100.7:443 (tcp), remote 198.51.100.7, sent 10 B, received 2 B",
    });
    const { rows, legacy } = split([legacyRow]);
    const s = buildDataLeaving({ rows, legacy, hosts: ["WS-09"], forensic: [] });
    expect(s.counts.legacyRows).toBe(1);
    expect(s.hosts.find((x) => x.host === "WS-09")?.state).toBe("legacy");
  });

  it("caps the evidence list but keeps the true count", () => {
    const events = Array.from({ length: 70 }, (_, i) =>
      flow(
        `m${i}`,
        "10.0.0.1",
        EXT,
        { sent: 1 },
        { timestamp: `2026-03-01T10:${String(i % 60).padStart(2, "0")}:${String(i).padStart(2, "0")}Z` },
      ),
    );
    const { rows } = split(events);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.rows[0].evidence).toHaveLength(50);
    expect(s.rows[0].evidenceCount).toBe(70);
    expect(s.rows[0].bytes).toBe(70);
  });
});

describe("buildDataLeaving — review regressions", () => {
  it("keeps two flows on one address pair apart when their source ports differ", () => {
    const a = flow(
      "a",
      "10.0.0.1",
      EXT,
      { sent: 4249 },
      { sources: ["AWS VPC Flow Logs"], description: "same text" },
    );
    const b = { ...a, id: "b", canonical: undefined };
    const rows = split([
      { ...a, canonical: { network: { source: { port: 50000 } } } as ForensicEvent["canonical"] },
      { ...b, canonical: { network: { source: { port: 50001 } } } as ForensicEvent["canonical"] },
    ]).rows;
    expect(buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] }).totalOut).toBe(8498);
  });

  it("does not merge two users' identical SRUM samples on one host", () => {
    const srum = (id: string, scope: string) =>
      ev(id, {
        asset: "FS-01",
        processName: "sync.exe",
        sources: ["SRUM"],
        transfer: {
          kind: "app",
          onHost: true,
          sent: 100,
          intervals: [{ end: "2026-03-01T10:00:00Z", sent: 100, scope }],
        },
      });
    const { rows } = split([srum("u1", "scope-a"), srum("u2", "scope-b")]);
    expect(buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] }).undirected[0].bytes).toBe(200);
  });

  it("totals every destination even past the display cap", () => {
    const events = Array.from({ length: 501 }, (_, i) =>
      flow(`d${i}`, "10.0.0.1", `203.0.113.${i % 250}`, { sent: 10 }, { port: 1000 + i }),
    ).map((e, i) => ({
      ...e,
      dstIp: i < 250 ? `203.0.113.${i}` : i < 500 ? `198.51.100.${i - 250}` : "192.0.2.1",
    }));
    const s = buildDataLeaving({ rows: split(events).rows, legacy: [], hosts: [], forensic: [] });
    expect(s.destinations).toHaveLength(500);
    expect(s.destinationCount).toBe(501);
    expect(s.totalOut).toBe(5010);
  });

  it("never counts broadcast or multicast as leaving", () => {
    const { rows } = split([
      flow("m1", "10.0.0.1", "224.0.0.251", { sent: 300 }),
      flow("m2", "10.0.0.1", "255.255.255.255", { sent: 300 }),
      flow("m3", "fe80::1", "ff02::fb", { sent: 66 }),
    ]);
    expect(buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] }).totalOut).toBe(0);
  });

  it("adds no row for a record that did not carry the outbound direction", () => {
    const { rows } = split([
      flow("in", "203.0.113.9", "10.0.0.5", { sent: 500 }, { sources: ["AWS VPC Flow Logs"] }),
    ]);
    const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
    expect(s.rows).toHaveLength(0);
    expect(s.counts.unmeasured).toBe(1);
  });

  it("keeps two machines that share a first DNS label apart", () => {
    const { rows } = split([
      flow(
        "w1",
        "10.0.0.1",
        EXT,
        { sent: 600, onHost: true },
        { asset: "web.lab.example", sources: ["VMConnection"] },
      ),
    ]);
    const s = buildDataLeaving({
      rows,
      legacy: [],
      hosts: ["web.corp.example", "web.lab.example"],
      forensic: [],
    });
    expect(s.hosts.find((h) => h.host === "web.corp.example")?.state).toBe("none");
    expect(s.hosts.find((h) => h.host === "web.lab.example")?.bytesOut).toBe(600);
  });
});

describe("buildDataLeaving — which archive is named beside a marked upload (#4226)", () => {
  const archive = (id: string, timestamp: string) =>
    ev(id, { timestamp, asset: "WS-07", mitreTechniques: ["T1560.001"], description: `archive ${id}` });
  const marked = ev("up", {
    timestamp: "2026-03-01T17:00:00Z",
    asset: "WS-07",
    severity: "High",
    mitreTechniques: ["T1041"],
    dstIp: EXT,
    description: "upload [confirmed exfiltration: preceded by archive staging on WS-07]",
  });
  const staging = (forensic: ForensicEvent[]) =>
    buildDataLeaving({ rows: [], legacy: [], hosts: ["WS-07"], forensic, resolveHost: () => undefined })
      .staging;

  it("names the earliest archive in the window before the upload, not an older backup", () => {
    const [link] = staging([
      archive("backup", "2026-03-01T06:00:00Z"),
      archive("second", "2026-03-01T16:30:00Z"),
      archive("first", "2026-03-01T16:15:00Z"),
      marked,
    ]);
    expect(link.archive.id).toBe("first");
    expect(link.minutesBetween).toBe(45);
  });

  it("keeps the host's earliest archive for a mark with none in the window", () => {
    const [link] = staging([
      archive("old", "2026-03-01T06:00:00Z"),
      archive("later", "2026-03-01T07:00:00Z"),
      marked,
    ]);
    expect(link.archive.id).toBe("old");
  });
});
