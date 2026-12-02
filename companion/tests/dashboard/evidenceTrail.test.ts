// #3234: the "Evidence trail" block in an event's [details] panel — the source file hash, the record
// locator, each key field's origin and record, and the paged source records of an aggregated cloud
// event. Every value is attacker-controlled, so every assertion that renders one checks escaping.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Api = Record<string, (...args: unknown[]) => unknown>;
const DEPS = ["dashboard-escape.js"];
const HEX = "ab".repeat(32);
const XSS = "<img src=x onerror=alert(1)>";
type Evidence = {
  rawRecords: { source: string; locator: string; recordId?: string }[];
  sourceArtifactHash?: string;
};

function load() {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-evidence-trail.js", DEPS, p.globals);
  return { p, api, html: (e: unknown, caseId = "CASE-A") => String(api.evidenceTrailHtml(e, caseId)) };
}

function logon(over: Record<string, unknown> = {}) {
  return {
    id: "ev-1",
    description: "Successful logon (EID 4624)",
    sourceRecordId: "evtx:Security:4711",
    canonical: {
      schemaVersion: "1.1.0",
      event: { category: "authentication", type: "logon" },
      account: { name: XSS, domain: "CORP" },
      network: { source: { address: "10.0.0.5" } },
      time: {
        observed: "2026-03-01 10:00:00",
        normalized: "2026-03-01T10:00:00.000Z",
        timezone: "UTC",
        precision: "second",
        clockConfidence: "recorded",
      },
      evidence: {
        rawRecords: [{ source: "Security.xml", locator: "row:5", recordId: "4711" }],
        sourceArtifactHash: `sha256:${HEX}`,
      } as Evidence,
      producer: { importer: "windows-event", parserVersion: "1", mappingVersion: "2" },
      fieldProvenanceDefaults: { origin: "raw", confidence: "high", recordLocators: ["row:5"] },
      fieldProvenance: {
        "account.name": { rawFields: ["TargetUserName"] },
        "account.domain": { rawFields: ["TargetDomainName"] },
        "network.source.address": { rawFields: ["IpAddress"], confidence: "medium" },
        "time.normalized": {
          origin: "derived",
          derivation: "UTC from SystemTime",
          rawFields: ["SystemTime"],
        },
        "event.type": { rawFields: ["EventID"] },
      },
    },
    ...over,
  };
}

describe("evidence trail — Windows logon (#3234)", () => {
  it("shows the file hash, the record locator and id, and the producer", () => {
    const out = load().html(logon());
    expect(out).toContain("Evidence trail");
    expect(out).toContain(HEX);
    expect(out).not.toContain(`sha256:${HEX}`);
    expect(out).toContain("row:5");
    expect(out).toContain("4711");
    expect(out).toContain("evtx:Security:4711");
    expect(out).toContain("windows-event");
    expect(out).toContain('data-act="evTrailCustody"');
    expect(out).toContain('data-case="CASE-A"');
  });

  it("lists key fields with source field names, rule, confidence and record — escaped", () => {
    const out = load().html(logon());
    expect(out).toContain("account.name");
    expect(out).toContain("TargetUserName");
    expect(out).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(out).not.toContain(XSS);
    expect(out).toContain("network.source.address");
    expect(out).toContain("medium");
    expect(out).toContain("UTC from SystemTime");
    expect(out).toContain("2026-03-01 10:00:00"); // the time as recorded
    expect(out).not.toContain("event.type"); // not a key field
  });

  it("escapes hostile locators, record ids and hashes it did not expect", () => {
    const e = logon();
    e.canonical.evidence = {
      rawRecords: [{ source: XSS, locator: XSS, recordId: XSS }],
      sourceArtifactHash: `sha256:${HEX}`,
    };
    const out = load().html(e);
    expect(out).not.toContain(XSS);
  });

  it("says where the trail ends for a legacy-upgraded row instead of showing its synthetic locator", () => {
    const e = logon({ sourceRecordId: undefined });
    e.canonical.evidence = {
      rawRecords: [{ source: "legacy-forensic-event", locator: "event:ev-1", recordId: "ev-1" }],
    };
    e.canonical.producer = { importer: "legacy-upgrade", parserVersion: "1", mappingVersion: "1" };
    const out = load().html(e);
    expect(out).toContain("No source locator recorded for this import");
    expect(out).toContain("No source file hash recorded for this import");
    expect(out).not.toContain("event:ev-1");
    expect(out).not.toContain('data-act="evTrailCustody"');
  });

  it("an omitted locator does not hide a real sibling pointer", () => {
    const e = logon();
    e.canonical.evidence.rawRecords = [
      { source: "x", locator: "omitted" },
      { source: "Security.xml", locator: "row:9" },
    ] as never;
    const out = load().html(e);
    expect(out).toContain("row:9");
    expect(out).not.toContain("No source locator recorded for this import");
  });

  it("an older logon with no envelope still gets the end-of-trail sentence", () => {
    const out = load().html({ id: "old", description: "Successful logon (EID 4624) - CORP\\bob" });
    expect(out).toContain("No source locator recorded for this import");
  });

  it("shows which sources read the record", () => {
    const out = load().html(
      logon({ recordReaders: ["hayabusa", XSS], recordReadersRecordId: "evtx:Security:9" }),
    );
    expect(out).toContain("hayabusa");
    expect(out).toContain("evtx:Security:9");
    expect(out).not.toContain(XSS);
  });

  it("renders nothing for an event outside the first slice", () => {
    const out = load().html({
      id: "p",
      description: "process start",
      canonical: { ...logon().canonical, event: { category: "process", type: "start" } },
    });
    expect(out).toBe("");
  });
});

describe("evidence trail — joined records (#3234)", () => {
  it("says the hash describes one source when the event joins records from several", () => {
    const e = logon();
    e.canonical.evidence.rawRecords = [
      { source: "Security.xml", locator: "row:5", recordId: "4711" },
      { source: "hayabusa.csv", locator: "row:2", recordId: "4711" },
    ];
    expect(load().html(e)).toContain("the hash and producer describe one of them");
    expect(load().html(logon())).not.toContain("describe one of them");
  });
});

describe("evidence trail — custody check (#3234)", () => {
  function btn(over: Record<string, string> = {}) {
    return { dataset: { case: "CASE-A", hash: HEX, target: "trail-c", ...over }, disabled: false };
  }

  it("names every custody receipt with the same hash, escaped", async () => {
    const { p, api } = load();
    api.evTrailCheckCustody(btn());
    expect(p.requests[0].url).toBe("/cases/CASE-A/custody");
    p.requests[0].answer({
      records: [
        {
          artifactPath: `/c/imports/0001_${XSS}.xml`,
          sha256: HEX,
          event: "received",
          collectedAt: "2026-03-02T00:00:00Z",
          bytes: 1234,
        },
        {
          artifactPath: "/c/imports/0002_copy.xml",
          sha256: HEX.toUpperCase(),
          event: "received",
          collectedAt: "2026-03-03T00:00:00Z",
        },
        {
          artifactPath: "/c/imports/0003_other.xml",
          sha256: "cd".repeat(32),
          event: "received",
          collectedAt: "x",
        },
      ],
    });
    await drainAll();
    const out = p.el("trail-c").innerHTML;
    expect(out).toContain("0001_&lt;img src=x onerror=alert(1)&gt;.xml");
    expect(out).not.toContain(XSS);
    expect(out).toContain("0002_copy.xml");
    expect(out).not.toContain("0003_other.xml");
    expect(out).toContain("1234");
  });

  it("ignores export, transfer and access entries that share the hash", async () => {
    const { p, api } = load();
    api.evTrailCheckCustody(btn());
    p.requests[0].answer({
      records: [
        { artifactPath: "/c/out/report.zip", sha256: HEX, event: "exported", collectedAt: "x" },
        { artifactPath: "/c/out/sent.zip", sha256: HEX, event: "transferred", collectedAt: "x" },
      ],
    });
    await drainAll();
    const out = p.el("trail-c").innerHTML;
    expect(out).not.toContain("report.zip");
    expect(out).toContain("No custody receipt has this hash");
  });

  it("explains a missing match without calling it tampering", async () => {
    const { p, api } = load();
    api.evTrailCheckCustody(btn());
    p.requests[0].answer({ records: [] });
    await drainAll();
    const out = p.el("trail-c").innerHTML;
    expect(out).toContain("No custody receipt has this hash");
    expect(out).toContain("byte-order mark");
    expect(out.toLowerCase()).not.toContain("tamper");
  });

  it("drops an answer that arrives after the analyst switched case", async () => {
    const { p, api } = load();
    api.evTrailCheckCustody(btn());
    p.el("caseId").value = "CASE-B";
    p.requests[0].answer({ records: [{ artifactPath: "/c/a.xml", sha256: HEX }] });
    await drainAll();
    expect(p.el("trail-c").innerHTML).not.toContain("a.xml");
  });
});

describe("evidence trail — aggregated cloud event (#3234)", () => {
  function agg(over: Record<string, unknown> = {}) {
    return {
      id: "agg-1",
      description: "Mailbox rule set (x40)",
      sourceRecords: {
        group: "m365-ual:0123456789abcdef01234567",
        count: 40,
        refs: ["r-1", XSS],
        conflict: true,
      },
      ...over,
    };
  }
  function pageBtn(over: Record<string, string> = {}) {
    return {
      dataset: { case: "CASE-A", group: "m365-ual:0123456789abcdef01234567", target: "trail-r", ...over },
      disabled: false,
    };
  }

  it("shows the count, the sample refs escaped, the conflict note, and a paging button", () => {
    const out = load().html(agg());
    expect(out).toContain("40");
    expect(out).toContain("r-1");
    expect(out).not.toContain(XSS);
    expect(out).toContain('data-act="evTrailRecords"');
    expect(out).toContain("m365-ual:0123456789abcdef01234567");
    expect(out.toLowerCase()).toContain("different content");
  });

  it("labels the envelope of an aggregated event as one representative record", () => {
    const out = load().html(
      agg({ canonical: { ...logon().canonical, event: { category: "cloud", type: "x" } } }),
    );
    expect(out.toLowerCase()).toContain("representative");
  });

  it("pages through the source-records route and appends each page, escaped", async () => {
    const { p, api } = load();
    api.evTrailLoadRecords(pageBtn());
    expect(p.requests[0].url).toBe(
      "/cases/CASE-A/source-records/m365-ual%3A0123456789abcdef01234567?limit=500",
    );
    p.requests[0].answer({
      members: [{ ref: "rec-a", locator: "record:1" }, { ref: XSS }],
      next: 2,
      total: 3,
    });
    await drainAll();
    let out = p.el("trail-r").innerHTML;
    expect(out).toContain("rec-a");
    expect(out).toContain("record:1");
    expect(out).toContain("no locator");
    expect(out).not.toContain(XSS);
    expect(out).toContain('data-after="2"');

    api.evTrailLoadRecords(pageBtn({ after: "2" }));
    expect(p.requests[1].url).toContain("&after=2");
    p.requests[1].answer({ members: [{ ref: "rec-c" }], next: null, total: 3 });
    await drainAll();
    out = p.el("trail-r").innerHTML;
    expect(out).toContain("rec-a");
    expect(out).toContain("rec-c");
    expect(out).not.toContain("data-after");
  });

  it("keeps loaded rows when a later page fails", async () => {
    const { p, api } = load();
    api.evTrailLoadRecords(pageBtn());
    p.requests[0].answer({ members: [{ ref: "rec-a" }], next: 1, total: 2 });
    await drainAll();
    api.evTrailLoadRecords(pageBtn({ after: "1" }));
    p.requests[1].answer({ error: "x" }, false, 500);
    await drainAll();
    const out = p.el("trail-r").innerHTML;
    expect(out).toContain("rec-a");
    expect(out).toContain("Could not read");
  });

  it("says so when the server has no source-record paging", async () => {
    const { p, api } = load();
    api.evTrailLoadRecords(pageBtn());
    p.requests[0].answer({ error: "not configured" }, false, 501);
    await drainAll();
    expect(p.el("trail-r").innerHTML).toContain("not configured on this server");
  });

  it("drops a page that arrives after a case switch", async () => {
    const { p, api } = load();
    api.evTrailLoadRecords(pageBtn());
    p.el("caseId").value = "CASE-B";
    p.requests[0].answer({ members: [{ ref: "rec-a" }], next: null, total: 1 });
    await drainAll();
    expect(p.el("trail-r").innerHTML).not.toContain("rec-a");
  });
});
