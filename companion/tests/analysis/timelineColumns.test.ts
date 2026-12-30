import { describe, expect, it } from "vitest";
import { createCanonicalEvent, upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";
import { mergeCanonicalEvents } from "../../src/analysis/canonicalMerge.js";
import { parseColumnIds, readColumn } from "../../src/analysis/timelineColumns.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const ev = (p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-05T10:00:00Z",
  description: "d",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...p,
});

const guessed = ev({
  description:
    "An account was successfully logged on (EventID 4624) - ACME\\alice, LogonType=3 IpAddress=198.51.100.7",
});

const entra = createCanonicalEvent({
  event: { category: "authentication", type: "signin", outcome: "success" },
  actor: { kind: "account", name: "bob@acme.example" },
  account: { name: "bob@acme.example" },
  network: { source: { address: "192.0.2.10" } },
  time: { observed: "2026-01-05T10:00:00Z", normalized: "2026-01-05T10:00:00Z" },
  evidence: { rawRecords: [{ source: "m365-signin", locator: "record:0" }] },
  producer: { importer: "m365", parserVersion: "1", mappingVersion: "m365-signin-v2" },
});

describe("readColumn (#4389)", () => {
  it("reads the envelope first, then the row's own fields", () => {
    const row = ev({ canonical: entra, srcIp: "203.0.113.9", asset: "ACME-DC01" });
    expect(readColumn(row, "source.ip")).toBe("192.0.2.10");
    expect(readColumn(row, "user")).toBe("bob@acme.example");
    expect(readColumn(row, "result")).toBe("success");
    expect(readColumn(row, "host")).toBe("ACME-DC01");
    const flat = ev({ dstIp: "203.0.113.10", port: 443, processName: "cmd.exe", pid: 7 });
    expect(readColumn(flat, "destination.ip")).toBe("203.0.113.10");
    expect(readColumn(flat, "destination.port")).toBe("443");
    expect(readColumn(flat, "process")).toBe("cmd.exe");
    expect(readColumn(flat, "pid")).toBe("7");
  });

  it("shows the display value for action, and never the lineage action", () => {
    expect(readColumn(ev({ viewFields: { action: "deny" }, action: "write" }), "action")).toBe("deny");
    expect(readColumn(ev({ action: "write" }), "action")).toBe("");
  });

  it("leaves a column blank when the value was only guessed from the description", () => {
    const upgraded = upgradeForensicEvent(guessed);
    expect(upgraded.canonical?.account?.name).toBe("ACME\\alice");
    for (const id of ["user", "source.ip", "result", "action"]) expect(readColumn(upgraded, id)).toBe("");
  });

  it("stays blank when a merge fills a real envelope's gap with a guessed value", () => {
    const real = createCanonicalEvent({
      event: { category: "cloud", type: "identity-event" },
      time: { observed: guessed.timestamp, normalized: guessed.timestamp },
      evidence: { rawRecords: [{ source: "okta-system-log", locator: "record:1" }] },
      producer: { importer: "okta", parserVersion: "1", mappingVersion: "okta-system-log-v1" },
    });
    const merged = mergeCanonicalEvents(real, upgradeForensicEvent(guessed).canonical);
    expect(merged?.account?.name).toBe("ACME\\alice");
    expect(merged?.producer.importer).toBe("okta");
    expect(readColumn(ev({ canonical: merged }), "user")).toBe("");
    expect(readColumn(ev({ canonical: merged }), "source.ip")).toBe("");
  });

  it("keeps a missing field blank and refuses an unknown column list", () => {
    expect(readColumn(ev(), "destination.port")).toBe("");
    expect(parseColumnIds("source.ip,action")).toEqual(["source.ip", "action"]);
    expect(parseColumnIds("source.ip,payload")).toBeNull();
    expect(parseColumnIds("")).toBeNull();
  });
});
