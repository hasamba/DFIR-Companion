import { describe, it, expect } from "vitest";
import {
  createToolStoreCollector,
  linkToolStoreFolders,
  TOOL_STORE_MARKER,
} from "../../src/analysis/toolStoreFolder.js";
import {
  linkTransferToolStaging,
  TRANSFER_TOOL_STAGED_MARKER,
} from "../../src/analysis/transferToolStaging.js";
import { linkQuarantineExecution, RAN_MARKED_MARKER } from "../../src/analysis/quarantineExecutionLink.js";
import {
  linkQuarantineVisitOrigin,
  ORIGIN_VISITED_MARKER,
} from "../../src/analysis/quarantineVisitOrigin.js";
import { parseMacos } from "../../src/analysis/macosImport.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3272: the tool-staging and quarantine detectors key hosts like the other host-pairing detectors
// (#3245): two different FQDNs with one short name are two machines; a bare name still pairs with
// the one FQDN of its name; a bare name dismissed in Duplicate Hosts (#3250) pairs with neither.
const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const DISMISSED = new Set(["ws01"]);

const T = "2026-05-02T10:00:00.000Z";
const at = (s: number) => new Date(Date.parse(T) + s * 1000).toISOString();
const DIR = "C:\\Users\\Public\\Music";

function ev(id: string, p: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: T,
    description: `row ${id}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: ["MFT"],
    ...p,
  };
}
const byId = (rows: readonly ForensicEvent[], id: string) => rows.find((e) => e.id === id)!;

describe("tool store folder (#3272)", () => {
  const file = (id: string, name: string, asset: string, s = 0) =>
    ev(id, { path: `${DIR}\\${name}`, timestamp: at(s), description: `File created: ${name}`, asset });
  const trio = (second: string, third: string) => [
    file("ps", "PsExec.exe", EAST),
    file("ad", "AdFind.exe", second, 30),
    file("rar", "WinRAR.exe", third, 60),
  ];

  it("three tools split across ws01.east and ws01.west are not one store", () => {
    const out = linkToolStoreFolders(trio(WEST, EAST));
    expect(out.some((e) => e.description.includes(TOOL_STORE_MARKER))).toBe(false);
  });

  it("a bare WS01 still joins the one FQDN of its name", () => {
    const out = linkToolStoreFolders(trio("WS01", EAST));
    expect(byId(out, "ad").description).toContain(TOOL_STORE_MARKER);
  });

  it("a dismissed bare name joins neither", () => {
    const out = linkToolStoreFolders(trio("WS01", EAST), DISMISSED);
    expect(out.some((e) => e.description.includes(TOOL_STORE_MARKER))).toBe(false);
  });

  it("the bulk collector keeps both domains' leads, and decides per machine at release", () => {
    const c = createToolStoreCollector();
    const rows = [...trio(EAST, EAST), file("ps-w", "PsExec.exe", WEST, -30)];
    c.observe(rows, new Set());
    const raised = c.release();
    expect(raised.map((e) => e.id).sort()).toEqual(["ad", "ps", "rar"]);
  });
});

describe("transfer tool staging (#3272)", () => {
  const tool = (asset: string) =>
    ev("tool", { path: `${DIR}\\rclone.exe`, description: "File created: rclone.exe", asset });
  const conf = (asset: string) =>
    ev("conf", {
      path: `${DIR}\\rclone.conf`,
      timestamp: at(10),
      description: "File created: rclone.conf",
      asset,
    });

  it("a tool on ws01.east and its config on ws01.west are not a staged kit", () => {
    const out = linkTransferToolStaging([tool(EAST), conf(WEST)]);
    expect(byId(out, "tool").description).not.toContain(TRANSFER_TOOL_STAGED_MARKER);
  });

  it("a bare WS01 still pairs with the one FQDN of its name", () => {
    const out = linkTransferToolStaging([tool(EAST), conf("WS01")]);
    expect(byId(out, "tool").description).toContain(TRANSFER_TOOL_STAGED_MARKER);
  });

  it("a dismissed bare name pairs with neither", () => {
    const out = linkTransferToolStaging([tool(EAST), conf("WS01")], DISMISSED);
    expect(byId(out, "tool").description).not.toContain(TRANSFER_TOOL_STAGED_MARKER);
  });
});

describe("quarantine attribute ↔ process start (#3272)", () => {
  const PATH = "/Users/x/Downloads/installer";
  const attrRow = (host: string): ForensicEvent => {
    const rec = { path: PATH, "com.apple.quarantine": "0083;5f3a1b2c;Safari;8f1c2d3e", hostname: host };
    const e = parseMacos(JSON.stringify([rec]), { aggregate: false }).events.find((x) =>
      x.description.startsWith("macOS quarantine attribute"),
    )!;
    return { ...e, id: "attr1", mitreTechniques: [], relatedFindingIds: [], sourceScreenshots: [] };
  };
  const run = (asset: string): ForensicEvent =>
    ev("p1", {
      description: `Process start: ${PATH}`,
      timestamp: "2020-08-17T06:00:00Z",
      severity: "Low",
      sources: ["EDR"],
      asset,
      canonical: createCanonicalEvent({
        event: { category: "process", type: "start" },
        process: { executable: PATH, name: "installer" },
        time: { observed: "2020-08-17T06:00:00Z", normalized: "2020-08-17T06:00:00Z" },
        evidence: { rawRecords: [{ source: "edr", locator: "p1" }] },
        producer: { importer: "siem", parserVersion: "1", mappingVersion: "1" },
      }),
    });
  const ran = (rows: ForensicEvent[], distinct?: ReadonlySet<string>) =>
    byId(linkQuarantineExecution(rows, distinct), "attr1").description.includes(RAN_MARKED_MARKER);

  it("a mark on ws01.east and a run on ws01.west do not pair", () => {
    expect(ran([attrRow(EAST), run(WEST)])).toBe(false);
  });

  it("a mark naming the FQDN pairs with the run on that machine, named by FQDN or bare", () => {
    expect(ran([attrRow(EAST), run(EAST)])).toBe(true);
    expect(ran([attrRow(EAST), run("WS01")])).toBe(true);
  });

  it("a dismissed bare name does not pair with the FQDN", () => {
    expect(ran([attrRow(EAST), run("WS01")], DISMISSED)).toBe(false);
  });
});

describe("quarantine record ↔ browser visit (#3272)", () => {
  const ORIGIN = "https://lure.example.invalid/promo";
  const dbRow = (host?: string): ForensicEvent => {
    const rec = {
      LSQuarantineEventIdentifier: "8f1c2d3e-4a5b-6c7d-8e9f-0a1b2c3d4e5f",
      LSQuarantineTimeStamp: 619336364,
      LSQuarantineAgentName: "Safari",
      LSQuarantineDataURLString: "https://cdn.example.invalid/installer.dmg",
      LSQuarantineOriginURLString: ORIGIN,
      ...(host ? { hostname: host } : {}),
    };
    const e = parseMacos(JSON.stringify([rec]), { aggregate: false }).events.find((x) =>
      x.description.startsWith("macOS quarantine ["),
    )!;
    return { ...e, id: "db1", mitreTechniques: [], relatedFindingIds: [], sourceScreenshots: [] };
  };
  const visit = (asset: string, id = "v1"): ForensicEvent =>
    ev(id, {
      description: `Velociraptor [Chrome.History]: Visited: "Promo" — ${ORIGIN}`,
      timestamp: "2020-08-17T05:50:00Z",
      sources: ["Velociraptor"],
      asset,
    });
  const noted = (rows: ForensicEvent[], distinct?: ReadonlySet<string>) =>
    byId(linkQuarantineVisitOrigin(rows, distinct), "db1").description.includes(ORIGIN_VISITED_MARKER);

  it("a record naming the FQDN matches a visit on that machine", () => {
    expect(noted([dbRow(EAST), visit(EAST)])).toBe(true);
    expect(noted([dbRow(EAST), visit("WS01")])).toBe(true);
  });

  it("a record on ws01.east does not match a visit on ws01.west", () => {
    expect(noted([dbRow(EAST), visit(WEST)])).toBe(false);
  });

  it("a record whose row names ws01.east does not match a visit on ws01.west", () => {
    expect(noted([{ ...dbRow(), asset: EAST }, visit(WEST)])).toBe(false);
  });

  it("a dismissed bare visit host does not match the FQDN record", () => {
    expect(noted([dbRow(EAST), visit("WS01")], DISMISSED)).toBe(false);
  });
});
