import { describe, it, expect } from "vitest";
import type { Express } from "express";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3637 end to end through the real /import route with NO AI provider: a Nuclei JSONL file is
// detected as Nuclei; a critical exposure lands in the forensic timeline as a scan-time exposure
// finding; an info finding lands in the super-timeline only; re-importing the same file adds nothing.
// Synthetic records only.
function finding(id: string, severity: string, name: string, at: string, cve: string[] | null, sec: number) {
  return JSON.stringify({
    "template-id": id,
    info: { name, severity, classification: { "cve-id": cve } },
    type: "http",
    host: "vpn.example.com",
    "matched-at": at,
    ip: "203.0.113.10",
    timestamp: `2099-01-02T05:04:${String(sec).padStart(2, "0")}.123456789+02:00`,
    request: "GET / HTTP/1.1\r\nCookie: session=SECRET-SESSION-TOKEN\r\n\r\n",
  });
}

const NUCLEI = {
  filename: "results.jsonl",
  text: [
    finding(
      "CVE-2099-0001",
      "critical",
      "Example Appliance - RCE",
      "https://vpn.example.com/api/v1/status",
      ["CVE-2099-0001"],
      5,
    ),
    finding("tech-detect", "info", "Wappalyzer Technology Detection", "https://vpn.example.com", null, 6),
  ].join("\n"),
};

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-nuclei-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const importMetaStore = new ImportMetaStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined, // no AI at all: any AI call would have nothing to call
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    importMetaStore,
    superTimelineStore,
    forensicGateControlStore: new ForensicGateControlStore(store), // the demote that moves Info rows out
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, stateStore, superTimelineStore, importMetaStore };
}

async function settle(meta: ImportMetaStore, stored: string): Promise<void> {
  await pollFor(
    () => `import-meta to record '${stored}'`,
    async () => ((await meta.load("c1")).lastImportFile === stored ? true : undefined),
  );
  await new Promise((r) => setTimeout(r, 300));
}

async function startImport(app: Express, file: { filename: string; text: string }) {
  const res = await request(app).post("/cases/c1/import").send(file);
  expect(res.status).toBe(202);
  return res.body as { file: string; kind?: string };
}

describe("#3637 — Nuclei results through the import route, no AI", () => {
  it(
    "protects: a critical exposure reaches the forensic timeline and an info one only the super-timeline; fails_when: placement, wording or scan-time marker is wrong, or a request leaks; no_claim: the content tagger's own regrades",
    async () => {
      const { app, stateStore, superTimelineStore, importMetaStore } = await makeApp();
      const res = await startImport(app, NUCLEI);
      expect(res.kind).toBe("nuclei");
      await settle(importMetaStore, res.file);

      const state = await stateStore.load("c1");
      const crit = state.forensicTimeline.find((e) => e.description.includes("Example Appliance - RCE"));
      expect(crit, "critical exposure in the forensic timeline").toBeDefined();
      expect(crit!.severity).toBe("Critical");
      expect(crit!.description).toBe(
        "Nuclei exposure finding: Example Appliance - RCE (CVE-2099-0001) at https://vpn.example.com/api/v1/status",
      );
      expect(crit!.timeBasis).toBe("scan");
      expect(crit!.timestamp.startsWith("2099-01-02T03:04:05")).toBe(true);
      expect(crit!.asset).toBe("vpn.example.com");

      expect(state.forensicTimeline.some((e) => e.description.includes("Technology Detection"))).toBe(false);
      const sup = await superTimelineStore.query("c1", { limit: 1000 });
      expect(sup.events.some((e) => e.description.includes("Technology Detection"))).toBe(true);

      expect(state.iocs.map((i) => i.value)).toEqual(
        expect.arrayContaining(["vpn.example.com", "203.0.113.10"]),
      );
      expect(JSON.stringify(state)).not.toContain("SECRET-SESSION-TOKEN");
    },
    POLL_TIMEOUT_MS * 2,
  );

  it(
    "protects: re-importing the same file adds nothing; fails_when: either timeline grows on the second import",
    async () => {
      const { app, stateStore, superTimelineStore, importMetaStore } = await makeApp();
      const counts = async () => ({
        forensic: (await stateStore.load("c1")).forensicTimeline.length,
        super: (await superTimelineStore.query("c1", { limit: 1000 })).total,
      });
      const first = await startImport(app, NUCLEI);
      await settle(importMetaStore, first.file);
      const before = await counts();
      expect(before.forensic + before.super).toBeGreaterThan(0);
      const again = await startImport(app, NUCLEI);
      await settle(importMetaStore, again.file);
      expect(await counts()).toEqual(before);
    },
    POLL_TIMEOUT_MS * 3,
  );
});
