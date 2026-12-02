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
import { parseLoginEvent, LoginGraphBuilder } from "../../src/analysis/loginGraph.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3237 end to end through the real /import route with NO AI provider: a FortiGate SSL VPN brute force
// (five failures, then a success from the same external address) is detected as FortiGate, lands as
// logon events the Login Graph reads, is escalated by the brute-force-then-success rule, and a second
// import of the same bytes adds nothing to either timeline. Synthetic lines only.
const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const at = (sec: number) => {
  const d = new Date(Date.UTC(2026, 10, 30, 10, 0, sec));
  return `<189>Nov 30 10:00:${String(sec).padStart(2, "0")} FGT-EDGE-01 date=2026-11-30 time=${d.toISOString().slice(11, 19)} ${DEV} eventtime=${d.getTime()}000000 tz="+0000"`;
};
const fail = (s: number) =>
  `${at(s)} logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=198.51.100.7 user="alice" reason="sslvpn_login_permission_denied"`;
const up = (s: number) =>
  `${at(s)} logid="0101039947" type="event" subtype="vpn" level="information" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" remip=198.51.100.7 user="alice" reason="tunnel established"`;
const traffic = (s: number) =>
  `${at(s)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.212.134.200 srcport=${50000 + s} dstip=192.0.2.10 dstport=445 proto=6 action="close" service="SMB" sentbyte=4000 rcvdbyte=9000`;
const FGT = {
  filename: "fgt-vpn.log",
  text: [1, 2, 3, 4, 5].map(fail).concat(up(20), traffic(25), traffic(26)).join("\n"),
};

const PAN = {
  filename: "panos.log",
  text: [
    "1,2026/11/30 10:01:00,013201000001,GLOBALPROTECT,globalprotect,2560,2026/11/30 10:01:00,vsys1,gateway-auth,login,LDAP,IPSec,bob@example.test,US,LAPTOP-0042,203.0.113.50,,10.99.0.12,,host-1,,6.2.1,Windows,10.0,1,,Authentication failed,,failure,,0,on-demand,0,GP-Portal,7002,0x0,,,,0,,GP-Gateway-01,0,0,0,0,vsys1,PA-EDGE-01,1",
    "1,2026/11/30 10:01:05,013201000001,TRAFFIC,end,2560,2026/11/30 10:01:05,10.20.30.40,203.0.113.10,198.51.100.200,203.0.113.10,allow-web,,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,2026/11/30 10:01:05,1001,1,51234,443,40000,443,0x400000,tcp,allow,20464,2140,18324,30,2026/11/30 10:01:03,2,any,0,7001,0x0,10.0.0.0-10.255.255.255,United States,0,14,16,tcp-fin,0,0,0,0,vsys1,PA-EDGE-01,from-policy,,",
  ].join("\n"),
};

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-fw-"));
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
  const app = createApp(store, { pipeline, stateStore, importMetaStore, superTimelineStore });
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

async function allEvents(stateStore: StateStore, superStore: SuperTimelineStore): Promise<ForensicEvent[]> {
  const state = await stateStore.load("c1");
  const sup = await superStore.query("c1", { limit: 1000 });
  return [...state.forensicTimeline, ...sup.events];
}

async function counts(stateStore: StateStore, superStore: SuperTimelineStore) {
  const state = await stateStore.load("c1");
  const sup = await superStore.query("c1", { limit: 1000 });
  return { forensic: state.forensicTimeline.length, super: sup.total };
}

describe("#3237 — firewall / VPN logs through the import route, no AI", () => {
  it(
    "a failed-then-successful VPN log-in is a logon pair the Login Graph reads and the brute-force rule escalates",
    async () => {
      const { app, stateStore, superTimelineStore, importMetaStore } = await makeApp();
      const res = await startImport(app, FGT);
      expect(res.kind).toBe("fortigate");
      await settle(importMetaStore, res.file);

      const state = await stateStore.load("c1");
      const hit = state.forensicTimeline.find((e) => e.mitreTechniques.includes("T1110.001"));
      expect(hit, "brute-force success in the forensic timeline").toBeDefined();
      expect(hit!.severity).toBe("Medium");
      expect(hit!.description).toMatch(/after 5 failed attempts from 198\.51\.100\.7/);

      const logons = (await allEvents(stateStore, superTimelineStore)).map(parseLoginEvent).filter(Boolean);
      expect(logons).toContainEqual(
        expect.objectContaining({
          account: "alice",
          host: "FGT-EDGE-01",
          outcome: "failed",
          sourceIp: "198.51.100.7",
        }),
      );
      expect(logons).toContainEqual(expect.objectContaining({ account: "alice", outcome: "success" }));

      const graph = new LoginGraphBuilder();
      graph.add(state.forensicTimeline);
      const g = graph.build();
      expect(g.edges.some((e) => e.outcome === "failed" && e.target === "host:fgt-edge-01")).toBe(true);
      expect(state.iocs.some((i) => i.value === "198.51.100.7")).toBe(true);
    },
    POLL_TIMEOUT_MS * 2,
  );

  for (const file of [FGT, PAN]) {
    it(
      `re-importing the same ${file.filename} adds no events to either timeline`,
      async () => {
        const { app, stateStore, superTimelineStore, importMetaStore } = await makeApp();
        const res = await startImport(app, file);
        expect(res.kind).toBe(file === FGT ? "fortigate" : "panos");
        await settle(importMetaStore, res.file);
        const first = await counts(stateStore, superTimelineStore);
        expect(first.forensic + first.super).toBeGreaterThan(0);
        const again = await startImport(app, file);
        await settle(importMetaStore, again.file);
        expect(await counts(stateStore, superTimelineStore)).toEqual(first);
      },
      POLL_TIMEOUT_MS * 3,
    );
  }
});
