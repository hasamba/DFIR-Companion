import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CLOUD_STREAM_MIN_BYTES } from "../../src/analysis/cloudStreamLimits.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { buildRuntimePipeline, createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #4305 — a Google Cloud export that starts with a flow record and also holds other logs, through the real
// upload route, whole and compressed. Invented data only.

type Row = Record<string, unknown>;
let n = 0;
const entry = (log: string, type: string, labels: Row, body: Row): Row => ({
  insertId: `syn${n++}`,
  logName: `projects/proj-syn/logs/${encodeURIComponent(log)}`,
  resource: { type, labels: { project_id: "proj-syn", ...labels } },
  timestamp: `2026-01-02T03:00:${String(n).padStart(2, "0")}Z`,
  severity: "ERROR",
  ...body,
});
const records = (): string =>
  [
    entry(
      "compute.googleapis.com/vpc_flows",
      "gce_subnetwork",
      {},
      {
        jsonPayload: {
          connection: {
            src_ip: "10.0.0.5",
            dest_ip: "203.0.113.9",
            src_port: 50000,
            dest_port: 443,
            protocol: 6,
          },
          reporter: "SRC",
          start_time: "2026-01-02T03:00:00Z",
          end_time: "2026-01-02T03:00:05Z",
        },
      },
    ),
    entry("stderr", "k8s_container", { pod_name: "pod-syn" }, { textPayload: "listening on 8080" }),
    entry(
      "cloudsql.googleapis.com/postgres.log",
      "cloudsql_database",
      { database_id: "proj-syn:db-syn" },
      {
        textPayload: "LOG: statement: ALTER ROLE user_syn SUPERUSER",
      },
    ),
  ]
    .map((r) => JSON.stringify(r))
    .join("\n");

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-gcp-logs-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const importMetaStore = new ImportMetaStore(store);
  const forensicGateControlStore = new ForensicGateControlStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    superTimelineStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const taggerStore = new TaggerStore(join(root, "user-tags.yaml"), [
    join(import.meta.dirname, "../../data/tags.yaml"),
  ]);
  const app = createApp(store, {
    pipeline,
    stateStore,
    superTimelineStore,
    importMetaStore,
    forensicGateControlStore,
    taggerStore,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, root, stateStore, superTimelineStore };
}

describe("POST /cases/:id/import-file — a mixed Google Cloud export (#4305)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each([
    ["whole", "mixed.json", (s: string) => s],
    ["gzip", "mixed.json.gz", (s: string) => gzipSync(s)],
    ["over the read cap", "mixed.json", (s: string) => s],
  ])("%s: keeps every record, and only the grant is raised", async (name, file, pack) => {
    const overCap = name === "over the read cap";
    if (overCap) vi.stubEnv("DFIR_MAX_IMPORT_FILE_MB", "1");
    const { app, root, stateStore, superTimelineStore } = await makeApp();
    const path = join(root, file);
    // Over the cap by lines of spaces, so the three records stay the whole content.
    const padding = overCap
      ? `\n${" ".repeat(1_000_000)}`.repeat(CLOUD_STREAM_MIN_BYTES / 1_000_000 + 1)
      : "";
    await writeFile(path, pack(records() + padding));
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body.kind).toBe(name === "whole" ? "gcpflowlog" : "cloud");

    const text = (rows: readonly { description: string }[]) => rows.map((e) => e.description).join("\n");
    await vi.waitFor(
      async () => {
        const all = (await superTimelineStore.query("c1", { limit: 50 })).events;
        for (const part of ["listening on 8080", "SUPERUSER", "GCP VPC flow"])
          expect(text(all)).toContain(part);
        const { forensicTimeline } = await stateStore.load("c1");
        expect(text(forensicTimeline)).not.toContain("listening on 8080");
        expect(forensicTimeline.find((e) => e.description.includes("SUPERUSER"))?.severity).toBe("High");
      },
      { timeout: 10_000, interval: 100 },
    );
  });
});
