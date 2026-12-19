import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { parseAssetHost } from "../../src/analysis/assetHost.js";
import { servedExposure } from "../../src/analysis/servedExposure.js";
import { validateServedLocation } from "../../src/analysis/servedLocation.js";

// #3921: an Apache/nginx access log imported with a declared asset host must land its rows on that
// host — the Web Data Exposure panel matches web requests to the declared web-server host, and a
// row with no host is invisible to it.

const LOG = [
  '203.0.113.7 - - [19/Dec/2026:10:00:00 +0000] "GET /backup/db.sql HTTP/1.1" 200 524288 "-" "curl/8.4.0"',
  '198.51.100.9 - - [19/Dec/2026:10:01:00 +0000] "GET /admin/ HTTP/1.1" 403 199 "-" "Mozilla/5.0 (X11; Linux x86_64)"',
].join("\n");

let stateStore: StateStore;

beforeEach(async () => {
  const caseStore = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3921-")));
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(caseStore);
});

const pipeline = () =>
  new AnalysisPipeline({ stateStore, imageLoader: async () => ({ base64: "", mimeType: "image/webp" }) });

describe("combined access log — declared asset host (#3921)", () => {
  it("puts the declared host on every access-log row and says where it came from", async () => {
    const host = parseAssetHost("WEB01.example.com");
    if (!host.ok) throw new Error(host.error);
    const state = await pipeline().importCombinedLog("c1", LOG, {
      label: "access.log",
      idPrefix: "w1",
      importedAt: "2026-12-19T11:00:00.000Z",
      assetHost: host.host,
    });
    const web = state.forensicTimeline.filter((e) => e.canonical?.web);
    expect(web).toHaveLength(2);
    for (const e of web) {
      expect(e.asset).toBe(host.host);
      expect(e.description).toContain(`[host source: ${host.host} declared for this import]`);
    }
  });

  it("lets the Web Data Exposure panel see the request on the declared host", async () => {
    const state = await pipeline().importCombinedLog("c1", LOG, {
      label: "access.log",
      idPrefix: "w1",
      importedAt: "2026-12-19T11:00:00.000Z",
      assetHost: "WEB01.example.com",
    });
    const v = validateServedLocation(
      { host: "WEB01.example.com", urlPrefix: "/", localRoot: "/var/www/html" },
      "2026-12-19T09:00:00.000Z",
    );
    if (!v.ok) throw new Error(v.error);
    const [loc] = servedExposure(state, [v.location]).locations;
    expect(loc.read.webRows).toBe(2);
    expect(loc.unevidencedRequests.map((r) => r.path)).toContain("backup/db.sql");
  });

  it("leaves rows hostless when no host is declared", async () => {
    const state = await pipeline().importCombinedLog("c1", LOG, {
      label: "access.log",
      idPrefix: "w1",
      importedAt: "2026-12-19T11:00:00.000Z",
    });
    const web = state.forensicTimeline.filter((e) => e.canonical?.web);
    expect(web.length).toBeGreaterThan(0);
    expect(web.every((e) => !e.asset)).toBe(true);
    expect(web.every((e) => !e.description.includes("[host source:"))).toBe(true);
  });
});
