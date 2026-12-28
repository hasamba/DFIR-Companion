import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { readPublicAsset } from "../../src/serverAssets.js";
import { versionAssetUrls } from "../../src/http/assetVersions.js";

// The dashboard names every script and stylesheet by a hash of its bytes, so the browser keeps them
// and a repeat visit does not ask the server about ~270 files. What must hold: a pinned response is
// only ever given to a URL naming the CURRENT bytes, and everything else still revalidates.

const ROUTE = "/js/dashboard-text.js";
let app: ReturnType<typeof createApp>;
let html: string;

beforeAll(async () => {
  app = createApp(new CaseStore(await mkdtemp(join(tmpdir(), "dfir-asset-versions-"))), {});
  html = (await request(app).get("/dashboard")).text;
});

const versionedUrl = (route: string): string => {
  const found = html.match(new RegExp(`"(${route.replaceAll(".", "\\.")}\\?v=[0-9a-f]{16})"`));
  if (!found) throw new Error(`${route} is not versioned in the served dashboard`);
  return found[1];
};

describe("versioned dashboard assets", () => {
  it("lets the browser keep a file whose URL names its current content", async () => {
    const res = await request(app).get(versionedUrl(ROUTE));
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("private, max-age=31536000, immutable");
    expect(res.text).toBe(await readPublicAsset(ROUTE, "utf8"));
  });

  it("revalidates a plain, outdated or repeated version", async () => {
    for (const query of ["", "?v=0000000000000000", "?v=", "?v=a&v=b"]) {
      const res = await request(app).get(ROUTE + query);
      expect(res.status, query).toBe(200);
      expect(res.headers["cache-control"], query).toBe("no-cache");
    }
  });

  it("versions every classic script and stylesheet and leaves modules alone", () => {
    const tags = [...html.matchAll(/<(?:script|link)\b[^>]*(?:src|href)="\/(?:js|css|vendor)\/[^>]*>/g)].map(
      (m) => m[0],
    );
    const modules = tags.filter((t) => t.includes('type="module"'));
    expect(modules.length).toBeGreaterThan(0);
    expect(modules.filter((t) => t.includes("?v="))).toEqual([]);
    expect(tags.filter((t) => !t.includes('type="module"') && !t.includes("?v="))).toEqual([]);
  });

  it("serves the same bytes compressed and uncompressed, twice", async () => {
    const expected = await readPublicAsset(ROUTE, "utf8");
    for (const encoding of ["gzip", "identity", "gzip", "identity"]) {
      const res = await request(app).get(ROUTE).set("Accept-Encoding", encoding);
      expect(res.headers["content-encoding"]).toBe(encoding === "gzip" ? "gzip" : undefined);
      expect(res.text).toBe(expected);
    }
  });
});

describe("versionAssetUrls", () => {
  const routes = new Set([ROUTE, "/js/missing.js"]);

  it("keeps the plain URL of a file that is unreadable, not whitelisted or a module", async () => {
    const page =
      '<script src="/js/missing.js"></script><script src="/js/dashboard-time.js"></script>' +
      `<script src="${ROUTE}" type="module"></script>`;
    expect(await versionAssetUrls(page, routes)).toBe(page);
  });

  it("changes nothing but the matched attribute", async () => {
    const page = `<p>src="${ROUTE}"</p>\n<script defer src="${ROUTE}"></script>`;
    const out = await versionAssetUrls(page, routes);
    expect(out.replace(/\?v=[0-9a-f]{16}/, "")).toBe(page);
    expect(out).toMatch(/<script defer src="\/js\/dashboard-text\.js\?v=[0-9a-f]{16}"><\/script>/);
  });
});
