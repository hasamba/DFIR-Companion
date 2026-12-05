import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import {
  FakeDocument,
  type FakeEl,
  flush,
  routedFetch,
  type Route,
  type FetchCall,
} from "./serverSetsFakeDom.js";

// #3334: Settings → Server sets → "Clean up temporary artifacts". The button shows only on a set with
// Velociraptor; the modal lists the preview, counts the "Will delete" rows on its confirm button, and
// writes every server string as text.

interface Api {
  initServerSets(): void;
  loadServerSets(): Promise<void>;
  openVeloTempArtifacts(set: Record<string, unknown>): Promise<void>;
}

const NAME_A = `Custom.Collect.Companion.svc_check.D${"a".repeat(32)}`;
const NAME_B = `Custom.Hunt.Companion.files.D${"b".repeat(32)}`;

const SETS = {
  defaultId: "a",
  sets: [
    { id: "a", name: "Lab", revision: 1, usedBy: 1, velociraptor: { apiConfigPath: "/srv/api.yaml" } },
    {
      id: "b",
      name: "IRIS only",
      revision: 1,
      usedBy: 0,
      iris: { url: "https://iris.example.com", apiKey: "x" },
    },
  ],
};

const PREVIEW = {
  items: [
    {
      name: NAME_A,
      label: "Custom.Collect.Companion.svc_check",
      lastLaunchedAt: "2026-11-01T00:00:00.000Z",
      launches: 2,
      eligible: true,
    },
    {
      name: NAME_B,
      label: "Custom.Hunt.Companion.<img src=x onerror=alert(1)>",
      lastLaunchedAt: "2026-11-02T00:00:00.000Z",
      launches: 1,
      eligible: false,
      reason: "waiting-flow",
      text: "flow F.1 on C.1 has not finished",
    },
  ],
};

type Routes = Record<string, Route | ((call: FetchCall) => Route | Promise<Route>)>;

function boot(routes: Routes = {}) {
  const doc = new FakeDocument();
  doc.add("div", "serverSetsList", "serverSetsMsg", "sseMsg", "sseTestResult", "serverSetEditorOverlay");
  doc.add("span", "sseTestIrisResult", "sseTestTsResult", "sseTestVeloResult");
  doc.add("h3", "serverSetEditorTitle", "veloTempTitle");
  doc.add(
    "button",
    "serverSetAddBtn",
    "sseSave",
    "sseTest",
    "sseClose",
    "sseTestIris",
    "sseTestTs",
    "sseTestVelo",
  );
  doc.add("input", "sseName");
  doc.add("div", "veloTempOverlay", "veloTempBody", "veloTempResult");
  doc.add("button", "veloTempDelete", "veloTempClose");
  doc.add("span", "veloTempMsg");
  const net = routedFetch({
    "GET /server-sets": { body: SETS },
    "GET /server-sets/a/velo-temp-artifacts": { body: PREVIEW },
    ...routes,
  });
  const api = loadDashboardModule<Api>("dashboard-server-sets.js", ["dashboard-velo-temp-artifacts.js"], {
    document: doc,
    fetch: net.fetch,
  });
  return { api, doc, net, el: (id: string) => doc.getElementById(id) as FakeEl };
}

const buttonsIn = (row: FakeEl) => row.querySelectorAll("button");

describe("temporary-artifact cleanup UI", () => {
  it("shows the button only on a set with Velociraptor, with the icon class", async () => {
    const { api, el } = boot();
    await api.loadServerSets();
    const rows = el("serverSetsList").children;
    const lab = buttonsIn(rows[0]).find((b) => b.textContent === "Clean up temporary artifacts");
    expect(lab?.className).toBe("velo-temp-cleanup-btn");
    expect(buttonsIn(rows[1]).some((b) => b.textContent === "Clean up temporary artifacts")).toBe(false);
  });

  it("lists the preview and counts the Will delete rows on the confirm button; text only", async () => {
    const { api, el, doc } = boot();
    await api.openVeloTempArtifacts(SETS.sets[0]);
    await flush();
    expect(el("veloTempOverlay").classList.contains("open")).toBe(true);
    const cells = el("veloTempBody")
      .querySelectorAll("td")
      .map((c) => c.textContent);
    expect(cells).toContain("Will delete");
    expect(cells).toContain("Kept: flow F.1 on C.1 has not finished");
    expect(cells).toContain("Custom.Hunt.Companion.<img src=x onerror=alert(1)>"); // as text
    expect(el("veloTempDelete").textContent).toBe("Delete 1 artifact");
    expect(el("veloTempDelete").disabled).toBe(false);
    expect(doc.htmlWrites()).toEqual([]);
  });

  it("disables the confirm button when nothing will be deleted", async () => {
    const { api, el } = boot({
      "GET /server-sets/a/velo-temp-artifacts": { body: { items: [PREVIEW.items[1]] } },
    });
    await api.openVeloTempArtifacts(SETS.sets[0]);
    await flush();
    expect(el("veloTempDelete").textContent).toBe("Delete 0 artifacts");
    expect(el("veloTempDelete").disabled).toBe(true);
  });

  it("posts only the Will delete names and shows the result summary as text", async () => {
    const posted: unknown[] = [];
    const { api, el, doc } = boot({
      "POST /server-sets/a/velo-temp-artifacts/cleanup": (call) => {
        posted.push(call.body);
        return {
          body: {
            deleted: [],
            kept: [],
            failed: [{ name: NAME_A, error: "<b>PermissionDenied</b>" }],
            auditWarning: "The audit entry was not written: db locked",
          },
        };
      },
    });
    await api.openVeloTempArtifacts(SETS.sets[0]);
    await flush();
    el("veloTempDelete").onclick?.({ type: "click", preventDefault: () => {} });
    await flush();
    expect(posted).toEqual([{ names: [NAME_A] }]);
    const text = el("veloTempResult").textContent;
    expect(text).toContain("Deleted 0, kept 0, failed 1.");
    expect(text).toContain(`Failed ${NAME_A}: <b>PermissionDenied</b>`);
    expect(text).toContain("The audit entry was not written: db locked");
    expect(doc.htmlWrites()).toEqual([]);
  });

  it("sends more than 500 names in batches of at most 500", async () => {
    const many = Array.from({ length: 501 }, (_, i) => ({
      name: `Custom.Hunt.Companion.n${i}.D${"c".repeat(32)}`,
      label: `n${i}`,
      lastLaunchedAt: "2026-11-01T00:00:00.000Z",
      launches: 1,
      eligible: true,
    }));
    const sizes: number[] = [];
    const { api, el } = boot({
      "GET /server-sets/a/velo-temp-artifacts": { body: { items: many } },
      "POST /server-sets/a/velo-temp-artifacts/cleanup": (call) => {
        const names = (call.body?.names ?? []) as string[];
        sizes.push(names.length);
        return { body: { deleted: names, kept: [], failed: [] } };
      },
    });
    await api.openVeloTempArtifacts(SETS.sets[0]);
    await flush();
    el("veloTempDelete").onclick?.({ type: "click", preventDefault: () => {} });
    await flush();
    expect(sizes).toEqual([500, 1]);
    expect(el("veloTempResult").textContent).toContain("Deleted 501, kept 0, failed 0.");
  });

  it("a late preview for a closed opening does not replace the set now shown (Codex review)", async () => {
    let releaseA!: () => void;
    const held = new Promise<void>((r) => (releaseA = r));
    const { api, el } = boot({
      "GET /server-sets/a/velo-temp-artifacts": async () => (await held, { body: PREVIEW }),
      "GET /server-sets/b/velo-temp-artifacts": { body: { items: [] } },
    });
    const openA = api.openVeloTempArtifacts(SETS.sets[0]);
    await api.openVeloTempArtifacts(SETS.sets[1]);
    releaseA();
    await openA;
    await flush();
    expect(el("veloTempTitle").textContent).toBe("Temporary artifacts on 'IRIS only'");
    expect(el("veloTempDelete").textContent).toBe("Delete 0 artifacts");
    expect(el("veloTempBody").querySelectorAll("td")).toEqual([]);
  });

  it("every batch of a confirmed delete goes to the confirmed set, even after reopening another", async () => {
    const many = Array.from({ length: 501 }, (_, i) => ({
      name: `Custom.Hunt.Companion.n${i}.D${"c".repeat(32)}`,
      label: `n${i}`,
      lastLaunchedAt: "2026-11-01T00:00:00.000Z",
      launches: 1,
      eligible: true,
    }));
    let releaseFirst!: () => void;
    const held = new Promise<void>((r) => (releaseFirst = r));
    const urls: string[] = [];
    const answer = async (call: FetchCall) => {
      urls.push(call.url);
      if (urls.length === 1) await held;
      return { body: { deleted: (call.body?.names ?? []) as string[], kept: [], failed: [] } };
    };
    const { api, el } = boot({
      "GET /server-sets/a/velo-temp-artifacts": { body: { items: many } },
      "GET /server-sets/b/velo-temp-artifacts": { body: { items: many } },
      "POST /server-sets/a/velo-temp-artifacts/cleanup": answer,
      "POST /server-sets/b/velo-temp-artifacts/cleanup": answer,
    });
    await api.openVeloTempArtifacts(SETS.sets[0]);
    await flush();
    el("veloTempDelete").onclick?.({ type: "click", preventDefault: () => {} });
    await flush();
    await api.openVeloTempArtifacts(SETS.sets[1]);
    releaseFirst();
    await flush();
    expect(urls).toEqual([
      "/server-sets/a/velo-temp-artifacts/cleanup",
      "/server-sets/a/velo-temp-artifacts/cleanup",
    ]);
    expect(el("veloTempResult").textContent).toBe(""); // B's modal shows no result of A's delete
  });
});
