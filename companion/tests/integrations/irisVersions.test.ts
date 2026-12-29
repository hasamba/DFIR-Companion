// #4376 — IRIS v3 removed the endpoints the push and the import called, and no version returned a
// case name the lookup could match, so every re-push made one more case.
import { describe, it, expect } from "vitest";
import { IrisClient } from "../../src/integrations/iris/irisClient.js";
import { pushCaseToIris } from "../../src/integrations/iris/irisPush.js";
import { fetchIrisCase } from "../../src/integrations/iris/irisImportFetch.js";
import { parseIrisCase } from "../../src/analysis/irisImport.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { fakeIris, type FakeIris } from "./fakeIris.js";

const IOC_COUNT = 215; // more than one page
const CASE = "ACME";
const baseUrl = "https://iris.test";
const NEW_CASE = { case_description: "d", case_customer: 1, classification_id: 1, case_soc_id: "" };

function state(events = 3): InvestigationState {
  return {
    ...emptyState("c1"),
    lastSummary: "What happened at ACME.",
    iocs: Array.from({ length: IOC_COUNT }, (_, i) => ({
      id: `i${i}`,
      type: "ip" as const,
      value: `198.51.100.${i}`,
      firstSeen: "2026-06-04T00:00:00Z",
    })),
    forensicTimeline: Array.from({ length: events }, (_, i) => ({
      id: `e${i}`,
      timestamp: new Date(Date.UTC(2026, 5, 4, 0, 0, i)).toISOString(),
      severity: "High" as const,
      description: `Encoded PowerShell run ${i}`,
      asset: "ACME-DC01",
      mitreTechniques: ["T1059.001"],
      relatedFindingIds: [],
      sourceScreenshots: [],
    })),
    nextSteps: [{ id: "n1", priority: "high", action: "Isolate ACME-DC01", rationale: "r", pointer: "" }],
  } as InvestigationState;
}

const clientOf = (iris: FakeIris) => new IrisClient({ baseUrl, apiKey: "k", fetchFn: iris.fetchFn });
const send = (iris: FakeIris, s = state(), caseName = CASE) =>
  pushCaseToIris(clientOf(iris), { caseName, state: s }, { baseUrl });

describe.each(["v2.4.29", "v3.0.0"] as const)("IRIS %s", (version) => {
  it("sends a case, and a second send adds nothing", async () => {
    const iris = fakeIris(version);
    const first = await send(iris);
    expect(first).toMatchObject({
      created: true,
      iocs: { added: IOC_COUNT, skipped: 0 },
      timeline: { added: 3, skipped: 0 },
      assets: { added: 1, skipped: 0 },
      tasks: { added: 1, skipped: 0 },
      summaryUpdated: true,
      warnings: [],
    });
    const second = await send(iris);
    expect(second).toMatchObject({
      caseId: first.caseId,
      created: false,
      iocs: { added: 0, existing: IOC_COUNT, skipped: 0 },
      timeline: { added: 0, existing: 3 },
      assets: { added: 0, existing: 1 },
      tasks: { added: 0, existing: 1 },
      warnings: [],
    });
    expect(iris.cases).toHaveLength(1);
  });

  it("imports the case by its plain name", async () => {
    const iris = fakeIris(version);
    await send(iris);
    const got = parseIrisCase(await fetchIrisCase(clientOf(iris), { caseName: CASE }));
    expect(got).toMatchObject({ timelineCount: 3, assetCount: 1, iocRecords: IOC_COUNT });
    expect(got.events.find((e) => /PowerShell/.test(e.description))).toMatchObject({
      severity: "High",
      asset: "ACME-DC01",
    });
  });

  it("finds the case beyond the first page of matches, and not one that only contains the name", async () => {
    const iris = fakeIris(version);
    const client = clientOf(iris);
    for (let i = 0; i < 250; i += 1) await client.createCase({ ...NEW_CASE, case_name: `${CASE} ${i}` });
    expect(await client.findCaseByName(CASE)).toBeNull();
    await client.createCase({ ...NEW_CASE, case_name: CASE });
    expect((await client.findCaseByName(CASE.toLowerCase()))?.caseId).toBe(251);
    expect((await client.findCaseByName(`#251 - ${CASE}`))?.caseId).toBe(251);
    expect(await client.findCaseByName(`#7 - ${CASE}`)).toBeNull();
  });

  it("updates the newest of several cases with the name, and says so", async () => {
    const iris = fakeIris(version);
    for (let i = 0; i < 3; i += 1) await clientOf(iris).createCase({ ...NEW_CASE, case_name: CASE });
    const got = await send(iris);
    expect(got.caseId).toBe(3);
    expect(got.warnings).toEqual([expect.stringContaining("updated #3, not #2, #1")]);
  });

  it("never writes to a same-name case of another customer, unless its number is given", async () => {
    const iris = fakeIris(version);
    await clientOf(iris).createCase({ ...NEW_CASE, case_name: CASE, case_customer: 2 });
    iris.calls.length = 0;
    await expect(send(iris)).rejects.toThrow(/belongs to another customer.*Nothing was sent/);
    expect(iris.calls.filter((c) => !c.startsWith("GET"))).toEqual([]);

    const chosen = await send(iris, state(), `#1 - ${CASE}`);
    expect(chosen).toMatchObject({ caseId: 1, created: false, timeline: { added: 3 } });

    await clientOf(iris).createCase({ ...NEW_CASE, case_name: CASE });
    expect(await send(iris)).toMatchObject({ caseId: 2, created: false, warnings: [] });
  });

  it("fails the connection test when the case list is refused", async () => {
    const iris = fakeIris(version);
    await expect(clientOf(iris).ping()).resolves.toBeUndefined();
    iris.intercept = (_m, url) =>
      /cases/.test(url.pathname) ? new Response("{}", { status: 403 }) : undefined;
    await expect(clientOf(iris).ping()).rejects.toMatchObject({ kind: "permission" });
  });

  it("does not create a case when the case search answers without its list", async () => {
    const iris = fakeIris(version);
    iris.intercept = (_m, url) =>
      url.searchParams.has("case_name")
        ? new Response(JSON.stringify({ status: "success", data: {} }), { status: 200 })
        : undefined;
    await expect(send(iris)).rejects.toThrow(/without a list/);
    expect(iris.cases).toHaveLength(0);
  });

  it("leaves out events and tasks it cannot compare with those already there", async () => {
    const iris = fakeIris(version);
    await send(iris);
    iris.intercept = (m, url) =>
      m === "GET" && /(events|tasks)/.test(url.pathname) ? new Response("", { status: 500 }) : undefined;
    const got = await send(iris);
    expect(got.timeline.added).toBe(0);
    expect(got.tasks.added).toBe(0);
    expect(got.warnings).toEqual([
      expect.stringMatching(/^timeline not sent/),
      expect.stringMatching(/^tasks not sent/),
    ]);
  });
});

describe("IRIS v3 only", () => {
  it("calls no endpoint v3 removed, and links to the v3 case page", async () => {
    const iris = fakeIris("v3.0.0");
    const got = await send(iris);
    expect(iris.calls.filter((c) => !/ \/api\/(versions|v2\/)/.test(c))).toEqual([]);
    expect(got.caseUrl).toBe(`${baseUrl}/case/${got.caseId}`);
  });

  it("reads a timeline over several pages once per event", async () => {
    const iris = fakeIris("v3.0.0");
    const { caseId } = await send(iris, state(1100));
    expect(await clientOf(iris).getRawTimeline(caseId)).toHaveLength(1100);
  });

  it("keeps the summary as one note too, replaced on each push", async () => {
    const iris = fakeIris("v3.0.0");
    expect((await send(iris)).notes).toBe(1);
    expect((await send(iris)).notes).toBe(1);
    expect(iris.calls.filter((c) => c.startsWith("DELETE"))).toHaveLength(1);
  });

  it("never reads a list without rows, or a new item without an id, as a success", async () => {
    const iris = fakeIris("v3.0.0");
    iris.intercept = (_m, url) =>
      /assets$/.test(url.pathname) ? new Response("{}", { status: 200 }) : undefined;
    await expect(clientOf(iris).listAssets(1)).rejects.toThrow(/without a list/);
    await expect(clientOf(iris).addAsset(1, { asset_name: "ACME-DC01", asset_type_id: 9 })).rejects.toThrow(
      /without an id/,
    );
  });
});

describe("IRIS version detection", () => {
  it("notices a server upgraded while the client lives", async () => {
    const iris = fakeIris("v2.4.29");
    const client = clientOf(iris);
    await client.ping();
    iris.version = "v3.0.0";
    await expect(client.listCases()).resolves.toEqual([]);
    expect(iris.calls.at(-1)).toBe("GET /api/v2/cases");
  });

  it("uses the v3 version path when the old one is gone", async () => {
    const iris = fakeIris("v3.0.0");
    iris.intercept = (_m, url) => {
      if (url.pathname === "/api/versions") return new Response("", { status: 404 });
      if (url.pathname === "/api/v2/versions")
        return new Response(JSON.stringify({ iris_current: "v3.1.0" }), { status: 200 });
      return undefined;
    };
    await clientOf(iris).ping();
    expect(iris.calls.at(-1)).toBe("GET /api/v2/cases");
  });

  it("takes a server without a version for the older generation", async () => {
    const iris = fakeIris("v2.4.29");
    iris.intercept = (_m, url) =>
      /versions$/.test(url.pathname) ? new Response("", { status: 404 }) : undefined;
    await clientOf(iris).ping();
    expect(iris.calls.at(-1)).toBe("GET /manage/cases/filter");
  });

  it("does not guess a version when the key is refused", async () => {
    const iris = fakeIris("v3.0.0");
    iris.intercept = () => new Response("{}", { status: 401 });
    await expect(clientOf(iris).ping()).rejects.toMatchObject({ kind: "auth" });
    expect(iris.calls).toEqual(["GET /api/versions"]);
  });
});
