// A proxy, a sign-in page or a crashed gateway answers with an HTML page where the dashboard asked
// for data. Panels then printed "undefined" or nothing at all. The one fetch wrapper turns such an
// answer into an error with a sentence, which every panel's failure path already shows.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

async function answered(url: string, reply: Response) {
  const api = loadDashboardModule<{ fetch: typeof fetch }>("dashboard-busy-retry.js", [], {
    fetch: async () => reply,
    Response,
    document: { getElementById: () => null },
  });
  return api.fetch(url);
}

const page = (status: number, headers: Record<string, string> = {}) =>
  new Response("<!doctype html><title>Sign in</title>", {
    status,
    headers: { "content-type": "text/html; charset=utf-8", ...headers },
  });

describe("an HTML page instead of data", () => {
  it.each([
    [200, 502],
    [502, 502],
    [404, 404],
  ])("answers HTTP %i as a failed read (%i) with a sentence", async (status, seen) => {
    const res = await answered("/cases/c1/ai-agent", page(status));
    expect([res.ok, res.status]).toEqual([false, seen]);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe(
      `The server sent a web page instead of data (HTTP ${status}). A proxy or sign-in page may be in the way; reload the page.`,
    );
  });

  it.each([
    "/cases/c1/report/report.html",
    "/cases/c1/report/interactive",
    "/cases/c1/present/export",
    "/present.html?x=1",
  ])("leaves %s alone: it is a page", async (url) => {
    const reply = page(200);
    expect(await answered(url, reply)).toBe(reply);
  });

  it("leaves a download alone, whatever its type", async () => {
    const reply = page(200, { "content-disposition": 'attachment; filename="a.html"' });
    expect(await answered("/cases/c1/export", reply)).toBe(reply);
  });

  it("leaves a JSON answer alone", async () => {
    const reply = new Response("{}", { headers: { "content-type": "application/json" } });
    expect(await answered("/cases/c1/state", reply)).toBe(reply);
  });
});
