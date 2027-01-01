// GUARDRAIL: text an attacker chose never becomes a formula, markup or a new line in anything the
// server hands out.
//
// Evidence is full of such text, and each export had to learn to escape it by itself (#3801, #892, #1006
// and some 50 more). This does not name the exports. It fills one case with hostile values, asks EVERY
// GET route of the server, and judges the answer by its content type, so a new export is covered when
// its route exists.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { IMPORT_SAMPLES } from "./importSamples.js";
import { caseRoutes } from "./routeInputHarness.js";

const MARK = "zqx"; // finds our text again, whatever was done to it
const HOSTILE = [
  `=HYPERLINK("http://192.0.2.9/${MARK}","a")`,
  `+${MARK}+cmd|' /C calc'!A0`,
  `@SUM(${MARK})`,
  `-2+3+${MARK}`,
  `<img src=x onerror=alert("${MARK}")>`,
  `</script><script>${MARK}()</script>`,
  `a | ${MARK} | b`,
  `${MARK}\n# Heading\n| x | y |`,
  `[${MARK}](javascript:alert(1))`,
];

/** The values a route needs before it answers with a document. Any other parameter gets a plain word. */
const ASK: Record<string, readonly string[]> = {
  "/cases/:id/report/:file": ["/report/report.md", "/report/report.html"],
  "/cases/:id/hunt/confirm-list.:fmt(csv|md)": ["/hunt/confirm-list.csv", "/hunt/confirm-list.md"],
  "/cases/:id/super-timeline.csv": ["/super-timeline.csv?columns=time,host,user,description"],
};

/** Cells of a CSV text, quotes removed. */
function cells(csv: string): string[] {
  return [...csv.matchAll(/(?:^|,|\n)(?:"((?:[^"]|"")*)"|([^,"\n]*))/g)].map((m) => m[1] ?? m[2] ?? "");
}

/** What is wrong with a served text, or null. */
function judge(type: string, body: string): string | null {
  if (!body.includes(MARK)) return null;
  if (type.includes("csv")) {
    const formula = cells(body).find((c) => c.includes(MARK) && /^[\s]*[=+\-@]/.test(c));
    return formula ? `CSV formula: ${formula.slice(0, 80)}` : null;
  }
  if (type.includes("html")) {
    const tag = /<img src=x[^>]*|<\/script>\s*<script>zqx[^<]*|href="javascript:[^"]*/i.exec(body);
    return tag ? `live markup: ${tag[0].slice(0, 80)}` : null;
  }
  if (type.includes("markdown")) {
    const bad = /^.*(?:(?<!\\)<img src=x|(?<!\\)\]\(javascript:).*$/m.exec(body) ?? /^# Heading$/m.exec(body);
    return bad ? `live Markdown: ${bad[0].trim().slice(0, 120)}` : null;
  }
  return null;
}

describe("nothing the server hands out runs an attacker's text", () => {
  let server: GuardServer;
  beforeAll(async () => {
    server = await startGuardServer();
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  it("judges what it claims to judge", () => {
    expect(judge("text/csv", `a,"=1+${MARK}"`)).toMatch(/formula/);
    expect(judge("text/csv", `a,"'=1+${MARK}"`)).toBeNull();
    expect(judge("text/html", `<p>${HOSTILE[4]}</p>`)).toMatch(/markup/);
    expect(judge("text/markdown", `x ${HOSTILE[8]}`)).toMatch(/Markdown/);
  });

  it("through every GET route of a case", { timeout: timeBudget(90_000) }, async () => {
    const caseId = "guard-export";
    await server.createCase(caseId);
    const siem = IMPORT_SAMPLES.find((s) => s.kind === "siem")!;
    const rows = HOSTILE.map((text, i) => ({
      "@timestamp": `2026-05-14T12:${String(10 + i)}:00.000Z`,
      log_name: "Security",
      computer_name: text,
      event_id: 4625,
      event_data: { TargetUserName: text, LogonType: "3", IpAddress: "203.0.113.7", ProcessName: text },
    }));
    await server.importText(caseId, siem, JSON.stringify(rows));
    for (const text of HOSTILE) {
      await server.post(`/cases/${caseId}/findings`, { title: text, description: text, severity: "High" });
      await server.post(`/cases/${caseId}/notebook`, { text, title: text });
      await server.post(`/cases/${caseId}/iocs`, { value: text, type: "other", note: text });
      await server.post(`/cases/${caseId}/playbook`, { title: text, description: text });
      await server.post(`/cases/${caseId}/comments`, {
        text,
        author: text,
        targetType: "case",
        targetId: "case",
      });
    }
    expect((await server.post(`/cases/${caseId}/report`, {})).status).toBeLessThan(300);

    const bad: string[] = [];
    const judged: string[] = [];
    for (const { method, path } of caseRoutes()) {
      if (method !== "get") continue;
      const plain = path.replace("/cases/:id", "").replace(/:[A-Za-z]+(\([^)]*\))?/g, "p1");
      for (const tail of ASK[path] ?? [plain]) {
        const res = await fetch(`${server.base}/cases/${caseId}${tail}`);
        const type = res.headers.get("content-type") ?? "";
        const body = await res.text();
        if (/csv|html|markdown/.test(type) && body.includes(MARK)) judged.push(tail);
        const problem = judge(type, body);
        if (problem) bad.push(`GET ${tail}: ${problem}`);
      }
    }
    expect(bad).toEqual([]);
    // Without these the case no longer reaches the documents, and the check above proves nothing.
    expect(judged).toEqual(
      expect.arrayContaining([
        "/incident-timeline.csv",
        "/super-timeline.csv?columns=time,host,user,description",
        "/present/export",
        "/report/interactive",
        "/report/report.md",
        "/report/report.html",
      ]),
    );
  });
});
