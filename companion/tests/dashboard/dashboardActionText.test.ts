import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { decodeRequestTarget, escapeControlChars } from "../../src/analysis/webRequestDecode.js";
import { callsWithin, functionsOf, scriptFromSource } from "../helpers/dashboardAst.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #4153: what was run or requested, in an event's [details] panel and on a finding card. Synthetic data.

interface Api {
  eventActionTextHtml: (e: unknown, desc: string) => string;
  findingCommandsHtml: (citeIds: string[], visible: Map<string, unknown>, loadedIds: Set<string>) => string;
}
const api = loadDashboardModule<Api>("dashboard-action-text.js", ["dashboard-escape.js"], {
  TextEncoder,
  TextDecoder,
});
const decode = (s: string) =>
  s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
const textOf = (html: string) => decode(html.replace(/<[^>]*>/g, ""));

const web = (target: string, over: object = {}) => ({
  severity: "Medium",
  mitreTechniques: ["T1190"],
  canonical: { web: { target } },
  ...over,
});

describe("eventActionTextHtml (#4153)", () => {
  it("shows the stored command line, escaped", () => {
    const html = api.eventActionTextHtml({ commandLine: 'tool.exe /c "<img src=x>"' }, "Generic start text");
    expect(html).toContain("Command: tool.exe /c &quot;&lt;img src=x&gt;&quot;");
    expect(html).not.toContain("<img");
  });

  it("reads the command of a row that has it only in its process block", () => {
    const e = { canonical: { process: { commandLine: "tool.exe --synthetic" } } };
    expect(textOf(api.eventActionTextHtml(e, "Generic start text"))).toBe("Command: tool.exe --synthetic");
  });

  it("does not repeat a command the description or the message already holds", () => {
    const e = { commandLine: "tool.exe  --synthetic" };
    expect(api.eventActionTextHtml(e, "EID 1 CommandLine=tool.exe --synthetic")).toBe("");
    expect(api.eventActionTextHtml({ ...e, message: "ran tool.exe --synthetic" }, "Generic")).toBe("");
  });

  it("shows nothing for a row with neither", () => {
    expect(api.eventActionTextHtml({}, "Generic")).toBe("");
  });

  it("shows the decoded request of a web attack row, start and end", () => {
    const end = "; COPY notes FROM PROGRAM 'synthetic-tool --run'";
    const target = `/r?id=${encodeURIComponent(encodeURIComponent(`1 UNION SELECT ${"col, ".repeat(200)}z${end}`))}`;
    const text = textOf(api.eventActionTextHtml(web(target), "[web-attack: sqli] GET /r"));
    expect(text.startsWith("Decoded request: /r?id=1 UNION SELECT col, col")).toBe(true);
    expect(text).toContain(" … ");
    expect(text.endsWith(end)).toBe(true);
    expect(text.length).toBeLessThanOrEqual("Decoded request: ".length + 600);
  });

  it("shows no request for a Low row, a row with no attack technique, or one the text holds", () => {
    expect(api.eventActionTextHtml(web("/r?id=1", { severity: "Low" }), "x")).toBe("");
    expect(api.eventActionTextHtml(web("/r?id=1", { mitreTechniques: [] }), "x")).toBe("");
    expect(api.eventActionTextHtml(web("/r?id=1+or+1=1"), "GET /r?id=1+or+1=1 -> 200")).toBe("");
  });

  it("decodes exactly as the server does", () => {
    const targets = [
      "/a%2e%2e%2fb?x=%2525&y=1%2B1",
      "/a+b?c+d=%2b+%252B",
      "/%u0041%u20ac?q=%uZZZZ%",
      "/caf%c3%a9?bad=%c3%28%ff&cut=%e2%82",
      "/%EF%BB%BFx?nul=%00%0d%0a%85",
      "/literal-é-€-😀?😀=%F0%9F%98%80%ud83d",
      "/no-query%",
      "/three?x=%25252541",
    ];
    for (const target of targets) {
      const server = escapeControlChars(decodeRequestTarget(target).decoded);
      expect(textOf(api.eventActionTextHtml(web(target), "x")), target).toBe(`Decoded request: ${server}`);
    }
  });
});

describe("findingCommandsHtml (#4153)", () => {
  const rows = (n: number, over: (i: number) => object = () => ({})) =>
    Array.from({ length: n }, (_, i) => ({
      id: `e${i}`,
      timestamp: `2026-01-01T10:${String(i).padStart(2, "0")}:00Z`,
      asset: "WS-SYN-01",
      commandLine: `tool${i}.exe --run`,
      ...over(i),
    }));
  const list = (all: { id: string }[], cite = all.map((e) => e.id), loaded = cite) =>
    api.findingCommandsHtml(cite, new Map(all.map((e) => [e.id, e])), new Set(loaded));

  it("lists the first twelve in time order and counts the rest", () => {
    const html = list(
      rows(15),
      rows(15)
        .map((e) => e.id)
        .reverse(),
    );
    expect(textOf(html)).toContain("Commands in this finding: tool0.exe --run · tool1.exe --run");
    expect(html).toContain("tool11.exe");
    expect(html).not.toContain("tool12.exe");
    expect(textOf(html)).toMatch(/· 3 more$/);
  });

  it("lists one command once, whatever its spacing, and keeps letter case apart", () => {
    const same = ["tool.exe  -a", "tool.exe -a", "tool.exe -A"];
    expect(textOf(list(rows(3, (i) => ({ commandLine: same[i] }))))).toBe(
      "Commands in this finding: tool.exe -a · tool.exe -A",
    );
  });

  it("escapes the command and clips a very long one", () => {
    const html = list(rows(1, () => ({ commandLine: `tool.exe <img src=x> ${"arg ".repeat(500)}end` })));
    expect(html).not.toContain("<img");
    expect(html.length).toBeLessThan(1500);
    expect(textOf(html)).toMatch(/ … .*end$/);
  });

  it("is empty when no cited row has a command, and never lists a hidden row", () => {
    expect(list(rows(2, () => ({ commandLine: undefined })))).toBe("");
    expect(list(rows(1), ["e0", "hidden"], ["e0", "hidden"])).not.toContain("hidden");
    expect(textOf(list(rows(1), ["e0", "hidden"], ["e0", "hidden"]))).toBe(
      "Commands in this finding: tool0.exe --run",
    );
  });

  it("says that cited events are not loaded instead of giving a low count", () => {
    const text = textOf(
      list(
        rows(14),
        [...rows(14).map((e) => e.id), "far1", "far2"],
        rows(14).map((e) => e.id),
      ),
    );
    expect(text).toContain("at least 2 more");
    expect(text).toMatch(/2 cited events are not in the loaded timeline, so their commands are not listed$/);
  });

  it("render() puts it on the finding card", () => {
    const source = readFileSync(new URL("../../../public/js/dashboard-render.js", import.meta.url), "utf8");
    const fn = functionsOf(scriptFromSource("dashboard-render.js", source)).find(
      (f) => f.name === "render" && f.declaration,
    );
    expect(fn && callsWithin(fn.node).has("findingCommandsHtml")).toBe(true);
  });
});
