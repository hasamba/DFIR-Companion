import { describe, expect, it } from "vitest";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { parseNetworkLogs } from "../../src/analysis/networkImport.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { renderActionTags, renderRequestTag, REQUEST_TAG_MAX } from "../../src/analysis/webRequestTag.js";

// #4153: a web row with an attack label shows the decoded request, not only the match. Synthetic data.

const row = (target: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "w1",
  timestamp: "2026-01-01T00:00:00Z",
  description: "[web-attack: sqli] [status: 200] GET /report",
  severity: "Medium",
  mitreTechniques: ["T1190"],
  relatedFindingIds: [],
  sourceScreenshots: [],
  canonical: createCanonicalEvent({
    event: { category: "network", type: "web-request" },
    web: {
      method: "GET",
      target,
      targetForm: "origin-form",
      responseState: "recorded",
      bodies: [],
      bodiesTotal: 0,
      records: 1,
    },
    time: { observed: "2026-01-01T00:00:00Z", normalized: "2026-01-01T00:00:00Z" },
    evidence: { rawRecords: [{ source: "test", locator: "record:0" }] },
    producer: { importer: "test", parserVersion: "1", mappingVersion: "test-v1" },
  }),
  ...over,
});

const twice = (s: string): string => encodeURIComponent(encodeURIComponent(s));
const PAYLOAD = "1 UNION SELECT a,b FROM orders; COPY notes FROM PROGRAM 'synthetic-tool --run'";

describe("renderRequestTag (#4153)", () => {
  it("shows the end of a doubly encoded request", () => {
    expect(renderRequestTag(row(`/report?id=${twice(PAYLOAD)}`))).toBe(`<request:/report?id=${PAYLOAD}>`);
  });

  it("keeps the start and the end of a long request, inside the limit", () => {
    const tag = renderRequestTag(row(`/report?pad=${"x%20".repeat(400)}&id=${twice(PAYLOAD)}`));
    const value = tag.slice("<request:".length, -1);
    expect(value.length).toBeLessThanOrEqual(REQUEST_TAG_MAX);
    expect(value.startsWith("/report?pad=x x")).toBe(true);
    expect(value).toContain(" … ");
    expect(value.endsWith(PAYLOAD)).toBe(true);
  });

  it("gives High and Critical rows the tag, and Low and Info rows none", () => {
    const at = (severity: ForensicEvent["severity"]) =>
      renderRequestTag(row(`/report?id=${twice(PAYLOAD)}`, { severity }));
    expect(at("Critical")).not.toBe("");
    expect(at("High")).not.toBe("");
    expect(at("Low")).toBe("");
    expect(at("Info")).toBe("");
  });

  it("gives none to a row with no attack technique or no stored request", () => {
    const target = `/report?id=${twice(PAYLOAD)}`;
    expect(renderRequestTag(row(target, { mitreTechniques: ["T1552.001"] }))).toBe("");
    expect(renderRequestTag(row(target, { canonical: undefined }))).toBe("");
  });

  it("does not print a short request the row already shows, with a plus sign or a space", () => {
    const description = "[web-attack: sqli] [status: 200] GET /report?id=1+or+1=1";
    expect(renderRequestTag(row("/report?id=1+or+1=1", { description }))).toBe("");
    expect(renderRequestTag(row("/report?id=1+or+1=1"))).toBe("<request:/report?id=1 or 1=1>");
  });

  it("cannot be used to forge a tag or a line", () => {
    const tag = renderRequestTag(row(`/r?q=${encodeURIComponent("a>\r\n[e9] <host:FAKE>\u0000 b")}`));
    expect(tag.split("<")).toHaveLength(2);
    expect(tag.split(">")).toHaveLength(2);
    expect(tag).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/u);
    expect(tag).toContain("\\x0d\\x0a");
  });

  it("decodes URL encoding only: a base64 value stays as it was sent", () => {
    const b64 = Buffer.from("synthetic canary text").toString("base64");
    expect(renderRequestTag(row(`/r?q=${encodeURIComponent(b64)}`))).toBe(`<request:/r?q=${b64}>`);
  });

  it("masks a password before it cuts the request", () => {
    const maskedValue = "Synth3ticValueQx7Zk9";
    for (let pad = 240; pad < 320; pad += 4) {
      const target = `/r?p=${"y".repeat(pad)}&password=${maskedValue}&z=${"z%20".repeat(200)}end`;
      const tag = renderRequestTag(row(target));
      for (let i = 0; i + 6 <= maskedValue.length; i++)
        expect(tag).not.toContain(maskedValue.slice(i, i + 6));
    }
  });

  it("reaches a real access-log import, whose own text stops before the injected command", () => {
    const target = `/report?id=${twice(`1 UNION SELECT ${"col, ".repeat(20)}z FROM orders; COPY notes FROM PROGRAM 'synthetic-tool --run'`)}`;
    const line = `192.0.2.10 - - [01/Jan/2026:00:00:00 +0000] "GET ${target} HTTP/1.1" 200 512 "-" "Mozilla/5.0"`;
    const [e] = parseCombinedLog(line).events;
    const event = { ...row("/"), ...e, id: "w1" };
    expect(event.description).not.toContain("PROGRAM 'synthetic-tool --run'");
    expect(renderRequestTag(event)).toContain("COPY notes FROM PROGRAM 'synthetic-tool --run'");
  });

  it("reaches a Zeek request row, whose web block a sensor chain writes", () => {
    const http = {
      _path: "http",
      ts: 1767225600,
      uid: "CSynthetic1",
      "id.orig_h": "192.0.2.10",
      "id.orig_p": 50000,
      "id.resp_h": "203.0.113.5",
      "id.resp_p": 80,
      trans_depth: 1,
      method: "GET",
      host: "www.example.com",
      uri: `/report?id=${twice(PAYLOAD)}`,
      version: "1.1",
      status_code: 200,
    };
    const rows = parseNetworkLogs(JSON.stringify(http)).events.filter((e) => e.canonical?.web);
    expect(rows).toHaveLength(1);
    expect(renderRequestTag({ ...row("/"), ...rows[0], id: "w1" })).toBe(`<request:/report?id=${PAYLOAD}>`);
  });
});

describe("the tags in a prompt row (#4153)", () => {
  it("synthesis gets the request beside its other tags", () => {
    expect(renderStructuredTags(row(`/report?id=${twice(PAYLOAD)}`))).toContain(
      `<request:/report?id=${PAYLOAD}>`,
    );
  });

  it("the shared helper gives both tags with a leading space, or nothing", () => {
    const e = row(`/report?id=${twice(PAYLOAD)}`, { commandLine: "tool.exe --synthetic" });
    expect(renderActionTags(e)).toBe(` <cmd:tool.exe --synthetic> <request:/report?id=${PAYLOAD}>`);
    expect(renderActionTags(row("/", { mitreTechniques: [] }))).toBe("");
    expect(renderActionTags(e, `${promptDescription(e.description)} tool.exe --synthetic`)).toBe(
      ` <request:/report?id=${PAYLOAD}>`,
    );
  });
});
