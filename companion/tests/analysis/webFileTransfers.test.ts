import { describe, it, expect } from "vitest";
import { writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseCombinedLog, parseCombinedLogGated } from "../../src/analysis/combinedLogImport.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import {
  createWebFileTransfers,
  TRANSFER_FILES,
  TRANSFER_WINDOW_MS,
  TRANSFER_FILES_LISTED,
  TRANSFER_LIST_MAX,
} from "../../src/analysis/webFileTransfers.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { recordKey } from "../../src/analysis/sigmaRegrade.js";
import { accessRow, jsonl } from "../helpers/appGatewayFixtures.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import { tempCase } from "../helpers/cloudCollectFakes.js";

// Many different server files named in requests to one web page: what a web shell's upload or download
// page looks like in an access log. Synthetic lines only: RFC 5737 addresses and .test hosts.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const N = TRANSFER_FILES;
const START = Date.parse("2026-03-01T08:00:00Z");
const MONTHS = ["Jan", "Feb", "Mar"];
const clf = (ms: number): string => {
  const d = new Date(ms);
  const two = (n: number): string => String(n).padStart(2, "0");
  return `${two(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/2026:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} +0000`;
};
interface Req {
  at?: number; // seconds after START
  client?: string;
  method?: string;
  target: string;
  status?: number;
  size?: number | "-";
}
const line = (r: Req): string =>
  `${r.client ?? "203.0.113.5"} - - [${clf(START + (r.at ?? 0) * 1000)}] "${r.method ?? "GET"} ${r.target} HTTP/1.1" ${r.status ?? 200} ${r.size ?? 512} "-" "curl/8.0"`;
const log = (reqs: readonly Req[]): string => reqs.map(line).join("\n");
const times = (n: number, f: (i: number) => Req): Req[] =>
  Array.from({ length: n }, (_, i) => ({ at: i, ...f(i) }));
const win = (i: number | string): string => encodeURIComponent(`C:\\Data\\report-${i}.xlsx`);
const isAlert = (e: SiemEvent): boolean => e.description.startsWith("Web file transfer: ");
const alerts = (reqs: readonly Req[]): SiemEvent[] => parseCombinedLog(log(reqs)).events.filter(isAlert);
/** The rows of two different texts name two files (#4228); everything else must be the same. */
const withoutFileHash = (rows: readonly SiemEvent[]): unknown =>
  JSON.parse(JSON.stringify(rows), (key, v: unknown) => (key === "sourceArtifactHash" ? undefined : v));
const get = (i: number): Req => ({ target: `/up/g.aspx?p=${win(i)}` });

describe("many server files named in requests to one web page", () => {
  it("is one Medium row that says the page, the client, the direction and the files", () => {
    const rows = alerts(times(N, get));
    expect(rows).toHaveLength(1);
    const [e] = rows;
    expect(e.severity).toBe("Medium");
    expect(e.description).toMatch(
      new RegExp(
        `^Web file transfer: ${N} different server files named in GET requests to /up/g\\.aspx from 203\\.0\\.113\\.5 `,
      ),
    );
    expect(e.description).toContain("report-0.xlsx");
    expect(e.srcIp).toBe("203.0.113.5");
    expect(e.timestamp).toBe("2026-03-01T08:00:00.000Z");
    expect(e.mitreTechniques).toEqual(["T1505.003", "T1005"]);
  });

  it("lists every file with the time of its own first request, so a search finds it", () => {
    const [e] = alerts([
      ...times(N, get),
      { at: 200, target: `/up/g.aspx?p=${encodeURIComponent("C:\\Data\\payroll.xlsx")}` },
      { at: 260, target: `/up/g.aspx?p=${encodeURIComponent("C:\\Data\\payroll.xlsx")}` },
    ]);
    expect(e.message).toContain("2026-03-01 08:03:20 C:\\Data\\payroll.xlsx");
    expect(e.message?.match(/payroll\.xlsx/g)).toHaveLength(1);
    for (let i = 0; i < N; i += 1) expect(e.message).toContain(`report-${i}.xlsx`);
  });

  it("names a password dump first, whatever its place in the list", () => {
    const [e] = alerts([
      ...times(40, (i) => ({ method: "POST", target: `/up/p.aspx?p=${win(i)}` })),
      { at: 41, method: "POST", target: `/up/p.aspx?p=${encodeURIComponent("C:\\Temp\\lsass.dmp")}` },
    ]);
    expect(e.description).toMatch(/\[files: lsass\.dmp, /);
    expect(e.description).toContain("named in POST requests");
    expect(e.mitreTechniques).toEqual(["T1505.003", "T1105"]);
  });

  it("is raised to High by the content tagger when a listed file is a password dump", () => {
    const [e] = alerts([
      ...times(N, get),
      { at: 50, target: `/up/g.aspx?p=${encodeURIComponent("C:\\Temp\\lsass.dmp")}` },
    ]);
    const event = {
      ...e,
      id: "e1",
      relatedFindingIds: [],
      sourceScreenshots: [],
    } as unknown as ForensicEvent;
    const [result] = runTagger([event], RULES).perEvent;
    expect(applyToForensicEvent(event, result).severity).toBe("High");
  });

  it.each([
    ["a Windows path with forward slashes", (i: number) => `C:/Data/r${i}.txt`],
    ["a network share", (i: number) => `\\\\files01\\share\\r${i}.txt`],
    ["a Linux system folder", (i: number) => `/etc/app/r${i}.conf`],
    ["a user's folder on Linux", (i: number) => `/home/user/keys/r${i}.pem`],
  ])("counts %s", (_n, path) => {
    expect(alerts(times(N, (i) => ({ target: `/x.php?f=${encodeURIComponent(path(i))}` })))).toHaveLength(1);
  });

  it.each([
    ["one file fewer", times(N - 1, get)],
    ["one file again and again", times(60, () => get(1))],
    ["files spread over hours", times(N, (i) => ({ ...get(i), at: i * (TRANSFER_WINDOW_MS / 1000) }))],
    ["requests the server refused", times(30, (i) => ({ ...get(i), status: 404 }))],
    ["a return address inside the site", times(30, (i) => ({ target: `/login?returnUrl=/home/test${i}` }))],
    ["a site path as a value", times(30, (i) => ({ target: `/get?file=/docs/r${i}.pdf` }))],
    ["a link as a value", times(30, (i) => ({ target: `/go?u=https://shop.example.test/a/${i}` }))],
    ["static files", times(30, (i) => ({ target: `/assets/r${i}.js` }))],
    ["one file per page", times(30, (i) => ({ target: `/p${i}.aspx?p=${win(i)}` }))],
  ])("stays silent for %s", (_n, reqs) => {
    expect(alerts(reqs)).toEqual([]);
  });

  it("keeps clients apart, and a page that reads apart from the same page when it writes", () => {
    const rows = alerts([
      ...times(N, get),
      ...times(N, (i) => ({ ...get(i), client: "203.0.113.9" })),
      ...times(N, (i) => ({ ...get(i), method: "POST" })),
    ]);
    expect(rows.map((r) => [r.srcIp, /in (\w+) requests/.exec(r.description)?.[1]]).sort()).toEqual([
      ["203.0.113.5", "GET"],
      ["203.0.113.5", "POST"],
      ["203.0.113.9", "GET"],
    ]);
  });

  it("says when the log gives no client address, because that can be several clients", () => {
    const named = parseCombinedLog(
      log(times(N, (i) => ({ ...get(i), client: `pc-${i}.example.test` }))),
    ).events.filter(isAlert);
    expect(named).toHaveLength(1);
    expect(named[0].srcIp).toBeUndefined();
    expect(named[0].description).toContain(" from one or more clients (this log gives no client address)");
  });

  it("is one row for a long session and two for two sessions hours apart", () => {
    expect(alerts(times(400, (i) => ({ ...get(i), at: i * 5 })))).toHaveLength(1);
    const two = [...times(N, get), ...times(N, (i) => ({ ...get(i + 100), at: 6 * 3600 + i }))];
    expect(alerts(two)).toHaveLength(2);
  });

  it("counts a file asked for again, when only the second request falls in the window", () => {
    const at = (minute: number, i: number): Req => ({ ...get(i), at: minute * 60 + i });
    const others = Array.from({ length: N - 1 }, (_, i) => at(12, i + 1));
    expect(alerts([at(0, 0), at(4, 0), ...others])).toHaveLength(1);
  });

  it("keeps a percent sign that is part of the file name", () => {
    const named = (name: string): string => `/up/g.aspx?p=${encodeURIComponent(`C:\\Data\\${name}`)}`;
    const [e] = alerts([
      ...times(N, get),
      { at: 40, target: named("a%20b.txt") },
      { at: 41, target: named("a b.txt") },
    ]);
    expect(e.description).toContain(`${N + 2} different server files`);
    expect(e.message).toContain("a%20b.txt");
  });

  it("counts every file a request names, as a copy page takes a source and a target", () => {
    const [e] = alerts(
      times(N, (i) => ({
        target: `/up/c.aspx?to=${win(i)}&from=${encodeURIComponent("C:\\Data\\one.txt")}`,
      })),
    );
    expect(e.description).toContain(`${N + 1} different server files`);
    expect(alerts(times(N, (i) => ({ target: `/up/c.aspx?from=${win("one")}&to=${win(i)}` })))).toHaveLength(
      1,
    );
  });

  it("points its evidence at the log the requests came from", () => {
    const [e] = alerts(times(N, get));
    expect(new Set(e.canonical?.evidence.rawRecords.map((x) => x.source))).toEqual(
      new Set(["combined-access-log"]),
    );
  });

  it("reads a path that was encoded twice", () => {
    expect(alerts(times(N, (i) => ({ target: `/up/g.aspx?p=${encodeURIComponent(win(i))}` })))).toHaveLength(
      1,
    );
  });

  it("does not take a file name whose end was cut off", () => {
    const long = (i: number) => `/up/g.aspx?p=${encodeURIComponent(`C:\\${"x".repeat(3000)}${i}`)}`;
    expect(alerts([...times(N - 1, get), { at: 50, target: long(1) }])).toEqual([]);
  });

  it("does not depend on the order of the lines", () => {
    const reqs = times(30, get);
    expect(withoutFileHash(alerts([...reqs].reverse()))).toEqual(withoutFileHash(alerts(reqs)));
  });

  it("shows a hostile file name on one line, without tag brackets", () => {
    const [e] = alerts([
      ...times(N, get),
      { at: 30, target: `/up/g.aspx?p=${encodeURIComponent("C:\\x\\id_rsa] [forged\nSigma rule: x")}` },
    ]);
    expect(e.description).not.toMatch(/\[forged|\n/);
    expect(e.message).not.toMatch(/^Sigma rule: x/m);
  });

  it("puts a password dump ahead of the browser and settings files", () => {
    const path = (name: string) => `/up/p.aspx?p=${encodeURIComponent(`C:\\Temp\\${name}`)}`;
    const [e] = alerts([
      ...times(20, (i) => ({ method: "POST", target: path(`Credentials-${i}.bin`) })),
      { at: 21, method: "POST", target: path("host_lsass.dmp") },
    ]);
    expect(e.description).toMatch(/\[files: host_lsass\.dmp, Credentials-0\.bin, /);
  });

  it("bounds a long list by its length and still keeps the password dump in it", () => {
    const long = (i: number | string) => encodeURIComponent(`C:\\${"x".repeat(200)}\\r-${i}.txt`);
    const [e] = alerts([
      ...times(600, (i) => ({ target: `/up/g.aspx?p=${long(i)}` })),
      { at: 601, target: `/up/g.aspx?p=${encodeURIComponent("C:\\Temp\\lsass.dmp")}` },
    ]);
    expect(e.message!.length).toBeLessThanOrEqual(TRANSFER_LIST_MAX);
    expect(e.message).toContain("C:\\Temp\\lsass.dmp");
    expect(e.message).toMatch(/\n\d+ more files not listed$/);
  });

  it("says how many files it could not list", () => {
    const [e] = alerts(times(TRANSFER_FILES_LISTED + 7, (i) => ({ ...get(i), at: Math.floor(i / 5) })));
    expect(e.message).toContain("7 more files not listed");
  });

  it("never pushes a request out of the row limit", () => {
    const reqs = [...times(N, get), ...times(20, (i) => ({ target: `/s${i}` }))];
    const { events } = parseCombinedLog(log(reqs), { maxEvents: 5 });
    expect(events.filter((e) => !isAlert(e))).toHaveLength(5);
    expect(events.filter(isAlert)).toHaveLength(1);
  });

  it("does not count requests an earlier upload already brought in", async () => {
    const text = log(times(N, get));
    const first = fakeLedger();
    const read = async (ledger: typeof first.ledger) =>
      (await parseCombinedLogGated(text, { recordLedger: ledger })).events.filter(isAlert).length;
    expect(await read(first.ledger)).toBe(1);
    expect(await read(fakeLedger(first.keys()).ledger)).toBe(0);
  });

  it("holds a bounded number of files and says when it stopped", () => {
    const t = createWebFileTransfers({ importer: "combined-log", heldMax: 20 });
    parseCombinedLog(log(times(30, get)), { aggregate: false })
      .events.filter((e) => !isAlert(e))
      .forEach((e) => t.note({ ...e, mitre: [], aggKey: "" }));
    const rows = t.rows();
    expect(rows.map((r) => r.severity)).toEqual(["Medium", "Low"]);
    expect(rows[1].description).toMatch(/^Web file transfer check: 10 requests were not checked/);
  });
});

const FOLLOW = "Request for a server file through a page already reported for web file transfer: ";
const isFollowUp = (e: { description: string }): boolean => e.description.startsWith(FOLLOW);
const followUps = (reqs: readonly Req[]): SiemEvent[] =>
  parseCombinedLog(log(reqs)).events.filter(isFollowUp);
const LATER = 7200; // two hours after the burst: far outside its session
const ask = (path: string): string => `/up/g.aspx?p=${encodeURIComponent(path)}`;
const loot = (at: number, over: Partial<Req> = {}): Req => ({
  at,
  target: ask("C:\\Data\\loot.zip"),
  ...over,
});
const burst = times(N, get);

describe("later requests to a page already reported for web file transfer", () => {
  it("makes one Medium row for a single later download, with the file and the answer size", () => {
    const rows = followUps([...burst, loot(LATER, { size: 734003 })]);
    expect(rows).toHaveLength(1);
    const [e] = rows;
    expect(e.severity).toBe("Medium");
    expect(e.description).toBe(
      `${FOLLOW}1 server file named in GET requests to /up/g.aspx from 203.0.113.5 ` +
        `at 2026-03-01T10:00:00.000Z [largest answer 734003 bytes] [files: loot.zip]`,
    );
    expect(e.message).toContain("2026-03-01 10:00:00 C:\\Data\\loot.zip");
    expect(e.timestamp).toBe("2026-03-01T10:00:00.000Z");
    expect(e.srcIp).toBe("203.0.113.5");
    expect(e.mitreTechniques).toEqual(["T1505.003", "T1005"]);
    expect(e.canonical?.event.type).toBe("web-file-transfer-followup");
  });

  it("leaves the summary row of the burst as it was", () => {
    expect(withoutFileHash(alerts([...burst, loot(LATER)]))).toEqual(withoutFileHash(alerts(burst)));
  });

  it.each([
    ["a request the server refused", loot(LATER, { status: 404 })],
    ["another page", loot(LATER, { target: `/up/other.aspx?p=${win("x")}` })],
    ["a value that is no full server path", loot(LATER, { target: "/up/g.aspx?p=loot.zip" })],
    ["a request before the burst", loot(-LATER)],
    ["a request inside the burst", loot(3)],
  ])("stays silent for %s", (_n, req) => {
    expect(followUps([...burst, req])).toEqual([]);
  });

  it("stays silent for a page that never had a burst", () => {
    expect(followUps([...times(N - 1, get), loot(LATER)])).toEqual([]);
  });

  it("knows the page whoever asks for it, and keeps clients and methods apart", () => {
    const rows = followUps([
      ...burst,
      loot(LATER),
      loot(LATER + 1, { client: "203.0.113.9" }),
      loot(LATER + 2, { method: "POST" }),
    ]);
    expect(rows.map((r) => [r.srcIp, /in (\w+) requests/.exec(r.description)?.[1]]).sort()).toEqual([
      ["203.0.113.5", "GET"],
      ["203.0.113.5", "POST"],
      ["203.0.113.9", "GET"],
    ]);
  });

  it("joins requests up to 30 minutes apart and splits a longer gap", () => {
    const named = (at: number, name: string): Req => loot(at, { target: ask(`C:\\Data\\${name}.zip`) });
    const joined = followUps([...burst, named(LATER, "a"), named(LATER + 20 * 60, "b")]);
    expect(joined).toHaveLength(1);
    expect(joined[0].description).toContain(
      "2 server files named in GET requests to /up/g.aspx from 203.0.113.5 " +
        "between 2026-03-01T10:00:00.000Z and 2026-03-01T10:20:00.000Z",
    );
    expect(followUps([...burst, named(LATER, "a"), named(LATER + 40 * 60, "b")])).toHaveLength(2);
  });

  it("shows ten rows for one page, earliest first, and counts the rest", () => {
    const rows = followUps([
      ...burst,
      ...Array.from({ length: 13 }, (_, i) => loot(LATER + i, { client: `198.51.100.${i + 1}` })),
    ]);
    const counted = rows.filter((r) => r.description.includes(" further "));
    expect(rows).toHaveLength(11);
    expect(counted.map((r) => [r.severity, r.description])).toEqual([
      ["Medium", `${FOLLOW}3 further sessions of requests to /up/g.aspx beyond the 10 reported, not shown`],
    ]);
    const shown = rows.filter((r) => !counted.includes(r)).map((r) => r.srcIp);
    expect(shown.sort()).toEqual(Array.from({ length: 10 }, (_, i) => `198.51.100.${i + 1}`).sort());
  });

  it("shows the largest answer, also when it is neither the first nor the last request", () => {
    const [e] = followUps([
      ...burst,
      loot(LATER, { size: 100 }),
      loot(LATER + 30, { size: 900000 }),
      loot(LATER + 60, { size: 200 }),
    ]);
    expect(e.description).toContain("1 server file named");
    expect(e.description).toContain("[largest answer 900000 bytes]");
  });

  it("shows no size when the log has none", () => {
    const [e] = followUps([...burst, loot(LATER, { size: "-" })]);
    expect(e.description).toContain("[files: loot.zip]");
    expect(e.description).not.toContain("largest answer");
  });

  it("does not raise the row for its size, only for a password dump", () => {
    const graded = (req: Req): string => {
      const [e] = followUps([...burst, req]);
      const event = {
        ...e,
        id: "e1",
        relatedFindingIds: [],
        sourceScreenshots: [],
      } as unknown as ForensicEvent;
      const [result] = runTagger([event], RULES).perEvent;
      return result ? applyToForensicEvent(event, result).severity : event.severity;
    };
    expect(graded(loot(LATER, { size: 100_000_000 }))).toBe("Medium");
    expect(graded(loot(LATER, { target: ask("C:\\Temp\\lsass.dmp") }))).toBe("High");
  });

  it("keeps the file name in the row when the page and host names are long", () => {
    const page = `https://${"long-name.".repeat(20)}example.test/${"long-folder/".repeat(30)}g.aspx`;
    const [e] = followUps([
      ...times(N, (i) => ({ target: `${page}?p=${win(i)}` })),
      loot(LATER, { target: `${page}?p=${encodeURIComponent("C:\\Data\\loot.zip")}` }),
    ]);
    expect(e.description).toContain("[files: loot.zip]");
    expect(e.description.length).toBeLessThanOrEqual(600);
  });

  it("is not cut by the row limit, however many pages were reported", () => {
    const one = parseCombinedLog(log([...burst, loot(LATER)]), { maxEvents: 5 });
    expect(one.events.filter(isFollowUp)).toHaveLength(1);
    const reqs = Array.from({ length: 8 }, (_, page) => [
      ...times(N, (i) => ({ target: `/up/g${page}.aspx?p=${win(i)}` })),
      ...times(11, (i) => ({
        at: LATER + i,
        client: `198.51.100.${i + 1}`,
        target: `/up/g${page}.aspx?p=${win("x")}`,
      })),
    ]).flat();
    const { events } = parseCombinedLog(log(reqs), { maxEvents: 5 });
    expect(events.filter(isAlert)).toHaveLength(8);
    expect(events.filter(isFollowUp)).toHaveLength(8 * 11);
  });

  it("does not call a page reported when its summary row was past the limit", () => {
    const reqs = Array.from({ length: 65 }, (_, page) => [
      ...times(N, (i) => ({ at: page * 20 + i, target: `/up/g${page}.aspx?p=${win(i)}` })),
      loot(LATER, { target: `/up/g${page}.aspx?p=${win("x")}` }),
    ]).flat();
    const rows = followUps(reqs);
    expect(rows).toHaveLength(64);
    expect(rows.some((r) => r.description.includes("/up/g64.aspx"))).toBe(false);
  });

  it("does not depend on the order of the lines", () => {
    const reqs = [...burst, ...[5, 9, 9, 1].map((size, i) => loot(LATER + i * 20, { size }))];
    const rows = followUps(reqs);
    expect(rows).toHaveLength(1);
    expect(followUps([...reqs].reverse()).map((e) => e.description)).toEqual(rows.map((e) => e.description));
  });

  it("points to the request and to the burst, never to the request alone", () => {
    const { events } = parseCombinedLog(log([...burst, loot(LATER)]), { aggregate: false });
    const [row] = events.filter(isFollowUp);
    expect(row.canonical?.evidence.rawRecords).toHaveLength(2);
    // The Sigma re-grade pairs rows by record: the row must not pass for the request's own row.
    const others = events.filter((e) => e !== row).map((e) => recordKey(e));
    expect(others).not.toContain(recordKey(row));
  });

  it("adds nothing when the same log is uploaded again", async () => {
    const text = log([...burst, loot(LATER)]);
    const first = fakeLedger();
    const read = async (ledger: typeof first.ledger) =>
      (await parseCombinedLogGated(text, { recordLedger: ledger })).events.filter(isFollowUp).length;
    expect(await read(first.ledger)).toBe(1);
    expect(await read(fakeLedger(first.keys()).ledger)).toBe(0);
  });

  it("says that an IIS answer size includes the headers, and stores it as no body size", () => {
    const text = [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status sc-bytes",
      ...Array.from(
        { length: N },
        (_, i) =>
          `2026-03-01 08:00:${String(i).padStart(2, "0")} GET /up/g.ashx p=${win(i)} 198.51.100.4 200 700`,
      ),
      `2026-03-01 10:00:00 GET /up/g.ashx p=${win("late")} 198.51.100.4 200 734003`,
    ].join("\r\n");
    const { events } = parseCombinedLog(text, { aggregate: false });
    const rows = events.filter(isFollowUp);
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(
      "[largest answer 734003 bytes with headers] [files: report-late.xlsx]",
    );
    expect(events.some((e) => e.canonical?.web?.responseBodyLen !== undefined)).toBe(false);
  });
});

describe("web file transfers in the other web logs", () => {
  const gw = (n: number) =>
    accessRow(n, { HttpMethod: "GET", RequestUri: "/up/g.aspx", RequestQuery: `p=${win(n)}` });
  const records = Array.from({ length: N }, (_, i) => gw(i));

  it("reads an IIS log", () => {
    const rows = Array.from(
      { length: N },
      (_, i) =>
        `2026-03-01 08:00:${String(i).padStart(2, "0")} 192.0.2.10 POST /up/p.ashx p=${win(i)} 80 - 198.51.100.4 curl/8.0 - 200 0 0 5`,
    );
    const text = [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken",
      ...rows,
    ].join("\r\n");
    const found = parseCombinedLog(text).events.filter(isAlert);
    expect(found.map((e) => e.srcIp)).toEqual(["198.51.100.4"]);
  });

  it("keeps the same session on two IIS servers apart", () => {
    const rows = ["WEB01", "WEB02"].flatMap((server) =>
      Array.from(
        { length: N },
        (_, i) =>
          `2026-03-01 08:00:${String(i).padStart(2, "0")} ${server} GET /up/g.ashx p=${win(i)} 198.51.100.4 200`,
      ),
    );
    const text = [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Fields: date time s-computername cs-method cs-uri-stem cs-uri-query c-ip sc-status",
      ...rows,
    ].join("\r\n");
    expect(
      parseCombinedLog(text)
        .events.filter(isAlert)
        .map((e) => e.asset)
        .sort(),
    ).toEqual(["WEB01", "WEB02"]);
  });

  it("reads an Azure Application Gateway log", () => {
    const found = parseAppGateway(jsonl(records)).events.filter(isAlert);
    expect(found).toHaveLength(1);
    expect(found[0].sources).toEqual(["Azure Application Gateway"]);
  });

  it("reads a gateway log streamed in batches as one session, once", async () => {
    const t = await tempCase();
    const path = join(t.root, "agw.jsonl.gz");
    await writeFile(path, gzipSync(Buffer.from(jsonl(records))));
    const run = (n: number) =>
      t.pipeline.importCloudFile("c1", "azureappgateway", path, {
        label: `agw-${n}.jsonl`,
        idPrefix: `agw${n}`,
        importedAt: "2026-12-02T00:00:00Z",
        batchRecords: 3,
      });
    const found = (s: { forensicTimeline: ForensicEvent[] }) =>
      s.forensicTimeline.filter((e) => e.description.startsWith("Web file transfer: "));
    expect(found((await run(1)).state)).toHaveLength(1);
    expect(found((await run(2)).state)).toHaveLength(1);
  });

  it("reports a later gateway request that stands first in the file, read whole or streamed", async () => {
    const late = accessRow(50, {
      TimeGenerated: "2026-12-01T13:00:00Z",
      RequestUri: "/up/g.aspx",
      RequestQuery: `p=${win("late")}`,
      SentBytes: 734003,
    });
    const text = jsonl([late, ...records]);
    const whole = parseAppGateway(text).events.filter(isFollowUp);
    expect(whole.map((e) => e.severity)).toEqual(["Medium"]);
    expect(whole[0].description).toContain("[largest answer 734003 bytes] [files: report-late.xlsx]");
    const t = await tempCase();
    const path = join(t.root, "agw.jsonl");
    await writeFile(path, text);
    const { state } = await t.pipeline.importCloudFile("c1", "azureappgateway", path, {
      label: "agw.jsonl",
      idPrefix: "agw",
      importedAt: "2026-12-02T00:00:00Z",
      batchRecords: 3,
    });
    const streamed = state.forensicTimeline.filter(isFollowUp);
    expect(streamed.map((e) => [e.severity, e.description])).toEqual([["Medium", whole[0].description]]);
  });

  it("grades a streamed session before a High severity limit is applied", async () => {
    const t = await tempCase();
    const path = join(t.root, "agw.jsonl");
    const dump = accessRow(40, {
      RequestUri: "/up/g.aspx",
      RequestQuery: `p=${encodeURIComponent("C:\\Temp\\lsass.dmp")}`,
    });
    await writeFile(path, jsonl([...records, dump]));
    const { state } = await t.pipeline.importCloudFile("c1", "azureappgateway", path, {
      label: "agw.jsonl",
      idPrefix: "agw",
      importedAt: "2026-12-02T00:00:00Z",
      minSeverity: "High",
      preGradeRules: RULES,
    });
    const found = state.forensicTimeline.filter((e) => e.description.startsWith("Web file transfer: "));
    expect(found.map((e) => e.severity)).toEqual(["High"]);
  });
});
