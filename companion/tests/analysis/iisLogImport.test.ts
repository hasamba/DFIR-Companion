import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { parseCombinedLog, parseCombinedLogGated } from "../../src/analysis/combinedLogImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { planSigmaRegrade, type StoredRow } from "../../src/analysis/sigmaRegrade.js";
import { reparseForRegrade, sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import { servedExposure } from "../../src/analysis/servedExposure.js";
import { validateServedLocation } from "../../src/analysis/servedLocation.js";

// IIS W3C extended logs (u_ex*.log), read by the web access log importer. Synthetic lines only:
// RFC 5737 addresses and .test hosts.

const DEFAULT_FIELDS =
  "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
const FULL_FIELDS =
  "date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs-version cs(User-Agent) cs(Cookie) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken X-Forwarded-For";
const UA = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)";

const head = (fields: string) =>
  `#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-03-01 08:00:00\r\n#Fields: ${fields}`;

/** One data line for `fields`; a column not given is `-`, as IIS writes it. */
function row(fields: string, over: Record<string, string> = {}): string {
  const base: Record<string, string> = {
    date: "2026-03-01",
    time: "08:00:00",
    "s-ip": "192.0.2.10",
    "s-port": "443",
    "s-sitename": "W3SVC1",
    "s-computername": "WEB01",
    "cs-method": "GET",
    "cs-uri-stem": "/index.html",
    "c-ip": "203.0.113.5",
    "cs-version": "HTTP/1.1",
    "cs(User-Agent)": UA,
    "cs-host": "shop.example.test",
    "sc-status": "200",
    "sc-substatus": "0",
    "sc-win32-status": "0",
    "sc-bytes": "1200",
    "cs-bytes": "300",
    "time-taken": "5",
  };
  return fields
    .split(" ")
    .map((f) => over[f] ?? base[f] ?? "-")
    .join(" ");
}

const file = (fields: string, rows: Record<string, string>[]) =>
  [head(fields), ...rows.map((r) => row(fields, r))].join("\r\n");
const parse = (text: string, opts = {}) => parseCombinedLog(text, opts);
const one = (over: Record<string, string>, fields = FULL_FIELDS) => parse(file(fields, [over])).events[0];

describe("detecting an IIS log", () => {
  const name = "u_ex260301.log";
  it.each([
    ["default fields", DEFAULT_FIELDS],
    ["every field and a custom one", FULL_FIELDS],
  ])("claims an IIS W3C log with %s", (_n, fields) => {
    expect(detectImportKind(name, file(fields, [{}, {}]))).toBe("combinedlog");
  });

  it.each([
    [
      "Windows Firewall",
      "#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size\n2026-03-01 08:00:00 DROP TCP 192.0.2.1 192.0.2.2 1 2 0",
    ],
    [
      "HTTPERR",
      "#Software: Microsoft HTTP API 2.0\n#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n2026-03-01 08:00:00 192.0.2.1 1 192.0.2.2 80 HTTP/1.1 GET / 400 - BadRequest -",
    ],
    [
      "CloudFront",
      "#Version: 1.0\n#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query\n2026-03-01\t08:00:00\tFRA1\t10\t192.0.2.1\tGET\ta.test\t/x\t200\t-\tcurl/8\t-",
    ],
    [
      "IIS FTP",
      "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time c-ip cs-username s-ip s-port cs-method cs-uri-stem sc-status sc-win32-status sc-substatus x-session x-fullpath\n2026-03-01 08:00:00 192.0.2.1 - 192.0.2.2 21 USER bob 331 0 0 s1 -",
    ],
    [
      "IIS FTP with the short field list",
      "#Software: Microsoft Internet Information Services 6.0\n#Fields: time c-ip cs-method cs-uri-stem sc-status\n08:00:00 192.0.2.1 [1]USER bob 331\n08:00:01 192.0.2.1 [1]PASS - 230",
    ],
  ])("does not claim a %s log", (_n, text) => {
    expect(detectImportKind("x.log", text)).not.toBe("combinedlog");
  });
});

describe("one IIS request", () => {
  it("keeps the time, client, server, account, request and answer", () => {
    const e = one({
      "cs-method": "GET",
      "cs-uri-stem": "/shop/view.aspx",
      "cs-uri-query": "id=7",
      "cs-username": "EXAMPLE\\alice",
      "cs(Referer)": "https://shop.example.test/start",
    });
    expect(e.timestamp).toBe("2026-03-01T08:00:00.000Z");
    expect(e.severity).toBe("Info");
    expect(e.srcIp).toBe("203.0.113.5");
    expect(e.asset).toBe("WEB01");
    expect(e.description).toContain("GET /shop/view.aspx?id=7 -> 200");
    expect(e.description).toContain("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
    expect(e.canonical?.account?.name).toBe("EXAMPLE\\alice");
    expect(e.canonical?.web).toMatchObject({
      method: "GET",
      target: "/shop/view.aspx?id=7",
      host: "shop.example.test",
      statusCode: 200,
    });
    // IIS counts the response headers too, so its number is shown but never read as a body size.
    expect(e.canonical?.web?.responseBodyLen).toBeUndefined();
    expect(e.description).toContain("(1200b with headers)");
  });

  it("makes no indicator out of the site's own name, the cookie or a forwarded address", () => {
    const { iocs, events } = parse(
      file(FULL_FIELDS, [{ "cs(Cookie)": "session=abc123", "X-Forwarded-For": "198.51.100.7:50001" }]),
    );
    expect(iocs).toEqual([]);
    expect(JSON.stringify(events)).not.toContain("abc123");
  });

  it("shows IIS's detailed status, and keeps two of them apart", () => {
    const { events } = parse(
      file(FULL_FIELDS, [
        { "sc-status": "404", "sc-substatus": "0" },
        { "sc-status": "404", "sc-substatus": "15" },
      ]),
    );
    expect(events).toHaveLength(2);
    expect(events.some((e) => e.description.includes("[IIS 404.15]"))).toBe(true);
  });

  it("keeps requests to two addresses or ports of one server apart, and says which", () => {
    const { events } = parse(
      file(FULL_FIELDS, [
        { "s-ip": "192.0.2.10" },
        { "s-ip": "192.0.2.10" },
        { "s-ip": "192.0.2.11" },
        { "s-ip": "192.0.2.11", "s-port": "8080" },
      ]),
    );
    expect(events.map((e) => e.count ?? 1).sort()).toEqual([1, 1, 2]);
    expect(new Set(events.map((e) => e.description)).size).toBe(3);
    expect(events.some((e) => e.description.includes("(server 192.0.2.11 port 8080)"))).toBe(true);
  });

  it("grades a refused request Low, but not the Windows sign-in handshake", () => {
    expect(one({ "sc-status": "403", "sc-substatus": "6" }).severity).toBe("Low");
    // A wrong password.
    expect(one({ "sc-status": "401", "sc-substatus": "1", "sc-win32-status": "1326" }).severity).toBe("Low");
    // The two answers every integrated sign-in starts with.
    for (const [sub, win32] of [
      ["2", "5"],
      ["1", "2148074254"],
    ]) {
      const e = one({ "sc-status": "401", "sc-substatus": sub, "sc-win32-status": win32 });
      expect(e.severity).toBe("Info");
      expect(e.description).toContain("[sign-in challenge, no user name was logged]");
    }
    // 401.2 with another error is a failure of its own, not a step of the sign-in.
    expect(one({ "sc-status": "401", "sc-substatus": "2", "sc-win32-status": "1326" }).severity).toBe("Low");
    // A log without the detail columns cannot tell them apart, so the refusal keeps its grade.
    const short = "date time cs-method cs-uri-stem c-ip sc-status";
    expect(one({ "sc-status": "401" }, short).severity).toBe("Low");
  });

  it("grades an attack-shaped request Medium and shows what matched", () => {
    const e = one({ "cs-uri-stem": "/view.aspx", "cs-uri-query": "f=..%2f..%2f..%2fwindows/win.ini" });
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques ?? []).toContain("T1190");
    expect(e.description).toMatch(/^\[web-attack: /);
  });

  it("gives a stacked command that changes the database structure a Medium row of its own (#4159)", () => {
    const { events } = parse(
      file(FULL_FIELDS, [
        { "cs-uri-stem": "/page", "cs-uri-query": "id=1'%20OR%201=1--" },
        { "cs-uri-stem": "/page", "cs-uri-query": "id=1';ALTER+TABLE+users+RENAME+COLUMN+a+TO+b;--" },
      ]),
    );
    expect(events).toHaveLength(2);
    const alter = events.find((e) => e.description.includes("ALTER"));
    expect(alter?.severity).toBe("Medium");
    expect(alter?.mitreTechniques).toContain("T1190");
    expect(alter?.description).toMatch(/^\[web-attack: sqli\]/);
  });

  it("gives each dropped table its own Medium row (#4217)", () => {
    const { events } = parse(
      file(
        FULL_FIELDS,
        ["users", "orders"].map((t) => ({
          "cs-uri-stem": "/page",
          "cs-uri-query": `id=1;DROP+TABLE+${t}`,
        })),
      ),
    );
    expect(events).toHaveLength(2);
    for (const table of ["users", "orders"]) {
      const row = events.find((e) => e.description.includes(`";DROP TABLE ${table}"`));
      expect(row?.severity).toBe("Medium");
    }
  });

  it("gives each web-shell command on one page its own Medium row (#4232)", () => {
    const { events } = parse(
      file(
        FULL_FIELDS,
        ["whoami", "net+user"].map((c) => ({
          "cs-uri-stem": "/up.aspx",
          "cs-uri-query": `cmd=cmd+/c+${c}`,
        })),
      ),
    );
    expect(events).toHaveLength(2);
    for (const command of ["whoami", "net user"]) {
      const row = events.find((e) => e.description.includes(`"cmd /c ${command}"`));
      expect(row?.severity).toBe("Medium");
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it("gives each folder a web-shell command lists its own Medium row (#4247)", () => {
    const { events } = parse(
      file(
        FULL_FIELDS,
        ["C:\\inetpub", "C:\\backup"].map((d) => ({
          "cs-uri-stem": "/up.aspx",
          "cs-uri-query": `cmd=cd+/d+${d}+%26%26+dir`,
        })),
      ),
    );
    expect(events).toHaveLength(2);
    for (const folder of ["C:\\inetpub", "C:\\backup"]) {
      const row = events.find((e) => e.description.includes(`"cd /d ${folder} && dir"`));
      expect(row?.severity).toBe("Medium");
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it.each(["GET", "POST"])(
    "gives each folder joined to a command with one & its own Medium row, sent by %s (#4257)",
    (method) => {
      const { events } = parse(
        file(
          FULL_FIELDS,
          ["C:\\inetpub", "C:\\backup"].map((d) => ({
            "cs-method": method,
            "cs-uri-stem": "/up.aspx",
            "cs-uri-query": `cmd=cd+/d+${d}+%26+dir`,
          })),
        ),
      );
      expect(events).toHaveLength(2);
      for (const folder of ["C:\\inetpub", "C:\\backup"]) {
        const row = events.find((e) => e.description.includes(`"cd /d ${folder} & dir"`));
        expect(row?.severity).toBe("Medium");
        expect(row?.mitreTechniques).toContain("T1190");
      }
    },
  );

  it.each([
    ["POST", "Medium"],
    ["GET", "High"],
  ])("gives each Windows account added by %s its own %s row (#4247)", (method, severity) => {
    const snapshot = createSigmaImportGrader(loadBundledSigmaRuleSet().set).snapshot();
    const { events } = parse(
      file(
        FULL_FIELDS,
        ["bob", "eve"].map((user) => ({
          "cs-method": method,
          "cs-uri-stem": "/up.aspx",
          "cs-uri-query": `cmd=net+user+${user}+Zq7Zq7+/add`,
        })),
      ),
      { sigma: snapshot },
    );
    expect(events).toHaveLength(2);
    for (const user of ["bob", "eve"]) {
      const row = events.find((e) => e.description.includes(`net user ${user} Zq7Zq7 /add`));
      expect(row?.severity).toBe(severity);
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it("keeps a path whose decoded name holds a question mark whole", () => {
    const e = one({ "cs-uri-stem": "/a?b.txt", "cs-uri-query": "x=1" });
    expect(e.canonical?.web?.target).toBe("/a%3Fb.txt?x=1");
  });

  it("cannot be made to forge a tag or a second line by a client-written field", () => {
    const e = one({ "cs(User-Agent)": "x]+[IIS+200.0]", "X-Forwarded-For": "[web-attack:+none]" });
    expect(e.description).not.toContain("[IIS 200.0]");
    expect(e.description).not.toContain("[web-attack: none]");
  });
});

describe("requests that repeat", () => {
  it("folds many uploads to one page into one counted row, whatever their size", () => {
    const rows = Array.from({ length: 200 }, (_, i) => ({
      "cs-method": "POST",
      "cs-uri-stem": "/files/put.ashx",
      time: `08:0${Math.floor(i / 60)}:${String(i % 60).padStart(2, "0")}`,
      "cs-bytes": String(1000 + i),
      "sc-bytes": String(200 + i),
    }));
    const { events } = parse(file(FULL_FIELDS, rows));
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(200);
  });

  it("behind a gateway, keeps the forwarded clients apart and ignores their changing port", () => {
    const from = (xff: string) => ({ "c-ip": "192.0.2.50", "X-Forwarded-For": xff });
    const { events } = parse(
      file(FULL_FIELDS, [
        from("198.51.100.7:50001"),
        from("198.51.100.7:50002"),
        from("198.51.100.8:50003"),
        from("[2001:db8::9]:50004"),
      ]),
    );
    expect(events).toHaveLength(3);
    const first = events.find((e) => e.description.includes("198.51.100.7"));
    expect(first?.count).toBe(2);
    expect(first?.description).toContain("[X-Forwarded-For 198.51.100.7, written by the client or a proxy]");
    expect(events.every((e) => e.srcIp === "192.0.2.50")).toBe(true);
    expect(events.some((e) => e.description.includes("2001:db8::9"))).toBe(true);
  });

  it("behind a gateway, keeps two clients sending the same attack apart", () => {
    const attack = { "cs-uri-stem": "/view.aspx", "cs-uri-query": "f=../../../windows/win.ini" };
    const { events } = parse(
      file(FULL_FIELDS, [
        { ...attack, "X-Forwarded-For": "198.51.100.7:50001" },
        { ...attack, "X-Forwarded-For": "198.51.100.7:50002" },
        { ...attack, "X-Forwarded-For": "198.51.100.8:50003" },
      ]),
    );
    expect(events.map((e) => e.count ?? 1).sort()).toEqual([1, 2]);
    expect(events.every((e) => e.severity === "Medium")).toBe(true);
    for (const client of ["198.51.100.7", "198.51.100.8"])
      expect(events.some((e) => e.description.includes(client))).toBe(true);
  });

  it("bounds a flood of invented forwarded addresses on one page", () => {
    const rows = Array.from({ length: 500 }, (_, i) => ({
      "X-Forwarded-For": `198.51.${Math.floor(i / 250)}.${i % 250}`,
    }));
    const { events } = parse(file(FULL_FIELDS, rows));
    expect(events.length).toBeLessThan(80);
    expect(events.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(500);
  });
});

describe("an IIS log whose status column is switched off", () => {
  const NO_STATUS = "date time s-ip cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent)";

  it("is still read, and says no answer was recorded", () => {
    const text = file(NO_STATUS, [{}]);
    expect(detectImportKind("u_ex260301.log", text)).toBe("combinedlog");
    const [e] = parse(text).events;
    expect(e.severity).toBe("Info");
    expect(e.canonical?.web?.statusCode).toBeUndefined();
    expect(e.canonical?.web?.responseState).toBe("not recorded");
  });

  it("is recognised when the columns move and a user is called like an FTP command", () => {
    const moved = "date time cs-username cs-method cs-uri-stem c-ip sc-status";
    const first = "date time cs-method cs-uri-stem c-ip sc-status";
    const rows = Array.from({ length: 6 }, () => ({ "cs-username": "user" }));
    const text = `${file(first, [{}])}\r\n${file(moved, rows)}`;
    expect(detectImportKind("u_ex260301.log", text)).toBe("combinedlog");
  });

  it("is read on after the column disappears in the middle of the file", () => {
    const r = parse(`${file(FULL_FIELDS, [{}])}\r\n${file(NO_STATUS, [{ "cs-uri-stem": "/later" }])}`);
    expect(r.unreadLines).toBe(0);
    expect(r.events).toHaveLength(2);
  });

  it("is not claimed when nothing says IIS wrote it", () => {
    const text = file(NO_STATUS, [{}]).replace(/^#Software.*\r\n/, "");
    expect(detectImportKind("x.log", text)).not.toBe("combinedlog");
  });
});

describe("the file around the requests", () => {
  it("follows a new column list in the middle of the file", () => {
    const text = [file(DEFAULT_FIELDS, [{}]), file(FULL_FIELDS, [{ "cs-uri-stem": "/second" }])].join("\r\n");
    const { events } = parse(text);
    expect(events.map((e) => e.canonical?.web?.target).sort()).toEqual(["/index.html", "/second"]);
  });

  it("counts lines it could not read: before any header, cut short, or too long", () => {
    const text = [
      row(DEFAULT_FIELDS),
      file(DEFAULT_FIELDS, [{}]),
      row(DEFAULT_FIELDS).slice(0, 40),
      `${row(DEFAULT_FIELDS)} extra`,
    ].join("\r\n");
    const r = parse(text);
    expect(r.events).toHaveLength(1);
    expect(r.unreadLines).toBe(3);
  });

  it("reads past the empty bytes IIS leaves in a log copied while in use", () => {
    const text = `${file(DEFAULT_FIELDS, [{}])}\r\n${"\u0000".repeat(4096)}`;
    const r = parse(text);
    expect(r.events).toHaveLength(1);
    expect(r.unreadLines).toBe(0);
  });

  it("takes the day from the header when the lines carry only a time, and turns it at midnight", () => {
    const f = "time c-ip cs-method cs-uri-stem sc-status";
    const times = parse(
      file(f, [
        { time: "23:59:59", "cs-uri-stem": "/a" },
        { time: "00:00:01", "cs-uri-stem": "/b" },
      ]),
      { aggregate: false },
    ).events.map((e) => e.timestamp);
    expect(times.sort()).toEqual(["2026-03-01T23:59:59.000Z", "2026-03-02T00:00:01.000Z"]);
  });

  it("leaves an impossible time empty rather than guessing", () => {
    expect(one({ date: "2026-02-31" }).timestamp).toBe("");
  });
});

describe("Sigma rules over an IIS log", () => {
  const sigma = createSigmaImportGrader(loadBundledSigmaRuleSet().set).snapshot();
  const graded = (over: Record<string, string>, fields: string) =>
    parse(file(fields, [over]), { sigma, aggregate: false });
  const tunnel = {
    "cs-method": "POST",
    "cs-uri-stem": "/tunnel.jsp",
    "cs-uri-query": "cmd=read",
    "cs(User-Agent)": "-",
  };

  it("grades with the web server rules", () => {
    const r = graded(tunnel, FULL_FIELDS);
    expect(r.sigmaPack?.sourceId).toBe("web-server");
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].description).toMatch(/^Sigma: Webshell ReGeorg/);
  });

  it("does not read a column the log never had as an empty value", () => {
    const r = graded(tunnel, "date time cs-method cs-uri-stem cs-uri-query c-ip sc-status");
    expect(r.events[0].description).not.toMatch(/ReGeorg/);
  });
});

describe("grading a stored IIS import again", () => {
  it("pairs every row with its line, folded rows too, and moves nothing under the same rules", () => {
    const set = loadBundledSigmaRuleSet().set;
    const snapshot = createSigmaImportGrader(set).snapshot()!;
    const text = file(FULL_FIELDS, [
      {
        "cs-method": "POST",
        "cs-uri-stem": "/tunnel.jsp",
        "cs-uri-query": "cmd=read",
        "cs(User-Agent)": "-",
      },
      {},
      { time: "08:00:05" },
      { "X-Forwarded-For": "198.51.100.7:50001" },
      { "X-Forwarded-For": "198.51.100.7:50002" },
      { "cs-uri-stem": "/view.aspx", "cs-uri-query": "f=../../../windows/win.ini" },
    ]);
    const rows = parse(text, { sigma: snapshot }).events;
    expect(rows).toHaveLength(4);
    const stored = new Map<string, StoredRow>(
      rows.map((e, i) => [
        `x${i}`,
        { forensic: { ...e, id: `x${i}`, relatedFindingIds: [], sourceScreenshots: ["u_ex.log"] } },
      ]),
    );
    const plan = planSigmaRegrade({
      files: [
        {
          file: "u_ex.log",
          importer: "combined-log",
          rows: stored,
          reparsed: reparseForRegrade("combined-log", text, snapshot),
        },
      ],
      token: snapshot.token,
      gate: "Low",
      ruleMitre: sigmaRuleMitreIndex(set),
    });
    expect(plan.counts.unmatched).toBe(0);
    expect(plan.rows.every((r) => r.kind === "unchanged")).toBe(true);
  });
});

describe("importing an IIS log into a case", () => {
  async function importLog(text: string, assetHost?: string) {
    const caseStore = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-iis-")));
    await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const pipeline = new AnalysisPipeline({
      stateStore: new StateStore(caseStore),
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    return pipeline.importCombinedLog("c1", text, {
      label: "u_ex260301.log",
      idPrefix: "w1",
      importedAt: "2026-03-02T00:00:00.000Z",
      ...(assetHost ? { assetHost } : {}),
    });
  }
  const noteOf = (state: Awaited<ReturnType<typeof importLog>>) => JSON.stringify(state.timeline);

  it("names the format and the unread lines in the import note", async () => {
    const state = await importLog(`${file(FULL_FIELDS, [{}])}\r\n2026-03-01 08:00`);
    expect(noteOf(state)).toContain("iis-w3c");
    expect(noteOf(state)).toContain("1 line(s) could not be read");
    expect(state.forensicTimeline[0].asset).toBe("WEB01");
  });

  it("uses the analyst's full host name when it is the same server", async () => {
    const state = await importLog(file(FULL_FIELDS, [{}]), "web01.example.test");
    expect(state.forensicTimeline[0].asset).toBe("web01.example.test");
  });

  it("keeps the log's own server name when the declared host is another machine", async () => {
    const state = await importLog(file(FULL_FIELDS, [{}]), "db01.example.test");
    expect(state.forensicTimeline[0].asset).toBe("WEB01");
  });

  it("uses the declared host when the log names no server", async () => {
    const state = await importLog(file(DEFAULT_FIELDS, [{}]), "web01.example.test");
    expect(state.forensicTimeline[0].asset).toBe("web01.example.test");
  });

  it("says that lines could not be read when none could", async () => {
    const state = await importLog(
      `${file(FULL_FIELDS, [])}\r\n2026-03-01 08:00:00 cut\r\n2026-03-01 08:00:01 cut`,
    );
    expect(state.timeline.map((e) => e.description).join("\n")).toContain("2 line(s) could not be read");
  });

  it("feeds the Web Data Exposure panel, which reads requests per server", async () => {
    const state = await importLog(
      file(FULL_FIELDS, [{ "cs-uri-stem": "/backup/db.sql", "sc-bytes": "524288" }]),
      "web01.example.test",
    );
    const v = validateServedLocation(
      { host: "web01.example.test", urlPrefix: "/", localRoot: "C:\\inetpub\\wwwroot" },
      "2026-03-01T00:00:00.000Z",
    );
    if (!v.ok) throw new Error(v.error);
    const [loc] = servedExposure(state, [v.location]).locations;
    expect(loc.read.webRows).toBe(1);
    expect(loc.unevidencedRequests.map((r) => r.path)).toContain("backup/db.sql");
  });

  it("tells the same line on two days apart when the log has no date column, and drops a repeat", async () => {
    const day = (d: string) =>
      file("time cs-method cs-uri-stem c-ip sc-status", [{}]).replace(/^#Date:.*$/m, `#Date: ${d} 00:00:00`);
    const first = fakeLedger();
    await parseCombinedLogGated(day("2026-03-01"), { recordLedger: first.ledger });
    const read = async (d: string) =>
      (await parseCombinedLogGated(day(d), { recordLedger: fakeLedger(first.keys()).ledger })).events.length;
    expect(await read("2026-03-02")).toBe(1);
    expect(await read("2026-03-01")).toBe(0);
  });
});

describe("a password parameter in either position (#4272)", () => {
  const gradeOf = (query: string) => {
    const e = one({ "cs-uri-stem": "/login", "cs-uri-query": query });
    return [e.severity, e.mitreTechniques.includes("T1552.001")];
  };

  it.each([
    ["short", ["Pass", "w0rd1"].join(""), ["Info", false]],
    ["long", ["Summer", "2024Abc"].join(""), ["Medium", true]],
  ])("grades a %s value the same in both orders", (_name, value, expected) => {
    expect(gradeOf(`password=${value}&page=2`)).toEqual(expected);
    expect(gradeOf(`page=2&password=${value}`)).toEqual(expected);
  });
});
