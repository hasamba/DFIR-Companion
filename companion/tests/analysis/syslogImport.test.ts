import { describe, it, expect } from "vitest";
import {
  looksLikeSyslog,
  parseSyslogLine,
  mapSyslogLine,
  parseSyslog,
  parseSyslogProgress,
} from "../../src/analysis/syslogImport.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";

// RFC 5424 lines straight from the spillage-full-matrix fixture (the two syslog spills + benign chatter).
// The fake Slack token is assembled at runtime so the literal `xoxb-…` string never appears in source —
// it's synthetic EvidenceForge test data, but secret scanners (GitHub push protection) match on shape.
const SLACK_TOKEN = [
  "xoxb",
  "32926872419",
  "2302548692720",
  "EvidenceForgeFakeNgxR2jaCkfeCIUn3GZNVGjPU",
].join("-");
const SLACK = `<30>1 2024-05-16T13:40:26.263976Z APP-MTX-01 app - - - alertbot: posting to slack with token ${SLACK_TOKEN}`;
const PASSWD =
  "<30>1 2024-05-16T13:45:20.917698Z APP-MTX-01 app - - - app: loaded shared secret EvidenceForgeFake-wPndDbHjZm! from /etc/users/secret.conf";
const ACCEPT =
  "<86>1 2024-05-16T13:09:55.931460Z APP-MTX-01 sshd 161779 - - Accepted password for jordan.lee from 10.66.10.23 port 58209 ssh2";
const NOISE =
  "<30>1 2024-05-16T13:01:44.688858Z APP-MTX-01 irqbalance 3122 - - NUMA node 0: balancing pass complete, 2 IRQs moved";
// RFC 3164 (year-less) auth failure with a PUBLIC source IP, and a crit-PRI kernel line.
const FAIL3164 =
  "May 16 13:40:26 app01 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 41022 ssh2";
const CRIT = "<2>1 2024-05-16T14:00:00.000000Z app01 kernel - - - thermal zone tripped, shutting down";

describe("looksLikeSyslog", () => {
  it("matches RFC 5424 and RFC 3164 framing", () => {
    expect(looksLikeSyslog([SLACK, ACCEPT, NOISE].join("\n"))).toBe(true);
    expect(looksLikeSyslog([FAIL3164, FAIL3164, FAIL3164].join("\n"))).toBe(true);
  });
  it("does NOT claim an arbitrary non-syslog log", () => {
    expect(looksLikeSyslog("app started ok\nprocessing batch 12\nERROR could not connect to db")).toBe(false);
    expect(looksLikeSyslog("")).toBe(false);
  });
  // #3263 — a one- or two-line excerpt is still syslog, but every line must match.
  const ONE3164 =
    "Jan  1 10:00:00 host-a sshd[123]: Accepted password for alice from 198.51.100.7 port 22 ssh2";
  const TWO3164 =
    "Jan  1 10:00:05 host-a sshd[124]: Failed password for alice from 198.51.100.8 port 22 ssh2";
  it("matches a single RFC 3164 or RFC 5424 line (#3263)", () => {
    expect(looksLikeSyslog(ONE3164)).toBe(true);
    expect(looksLikeSyslog(`${ONE3164}\n${TWO3164}`)).toBe(true);
    expect(looksLikeSyslog(SLACK)).toBe(true);
  });
  it("short files need every line to match (#3263)", () => {
    expect(looksLikeSyslog(`${ONE3164}\nsome free text note`)).toBe(false);
    expect(looksLikeSyslog("app started ok")).toBe(false);
  });
});

describe("parseSyslogLine", () => {
  it("parses an RFC 5424 line (PRI, ISO timestamp, host, app, structured-data stripped)", () => {
    const p = parseSyslogLine(SLACK, 2024)!;
    expect(p.pri).toBe(30);
    expect(p.timestamp).toBe("2024-05-16T13:40:26.263Z");
    expect(p.host).toBe("APP-MTX-01");
    expect(p.app).toBe("app");
    expect(p.message).toContain(SLACK_TOKEN);
  });
  it("parses an RFC 3164 (year-less) line at the assumed year", () => {
    const p = parseSyslogLine(FAIL3164, 2024)!;
    expect(p.timestamp).toBe("2024-05-16T13:40:26.000Z");
    expect(p.host).toBe("app01");
    expect(p.app).toBe("sshd");
    expect(p.message).toContain("Failed password");
  });
  // #2003 — an offset-less RFC 5424 stamp is wall-clock text; it must not shift by the server zone.
  it("keeps an offset-less RFC 5424 timestamp unshifted under a non-UTC server TZ (#2003)", () => {
    const prev = process.env.TZ;
    process.env.TZ = "America/New_York";
    try {
      const naive = "<30>1 2026-05-14T12:00:48 host1 app - - - hello";
      expect(parseSyslogLine(naive, 2026)!.timestamp).toBe("2026-05-14T12:00:48.000Z");
      expect(parseSyslogLine(naive.replace("12:00:48", "12:00:48Z"), 2026)!.timestamp).toBe(
        "2026-05-14T12:00:48.000Z",
      );
      expect(parseSyslogLine(naive.replace("12:00:48", "12:00:48+02:00"), 2026)!.timestamp).toBe(
        "2026-05-14T10:00:48.000Z",
      );
    } finally {
      if (prev === undefined) delete process.env.TZ;
      else process.env.TZ = prev;
    }
  });
  it("returns null for a non-syslog line", () => {
    expect(parseSyslogLine("just some prose without framing", 2024)).toBeNull();
  });

  // #739, per LINE. One export mixes both framings, so marking the file would hand the merge's
  // year-clamp permission to rewrite an RFC 5424 timestamp that is recorded evidence.
  it("marks only the year-less framing as an inferred year", () => {
    expect(parseSyslogLine(SLACK, 2024)!.yearInferred).toBe(false); // RFC 5424 carries its own year
    expect(parseSyslogLine(FAIL3164, 2024)!.yearInferred).toBe(true); // RFC 3164 does not
  });
});

describe("year provenance through mapping and aggregation (#739)", () => {
  it("carries the mark onto a mapped RFC 3164 event and leaves RFC 5424 unmarked", () => {
    expect(mapSyslogLine(FAIL3164, 2024, new Map())!.yearInferred).toBe(true);
    expect(mapSyslogLine(SLACK, 2024, new Map())!.yearInferred).toBeUndefined();
  });

  it("leaves a pure RFC 5424 import entirely unmarked", () => {
    const parsed = parseSyslog([SLACK, PASSWD, ACCEPT, NOISE, CRIT].join("\n"), { assumeYear: 2024 });
    expect(parsed.events.length).toBeGreaterThan(0);
    expect(parsed.events.every((e) => e.yearInferred === undefined)).toBe(true);
  });

  it("marks a collapsed group when ANY of its rows was year-less", () => {
    // The same sshd failure twice as RFC 3164 (one aggregation group), plus dated RFC 5424 chatter.
    const log = [FAIL3164, FAIL3164, SLACK, NOISE].join("\n");
    const parsed = parseSyslog(log, { assumeYear: 2024 });
    const failed = parsed.events.find((e) => e.description.includes("Failed password"))!;
    expect(failed.yearInferred).toBe(true);
    expect(parsed.events.find((e) => e.description.includes("irqbalance"))?.yearInferred).toBeUndefined();
  });
});

describe("mapSyslogLine", () => {
  // An app that logs a token in the clear has spilled it. This used to stay Info — which demotes it
  // to the analyst-only super-timeline, so AI synthesis never saw it (spillage-full-matrix: 9 of 11
  // planted secrets were invisible for exactly this reason). Now Medium, and the secret is still
  // carried verbatim in the description so the finding has visible evidence.
  it("bumps a syslog line carrying a spilled secret to Medium and keeps the secret in the description", () => {
    const m = mapSyslogLine(SLACK, 2024, new Map())!;
    expect(m.severity).toBe("Medium");
    expect(m.mitre).toContain("T1552.001");
    expect(m.asset).toBe("APP-MTX-01");
    expect(m.sources).toEqual(["Syslog"]);
    expect(m.description).toContain(SLACK_TOKEN);
  });
  it("keeps ordinary daemon chatter at Info", () => {
    const m = mapSyslogLine(NOISE, 2024, new Map())!;
    expect(m.severity).toBe("Info");
    expect(m.asset).toBe("APP-MTX-01");
    expect(m.sources).toEqual(["Syslog"]);
  });
  it("keeps an auth SUCCESS at Info and does NOT emit a private-range IP as an IOC", () => {
    const sink = new Map<string, SiemIoc>();
    const m = mapSyslogLine(ACCEPT, 2024, sink)!;
    expect(m.severity).toBe("Info");
    expect([...sink.values()]).toHaveLength(0); // 10.66.10.23 is RFC1918 → skipped
  });
  it("bumps an auth FAILURE to Low and emits the public source IP as an IOC", () => {
    const sink = new Map<string, SiemIoc>();
    const m = mapSyslogLine(FAIL3164, 2024, sink)!;
    expect(m.severity).toBe("Low");
    expect([...sink.values()].filter((i) => i.type === "ip").map((i) => i.value)).toContain("203.0.113.9");
  });
  it("bumps a crit/alert/emerg PRI (<=2) to Low", () => {
    const m = mapSyslogLine(CRIT, 2024, new Map())!;
    expect(m.severity).toBe("Low");
  });
});

describe("parseSyslog", () => {
  it("imports the two syslog spills + chatter: distinct messages survive, repeats aggregate, secret preserved", () => {
    const r = parseSyslog([SLACK, PASSWD, ACCEPT, NOISE, NOISE].join("\n"), { assumeYear: 2024 });
    expect(r.format).toBe("syslog");
    expect(r.total).toBe(5);
    // NOISE x2 collapses into one counted row; the three distinct lines stay separate → 4 events.
    expect(r.events).toHaveLength(4);
    expect(r.events.find((e) => e.count === 2)?.description).toContain("NUMA node");
    // Both planted secrets survive verbatim in a preserved event description.
    const all = r.events.map((e) => e.description).join("\n");
    expect(all).toContain(SLACK_TOKEN);
    expect(all).toContain("EvidenceForgeFake-wPndDbHjZm!");
  });
  it("respects a minSeverity floor", () => {
    const r = parseSyslog([ACCEPT, FAIL3164].join("\n"), { assumeYear: 2024, minSeverity: "Low" });
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("Low");
  });

  it("flags a successful SSH login after a burst of failures from the same IP (T1110.001)", () => {
    const lines: string[] = [];
    for (let i = 0; i < 6; i++) {
      const ss = String(10 + i).padStart(2, "0");
      lines.push(
        `May 16 13:40:${ss} web01 sshd[900${i}]: Failed password for invalid user admin from 203.0.113.9 port 4100${i} ssh2`,
      );
    }
    lines.push(
      "May 16 13:41:00 web01 sshd[9100]: Accepted password for admin from 203.0.113.9 port 41099 ssh2",
    );
    const r = parseSyslog(lines.join("\n"), { assumeYear: 2024 });
    const success = r.events.find((e) => e.mitreTechniques.includes("T1110.001"));
    expect(success, "expected a brute-force-success event").toBeTruthy();
    expect(success?.severity).toBe("Medium");
    expect(success?.description).toMatch(/succeeded after \d+ failed attempts from 203\.0\.113\.9/);
  });

  // #4204: a counted row stands for one action from one address.
  it.each(["Failed", "Accepted"])("gives %s passwords from two addresses two rows", (result) => {
    const line = (minute: number, ip: string, port: number) =>
      `May 16 13:4${minute}:00 web01 sshd[90${minute}]: ${result} password for dana from ${ip} port ${port} ssh2`;
    const lines = [
      line(0, "203.0.113.10", 41000),
      line(1, "203.0.113.10", 41999),
      line(2, "198.51.100.20", 41000),
    ];
    const r = parseSyslog(lines.join("\n"), { assumeYear: 2026 });
    expect(r.events.map((e) => [e.labelAddresses?.[0].address, e.count ?? 1, e.timestamp])).toEqual([
      ["203.0.113.10", 2, "2026-05-16T13:40:00.000Z"],
      ["198.51.100.20", 1, "2026-05-16T13:42:00.000Z"],
    ]);
  });

  // #4223: and from one account, also when two names differ only in a number.
  it.each(["Failed", "Accepted"])("gives %s passwords for two numbered accounts two rows", (result) => {
    const line = (minute: number, account: string) =>
      `May 16 13:4${minute}:00 web01 sshd[90${minute}]: ${result} password for ${account} from 203.0.113.10 port 4${minute}000 ssh2`;
    const lines = [line(0, "ops1"), line(1, "ops1"), line(2, "ops2")];
    const r = parseSyslog(lines.join("\n"), { assumeYear: 2026 });
    const accountOf = (text: string) => /for (\S+) from/.exec(text)?.[1];
    expect(r.events.map((e) => [accountOf(e.description), e.count ?? 1, e.timestamp])).toEqual([
      ["ops1", 2, "2026-05-16T13:40:00.000Z"],
      ["ops2", 1, "2026-05-16T13:42:00.000Z"],
    ]);
  });

  // #4239: lines about local accounts, and a connection that a refused caller closed.
  it.each([
    ["useradd", (a: string) => `new user: name=${a}, UID=1001, GID=1001, home=/home/${a}, shell=/bin/sh`],
    ["sudo", (a: string) => `    ${a} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id`],
    ["su", (a: string) => `FAILED SU (to root) ${a} on pts/0`],
    [
      "sshd",
      (a: string, i: number) => `Connection closed by invalid user ${a} 203.0.113.9 port 4${i} [preauth]`,
    ],
    // #4251
    ["su", (a: string) => `Successful su for ${a} by root`],
    ["su", (a: string) => `+ /dev/pts/0 ${a}:root`],
    ["sshd", (a: string) => `Disconnecting: Too many authentication failures for ${a} [preauth]`],
    ["sudo", (a: string) => `    dana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ssh ${a}`],
  ])("gives %s lines of two numbered accounts two rows", (app, message) => {
    const lines = ["ops1", "ops1", "ops2"].map(
      (account, i) => `May 16 13:4${i}:00 web01 ${app}[90${i}]: ${message(account, i)}`,
    );
    const r = parseSyslog(lines.join("\n"), { assumeYear: 2026 });
    expect(r.events.map((e) => [e.description.includes("ops2"), e.count ?? 1])).toEqual([
      [false, 2],
      [true, 1],
    ]);
  });

  it("names each account that signed in after a burst of failures (#4223)", () => {
    const line = (second: number, text: string) =>
      `May 16 13:40:${10 + second} web01 sshd[9000]: ${text} from 203.0.113.9 port 4100${second} ssh2`;
    const lines = [
      ...Array.from({ length: 8 }, (_, i) => line(i, "Failed password for invalid user admin")),
      line(8, "Accepted password for ops1"),
      line(9, "Accepted password for ops2"),
    ];
    const r = parseSyslog(lines.join("\n"), { assumeYear: 2026 });
    const landed = r.events.filter((e) => e.mitreTechniques.includes("T1110.001"));
    expect(landed.map((e) => [e.severity, e.count ?? 1])).toEqual([
      ["Medium", 1],
      ["Medium", 1],
    ]);
    expect(landed[0].description).toContain("Accepted password for ops1 from");
    expect(landed[1].description).toContain("Accepted password for ops2 from");
  });

  it("does NOT flag an ordinary accepted login with no preceding failures", () => {
    const r = parseSyslog(ACCEPT, { assumeYear: 2024 });
    expect(r.events.every((e) => !e.mitreTechniques.includes("T1110.001"))).toBe(true);
  });
});

// Mirrors the parseWinEventXml / parseWinEventXmlProgress contract: identical result, progress
// reported per line chunk, AbortError on cancel.
describe("parseSyslogProgress", () => {
  const repeatedLines = (n: number): string =>
    Array.from({ length: n }, (_, i) => (i % 3 === 0 ? FAIL3164 : NOISE)).join("\n");

  it("produces the same result as the sync parseSyslog and reports final progress", async () => {
    const progress: Array<[number, number]> = [];
    const text = [SLACK, PASSWD, ACCEPT, NOISE, NOISE].join("\n");
    const r = await parseSyslogProgress(text, { assumeYear: 2024 }, (done, total) => {
      progress.push([done, total]);
    });
    expect(r).toEqual(parseSyslog(text, { assumeYear: 2024 }));
    expect(progress.at(-1)).toEqual([5, 5]);
    expect(progress.every(([done, total]) => done <= total)).toBe(true);
  });

  it("gives the sync result for sign-ins from many addresses (#4204)", async () => {
    const text = Array.from({ length: 12 }, (_, i) =>
      FAIL3164.replace("203.0.113.9", `203.0.113.${i + 1}`),
    ).join("\n");
    const r = await parseSyslogProgress(text, { assumeYear: 2024 });
    expect(r.events).toHaveLength(1);
    expect(r.events[0].description).toContain("from 12 different addresses");
    expect(r).toEqual(parseSyslog(text, { assumeYear: 2024 }));
  });

  it("stops parsing promptly when the analyst cancels", async () => {
    const controller = new AbortController();
    setImmediate(() => controller.abort());
    const work = parseSyslogProgress(
      repeatedLines(12_000),
      { assumeYear: 2024 },
      undefined,
      controller.signal,
    );

    await expect(work).rejects.toMatchObject({ name: "AbortError" });
  });

  it("coalesces live progress into line chunks", async () => {
    const progress: number[] = [];
    await parseSyslogProgress(repeatedLines(12_000), { assumeYear: 2024 }, (done) => {
      progress.push(done);
    });

    expect(progress).toEqual([5000, 10_000, 12_000]);
  });

  // Failed sshd auth lines stream straight into the aggregator (only accepted logins are buffered
  // for the brute-force post-pass), so the correlation must still see every failure — including a
  // flood larger than a progress chunk — and the flood itself must aggregate, not multiply events.
  it("correlates a brute-force success across a failure flood longer than a progress chunk", async () => {
    const lines: string[] = [];
    for (let i = 0; i < 6000; i++) {
      const at = i * 10; // 10 ms apart — the whole flood fits inside the 1-hour lookback window
      const ss = String(Math.floor(at / 1000)).padStart(2, "0");
      const ms = String(at % 1000).padStart(3, "0");
      lines.push(
        `<86>1 2024-05-16T13:00:${ss}.${ms}Z web01 sshd 9000 - - Failed password for invalid user admin from 203.0.113.9 port 41022 ssh2`,
      );
    }
    lines.push(
      "<86>1 2024-05-16T13:02:00.000000Z web01 sshd 9100 - - Accepted password for admin from 203.0.113.9 port 41099 ssh2",
    );
    const text = lines.join("\n");

    const r = await parseSyslogProgress(text, { assumeYear: 2024 });
    const success = r.events.find((e) => e.mitreTechniques.includes("T1110.001"));
    expect(success, "expected a brute-force-success event").toBeTruthy();
    expect(success?.severity).toBe("Medium");
    expect(success?.description).toContain("succeeded after 6000 failed attempts from 203.0.113.9");
    // The 6000 identical failures collapse into one counted aggregation row.
    expect(r.events.find((e) => e.count === 6000)?.description).toContain("Failed password");
    expect(r).toEqual(parseSyslog(text, { assumeYear: 2024 }));
  });
});
