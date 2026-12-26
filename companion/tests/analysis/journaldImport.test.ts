import { describe, it, expect } from "vitest";
import { parseJournald } from "../../src/analysis/journaldImport.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { fakeToken } from "../helpers/printedSecretSamples.js";

const ndjson = (...o: unknown[]): string => o.map((x) => JSON.stringify(x)).join("\n");

describe("parseJournald — journalctl -o json", () => {
  it("maps an sshd failed-password entry: Medium + T1110, IP IOC, own time", () => {
    const r = parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200000000000", // µs epoch → 2024-06-01T00:00:00Z
        _SOURCE_REALTIME_TIMESTAMP: "1717200000123456",
        PRIORITY: "6", // info — but the message escalates it
        MESSAGE: "Failed password for root from 203.0.113.9 port 51542 ssh2",
        SYSLOG_IDENTIFIER: "sshd",
        _HOSTNAME: "web01",
        _COMM: "sshd",
        _EXE: "/usr/sbin/sshd",
      }),
    );
    expect(r.format).toBe("journald");
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1110");
    expect(e.description).toContain("journald [sshd]:");
    expect(e.description).toContain("@ web01");
    expect(e.asset).toBe("web01");
    expect(e.timestamp).toBe("2024-06-01T00:00:00.123Z"); // prefers _SOURCE_REALTIME (µs → ms)
    expect(r.iocs.find((i) => i.type === "ip")?.value).toBe("203.0.113.9");
    expect(r.iocs.find((i) => i.type === "file")?.value).toBe("/usr/sbin/sshd");
  });

  it("derives severity from PRIORITY when no keyword bump applies (crit → High)", () => {
    const r = parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200000000000",
        PRIORITY: 2,
        MESSAGE: "I/O error on device sda",
        SYSLOG_IDENTIFIER: "kernel",
        _TRANSPORT: "kernel",
        _HOSTNAME: "web01",
      }),
    );
    expect(r.events[0].severity).toBe("High");
  });

  it("flags useradd as High + T1136.001", () => {
    const e = parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200001000000",
        PRIORITY: "6",
        MESSAGE: "new user: name=backdoor, UID=0, GID=0, home=/root, shell=/bin/bash",
        SYSLOG_IDENTIFIER: "useradd",
        _HOSTNAME: "web01",
      }),
    ).events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1136.001");
  });

  it("notes a successful root login (Low + T1078)", () => {
    const e = parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200002000000",
        PRIORITY: "6",
        MESSAGE: "Accepted publickey for root from 10.0.0.5 port 40222 ssh2",
        SYSLOG_IDENTIFIER: "sshd",
        _HOSTNAME: "web01",
      }),
    ).events[0];
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).toContain("T1078");
  });

  it("renders a MESSAGE byte-array (non-UTF8 line)", () => {
    const bytes = "hi".split("").map((c) => c.charCodeAt(0));
    const e = parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200003000000",
        PRIORITY: "6",
        MESSAGE: bytes,
        _HOSTNAME: "h",
        _BOOT_ID: "x",
      }),
    ).events[0];
    expect(e.description).toContain("hi");
  });

  it("ignores non-journald records", () => {
    const r = parseJournald(ndjson({ event_id: 4624, message: "not journald" }));
    expect(r.format).toBe("empty");
    expect(r.events).toHaveLength(0);
  });

  it("aggregates repeated identical brute-force lines", () => {
    const mk = (ts: number, ip: string): unknown => ({
      __REALTIME_TIMESTAMP: `${ts}000000`,
      PRIORITY: "6",
      MESSAGE: `Failed password for invalid user admin from ${ip} port 22 ssh2`,
      SYSLOG_IDENTIFIER: "sshd",
      _HOSTNAME: "web01",
    });
    const r = parseJournald(ndjson(mk(1717200000, "203.0.113.9"), mk(1717200001, "203.0.113.9")));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
  });

  // #4204
  const entry = (ident: string, message: string, host: string, second = 0): unknown => ({
    __REALTIME_TIMESTAMP: `${1717200000 + second}000000`,
    PRIORITY: "6",
    MESSAGE: message,
    SYSLOG_IDENTIFIER: ident,
    _HOSTNAME: host,
  });

  it.each([
    ["web01", "db01"],
    ["web-01", "web-02"],
  ])("never joins the rows of two machines: %s and %s", (a, b) => {
    const message = "new user: name=svc, UID=1001, GID=1001, home=/srv/svc, shell=/bin/bash";
    const { events } = parseJournald(ndjson(entry("useradd", message, a), entry("useradd", message, b)));
    expect(events.map((e) => [e.severity, e.asset]).sort()).toEqual(
      [
        ["High", a],
        ["High", b],
      ].sort(),
    );
  });

  it("gives failed passwords from two addresses two rows, and many addresses one counted row", () => {
    const failed = (ip: string, i: number) =>
      entry("sshd", `Failed password for dana from ${ip} port ${41000 + i} ssh2`, "web01", i);
    const two = parseJournald(ndjson(...["203.0.113.10", "198.51.100.20", "203.0.113.10"].map(failed)));
    expect(two.events.map((e) => [e.labelAddresses?.[0].address, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
    const many = parseJournald(
      ndjson(...Array.from({ length: 60 }, (_, i) => failed(`203.0.113.${i + 1}`, i))),
    );
    expect(many.events).toHaveLength(1);
    expect(many.events[0].count).toBe(60);
    expect(many.events[0].description).toBe(
      "journald [sshd]: Failed password for dana from 60 different addresses (203.0.113.1, 203.0.113.2, " +
        "203.0.113.3, 203.0.113.4, 203.0.113.5, +55 more) ssh2 @ web01",
    );
  });

  // #4223
  it.each([
    ["accounts", "svc-01", "svc-02", (a: string) => `Failed password for ${a} from 203.0.113.9 port 4 ssh2`],
    ["number accounts", "1001", "1002", (a: string) => `Invalid user ${a} from 203.0.113.9 port 4`],
    [
      "caller host names",
      "ec2-203-0-113-5.example.net",
      "ec2-198-51-100-7.example.net",
      (h: string) => `pam_unix(sshd:auth): authentication failure; tty=ssh ruser= rhost=${h}  user=dana`,
    ],
  ])("gives two %s that differ only in numbers two rows", (_name, a, b, message) => {
    const { events } = parseJournald(
      ndjson(...[a, b, a].map((name, i) => entry("sshd", message(name), "web01", i))),
    );
    expect(events.map((e) => [e.severity, e.count ?? 1])).toEqual([
      ["Medium", 2],
      ["Medium", 1],
    ]);
    expect(events[0].description).toContain(a);
    expect(events[1].description).toContain(b);
  });

  // #4239
  it.each([
    ["useradd", "High", (a: string) => `new user: name=${a}, UID=1001, GID=1001, home=/home/${a}`],
    ["sudo", "Medium", (a: string) => `${a} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id`],
    ["sshd", "Medium", (a: string) => `Connection closed by invalid user ${a} 203.0.113.9 port 4 [preauth]`],
  ])("gives %s lines of two numbered accounts two %s rows", (ident, severity, message) => {
    const names = ["svc-01", "svc-02", "svc-01"];
    const { events } = parseJournald(ndjson(...names.map((a, i) => entry(ident, message(a), "web01", i))));
    expect(events.map((e) => [e.severity, e.count ?? 1])).toEqual([
      [severity, 2],
      [severity, 1],
    ]);
    expect(events[0].description).toContain("svc-01");
    expect(events[1].description).toContain("svc-02");
  });

  // #4251
  it.each([
    ["su", (a: string) => `Successful su for ${a} by root`],
    ["su", (a: string) => `+ /dev/pts/0 ${a}:root`],
    ["sshd", (a: string) => `Disconnecting: Too many authentication failures for ${a} [preauth]`],
    ["sudo", (a: string) => `dana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ssh ${a}`],
  ])("gives %s lines that differ in a number two rows: %#", (ident, message) => {
    const names = ["svc-01", "svc-02", "svc-01"];
    const { events } = parseJournald(ndjson(...names.map((a, i) => entry(ident, message(a), "web01", i))));
    expect(events.map((e) => [e.description.includes("svc-02"), e.count ?? 1])).toEqual([
      [false, 2],
      [true, 1],
    ]);
  });

  it("puts the number of sudo accounts in the place of the account (#4239)", () => {
    const sudo = (_: unknown, i: number) =>
      entry("sudo", `svc-${i} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id`, "web01", i);
    const { events } = parseJournald(ndjson(...Array.from({ length: 12 }, sudo)));
    expect(events.map((e) => e.description)).toEqual([
      "journald [sudo]: 12 different accounts (svc-0, svc-1, svc-2, svc-3, svc-4, +7 more) : TTY=pts/0 ; " +
        "PWD=/ ; USER=root ; COMMAND=/usr/bin/id @ web01",
    ]);
  });

  it("puts the number of accounts in the text of whichever entry the row shows (#4223)", () => {
    const failed = (i: number) =>
      entry("sshd", `Failed password for svc-${i} from 203.0.113.9 port 4 ssh2`, "web01", i);
    const urgent = { ...Object(failed(100)), PRIORITY: "2" };
    const { events } = parseJournald(ndjson(...Array.from({ length: 100 }, (_, i) => failed(i)), urgent));
    expect(events.map((e) => [e.severity, e.count, e.description])).toEqual([
      [
        "High",
        101,
        "journald [sshd]: Failed password for 101 different accounts (svc-0, svc-1, svc-2, svc-3, svc-4, " +
          "+96 more) from 203.0.113.9 port 4 ssh2 @ web01",
      ],
    ]);
  });
});

// #4254: the same line had another grade from a journal export than from syslog.
describe("parseJournald — a secret written in the log", () => {
  const PW = ["Made", "Up", "Value", "77x"].join("");
  const uri = (scheme: string, password: string): string =>
    [scheme, "://svc:", password, "@store.example.com:7001/x"].join("");
  const AWS = ["AK", "IA", "FAKEFAKEFAKEWXYZ"].join("");
  const row = (message: unknown, extra: object = {}) =>
    parseJournald(
      ndjson({
        __REALTIME_TIMESTAMP: "1717200000000000",
        PRIORITY: "6",
        MESSAGE: message,
        SYSLOG_IDENTIFIER: "billing",
        _HOSTNAME: "app01",
        ...extra,
      }),
    ).events[0];

  it.each([
    ["a database address", `connect ${uri("mysql", PW)}`],
    ["an encrypted queue address", `connect ${uri("amqps", PW)}`],
    ["a vendor key", `using key ${AWS} for upload`],
    ["a token", `session ${fakeToken()} opened`],
    ["an assigned password", `config password=${PW}`],
    ["a password after a space", `loaded shared secret ${PW}`],
  ])("grades %s as syslog does", (_name, message) => {
    const [syslog] = parseSyslog(`<30>1 2026-05-16T13:40:26Z app01 billing - - - ${message}`).events;
    const journal = row(message);
    expect([journal.severity, journal.mitreTechniques]).toEqual(["Medium", ["T1552.001"]]);
    expect([syslog.severity, syslog.mitreTechniques]).toEqual(["Medium", ["T1552.001"]]);
  });

  it("reads a message that is a byte array", () => {
    expect(row([...Buffer.from(`connect ${uri("mysql", PW)}`)]).severity).toBe("Medium");
  });

  it("keeps a higher grade", () => {
    const e = row(`connect ${uri("mysql", PW)}`, { PRIORITY: "2" });
    expect([e.severity, e.mitreTechniques]).toEqual(["High", ["T1552.001"]]);
  });

  it.each([
    ["a masked value", { MESSAGE: `connect ${uri("mysql", "********")}` }],
    ["a variable name", { MESSAGE: `connect ${uri("mysql", "${DB_PASSWORD}")}` }],
    ["an ordinary line", { MESSAGE: "started, password file read" }],
    // The start command repeats on every line of a service, and the row does not show it.
    ["a secret in the start command only", { MESSAGE: "started", _CMDLINE: `billing ${uri("mysql", PW)}` }],
  ])("leaves %s at Info", (_name, extra) => {
    const e = row("", extra);
    expect([e.severity, e.mitreTechniques]).toEqual(["Info", []]);
  });

  it("does not hide a key at the end of a long line under a line with the same start", () => {
    const start = "request body ".repeat(40);
    const lines = [`${start} done`, `${start} ${AWS}`].map((MESSAGE, i) => ({
      __REALTIME_TIMESTAMP: `${1717200000 + i}000000`,
      PRIORITY: "6",
      MESSAGE,
      SYSLOG_IDENTIFIER: "billing",
      _HOSTNAME: "app01",
    }));
    const { events } = parseJournald(ndjson(...lines));
    expect(events.map((e) => [e.severity, e.count ?? 1]).sort()).toEqual([
      ["Info", 1],
      ["Medium", 1],
    ]);
  });
});
