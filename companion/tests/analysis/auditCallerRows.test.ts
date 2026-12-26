// #4190: Linux audit records from different caller addresses. Synthetic data only.
import { describe, expect, it } from "vitest";
import { splitByCallerAddress } from "../../src/analysis/auditCallerRows.js";
import { mapAuditEvent, parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";

const T0 = Date.UTC(2026, 2, 1, 10, 0, 0) / 1000;

interface SignIn {
  acct?: string;
  addr: string;
  hostname?: string;
  res?: string;
  type?: string;
  second?: number;
}
const row = ({ acct = "dana", addr, hostname = addr, res = "failed", type, second = 0 }: SignIn) =>
  mapAuditEvent(
    {
      serial: String(7000 + second),
      tsMs: (T0 + second) * 1000,
      types: [type ?? "USER_AUTH"],
      fields: { node: "web01", uid: "0", acct, exe: "/usr/sbin/sshd", hostname, addr, terminal: "ssh", res },
      argv: [],
      pathNames: [],
    },
    new Map(),
  );
const line = ({ acct = "dana", addr, res = "failed", type = "USER_AUTH", second = 0 }: SignIn, n: number) =>
  `node=web01 type=${type} msg=audit(${T0 + second}.000:${n}): pid=80 uid=0 msg='op=password ` +
  `acct="${acct}" exe="/usr/sbin/sshd" hostname=${addr} addr=${addr} terminal=ssh res=${res}'`;

const range = <T>(n: number, of: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => of(i));
const address = (i: number): string => `203.0.113.${i + 1}`;
const fromCallers = (n: number): MappedEvent[] =>
  range(n, (i) => row({ addr: address(i), hostname: `host-${i + 1}.example.com`, second: i }));
const parse = (records: readonly SignIn[], maxEvents?: number) =>
  parseAuditdLog(records.map(line).join("\n"), { maxEvents }).events;

/** `accounts` x 10 refused sign-ins on two record types, and two good ones from two addresses. */
const attack = (accounts: number): SignIn[] => [
  ...range(accounts * 10, (i) =>
    ["USER_AUTH", "USER_LOGIN"].map((type) => ({
      acct: `user${Math.floor(i / 10)}`,
      addr: address(i % 10),
      type,
      second: i,
    })),
  ).flat(),
  { acct: "dana", addr: "192.0.2.5", res: "success", type: "USER_LOGIN", second: 9000 },
  { acct: "dana", addr: "198.51.100.20", res: "success", type: "USER_LOGIN", second: 9060 },
];

describe("splitByCallerAddress (#4190)", () => {
  it("keeps a row for each of ten addresses", () => {
    const rows = fromCallers(10);
    const split = splitByCallerAddress(rows);
    expect(new Set(split.map((r) => r.aggKey)).size).toBe(10);
    expect(split.map((r) => r.description)).toEqual(rows.map((r) => r.description));
    expect(split.map((r) => r.srcIp)).toEqual(range(10, address));
    for (const r of split) expect(canonicalConformanceIssues(r.canonical)).toEqual([]);
  });

  it("gives eleven addresses one row that counts them and names no single source", () => {
    const split = splitByCallerAddress(fromCallers(11));
    expect(new Set(split.map((r) => r.aggKey)).size).toBe(1);
    for (const r of split) {
      expect(r.description).toBe(
        "auditd User authentication (USER_AUTH) — acct=dana | exe=/usr/sbin/sshd | res=failed" +
          " | from 11 different addresses (203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4, 203.0.113.5," +
          " +6 more) term=ssh @ web01",
      );
      expect(r.srcIp).toBeUndefined();
      expect(r.canonical?.network).toBeUndefined();
      expect(r.canonical?.labelAddresses).toEqual(
        range(11, address).map((a) => ({ address: a, role: "source" })),
      );
      const paths = Object.keys(r.canonical?.fieldProvenance ?? {});
      expect(paths.filter((p) => p.startsWith("network"))).toEqual([]);
      expect(canonicalConformanceIssues(r.canonical)).toEqual([]);
      // The name the caller's address had is a trace of one caller too.
      expect(JSON.stringify(r)).not.toContain("host-");
    }
  });

  it("keeps the machine, account and time of each member", () => {
    const rows = fromCallers(11);
    splitByCallerAddress(rows).forEach((r, i) => {
      expect(r.timestamp).toBe(rows[i].timestamp);
      expect(r.asset).toBe("web01");
      expect(r.canonical?.account?.name).toBe("dana");
      expect(r.canonical?.evidence).toEqual(rows[i].canonical?.evidence);
    });
  });

  it("does not read an address out of an account name", () => {
    const split = splitByCallerAddress(
      range(11, (i) => row({ acct: "x | addr=192.0.2.99 (from y)", addr: address(i), second: i })),
    );
    expect(split[0].description).toContain("acct=x | addr=192.0.2.99 (from y) | exe=");
    expect(split[0].description).toContain("| from 11 different addresses (203.0.113.1,");
    expect(split[0].description).not.toContain("addr=203.0.113.");
  });

  it("says the number also when a very long account name pushed the address out of the text", () => {
    const split = splitByCallerAddress(
      range(11, (i) => row({ acct: "a".repeat(700), addr: address(i), second: i })),
    );
    expect(split[0].description).toContain("from 11 different addresses");
    expect(split[0].description.length).toBeLessThanOrEqual(600);
  });

  it("leaves a row without an address, and the input, as they are", () => {
    const rows = [row({ addr: "?" }), ...fromCallers(11)];
    const before = structuredClone(rows);
    expect(splitByCallerAddress(rows)[0]).toBe(rows[0]);
    expect(rows).toEqual(before);
  });

  it("gives a later batch its own counted row", () => {
    const [a] = splitByCallerAddress(fromCallers(11), 0);
    const [b] = splitByCallerAddress(fromCallers(12), 1);
    expect(a.aggKey).not.toBe(b.aggKey);
  });

  it("gives the same rows and counts in any order", () => {
    const records = [
      ...range(12, (i) => ({ addr: address(i), second: i })),
      ...range(4, (i) => ({ acct: "erin", addr: address(i % 2), second: 100 + i })),
    ];
    const seen = (order: readonly SignIn[]) =>
      parse(order).map((e) => [e.description, e.count, e.timestamp, e.endTimestamp, e.srcIp]);
    expect(seen(records)).toHaveLength(3);
    expect(seen([...records].reverse())).toEqual(seen(records));
  });
});

describe("a large attack does not push other sign-ins out (#4190)", () => {
  const good = (events: ReturnType<typeof parse>) =>
    events.filter((e) => e.description.includes("acct=dana")).map((e) => e.srcIp);

  it.each([
    { accounts: 20, rows: 402 }, // under the budget: a row for each address
    { accounts: 100, rows: 202 }, // over it: the ten-address rows are counted, the good two stay
  ])("$accounts accounts from ten addresses give $rows rows", ({ accounts, rows }) => {
    const events = parse(attack(accounts));
    expect(events).toHaveLength(rows);
    expect(good(events).sort()).toEqual(["192.0.2.5", "198.51.100.20"]);
  });

  it("300 accounts give the rows they gave before, and the good sign-ins name both addresses", () => {
    const events = parse(attack(300));
    expect(events).toHaveLength(601);
    expect(good(events)).toEqual([undefined]);
    const row = events.find((e) => e.description.includes("acct=dana"));
    expect(row?.count).toBe(2);
    expect(row?.description).toContain("| from 2 different addresses (192.0.2.5, 198.51.100.20) term=ssh");
  });
});

describe("connections have a budget of their own (#4194)", () => {
  const hex = (i: number): string => (i + 1).toString(16).padStart(2, "0");
  /** A watched call of one program to 192.0.2.<i + 1>. */
  const call = (program: number, i: number, syscall = "42"): MappedEvent =>
    mapAuditEvent(
      {
        serial: String(program * 100 + i + 1),
        tsMs: (T0 + i) * 1000,
        types: ["SYSCALL", "SOCKADDR"],
        fields: { node: "web01", uid: "1001", exe: `/opt/agent${program}`, key: "net", syscall },
        argv: [],
        pathNames: [],
        saddr: `020001BBC00002${hex(i)}0000000000000000`,
      },
      new Map(),
    );
  const keys = (rows: readonly MappedEvent[]): number => new Set(rows.map((r) => r.aggKey)).size;

  it("does not make refused sign-ins join when many programs connect", () => {
    const calls = range(60, (program) => range(10, (i) => call(program, i))).flat();
    const signIns = [row({ addr: "203.0.113.10" }), row({ addr: "198.51.100.20", second: 5 })];
    const split = splitByCallerAddress([...calls, ...signIns]);
    expect(keys(split.slice(0, calls.length))).toBe(60);
    expect(keys(split.slice(calls.length))).toBe(2);
  });

  it("raises a counted row for an attacker address its text does not show", () => {
    const [counted] = splitByCallerAddress(range(11, (i) => call(1, i)));
    expect(counted.description).not.toContain("192.0.2.9");
    const stored = {
      ...counted,
      id: "e1",
      mitreTechniques: counted.mitre,
      relatedFindingIds: [],
      sourceScreenshots: [],
    };
    expect(withAttackerRaise(stored, new Set(["192.0.2.9"]))).toMatchObject({
      severity: "High",
      attackerRaise: { address: "192.0.2.9", basis: "destination" },
    });
  });

  it("keeps the direction of each address when one program calls and is called", () => {
    const [counted] = splitByCallerAddress([
      ...range(6, (i) => call(1, i, "43")),
      ...range(6, (i) => call(1, 6 + i)),
    ]);
    const roles = counted.canonical?.labelAddresses?.map((a) => a.role);
    expect(roles).toEqual([...range(6, () => "source"), ...range(6, () => "destination")]);
  });

  it.each([
    ["42", "destination"],
    ["203", "destination"],
    ["connect", "destination"],
    ["44", "destination"], // sendto: a UDP send goes to the address (#4231)
    ["206", "destination"],
    ["sendmsg", "destination"],
    ["43", "source"], // accept: the other machine called
  ])("a counted row of system call %s keeps its addresses as %s", (syscall, role) => {
    const [counted] = splitByCallerAddress(range(11, (i) => call(1, i, syscall)));
    expect(counted.canonical?.labelAddresses?.map((a) => a.role)).toEqual(range(11, () => role));
    // One address of eleven is neither the source nor the destination of the row (#4215).
    expect([counted.srcIp, counted.dstIp, counted.port]).toEqual([undefined, undefined, undefined]);
    expect(counted.canonical?.network).toBeUndefined();
    const paths = Object.keys(counted.canonical?.fieldProvenance ?? {});
    expect(paths.filter((p) => p.startsWith("network"))).toEqual([]);
    expect(canonicalConformanceIssues(counted.canonical)).toEqual([]);
  });
});
