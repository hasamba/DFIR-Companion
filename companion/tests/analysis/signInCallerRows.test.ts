// #4204: SSH and PAM sign-in lines from different addresses. Synthetic data only.
import { describe, expect, it } from "vitest";
import { createEventAggregator } from "../../src/analysis/eventAggregate.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";
import { signInCaller, withCallerRows } from "../../src/analysis/signInCallerRows.js";
import { mapSyslogLine } from "../../src/analysis/syslogImport.js";

const range = <T>(n: number, of: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => of(i));
const address = (i: number): string => `203.0.113.${i + 1}`;
const at = (second: number): string => new Date(Date.UTC(2026, 2, 1, 10, 0, second)).toISOString();

const signIn = (account: string, from: string, second = 0, result = "Failed"): string =>
  `<38>1 ${at(second)} web01 sshd 900 - - ${result} password for ${account} from ${from} port ${40000 + second} ssh2`;

function rowsOf(lines: readonly string[], heldRowsMax?: number, maxEvents?: number) {
  const agg = withCallerRows(createEventAggregator({ maxEvents }), { heldRowsMax });
  const sink = new Map<string, SiemIoc>();
  for (const line of lines) agg.add(mapSyslogLine(line, 2026, sink)!);
  return agg.finish().events;
}

describe("signInCaller", () => {
  const A = "203.0.113.10";
  it.each([
    ["sshd", `Failed password for invalid user admin from ${A} port 41022 ssh2`, A],
    ["sshd-session", `Accepted publickey for dana from ${A} port 41022 ssh2: ED25519 SHA256:abc`, A],
    ["sshd", `Invalid user admin from ${A} port 41022`, A],
    ["sshd", `Invalid user admin from ${A}`, A],
    ["sshd", `error: PAM: Authentication failure for dana from ${A}`, A],
    ["sshd", `error: maximum authentication attempts exceeded for root from ${A} port 4 ssh2 [preauth]`, A],
    ["sshd", `Disconnecting invalid user admin ${A} port 4: Too many authentication failures [preauth]`, A],
    ["sshd", `message repeated 5 times: [ Failed password for dana from ${A} port 41022 ssh2]`, A],
    ["sshd", "Failed password for dana from 2001:db8::7 port 41022 ssh2", "2001:db8::7"],
    ["sshd", `Failed password for dana from ::ffff:${A} port 41022 ssh2`, A],
    [
      "sshd",
      `pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=${A}  user=dana`,
      A,
    ],
    [
      "vsftpd",
      `pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=dana rhost=${A}`,
      A,
    ],
  ])("%s: %s", (app, message, expected) => {
    expect(signInCaller(app, message)?.address).toBe(expected);
  });

  it("does not take an address that the caller wrote", () => {
    for (const message of [
      `Failed password for invalid user x from 10.0.0.1 port 1 from ${A} port 41022 ssh2`,
      `Failed password for invalid user rhost=10.0.0.1 from ${A} port 41022 ssh2`,
      `Received disconnect from ${A} port 41022:11: login failed from 10.0.0.1 port 1`,
      `pam_sss(sshd:auth): authentication failure; tty=ssh ruser= rhost=${A} user=x rhost=10.0.0.1 port 1`,
    ])
      expect(signInCaller("sshd", message)?.address, message).toBe(A);
  });

  it("gives no caller for a line that is not a sign-in, or has no usable address", () => {
    expect(signInCaller("kernel", `[UFW BLOCK] IN=eth0 SRC=${A} DST=192.0.2.1 SPT=4`)).toBeNull();
    expect(signInCaller("sshd", `Connection closed by ${A} port 41022 [preauth]`)).toBeNull();
    expect(signInCaller("sshd", "Failed password for dana from 127.0.0.1 port 41022 ssh2")).toBeNull();
    expect(signInCaller("sshd", "Failed password for dana from UNKNOWN port 65535 ssh2")).toBeNull();
    expect(signInCaller("backup", `copy failed: ${A} port 22`)).toBeNull();
  });
});

describe("withCallerRows", () => {
  it("keeps a row for each of ten addresses, and counts one address over its ports", () => {
    const rows = rowsOf([...range(10, (i) => signIn("dana", address(i), i)), signIn("dana", address(0), 50)]);
    expect(rows).toHaveLength(10);
    expect(rows.find((r) => r.description.includes(`${address(0)} port`))?.count).toBe(2);
  });

  it("counts eleven addresses on one row that names no single one and stores them all", () => {
    const rows = rowsOf(range(11, (i) => signIn("dana", address(10 - i), 10 - i)));
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(11);
    expect(rows[0].description).toBe(
      "syslog sshd: Failed password for dana from 11 different addresses (203.0.113.1, 203.0.113.2, " +
        "203.0.113.3, 203.0.113.4, 203.0.113.5, +6 more) ssh2",
    );
    expect(new Set(rows[0].labelAddresses?.map((a) => a.address))).toEqual(new Set(range(11, address)));
    expect(rows[0].labelAddresses?.every((a) => a.role === "source")).toBe(true);
  });

  it("counts PAM lines and IPv6 addresses the same way", () => {
    const pam = (i: number) =>
      `<86>1 ${at(i)} web01 sshd 9 - - pam_unix(sshd:auth): authentication failure; tty=ssh ruser= rhost=${address(i)}  user=dana`;
    const [counted, ...others] = rowsOf(range(12, pam));
    expect(others).toEqual([]);
    expect(counted.description).toContain("rhost=12 different addresses (203.0.113.1, ");
    expect(counted.description).toContain("+7 more)  user=dana");
    const v6 = rowsOf(range(60, (i) => signIn("dana", `2001:db8::${(i + 1).toString(16)}`, i)));
    expect(v6).toHaveLength(1);
    expect(v6[0].description).toContain("from 60 different addresses (2001:db8::1, ");
  });

  it("keeps the count on a very long line, inside the length limit", () => {
    const rows = rowsOf(range(12, (i) => signIn("x".repeat(700), address(i), i)));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("from 12 different addresses (");
    expect(rows[0].description.length).toBeLessThanOrEqual(600);
  });

  it("counts addresses that arrive after the decision on one row with the final number", () => {
    const early = range(8, (i) => signIn("dana", address(i), i));
    const late = range(12, (i) => signIn("dana", address(20 + i), 20 + i));
    const rows = rowsOf([...early, ...late, signIn("dana", address(0), 50)], 8);
    expect(rows).toHaveLength(9);
    expect(rows.filter((r) => r.description.includes("12 different addresses"))).toHaveLength(1);
    expect(rows.find((r) => r.description.includes(`${address(0)} port`))?.count).toBe(2);
    const one = rowsOf([...early, late[0]], 8);
    expect(one).toHaveLength(9);
    expect(one.every((r) => !r.description.includes("different addresses"))).toBe(true);
  });

  it("keeps good sign-ins apart when a flood has used the row budget", () => {
    const flood = range(6000, (i) =>
      signIn(`user-${String.fromCharCode(97 + (i % 26))}`, address(i % 60), i),
    );
    const wide = range(6000, (i) =>
      signIn(`acct${"x".repeat((i % 100) + 1)}`, address(Math.floor(i / 100) % 10), i),
    );
    const good = [
      signIn("dana", "10.0.0.5", 7000, "Accepted"),
      signIn("dana", address(99), 7001, "Accepted"),
    ];
    for (const [attack, accounts] of [
      [flood, 26],
      [wide, 100],
    ] as const) {
      const rows = rowsOf([...attack, ...good], 1000);
      expect(rows).toHaveLength(accounts + 2);
      const accepted = rows.filter((r) => r.description.includes("Accepted"));
      expect(accepted.map((r) => r.labelAddresses?.[0].address).sort()).toEqual(["10.0.0.5", address(99)]);
    }
  });

  it("leaves other rows and the un-aggregated mode as they are", () => {
    const block = (i: number) =>
      `<4>1 ${at(i)} web01 kernel - - - [UFW BLOCK] IN=eth0 SRC=${address(i)} DST=192.0.2.1`;
    const rows = rowsOf(range(30, block));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(address(0));
    expect(rows[0].labelAddresses).toBeUndefined();
    const plain = createEventAggregator({ aggregate: false });
    expect(withCallerRows(plain, { aggregate: false })).toBe(plain);
  });
});
