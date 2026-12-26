// #4204: SSH and PAM sign-in lines from different addresses. Synthetic data only.
import { describe, expect, it } from "vitest";
import { createEventAggregator } from "../../src/analysis/eventAggregate.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";
import { withCallerRows } from "../../src/analysis/signInCallerRows.js";
import { signInNames } from "../../src/analysis/signInNames.js";
import { mapSyslogLine } from "../../src/analysis/syslogImport.js";

const range = <T>(n: number, of: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => of(i));
const address = (i: number): string => `203.0.113.${i + 1}`;
const A = address(9);
const at = (second: number): string => new Date(Date.UTC(2026, 2, 1, 10, 0, second)).toISOString();

const signIn = (account: string, from: string, second = 0, result = "Failed"): string =>
  `<38>1 ${at(second)} web01 sshd 900 - - ${result} password for ${account} from ${from} port ${40000 + second} ssh2`;

function rowsOf(lines: readonly string[], heldRowsMax?: number, maxEvents?: number) {
  const agg = withCallerRows(createEventAggregator({ maxEvents }), { heldRowsMax });
  const sink = new Map<string, SiemIoc>();
  for (const line of lines) agg.add(mapSyslogLine(line, 2026, sink)!);
  return agg.finish().events;
}

describe("signInNames: the address", () => {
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
    expect(signInNames(app, message)?.address).toBe(expected);
  });

  it("does not take an address that the caller wrote", () => {
    for (const message of [
      `Failed password for invalid user x from 10.0.0.1 port 1 from ${A} port 41022 ssh2`,
      `Failed password for invalid user rhost=10.0.0.1 from ${A} port 41022 ssh2`,
      `Received disconnect from ${A} port 41022:11: login failed from 10.0.0.1 port 1`,
      `pam_sss(sshd:auth): authentication failure; tty=ssh ruser= rhost=${A} user=x rhost=10.0.0.1 port 1`,
    ])
      expect(signInNames("sshd", message)?.address, message).toBe(A);
  });

  it("gives no caller for a line that is not a sign-in, or has no usable address", () => {
    expect(signInNames("kernel", `[UFW BLOCK] IN=eth0 SRC=${A} DST=192.0.2.1 SPT=4`)).toBeNull();
    expect(signInNames("sshd", `Connection closed by ${A} port 41022 [preauth]`)).toBeNull();
    expect(signInNames("sshd", "Failed password for dana from 127.0.0.1 port 41022 ssh2")?.address).toBe("");
    expect(signInNames("sshd", "Failed password for dana from UNKNOWN port 65535 ssh2")?.address).toBe("");
    expect(signInNames("backup", `copy failed: ${A} port 22`)).toBeNull();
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

describe("withCallerRows: accounts and host names (#4223)", () => {
  const invalid = (account: string, from: string, second = 0) =>
    signIn(`invalid user ${account}`, from, second);
  const pam = (rhost: string, account: string, second = 0, ruser = "", app = "sshd") =>
    `<86>1 ${at(second)} web01 ${app} 9 - - pam_unix(${app}:auth): authentication failure; logname= uid=0 euid=0 ` +
    `tty=x ruser=${ruser} rhost=${rhost}  user=${account}`;
  const letters = (i: number): string => String.fromCharCode(97 + i);

  it.each([
    ["failed", (a: string) => signIn(a, address(0))],
    ["accepted", (a: string) => signIn(a, address(0), 0, "Accepted")],
    ["from loopback", (a: string) => signIn(a, "127.0.0.1")],
    ["PAM", (a: string) => pam(address(0), a)],
    ["host names", (a: string) => pam(`${a}.example.net`, "dana")],
  ])("gives two names that differ in a number two rows: %s", (_name, line) => {
    const rows = rowsOf([line("ops1"), line("ops2"), line("OPS1")]);
    expect(rows.map((r) => r.count ?? 1)).toEqual([2, 1]);
    expect(rows[0].description).toContain("ops1");
    expect(rows[1].description).toContain("ops2");
  });

  it("keeps ten accounts apart, and counts eleven on one row that names no single one", () => {
    expect(rowsOf(range(10, (i) => signIn(`ops${i}`, address(0), i)))).toHaveLength(10);
    const rows = rowsOf(range(11, (i) => signIn(`ops${10 - i}`, address(0), 10 - i)));
    expect(rows.map((r) => [r.count, r.description])).toEqual([
      [
        11,
        "syslog sshd: Failed password for 11 different accounts (ops0, ops1, ops2, ops3, ops4, +6 more) " +
          "from 203.0.113.1 port 40010 ssh2",
      ],
    ]);
    expect(rows[0].labelAddresses).toEqual([{ address: address(0), role: "source" }]);
  });

  it("counts host names on one row and never stores them as addresses", () => {
    const rows = rowsOf(range(60, (i) => pam(`host-${i}.example.net`, "dana", i)));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(
      "rhost=60 different host names (host-0.example.net, host-1.example.net, host-2.example.net, " +
        "host-3.example.net, host-4.example.net, +55 more)  user=dana",
    );
    expect(rows[0].labelAddresses).toBeUndefined();
    expect(rowsOf([pam("host-1.example.net", "dana")])[0].labelAddresses).toBeUndefined();
  });

  it("counts 3,000 numbered accounts from 60 addresses on one row beside two good sign-ins", () => {
    const flood = range(3000, (i) => invalid(`user${i}`, address(i % 60), i));
    const good = ["ops1", "ops2"].map((a, i) => signIn(a, "10.0.0.5", 4000 + i, "Accepted"));
    const rows = rowsOf([...flood, ...good]);
    expect(rows).toHaveLength(3);
    expect(rows[0].description).toBe(
      "syslog sshd: Failed password for invalid user 3000 different accounts (user0, user1, user2, user3, " +
        "user4, +2995 more) from 60 different addresses (203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4, " +
        "203.0.113.5, +55 more) ssh2",
    );
    expect(rows.slice(1).map((r) => /for (\S+) from/.exec(r.description)?.[1])).toEqual(["ops1", "ops2"]);
  });

  it("keeps each address of today when the accounts do not fit in the row budget", () => {
    const lines = range(600, (i) =>
      invalid(`${letters(i % 6)}x${Math.floor(i / 6) % 10}`, address(Math.floor(i / 60)), i),
    );
    const rows = rowsOf(lines);
    expect(rows).toHaveLength(60);
    expect(rows.every((r) => r.count === 10 && r.labelAddresses?.length === 1)).toBe(true);
    expect(rows.every((r) => r.description.includes("10 different accounts ("))).toBe(true);
    expect(rows.every((r) => !r.description.includes("different addresses"))).toBe(true);
  });

  it("counts for each address only the accounts tried from it", () => {
    const rows = rowsOf(range(24, (i) => invalid(`user${i}`, address(i % 2), i)));
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.description.includes("invalid user 12 different accounts ("))).toBe(true);
    expect(rows.map((r) => r.labelAddresses?.[0].address).sort()).toEqual([address(0), address(1)]);
  });

  it("puts accounts that arrive after the decision on one row for each known address", () => {
    const early = range(8, (i) => invalid(`user${i}`, address(i % 2), i));
    const late = range(3000, (i) => invalid(`user${100 + i}`, address(i % 2), 100 + i));
    const rows = rowsOf([...early, ...late, invalid("user0", address(0), 5000)], 8);
    expect(rows).toHaveLength(10);
    const counted = rows.filter((r) => r.description.includes("invalid user 1500 different accounts ("));
    expect(counted.map((r) => r.labelAddresses?.length)).toEqual([1, 1]);
    expect(rows.find((r) => r.description.includes("user0 from"))?.count).toBe(2);
    const one = rowsOf([...early, late[0]], 8);
    expect(one).toHaveLength(9);
    expect(one.some((r) => r.description.includes("invalid user user100 from 203.0.113.1 port"))).toBe(true);
  });

  it("keeps two very long accounts apart, and counts twelve inside the length limit", () => {
    const long = (i: number) => `${"x".repeat(500)}${i}`;
    expect(rowsOf([invalid(long(1), address(0)), invalid(long(2), address(0))])).toHaveLength(2);
    for (const head of ["x".repeat(500), "x".repeat(700)]) {
      const rows = rowsOf(range(12, (i) => invalid(`${head}${i}`, address(i), i)));
      expect(rows).toHaveLength(1);
      expect(rows[0].description).toContain("for invalid user 12 different accounts");
      expect(rows[0].description).toContain("from 12 different addresses (");
      expect(rows[0].description).not.toContain("xxx");
      expect(rows[0].description.length).toBeLessThanOrEqual(600);
    }
  });

  it("counts accounts and host names on one row, whichever stands first in the line", () => {
    const names = range(12, (i) => [`svc${i}`, `h${i}.example.net`]);
    const error = ([account, host]: string[]) =>
      `<38>1 ${at(0)} web01 sshd 9 - - error: PAM: Authentication failure for ${account} from ${host}`;
    const accounts = "12 different accounts (svc0, svc1, svc10, svc11, svc2, +7 more)";
    const hosts =
      "12 different host names (h0.example.net, h1.example.net, h10.example.net, h11.example.net, " +
      "h2.example.net, +7 more)";
    const texts = [names.map(error), names.map(([account, host]) => pam(host, account))].map((lines) =>
      rowsOf(lines).map((r) => r.description.replace(/^.*?failure(?: for |.*(?=rhost=))/, "")),
    );
    expect(texts).toEqual([[`${accounts} from ${hosts}`], [`rhost=${hosts}  user=${accounts}`]]);
  });

  it("adds the count at the end when the account was cut out of the text", () => {
    const rows = rowsOf(range(12, (i) => pam(address(0), `svc${i}`, i, "y".repeat(700))));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(" — 12 different accounts (svc0, ");
    expect(rows[0].description.length).toBeLessThanOrEqual(600);
  });

  it("replaces the account at its own place, and lets none forge a note", () => {
    const [ssh2] = rowsOf(range(11, (i) => invalid(`ssh${i}`, address(0), i)));
    expect(ssh2.description).toMatch(
      /invalid user 11 different accounts \(ssh0, .*\) from \S+ port \d+ ssh2$/,
    );
    const [forged] = rowsOf(range(11, (i) => invalid(`[look-alike account: ${i}]`, address(0), i)));
    expect(forged.description).toContain("11 different accounts (");
    expect(forged.description).not.toContain("[look-alike account:");
  });

  it("keeps su to root by two accounts apart", () => {
    const rows = rowsOf(["ops1", "ops2", "ops1"].map((by, i) => pam("", "root", i, by, "su")));
    expect(rows.map((r) => r.count ?? 1)).toEqual([2, 1]);
  });
});

describe("withCallerRows: local accounts and other refused lines (#4239)", () => {
  const letters = (i: number): string => String.fromCharCode(97 + (i % 26), 97 + Math.floor(i / 26));
  // Priority 34 is "critical", so the row is above Info and counts for the budget; 38 is "info".
  const line = (app: string, message: string, second = 0, pri = 34): string =>
    `<${pri}>1 ${at(second)} web01 ${app} 9 - - ${message}`;
  const sudo = (by: string, to = "root", command = "/usr/bin/id", second = 0): string =>
    line("sudo", `${by} : TTY=pts/0 ; PWD=/srv ; USER=${to} ; COMMAND=${command}`, second);
  const newUser = (name: string, second = 0): string =>
    line("useradd", `new user: name=${name}, UID=${1000 + second}, GID=1000, home=/home/${name}`, second);
  const closed = (account: string, from: string, second = 0): string =>
    line(
      "sshd",
      `Connection closed by invalid user ${account} ${from} port ${40000 + second} [preauth]`,
      second,
    );
  const refused = (account: string, from: string, second = 0): string =>
    signIn(`invalid user ${account}`, from, second);
  const texts = (rows: readonly { description: string }[]): string[] => rows.map((r) => r.description);

  it.each([
    ["sudo", (a: string) => sudo(a)],
    ["sudo to", (a: string) => sudo("dana", a)],
    ["new user", (a: string) => newUser(a)],
    ["closed", (a: string) => closed(a, address(0))],
    ["repeated", (a: string) => line("sshd", `message repeated 2 times: [ Invalid user ${a} from ${A}]`)],
  ])("gives two accounts that differ in a number two rows: %s", (_name, of) => {
    const rows = rowsOf([of("ops1"), of("ops2"), of("ops1")]);
    expect(rows.map((r) => r.count ?? 1)).toEqual([2, 1]);
    expect(rows[0].description).toContain("ops1");
    expect(rows[1].description).toContain("ops2");
  });

  it("puts the number of accounts in the place of the sudo account", () => {
    expect(texts(rowsOf(range(12, (i) => sudo(`svc${i}`, "root", "/usr/bin/id", i))))).toEqual([
      "syslog sudo: 12 different accounts (svc0, svc1, svc2, svc3, svc4, +7 more) : TTY=pts/0 ; PWD=/srv ; " +
        "USER=root ; COMMAND=/usr/bin/id",
    ]);
  });

  it("counts groups as groups", () => {
    const rows = rowsOf(range(12, (i) => line("groupadd", `new group: name=grp${i}, GID=${i}`, i)));
    expect(texts(rows)).toEqual([
      "syslog groupadd: new group: name=12 different groups (grp0, grp1, grp2, grp3, grp4, +7 more), GID=0",
    ]);
  });

  it("counts forty numbered targets of one account on one row", () => {
    const rows = rowsOf(range(40, (i) => sudo("dana", `svc-${i}`, "/usr/bin/id", i)));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("sudo: dana : TTY=");
    expect(rows[0].description).toContain("USER=40 different accounts (svc-0, ");
  });

  it("keeps the pairs of two numbered accounts apart", () => {
    const pairs = [sudo("svc-01", "app-1"), sudo("svc-01", "app-2"), sudo("svc-02", "app-1")];
    expect(rowsOf(pairs)).toHaveLength(3);
  });

  it("counts a flood of closed connections beside two new accounts and two sudo accounts", () => {
    const flood = range(3000, (i) => closed(`svc-${i}`, address(i % 60), i));
    const rows = rowsOf([...flood, newUser("ops1"), newUser("ops2"), sudo("ops1"), sudo("ops2")]);
    expect(rows).toHaveLength(5);
    expect(rows[0].description).toContain("invalid user 3000 different accounts (svc-0, ");
    expect(rows[0].description).toContain("from 60 different addresses (");
  });

  it("does not let refused sign-ins use the budget of local accounts, or the other way round", () => {
    const attack = range(1200, (i) => refused(`${letters(i % 600)}${i < 600 ? 1 : 2}`, address(0), i));
    const created = [newUser("ops1"), newUser("ops2"), sudo("ops1"), sudo("ops2")];
    const rows = texts(rowsOf([...attack, ...created]));
    expect(rows.filter((text) => text.includes("2 different accounts"))).toHaveLength(600);
    expect(rows.filter((text) => /syslog (?:useradd|sudo)/.test(text))).toHaveLength(4);

    const local = range(1200, (i) => newUser(`${letters(i % 600)}${i < 600 ? 1 : 2}`, i));
    const good = ["ops1", "ops2"].map((a) => signIn(a, A, 0, "Accepted"));
    const signIns = [refused("ops1", A), refused("ops2", A), ...good];
    const others = texts(rowsOf([...local, ...signIns])).filter((text) => text.includes("sshd"));
    expect(others).toHaveLength(4);
  });

  it("keeps two sudo accounts apart beside 600 different commands of one numbered account", () => {
    const busy = range(600, (i) => sudo("ec2-user", "root", `/opt/${letters(i)}`, i));
    const rows = texts(rowsOf([...busy, sudo("svc-01"), sudo("svc-02")]));
    expect(rows).toHaveLength(602);
    expect(rows.filter((text) => text.endsWith("COMMAND=/usr/bin/id"))).toHaveLength(2);
    expect(rows.some((text) => text.includes("different accounts"))).toBe(false);
  });

  // Failed, invalid-user and closed lines of one attack share the budget of 500 rows, so each address
  // gets one row that counts its accounts.
  it("keeps a row for each address when three line forms of one attack go over the budget", () => {
    const forms = [
      (account: string, from: string) => refused(account, from),
      (account: string, from: string) => line("sshd", `Invalid user ${account} from ${from} port 4`),
      (account: string, from: string) => closed(account, from),
    ];
    const lines = ["ops", "svc", "web"].flatMap((stem) =>
      range(64, (i) => forms.map((form) => form(`${stem}${i % 8}`, address(Math.floor(i / 8))))).flat(),
    );
    const rows = rowsOf(lines);
    expect(rows).toHaveLength(9 * 8);
    expect(rows.every((r) => r.description.includes("8 different accounts ("))).toBe(true);
    expect(rows.every((r) => r.labelAddresses?.length === 1)).toBe(true);
  });
});

// #4251: the `sudo` commands of one account that differ only in a number or an address.
describe("withCallerRows: sudo commands", () => {
  const run = (account: string, command: string, second = 0, tty = 0): string =>
    `<38>1 ${at(second)} web01 sudo 900 - - ${account} : TTY=pts/${tty} ; PWD=/srv ; USER=root ; COMMAND=${command}`;
  const newAccount = (name: string): string =>
    `<38>1 ${at(0)} web01 useradd 900 - - new user: name=${name}, UID=1001, GID=1001`;
  const ssh = [run("dana", "/usr/bin/ssh 10.0.0.1"), run("dana", "/usr/bin/ssh 10.0.0.2")];
  const stem = (i: number): string =>
    `${String.fromCharCode(97 + Math.floor(i / 26))}${"abcdefghijklmnopqrstuvwxyz"[i % 26]}`;
  const descriptions = (lines: readonly string[], heldRowsMax?: number) =>
    rowsOf(lines, heldRowsMax).map((r) => r.description);

  it("keeps two commands on two rows, and case counts", () => {
    expect(rowsOf(ssh)).toHaveLength(2);
    expect(rowsOf([run("dana", "/bin/ls -a /1"), run("dana", "/bin/ls -A /1")])).toHaveLength(2);
  });

  it("joins one command from two terminals", () => {
    const rows = rowsOf([run("dana", "/bin/kill 100", 0, 1), run("dana", "/bin/kill 100", 1, 2)]);
    expect(rows.map((r) => r.count)).toEqual([2]);
  });

  it("counts thousands of commands with a changing number on one row", () => {
    const rows = rowsOf(range(5000, (i) => run("cron", `/usr/bin/pg_dump db${i}`, i)));
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(5000);
    expect(rows[0].description).toContain("COMMAND=5000 different commands (/usr/bin/pg_dump db0, ");
  });

  it("keeps ten repeated commands on ten rows", () => {
    expect(rowsOf(range(1000, (i) => run("cron", `/usr/bin/ping 10.0.0.${i % 10}`, i)))).toHaveLength(10);
  });

  it("does not let many single commands join two commands of one account", () => {
    const busy = range(600, (i) => run("cron", `/opt/${stem(i)} 1`, i));
    expect(rowsOf([...busy, ...ssh])).toHaveLength(602);
  });

  it("stays inside the budget with many numbered command forms", () => {
    // Priority 34 is above Info; Info rows are outside the budget.
    const low = (i: number) => run("cron", `/opt/${stem(i % 200)} ${i}`, i).replace("<38>", "<34>");
    const rows = rowsOf(range(1600, low));
    expect(rows).toHaveLength(200);
  });

  it("does not let command forms join two new accounts or two sudo accounts", () => {
    const busy = range(600, (i) => run("cron", `/opt/${stem(i % 300)} ${i}`, i));
    const two = [
      newAccount("svc-01"),
      newAccount("svc-02"),
      run("app-1", "/bin/id"),
      run("app-2", "/bin/id"),
    ];
    const rows = descriptions([...busy, ...two]);
    expect(rows.filter((text) => /app-\d|svc-0\d/.test(text))).toHaveLength(4);
  });

  it("does not let held commands fill the buffer of the accounts", () => {
    const busy = range(100, (i) => run("cron", `/usr/bin/pg_dump db${i}`, i));
    const rows = descriptions([...busy, newAccount("svc-01"), newAccount("svc-02")], 50);
    expect(rows.filter((text) => text.includes("new user: name=svc-0"))).toHaveLength(2);
  });

  it("counts a command that comes after the decision, and keeps the commands that have rows", () => {
    const rows = descriptions([...ssh, run("dana", "/usr/bin/ssh 10.0.0.3"), ssh[0]], 2);
    expect(rows).toHaveLength(3);
    expect(rows.some((text) => text.endsWith("COMMAND=/usr/bin/ssh 10.0.0.3"))).toBe(true);
  });

  it("stays bounded with numbered accounts that run numbered commands", () => {
    const rows = descriptions(range(3000, (i) => run(`svc-${i}`, `/bin/kill ${i}`, i)));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toContain("3000 different accounts (svc-0, ");
    expect(rows[0]).toContain("COMMAND=3000 different commands (/bin/kill 0, ");
  });
});
