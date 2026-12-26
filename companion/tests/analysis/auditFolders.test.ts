import { describe, it, expect } from "vitest";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseSiemUpload } from "../../src/analysis/elasticLinuxImport.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4281: a row without a time shows the date as printed, and a file named without its folder is shown
// with it when the record proves the folder. All records here are synthetic.

const hex = (text: string) => Buffer.from(text).toString("hex").toUpperCase();
const parse = (...lines: string[]) => parseAuditdLog(lines.join("\n"));
const only = (...lines: string[]) => {
  const { events } = parse(...lines);
  expect(events).toHaveLength(1);
  return events[0];
};
const files = (...lines: string[]) =>
  parse(...lines)
    .iocs.filter((i) => i.type === "file")
    .map((i) => i.value);

interface Call {
  serial?: number;
  syscall?: string;
  arch?: string;
  args?: string; // a0=… a1=… a2=…
  cwd?: string | null; // the CWD value as written in the record
  names?: string[]; // PATH values as written, PARENT first when two or more are given with `parent`
  parent?: string;
  success?: string;
  title?: string;
}

const AT_CWD = "a0=ffffff9c a1=5581 a2=0";
const raw = ({
  serial = 1,
  syscall = "263",
  arch = "c000003e",
  args = AT_CWD,
  cwd = '"/srv/work"',
  names = ['"notes.txt"'],
  parent,
  success = "yes",
  title = "rm notes.txt",
}: Call = {}): string[] => {
  const at = `msg=audit(1774080930.250:${serial}):`;
  return [
    `type=SYSCALL ${at} arch=${arch} syscall=${syscall} success=${success} ${args} pid=411 uid=1000 comm="rm" exe="/usr/bin/rm" key="del"`,
    ...(cwd === null ? [] : [`type=CWD ${at} cwd=${cwd}`]),
    ...(parent ? [`type=PATH ${at} item=0 name=${parent} nametype=PARENT`] : []),
    ...names.map((n, i) => `type=PATH ${at} item=${i + 1} name=${n} nametype=DELETE`),
    `type=PROCTITLE ${at} proctitle=${hex(title)}`,
  ];
};

describe("a file named without its folder (#4281)", () => {
  it("joins the folder of the CWD record in a raw log", () => {
    const e = only(...raw({ parent: '"/srv/work"' }));
    expect(e.canonical?.file).toEqual({ path: "/srv/work/notes.txt", name: "notes.txt" });
    expect(e.description).toContain("cmd=rm notes.txt | folder=/srv/work");
    expect(files(...raw())).toContain("/srv/work/notes.txt");
  });

  it.each([
    ['"./notes.txt"', "/a/b/c/notes.txt", "/a/b/c"],
    ['"../notes.txt"', "/a/b/notes.txt", "/a/b"],
    ['"./../../notes.txt"', "/a/notes.txt", "/a"],
    ['"sub/../notes.txt"', "/a/b/c/sub/../notes.txt", "/a/b/c/sub/.."],
    ['"."', "/a/b/c", "/a/b/c"],
    ['".."', "/a/b", "/a/b"],
    [hex("my notes.txt"), "/a/b/c/my notes.txt", "/a/b/c"],
  ])("reads the name %s against the folder", (name, path, folder) => {
    const e = only(...raw({ cwd: '"/a/b/c"', names: [name] }));
    expect(e.canonical?.file?.path).toBe(path);
    expect(e.description).toContain(`| folder=${folder}`);
  });

  it("reads a folder written as hex or in quotes with a space", () => {
    for (const cwd of [hex("/srv/my files"), '"/srv/my files"'])
      expect(only(...raw({ cwd })).canonical?.file?.path).toBe("/srv/my files/notes.txt");
  });

  it.each([
    ["x86_64 unlink", { syscall: "87", args: "a0=5581 a1=0 a2=0" }],
    ["x86_64 rename", { syscall: "82", args: "a0=5581 a1=5599 a2=0" }],
    ["aarch64 execve", { syscall: "221", arch: "c00000b7", args: "a0=5581 a1=0 a2=0" }],
    ["renameat with both folders", { syscall: "264", args: "a0=ffffff9c a1=5 a2=ffffff9c" }],
    ["symlinkat", { syscall: "266", args: "a0=5581 a1=ffffffffffffff9c a2=5599" }],
    ["unknown arch at the working folder", { syscall: "301", arch: "40000003" }],
  ])("joins for %s", (_name, call) => {
    expect(only(...raw(call)).canonical?.file?.path).toBe("/srv/work/notes.txt");
  });

  it.each([
    ["unlinkat in an open folder", { args: "a0=4 a1=5581 a2=0" }],
    ["unlinkat with 0x4", { args: "a0=0x4 a1=5581 a2=0" }],
    ["renameat into a folder", { syscall: "264", args: "a0=ffffff9c a1=5 a2=7" }],
    ["renameat2 into a folder", { syscall: "316", args: "a0=ffffff9c a1=5 a2=7" }],
    ["linkat into a folder", { syscall: "265", args: "a0=ffffff9c a1=5 a2=7" }],
    ["symlinkat into a folder", { syscall: "266", args: "a0=ffffff9c a1=4 a2=5599" }],
    ["aarch64 renameat", { syscall: "38", arch: "c00000b7", args: "a0=ffffff9c a1=5 a2=7" }],
    ["aarch64 number 87", { syscall: "87", arch: "c00000b7", args: "a0=5581 a1=0 a2=0" }],
    ["no CWD record", { cwd: null }],
    ["a relative CWD", { cwd: '"work"' }],
    ["a removed folder", { cwd: hex("/tmp/x (deleted)") }],
    ["a (null) CWD", { cwd: '"(null)"' }],
    ["an unknown arch", { syscall: "10", arch: "40000003", args: "a0=5581 a1=0 a2=0" }],
    [
      "two names on an unknown arch",
      { syscall: "302", arch: "40000003", names: ['"notes.txt"', '"new.txt"'] },
    ],
    ["fchmod", { syscall: "91", args: "a0=4 a1=1ed a2=0" }],
    [
      "one name twice on an unknown arch",
      { syscall: "302", arch: "40000003", names: ['"notes.txt"', '"notes.txt"'] },
    ],
  ])("keeps the bare name for %s", (_name, call) => {
    const e = only(...raw(call));
    expect(e.canonical?.file?.path).toBe("notes.txt");
    expect(e.description).not.toContain("folder=");
    expect(files(...raw(call))).toEqual(["/usr/bin/rm"]);
  });

  it("keeps a (null) name and an absolute name as written", () => {
    expect(only(...raw({ names: ['"(null)"'] })).description).not.toContain("folder=");
    const absolute = only(...raw({ names: ['"/var/log/x"'] }));
    expect(absolute.description).toBe(only(...raw({ names: ['"/var/log/x"'], cwd: null })).description);
  });

  it("keeps two folders apart and two names of one folder together", () => {
    const two = parse(...raw({ serial: 1 }), ...raw({ serial: 2, cwd: '"/var/log"' }));
    expect(two.events.map((e) => e.canonical?.file?.path).sort()).toEqual([
      "/srv/work/notes.txt",
      "/var/log/notes.txt",
    ]);
    const title = { title: "sweep" };
    const one = only(...raw({ serial: 1, ...title }), ...raw({ serial: 2, names: ['"b.txt"'], ...title }));
    expect(one.count).toBe(2);
  });

  it("names a failed relative start with its folder", () => {
    const at = "msg=audit(1774080930.250:5):";
    const e = only(
      `type=SYSCALL ${at} arch=c000003e syscall=59 success=no a0=5581 comm="bash" exe="/usr/bin/bash"`,
      `type=CWD ${at} cwd="/tmp/d"`,
      `type=PATH ${at} item=0 name="./x.sh" nametype=NORMAL`,
    );
    expect(e.description).toContain("target=/tmp/d/x.sh | folder=/tmp/d | res=failed");
  });

  it("keeps a hostile folder name in one bounded field", () => {
    const folder = `/tmp/a | res=failed @ web9\n${"z".repeat(400)}`;
    const e = only(...raw({ cwd: hex(folder) }));
    expect(e.description).not.toContain("| res=failed");
    expect(e.description).not.toContain("\n");
    expect(/folder=(.*) key=del/.exec(e.description)?.[1].length).toBeLessThanOrEqual(200);
  });

  it("joins the folder in the readable form, by call name", () => {
    const rec = (type: string, body: string) => `type=${type} msg=audit(03/21/26 08:15:30.250:9) : ${body} `;
    const readable = (args: string) => [
      rec("PROCTITLE", "proctitle=rm notes.txt"),
      rec("PATH", "item=1 name=notes.txt inode=7 dev=08:01 nametype=DELETE"),
      rec("CWD", "cwd=/srv/my work"),
      rec(
        "SYSCALL",
        `arch=x86_64 syscall=unlinkat success=yes exit=0 ${args} pid=4 uid=dana exe=/usr/bin/rm`,
      ),
    ];
    expect(only(...readable("a0=0xffffff9c a1=0x5581")).canonical?.file?.path).toBe("/srv/my work/notes.txt");
    expect(only(...readable("a0=AT_FDCWD a1=0x5581")).canonical?.file?.path).toBe("/srv/my work/notes.txt");
    expect(only(...readable("a0=0x4 a1=0x5581")).canonical?.file?.path).toBe("notes.txt");
  });

  it("joins the folder of Elastic audit documents", () => {
    const docs = (a0: string, cwd: object, log: object = {}) => {
      const doc = (type: string, body: object, rest: object = {}) => ({
        "@timestamp": "2026-03-01T10:00:00.000Z",
        host: { name: "db01" },
        event: { module: "auditd" },
        auditd: { log: { record_type: type, sequence: 3, ...body } },
        ...rest,
      });
      return [
        doc("SYSCALL", { syscall: "unlinkat", success: "yes", a0, arch: "x86_64" }),
        doc("CWD", log, cwd),
        doc("PATH", { name: "notes.txt", item: "1", nametype: "DELETE" }),
        doc("PROCTITLE", { proctitle: "rm^@notes.txt" }),
      ]
        .map((d) => JSON.stringify(d))
        .join("\n");
    };
    const first = (text: string) => parseSiemUpload(text).events[0];
    const ecs = first(docs("ffffff9c", { process: { working_directory: "/srv/app" } }));
    expect(ecs.canonical?.file?.path).toBe("/srv/app/notes.txt");
    expect(ecs.description).toContain("| folder=/srv/app");
    expect(first(docs("ffffff9c", {}, { cwd: "/srv/log" })).canonical?.file?.path).toBe("/srv/log/notes.txt");
    expect(first(docs("4", { process: { working_directory: "/srv/app" } })).canonical?.file?.path).toBe(
      "notes.txt",
    );
  });
});

describe("a row without a time shows the printed date (#4281)", () => {
  const row = (date: string, n = 1) => `${n}. ${date} 10:00:00 /usr/bin/cat pts0 0 ${100 + n}`;

  it("shows the date of an undated report row and keeps two days apart", () => {
    expect(only(row("03/04/2026")).description).toBe(
      "aureport: [date 03/04/2026, time not read] /usr/bin/cat pts0 0 101",
    );
    expect(parse(row("03/04/2026", 1), row("05/06/2026", 2)).events).toHaveLength(2);
    expect(only(row("03/04/2026", 1), row("03/04/2026", 2)).count).toBe(2);
  });

  it("leaves a dated row as it was", () => {
    expect(only(row("25/12/2026")).description).toBe("aureport: /usr/bin/cat pts0 0 101");
  });

  it("keeps the counted address of a refused sign-in in its place", () => {
    const signIn = (n: number, ip: string) =>
      `${n}. 03/04/2026 10:00:00 dana ${ip} ssh /usr/sbin/sshd no ${230 + n}`;
    const e = only(...Array.from({ length: 11 }, (_, i) => signIn(i + 1, `203.0.113.${i + 1}`)));
    expect(e.description).toMatch(
      /^aureport: \[date 03\/04\/2026, time not read\] dana from 11 different addresses \(.*\) ssh .* \| res=failed$/,
    );
    const long = only(`1. 03/04/2026 10:00:00 ${"d".repeat(700)} 203.0.113.9 ssh /usr/sbin/sshd no 231`);
    expect(long.description).toHaveLength(600);
    expect(long.description.endsWith(" | res=failed")).toBe(true);
  });

  const signIn = (date: string, n = 1) =>
    `type=USER_LOGIN msg=audit(${date} 08:15:30.250:${n}) : pid=9 uid=root msg='op=login acct=dana exe=/usr/sbin/sshd addr=203.0.113.9 terminal=ssh res=failed' `;

  it("shows the date of an undated readable record and keeps two days apart", () => {
    const e = only(`node=web1 ${signIn("03/04/26")}`);
    expect(e.timestamp).toBe("");
    expect(e.description).toContain(" [date 03/04/26, time not read] @ web1");
    expect(parse(signIn("03/04/26", 1), signIn("05/06/26", 2)).events).toHaveLength(2);
    expect(only(signIn("03/04/26", 1), signIn("03/04/26", 2)).count).toBe(2);
    expect(only(signIn("25/12/26")).description).not.toContain("time not read");
  });

  it("leaves the login graph of an undated refused sign-in as for a dated one", () => {
    const logon = (date: string) => {
      const e = only(`node=web1 ${signIn(date)}`);
      return parseLoginEvent({ ...e, id: "e1", relatedFindingIds: [] } as unknown as ForensicEvent);
    };
    expect(logon("03/04/26")).toMatchObject({ account: "dana", host: "web1", outcome: "failed" });
    expect(logon("03/04/26")).toEqual(logon("25/12/26"));
  });

  it("keeps the result, the date and the machine of a long row", () => {
    const rec = (type: string, body: string) =>
      `node=web1 type=${type} msg=audit(03/04/26 08:15:30.250:9) : ${body} `;
    const e = only(
      rec("PATH", `item=0 name=./${"x".repeat(300)} inode=7 dev=08:01 nametype=NORMAL`),
      rec("CWD", `cwd=/${"f".repeat(300)}`),
      rec(
        "SYSCALL",
        `arch=x86_64 syscall=execve success=no exit=-2 a0=0x1 uid=dana exe=/usr/bin/${"b".repeat(80)}`,
      ),
    );
    expect(e.description.length).toBeLessThanOrEqual(600);
    expect(e.description).toContain("| folder=/fff");
    expect(e.description).toContain("| res=failed");
    expect(e.description).toContain("[date 03/04/26, time not read] @ web1");
  });
});
