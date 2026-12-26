import { describe, it, expect } from "vitest";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseSiemUpload } from "../../src/analysis/elasticLinuxImport.js";

// #4255: the file of an audit event is what was run or touched, not the loader library nor the parent
// folder. `ausearch -i` prints the records of an event last to first. Synthetic data only.

const readable = (type: string, body: string) =>
  `type=${type} msg=audit(03/21/26 08:15:30.250:7001) : ${body} `;
const raw = (type: string, body: string) => `type=${type} msg=audit(1774080930.250:7001): ${body}`;
const call = (syscall: string, success = "yes") =>
  `arch=x86_64 syscall=${syscall} success=${success} exit=0 pid=411 uid=dana comm=bash exe=/usr/bin/bash key=(null)`;
const PROGRAM = "/usr/bin/cat";
const LOADER = "/lib64/ld-linux-x86-64.so.2";

const fileOf = (...lines: string[]) => {
  const { events } = parseAuditdLog(lines.join("\n"));
  expect(events).toHaveLength(1);
  return events[0].canonical?.file?.path;
};

describe("the file of an audit event (#4255)", () => {
  const path = (item: number, name: string, nametype: string) =>
    `item=${item} name=${name} inode=7${item} dev=08:01 mode=file,755 ouid=root nametype=${nametype}`;

  it("is the program in the readable form, which prints the loader first", () => {
    const lines = [
      readable("PATH", path(1, LOADER, "NORMAL")),
      readable("PATH", path(0, PROGRAM, "NORMAL")),
      readable("SYSCALL", call("execve")),
    ];
    expect(fileOf(...lines)).toBe(PROGRAM);
  });

  it("is the watched file, not its folder, in both forms", () => {
    const parent = path(0, "/etc/", "PARENT");
    const file = path(1, "/etc/passwd", "NORMAL");
    expect(
      fileOf(readable("PATH", file), readable("PATH", parent), readable("SYSCALL", call("openat"))),
    ).toBe("/etc/passwd");
    const quoted = (body: string) => body.replace(/name=(\S+)/, 'name="$1"');
    expect(
      fileOf(raw("SYSCALL", call("openat")), raw("PATH", quoted(parent)), raw("PATH", quoted(file))),
    ).toBe("/etc/passwd");
  });

  it("reads the older name of the record kind", () => {
    const old = (body: string) => readable("PATH", body.replace("nametype=", "objtype="));
    expect(
      fileOf(
        old(path(1, "/tmp/x", "DELETE")),
        old(path(0, "/tmp/", "PARENT")),
        readable("SYSCALL", call("unlink")),
      ),
    ).toBe("/tmp/x");
  });

  it("is not changed by a file name that holds a record kind", () => {
    const hostile = "/tmp/a nametype=PARENT";
    for (const tail of [" nametype=NORMAL", ""]) {
      const lines = [
        readable("PATH", `item=1 name=/tmp/b inode=72 dev=08:01 ${tail}`),
        readable("PATH", `item=0 name=${hostile} inode=71 dev=08:01 ${tail}`),
        readable("SYSCALL", call("openat")),
      ];
      expect(fileOf(...lines)).toBe(hostile);
    }
  });

  it("still names the target of a program start that failed", () => {
    const { events } = parseAuditdLog(
      [
        readable("PATH", "item=0 name=/tmp/dropper nametype=UNKNOWN"),
        readable("SYSCALL", call("execve", "no")),
      ].join("\n"),
    );
    expect(events[0].description).toContain("target=/tmp/dropper");
  });

  it("is the watched file in records shipped through Elastic", () => {
    const doc = (type: string, log: object) =>
      JSON.stringify({
        "@timestamp": "2026-03-21T08:15:30.250Z",
        host: { name: "db01" },
        event: { module: "auditd" },
        auditd: { log: { record_type: type, sequence: 7, ...log } },
      });
    const text = [
      doc("SYSCALL", { syscall: "openat", success: true }),
      doc("PATH", { item: "0", name: "/etc/", nametype: "PARENT" }),
      doc("PATH", { item: "1", name: "/etc/passwd", nametype: "NORMAL" }),
    ].join("\n");
    expect(parseSiemUpload(text).events[0].canonical?.file?.path).toBe("/etc/passwd");
  });
});
