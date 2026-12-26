import { describe, it, expect } from "vitest";
import { capEvents } from "../../src/analysis/eventAggregate.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import {
  parseSentinelLinux,
  isSentinelSyslogRow,
  isVmConnectionRow,
} from "../../src/analysis/sentinelLinuxImport.js";

// Synthetic fixtures shaped like Microsoft Sentinel / Log Analytics `Syslog` and `VMConnection`
// table exports (#2098). No tenant, no real host; IPs are from the 192.0.2.0/24 documentation range.
const syslogRow = (msg: string, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  TenantId: "redacted",
  SourceSystem: "Linux",
  TimeGenerated: "2022-05-11T18:10:21.997Z",
  Computer: "host-a",
  EventTime: "2022-05-11T18:10:21Z",
  Facility: "user",
  HostName: "host-a",
  SeverityLevel: "info",
  HostIP: "192.0.2.5",
  ProcessName: "auoms",
  SyslogMessage: msg,
  Type: "Syslog",
  ...extra,
});
const ndjson = (rows: unknown[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

const auoms = (serial: number, cmd: string): string => {
  const prog = cmd.split(" ")[0];
  return `type=AUOMS_EXECVE audit(1652292621.986:${serial}): SchemaVersion="1" syscall=execve success=yes exit=0 a0=7fcd3bdfb8e0 pid=${serial} user=tomcat uid=1001 comm="${prog}" exe="/usr/bin/${prog}" cmdline="${cmd}" redactors= containerid=`;
};

// Sentinel strips the `;` of the XML entities inside SyslogMessage (`&lt unknown process&gt `).
const sysmonEid1 =
  '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2022-05-11T18:10:21.986000000Z"/><EventRecordID>245800</EventRecordID><Correlation/><Execution ProcessID="1590" ThreadID="1590"/><Channel>Linux-Sysmon/Operational</Channel><Computer>host-a</Computer><Security UserId="0"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2022-05-11 18:10:21.986</Data><Data Name="ProcessGuid">{94325212-f5aa-627b-082b-60e4b9550000}</Data><Data Name="ProcessId">17791</Data><Data Name="Image">/bin/bash</Data><Data Name="CommandLine">bash -c echo &quot hi&quot  | whoami</Data><Data Name="CurrentDirectory">/</Data><Data Name="User">tomcat</Data><Data Name="LogonId">1001</Data><Data Name="ParentProcessId">17790</Data><Data Name="ParentImage">&lt unknown process&gt </Data><Data Name="ParentCommandLine">java</Data><Data Name="ParentUser">tomcat</Data></EventData></Event>';

const vmRow = {
  TimeGenerated: "2022-05-11T18:09:38.868Z",
  Computer: "host-a",
  Direction: "outbound",
  ProcessName: "java",
  SourceIp: "192.0.2.5",
  DestinationIp: "192.0.2.6",
  DestinationPort: 1389,
  Protocol: "tcp",
  RemoteIp: "192.0.2.6",
  BytesSent: 129,
  BytesReceived: 196,
  LinksEstablished: 1,
  LinksTerminated: 1,
  Type: "VMConnection",
};

describe("Sentinel Linux detection (#2098)", () => {
  it("claims a Sentinel Syslog export instead of the generic SIEM importer", () => {
    const text = ndjson([syslogRow(auoms(1, "whoami")), syslogRow(auoms(2, "id"))]);
    expect(detectImportKind("syslog.json", text)).toBe("sentinellinux");
  });
  it("claims a VMConnection export", () => {
    expect(detectImportKind("vmconnection.json", JSON.stringify([vmRow]))).toBe("sentinellinux");
  });
  it("row predicates reject the other table and arbitrary JSON", () => {
    expect(isSentinelSyslogRow(syslogRow("x"))).toBe(true);
    expect(isSentinelSyslogRow(vmRow)).toBe(false);
    expect(isVmConnectionRow(vmRow)).toBe(true);
    expect(isVmConnectionRow(syslogRow("x"))).toBe(false);
    expect(isVmConnectionRow({ ...vmRow, Type: "SomethingElse" })).toBe(false);
  });
});

describe("parseSentinelLinux — AUOMS / auditd SyslogMessage", () => {
  it("routes AUOMS records to the auditd parser: one event per record, command line, host", () => {
    const r = parseSentinelLinux(
      ndjson([syslogRow(auoms(1, "bash -c whoami")), syslogRow(auoms(2, "groups"))]),
    );
    expect(r.total).toBe(2);
    expect(r.events).toHaveLength(2);
    const who = r.events.find((e) => e.description.includes("bash -c whoami"));
    expect(who).toBeDefined();
    expect(who?.description).toContain("Command executed (AUOMS_EXECVE)");
    expect(who?.asset).toBe("host-a"); // the AUOMS line has no node= here: the host comes from the row
    expect(who?.timestamp).toBe("2022-05-11T18:10:21.986Z");
  });

  // A multi-host export: the dominant-host fallback used to put every command on one host.
  const onHost = (msg: string, host: string): Record<string, unknown> =>
    syslogRow(msg, { HostName: host, Computer: host });

  it("keeps each host's commands on that host when serials differ", () => {
    const r = parseSentinelLinux(
      ndjson([
        onHost(auoms(1, "whoami"), "host-a"),
        onHost(auoms(2, "id -u"), "host-a"),
        onHost(auoms(3, "uname -a"), "host-b"),
      ]),
    );
    expect(r.events).toHaveLength(3);
    expect(r.events.find((e) => e.description.includes("uname -a"))?.asset).toBe("host-b");
    expect(r.events.find((e) => e.description.includes("whoami"))?.asset).toBe("host-a");
    expect(r.events.find((e) => e.description.includes("id -u"))?.asset).toBe("host-a");
  });

  it("keeps two hosts' records apart when they share an audit serial", () => {
    const r = parseSentinelLinux(
      ndjson([onHost(auoms(7, "whoami"), "host-a"), onHost(auoms(7, "uname -a"), "host-b")]),
    );
    expect(r.events).toHaveLength(2);
    expect(r.events.find((e) => e.description.includes("whoami"))?.asset).toBe("host-a");
    expect(r.events.find((e) => e.description.includes("uname -a"))?.asset).toBe("host-b");
  });

  it("gives refused sign-ins from two addresses two rows (#4190)", () => {
    const signIn = (serial: number, addr: string): string =>
      `type=USER_AUTH msg=audit(1652292621.986:${serial}): pid=80 uid=0 auid=4294967295 ses=4294967295 msg='op=password acct="dana" exe="/usr/sbin/sshd" hostname=${addr} addr=${addr} terminal=ssh res=failed'`;
    const r = parseSentinelLinux(
      ndjson(["203.0.113.10", "198.51.100.20", "203.0.113.10"].map((a, i) => syslogRow(signIn(i + 1, a)))),
    );
    expect(r.events.map((e) => [e.srcIp, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
  });

  it("gives two new numbered accounts two rows (#4239)", () => {
    const created = (name: string) =>
      syslogRow(`new user: name=${name}, UID=1001, GID=1001, home=/home/${name}`, { ProcessName: "useradd" });
    const r = parseSentinelLinux(ndjson(["ops1", "ops2", "ops1"].map(created)));
    expect(r.events.map((e) => [/name=(\w+)/.exec(e.description)?.[1], e.count ?? 1])).toEqual([
      ["ops1", 2],
      ["ops2", 1],
    ]);
  });

  it("gives connections to two addresses two rows (#4194)", () => {
    const connection = (serial: number, address: string): string[] => [
      `type=SYSCALL msg=audit(1652292621.986:${serial}): arch=c000003e syscall=42 success=yes pid=80 uid=1001 comm="agent" exe="/opt/agent" key="net"`,
      `type=SOCKADDR msg=audit(1652292621.986:${serial}): saddr=020001BB${address}0000000000000000`,
    ];
    const lines = ["CB00710A", "C6336414", "CB00710A"].flatMap((a, i) => connection(i + 1, a));
    const r = parseSentinelLinux(ndjson(lines.map((l) => syslogRow(l))));
    expect(r.events.map((e) => [e.dstIp, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
  });

  it("gives a system call that was refused and then allowed two rows (#4177)", () => {
    const open = (serial: number, success: string): string =>
      `type=AUOMS_SYSCALL audit(1652292621.986:${serial}): SchemaVersion="1" syscall=openat success=${success} exit=${success === "no" ? -13 : 3} pid=${serial} user=tomcat uid=1001 comm="cat" exe="/usr/bin/cat" key="payroll" cmdline="cat /srv/payroll.csv" redactors= containerid=`;
    const r = parseSentinelLinux(ndjson([syslogRow(open(1, "no")), syslogRow(open(2, "yes"))]));
    expect(r.events.map((e) => e.description.includes("res=failed")).sort()).toEqual([false, true]);
  });

  it("gives one command against two addresses two rows (#4183)", () => {
    const commands = ["ping -c 1 192.0.2.105", "ping -c 1 192.0.2.205"];
    const r = parseSentinelLinux(ndjson(commands.map((c, i) => syslogRow(auoms(i + 1, c)))));
    expect(r.events.map((e) => commands.findIndex((c) => e.description.includes(c))).sort()).toEqual([0, 1]);
  });

  it("grades cron housekeeping recorded with its shell quotes Low (#4197)", () => {
    const command = '/bin/sh -c "cd / && run-parts --report /etc/cron.hourly"';
    const record = `type=AUOMS_EXECVE audit(1652292621.986:1): SchemaVersion="1" syscall=execve success=yes exit=0 pid=1 user=root uid=0 comm="sh" exe="/usr/bin/dash" cmdline="${command}" redactors= containerid=`;
    const [event] = parseSentinelLinux(ndjson([syslogRow(record)])).events;
    expect(event.description).toContain(command);
    expect(event.severity).toBe("Low");
    expect(event.mitreTechniques).not.toContain("T1053.003");
  });

  it("reads the whole of a command with a quote before a name=value word (#4207)", () => {
    const command = String.raw`sh -c "echo \"start\" mode=fast node=web02; cat /etc/shadow > /tmp/s"`;
    const [event] = parseSentinelLinux(ndjson([syslogRow(auoms(1, command))])).events;
    expect(event.description).toContain(command);
    expect(event.canonical?.process?.commandLine).toBe(command);
    expect(event.severity).toBe("Medium");
    expect(event.mitreTechniques).toContain("T1003.008");
    expect(event.asset).toBe("host-a"); // the row's Computer, not the node= of the command
  });

  it("reads the whole process title of a failed program start (#4219)", () => {
    const title = "cat /etc/shadow node=web02";
    const record = `type=AUOMS_EXECVE audit(1652292621.986:1): SchemaVersion="1" syscall=execve success=no exit=-2 pid=1 user=tomcat uid=1001 comm="cat" exe="/usr/bin/cat" proctitle=${title} redactors= containerid=`;
    const [event] = parseSentinelLinux(ndjson([syslogRow(record)])).events;
    expect(event.canonical?.process?.commandLine).toBe(title);
    expect(event.description).toContain("Program failed to start another program (AUOMS_EXECVE)");
    expect(event.severity).toBe("Medium");
    expect(event.mitreTechniques).toContain("T1003.008");
    expect(event.asset).toBe("host-a"); // the row's Computer, not the node= of the title
  });

  it("reads a sudo command, a failed start and a watched system call as raw audit logs do (#4238)", () => {
    const command = 'sh -c echo "x" node=web02 ; cat /etc/shadow';
    const head = 'SchemaVersion="1" pid=1 user=tomcat uid=1001';
    const records = [
      `type=USER_CMD audit(1652292621.986:1): ${head} acct=1001 cmd="${command}" redactors= terminal=pts/0 res=success containerid=`,
      `type=AUOMS_EXECVE audit(1652292622.986:2): ${head} syscall=execve success=no exit=-2 comm="agent" exe="/opt/agent" name="/tmp/.x/updater" redactors= containerid=`,
      `type=AUOMS_SYSCALL audit(1652292623.986:3): ${head} syscall=openat success=yes exit=3 comm="cat" exe="/usr/bin/cat" key="auoms,payroll" redactors= containerid=`,
    ];
    const { events } = parseSentinelLinux(ndjson(records.map((r) => syslogRow(r))));
    const row = (type: string) => events.find((e) => e.description.includes(`(${type})`));
    expect(row("USER_CMD")?.canonical?.process?.commandLine).toBe(command);
    expect(row("AUOMS_EXECVE")?.description).toContain(" | target=/tmp/.x/updater | res=failed");
    expect(["USER_CMD", "AUOMS_EXECVE", "AUOMS_SYSCALL"].map((t) => row(t)?.severity)).toEqual([
      "Medium",
      "Low",
      "Low",
    ]);
    expect(events.map((e) => e.asset)).toEqual(["host-a", "host-a", "host-a"]);
  });

  // The collector writes the raw address after the readable one, whose port has its bytes swapped.
  const socketCall = (syscall: string, i = 0): string => {
    const address = Buffer.from([2, 0, 1, 187, 203, 0, 113, 10 + i, 0, 0, 0, 0, 0, 0, 0, 0]).toString("hex");
    return `type=AUOMS_SYSCALL audit(1652292621.986:${i + 1}): SchemaVersion="1" syscall=${syscall} success=yes exit=0 pid=1 user=tomcat uid=1001 comm="agent" exe="/opt/agent" key="net" saddr={ fam=inet laddr=203.0.113.${10 + i} lport=47873 } saddr_r=${address.toUpperCase()} proctitle=agent redactors= containerid=`;
  };

  it("shows where a connection went (#4231)", () => {
    const r = parseSentinelLinux(ndjson([syslogRow(socketCall("connect"))]));
    const [event] = r.events;
    expect([event.srcIp, event.dstIp, event.port]).toEqual([undefined, "203.0.113.10", 443]);
    expect(event.canonical?.fieldProvenance["network.destination.address"]?.rawFields).toEqual(["saddr_r"]);
    expect(r.iocs.map((i) => i.value)).toContain("203.0.113.10");
  });

  it("names the collector's field for the addresses of a counted row (#4231)", () => {
    const calls = Array.from({ length: 11 }, (_, i) => syslogRow(socketCall("sendto", i)));
    const [event, ...others] = parseSentinelLinux(ndjson(calls)).events;
    expect(others).toEqual([]);
    expect(event.canonical?.labelAddresses).toHaveLength(11);
    expect(event.canonical?.fieldProvenance.labelAddresses?.rawFields).toEqual(["saddr_r"]);
  });
});

describe("parseSentinelLinux — Linux-Sysmon XML SyslogMessage", () => {
  it("unwraps the XML into the Sysmon parser and repairs the stripped entities", () => {
    const r = parseSentinelLinux(ndjson([syslogRow(sysmonEid1, { ProcessName: "sysmon" })]));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toMatch(/^Sysmon Process create \(EID 1\)/);
    expect(e.description).toContain("/bin/bash");
    // `&quot hi&quot  |` was `&quot;hi&quot; |` before Sentinel turned each `;` into a space.
    expect(e.description).toContain('bash -c echo "hi" | whoami');
    expect(e.description).toContain("ParentImage=<unknown process>");
    expect(e.description).not.toMatch(/&lt|&gt|&quot/);
    expect(e.asset).toBe("host-a");
  });
});

describe("parseSentinelLinux — plain syslog SyslogMessage", () => {
  it("keeps a plain message as a syslog event at the row's time and host", () => {
    const r = parseSentinelLinux(
      ndjson([
        syslogRow("Accepted password for alice from 192.0.2.9 port 22 ssh2", {
          ProcessName: "sshd",
          Facility: "auth",
        }),
      ]),
    );
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toContain("Accepted password for alice");
    expect(e.timestamp).toBe("2022-05-11T18:10:21.997Z");
    expect(e.asset).toBe("host-a");
  });

  it("gives failed passwords from two addresses two rows (#4204)", () => {
    const from = (ip: string, port: number) =>
      syslogRow(`Failed password for dana from ${ip} port ${port} ssh2`, {
        ProcessName: "sshd",
        Facility: "auth",
      });
    const r = parseSentinelLinux(
      ndjson([from("203.0.113.10", 4100), from("198.51.100.20", 4200), from("203.0.113.10", 4300)]),
    );
    expect(r.events.map((e) => [e.labelAddresses?.[0].address, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
  });
});

describe("parseSentinelLinux — accounts of the Syslog table (#4223)", () => {
  it("gives failed passwords for two numbered accounts two rows", () => {
    const by = (account: string) =>
      syslogRow(`Failed password for ${account} from 203.0.113.10 port 4100 ssh2`, {
        ProcessName: "sshd",
        Facility: "auth",
      });
    const r = parseSentinelLinux(ndjson([by("ops1"), by("ops2"), by("ops1")]));
    expect(r.events.map((e) => [/for (\S+) from/.exec(e.description)?.[1], e.count ?? 1])).toEqual([
      ["ops1", 2],
      ["ops2", 1],
    ]);
  });
});

describe("parseSentinelLinux — VMConnection", () => {
  it("maps a row to a Low network-flow event naming the process, remote endpoint and bytes", () => {
    const r = parseSentinelLinux(JSON.stringify([vmRow]));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Low");
    expect(e.description).toContain("java");
    expect(e.description).toContain("192.0.2.6:1389");
    expect(e.description).toContain("sent 129");
    expect(e.description).toContain("received 196");
    expect(e.processName).toBe("java");
    expect(e.dstIp).toBe("192.0.2.6");
    expect(e.port).toBe(1389);
    expect(e.asset).toBe("host-a");
    expect(e.timestamp).toBe("2022-05-11T18:09:38.868Z");
    expect(e.canonical?.event.category).toBe("network");
    expect(r.iocs.some((i) => i.type === "ip" && i.value === "192.0.2.6")).toBe(true);
  });
});

describe("parseSentinelLinux — mixed and empty input", () => {
  it("handles every shape in one file and reports the total", () => {
    const text = ndjson([syslogRow(auoms(1, "whoami")), syslogRow(sysmonEid1), vmRow]);
    const r = parseSentinelLinux(text);
    expect(r.total).toBe(3);
    expect(r.events).toHaveLength(3);
    expect(r.hostname).toBe("host-a");
  });
  it("returns an empty result for empty input", () => {
    expect(parseSentinelLinux("").events).toHaveLength(0);
    expect(parseSentinelLinux("").format).toBe("empty");
  });
});

describe("parseSentinelLinux — shared event cap (#2108)", () => {
  const onHost = (msg: string, host: string): Record<string, unknown> =>
    syslogRow(msg, { HostName: host, Computer: host });
  const vmRows = (n: number): Record<string, unknown>[] =>
    Array.from({ length: n }, (_, i) => ({ ...vmRow, DestinationPort: 2000 + i, RemoteIp: "192.0.2.6" }));
  const mixed = (extra: Record<string, unknown>[] = []): string =>
    ndjson([
      onHost(auoms(1, "whoami"), "host-a"),
      onHost(auoms(2, "id -u"), "host-a"),
      onHost(auoms(3, "uname -a"), "host-a"),
      onHost(auoms(4, "hostname"), "host-b"),
      onHost(auoms(5, "uptime"), "host-b"),
      onHost(auoms(6, "df -h"), "host-b"),
      syslogRow(sysmonEid1),
      ...vmRows(4),
      ...extra,
    ]);

  it("holds the merged result to maxEvents, not maxEvents per sub-parser", () => {
    const r = parseSentinelLinux(mixed(), { maxEvents: 3 });
    expect(r.events.length).toBeLessThanOrEqual(3);
    expect(r.kept).toBe(r.events.length);
  });

  it("keeps ids contiguous after the cap", () => {
    const r = parseSentinelLinux(mixed(), { maxEvents: 3 });
    expect(r.events.map((e) => e.id)).toEqual(r.events.map((_, i) => `sl${i + 1}`));
  });

  it("drops the least severe rows first, so a severe event in a later part survives", () => {
    const uncapped = parseSentinelLinux(mixed(), { maxEvents: 100 });
    const lowOrWorse = uncapped.events.filter((e) => e.severity !== "Info").length;
    // The VMConnection rows are the LAST part and grade Low; with a cap below the number of
    // non-Info rows the cap must keep a Low row over an Info one wherever it sits.
    const r = parseSentinelLinux(mixed(), { maxEvents: Math.max(1, lowOrWorse - 1) });
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 } as Record<string, number>;
    const worstDropped = uncapped.events
      .filter((u) => !r.events.some((e) => e.description === u.description))
      .map((u) => rank[u.severity]);
    const worstKept = r.events.map((e) => rank[e.severity]);
    if (worstDropped.length) expect(Math.min(...worstDropped)).toBeGreaterThanOrEqual(Math.max(...worstKept));
  });

  it("leaves a small import untouched under the default cap", () => {
    const r = parseSentinelLinux(mixed());
    expect(r.events).toHaveLength(11);
  });

  it("capEvents keeps a High row from the last part over earlier Info rows, in original order", () => {
    const ev = (id: string, severity: SiemEvent["severity"]): SiemEvent => ({
      id,
      timestamp: "2022-05-11T18:00:00Z",
      description: id,
      severity,
      mitreTechniques: [],
    });
    const merged = [ev("a", "Info"), ev("b", "Info"), ev("c", "Low"), ev("d", "High")];
    expect(capEvents(merged, 2).map((e) => e.id)).toEqual(["c", "d"]);
    expect(capEvents(merged, 10)).toBe(merged);
  });
});
