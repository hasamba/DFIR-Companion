// #4164: Linux audit and proxy records shipped through Elastic keep their content. Synthetic data only.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import {
  createElasticLinuxReader,
  OPEN_EVENTS_MAX,
  parseSiemUpload,
} from "../../src/analysis/elasticLinuxImport.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseSiemJsonLinesFile } from "../../src/analysis/siemJsonLinesFile.js";

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "elastic-linux-"));
});
afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

const T0 = Date.UTC(2026, 2, 1, 10, 0, 0, 0);
const at = (ms: number): string => new Date(T0 + ms).toISOString();
const ndjson = (docs: readonly object[]): string => docs.map((d) => JSON.stringify(d)).join("\n");

interface Exec {
  seq: number;
  args: string[];
  host?: string;
  ms?: number;
  user?: string;
  exe?: string;
}

const auditDoc = (
  type: string,
  seq: number,
  ms: number,
  host: string,
  log: object,
  rest: object,
): object => ({
  "@timestamp": at(ms),
  agent: { type: "filebeat" },
  host: { name: host },
  event: { action: type.toLowerCase(), module: "auditd" },
  auditd: { log: { record_type: type, sequence: seq, ...log } },
  ...rest,
});

/** The five documents filebeat's auditd module writes for one `execve`. */
function execDocs({ seq, args, host = "db01", ms = seq * 1000, user = "appsvc", exe }: Exec): object[] {
  const doc = (type: string, log: object, rest: object = {}): object =>
    auditDoc(type, seq, ms, host, log, rest);
  return [
    doc(
      "SYSCALL",
      { syscall: "execve", success: true, a0: "55d0c0de", AUID: "unset", key: "exec", tty: "(none)" },
      {
        process: { executable: exe ?? `/usr/bin/${args[0]}`, name: args[0], pid: 4242 },
        user: { name: user, id: "1001" },
      },
    ),
    doc("EXECVE", {}, { process: { executable: args[0], args, args_count: args.length } }),
    doc("CWD", {}, { process: { working_directory: "/srv/app" } }),
    doc("PATH", { name: `/usr/bin/${args[0]}`, item: "0" }),
    doc("PROCTITLE", { proctitle: args.join("^@") }),
  ];
}

interface Proxy {
  ms: number;
  src: string;
  dst: string;
  port?: number;
  name?: string;
  message?: string;
  type?: string[];
}
const proxyDoc = ({ ms, src, dst, port = 443, name, message, type }: Proxy): object => ({
  "@timestamp": at(ms),
  agent: { type: "filebeat" },
  host: { name: "egress01" },
  message: message ?? "egress connection handled",
  source: { ip: src },
  destination: { ip: dst, port },
  ...(name ? { tls: { client: { server_name: name } } } : {}),
  ...(type ? { event: { type } } : {}),
});

const windowsDoc = (ms: number): object => ({
  "@timestamp": at(ms),
  log_name: "Microsoft-Windows-Sysmon/Operational",
  computer_name: "WS-01",
  event_id: 1,
  event_data: { Image: "C:\\Windows\\System32\\whoami.exe", CommandLine: "whoami /all", ProcessId: "10" },
});

describe("Elastic auditd documents", () => {
  it("joins the documents of one execve into one row with command, program and account", () => {
    const r = parseSiemUpload(ndjson(execDocs({ seq: 7, args: ["tar", "czf", "/srv/out.tgz", "/srv/app"] })));
    expect(r.total).toBe(5);
    expect(r.dropped).toBe(0);
    expect(r.hostname).toBe("db01");
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toContain("Command executed (EXECVE)");
    expect(e.description).toContain("acct=appsvc");
    expect(e.description).toContain("cmd=tar czf /srv/out.tgz /srv/app");
    expect(e.asset).toBe("db01");
    expect(e.processName).toBe("tar");
    expect(e.path).toBe("/usr/bin/tar");
    expect(e.sources).toEqual(["auditd"]);
    expect(e.timestamp).toBe(at(7000));
    expect(e.canonical?.process?.pid).toBe(4242);
    expect(e.canonical?.evidence.sourceArtifactHash).toMatch(/^sha256:/);
  });

  it("reads the documents in any order", () => {
    const docs = execDocs({ seq: 7, args: ["tar", "czf", "/srv/out.tgz"] });
    const forward = parseSiemUpload(ndjson(docs)).events[0];
    const backward = parseSiemUpload(ndjson([...docs].reverse())).events[0];
    expect(backward.description).toBe(forward.description);
    expect(backward.path).toBe("/usr/bin/tar");
  });

  it("keeps machines apart, for one sequence and time and for one command", () => {
    const sameStamp = parseSiemUpload(
      ndjson([
        ...execDocs({ seq: 7, args: ["id"], host: "db01" }),
        ...execDocs({ seq: 7, args: ["uname", "-a"], host: "db02" }),
      ]),
    );
    expect(sameStamp.events.map((e) => e.asset).sort()).toEqual(["db01", "db02"]);
    const sameCommand = parseSiemUpload(
      ndjson([
        ...execDocs({ seq: 7, args: ["id"], host: "db01" }),
        ...execDocs({ seq: 9, args: ["id"], host: "db02" }),
      ]),
    );
    expect(sameCommand.events.map((e) => e.asset).sort()).toEqual(["db01", "db02"]);
  });

  it("gives one command against two addresses two rows (#4183)", () => {
    const targets = ["192.0.2.105", "192.0.2.205"];
    const docs = targets.flatMap((ip, i) => execDocs({ seq: i + 1, args: ["ping", "-c", "1", ip] }));
    const r = parseSiemUpload(ndjson(docs));
    expect(r.events.map((e) => targets.findIndex((ip) => e.description.includes(ip))).sort()).toEqual([0, 1]);
  });

  it("decodes a hex argument and leaves numbers and hashes alone", () => {
    const script = "cat /srv/app/a.txt; echo 'done'";
    const hash = "0123456789abcdef0123456789abcdef01234567";
    const shell = parseSiemUpload(
      ndjson(execDocs({ seq: 1, args: ["sh", "-c", Buffer.from(script).toString("hex").toUpperCase()] })),
    );
    expect(shell.events[0].description).toContain(`cmd=sh -c ${script}`);
    const plain = parseSiemUpload(
      ndjson(execDocs({ seq: 2, args: ["tool", "22", "2049", "2222", "5432", "8080", hash] })),
    );
    expect(plain.events[0].description).toContain(`cmd=tool 22 2049 2222 5432 8080 ${hash}`);
  });

  it("never replaces the command with the document that holds only its last arguments", () => {
    const docs = execDocs({ seq: 3, args: ["tool", "--first"] });
    const rest = auditDoc(
      "EXECVE",
      3,
      3000,
      "db01",
      {},
      {
        process: { args: ["[... 2 truncated arguments ...]", "--last"] },
      },
    );
    for (const list of [
      [...docs, rest],
      [rest, ...docs],
    ])
      expect(parseSiemUpload(ndjson(list)).events[0].description).toContain("cmd=tool --first");
  });

  it("names the program that could not be started (#4238)", () => {
    const start = (seq: number, name: string): object[] => [
      auditDoc(
        "SYSCALL",
        seq,
        seq * 1000,
        "db01",
        { syscall: "execve", success: false, exit: "ENOENT(No such file or directory)" },
        { process: { executable: "/opt/agent", name: "agent", pid: 4242 }, user: { name: "appsvc" } },
      ),
      auditDoc("PATH", seq, seq * 1000, "db01", { name, item: "0", nametype: "UNKNOWN" }, {}),
    ];
    const { events } = parseSiemUpload(ndjson([...start(1, "/opt/a/tool"), ...start(2, "/usr/bin/socat")]));
    expect(events.map((e) => / \| target=(\S+) \| res=failed/.exec(e.description)?.[1]).sort()).toEqual([
      "/opt/a/tool",
      "socat",
    ]);
  });

  it("words and grades a failed SSH login as the raw record is", () => {
    const secs = (T0 + 5000) / 1000;
    const raw = parseAuditdLog(
      `node=db01 type=USER_LOGIN msg=audit(${secs}.000:300): pid=1027 uid=0 auid=4294967295 ses=4294967295 ` +
        `msg='op=login acct="appsvc" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed'`,
    ).events[0];
    const elastic = parseSiemUpload(
      ndjson([
        auditDoc(
          "USER_LOGIN",
          300,
          5000,
          "db01",
          { op: "login", hostname: "203.0.113.9" },
          {
            event: { action: "logged-in", outcome: "failure" },
            process: { executable: "/usr/sbin/sshd", pid: 1027 },
            source: { address: "203.0.113.9", ip: "203.0.113.9" },
            user: { name: "root", effective: { name: "appsvc" }, terminal: "ssh" },
          },
        ),
      ]),
    ).events[0];
    expect(elastic.description).toBe(raw.description);
    expect(elastic.severity).toBe("Medium");
    expect(elastic.srcIp).toBe("203.0.113.9");
    expect(elastic.mitreTechniques).toEqual(raw.mitreTechniques);
  });

  it("names the created account, not the operator", () => {
    const e = parseSiemUpload(
      ndjson([
        auditDoc(
          "ADD_USER",
          12,
          100,
          "db01",
          { op: "adding user" },
          {
            event: { outcome: "success" },
            process: { executable: "/usr/sbin/useradd" },
            user: { name: "operator1", effective: { name: "root" }, target: { name: "newacct" } },
          },
        ),
      ]),
    ).events[0];
    expect(e.severity).toBe("High");
    expect(e.description).toContain("acct=newacct");
  });

  it("does not read an access denial as a failed action", () => {
    const e = parseSiemUpload(
      ndjson([
        auditDoc(
          "AVC",
          13,
          100,
          "db01",
          { apparmor: "DENIED", operation: "open", avc: { action: "denied" } },
          {
            event: { action: ["violated-apparmor-policy"], outcome: "failure" },
          },
        ),
      ]),
    ).events[0];
    expect(e.description).toContain("access denial (AVC)");
    expect(e.description).not.toContain("res=failed");
  });

  it("folds port tests before the row limit", () => {
    const docs = [22, 80, 443, 5432].flatMap((port, i) =>
      execDocs({ seq: 100 + i, args: ["bash", "-c", `echo >/dev/tcp/192.0.2.7/${port}`] }),
    );
    const r = parseSiemUpload(ndjson(docs));
    expect(r.events).toHaveLength(1);
    expect(r.events[0]).toMatchObject({ severity: "Medium", count: 4, mitreTechniques: ["T1046"] });
    expect(r.dropped).toBe(0);
  });

  /** One refused sign-in; sequence numbers from 2000. */
  const signIn = (i: number, address: string): object =>
    auditDoc(
      "USER_AUTH",
      2000 + i,
      i * 1000,
      "db01",
      { op: "PAM:authentication" },
      {
        event: { action: "authenticated", outcome: "failure" },
        process: { executable: "/usr/sbin/sshd" },
        user: { name: "dana", terminal: "ssh" },
        source: { address, ip: address },
      },
    );

  it("gives refused sign-ins from two addresses two rows (#4190)", () => {
    const callers = ["203.0.113.10", "198.51.100.20", "203.0.113.10"];
    const r = parseSiemUpload(ndjson(callers.map((address, i) => signIn(i, address))));
    expect(r.events.map((e) => [e.srcIp, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
    expect(r.dropped).toBe(0);
  });

  it("counts sign-ins from more than ten addresses on one row, beside folded port tests (#4190)", () => {
    const docs = [
      ...Array.from({ length: 11 }, (_, i) => signIn(i, `203.0.113.${i + 1}`)),
      ...[22, 80, 443, 5432].flatMap((port, i) =>
        execDocs({ seq: 100 + i, args: ["bash", "-c", `echo >/dev/tcp/192.0.2.7/${port}`] }),
      ),
    ];
    const r = parseSiemUpload(ndjson(docs));
    expect(r.events.map((e) => e.count)).toEqual([11, 4]);
    expect(r.events[0].description).toContain("from 11 different addresses (203.0.113.1,");
    expect(r.events[0].srcIp).toBeUndefined();
    expect(r.events[1].mitreTechniques).toEqual(["T1046"]);
    expect(r.dropped).toBe(0);
  });

  it("gives sign-ins past the held rows a counted row of their own, with its own number (#4190)", () => {
    const held = 33;
    const reader = createElasticLinuxReader({}, held);
    for (let i = 0; i < held + 12; i++) {
      const caller = i < held ? i % 11 : i - held;
      reader.take(signIn(i, `203.0.113.${caller + 1}`) as Record<string, unknown>, i);
    }
    const events = reader.finish()?.events ?? [];
    expect(events.map((e) => e.count)).toEqual([held, 12]);
    expect(events[0].description).toContain("from 11 different addresses");
    expect(events[1].description).toContain("from 12 different addresses");
  });

  /** One watched outgoing connection to 203.0.113.<host>; sequence numbers from 4000. */
  const connectDocs = (i: number, host: number): object[] => [
    auditDoc(
      "SYSCALL",
      4000 + i,
      i * 1000,
      "db01",
      { syscall: "connect", success: true, key: "net" },
      { process: { executable: "/opt/agent", name: "agent", pid: 4242 }, user: { name: "appsvc" } },
    ),
    auditDoc(
      "SOCKADDR",
      4000 + i,
      i * 1000,
      "db01",
      { saddr: `020001BBCB0071${host.toString(16).padStart(2, "0")}0000000000000000` },
      {},
    ),
  ];

  it("keeps connections to different addresses apart, and counts more than ten on one row (#4194)", () => {
    const two = parseSiemUpload(ndjson([10, 20, 10].flatMap((host, i) => connectDocs(i, host))));
    expect(two.events.map((e) => [e.dstIp, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["203.0.113.20", 1],
    ]);
    const many = parseSiemUpload(ndjson(Array.from({ length: 11 }, (_, i) => connectDocs(i, i + 1)).flat()));
    expect(many.events.map((e) => e.count)).toEqual([11]);
    expect(many.events[0].description).toContain("| 11 different addresses (203.0.113.1,");
    expect(many.events[0].canonical?.labelAddresses?.[0].role).toBe("destination");
    expect(many.dropped).toBe(0);
  });

  it("keeps a steady service check out of the port tests (#4184)", () => {
    const docs = Array.from({ length: 40 }, (_, round) =>
      [5432, 6379].flatMap((port, i) =>
        execDocs({
          seq: 1000 + round * 2 + i,
          ms: round * 60_000,
          args: ["nc", "-z", "192.0.2.7", `${port}`],
        }),
      ),
    ).flat();
    const { events } = parseSiemUpload(ndjson(docs));
    expect(events).toHaveLength(2);
    for (const e of events) {
      expect(e).toMatchObject({ severity: "Low", count: 40 });
      expect(e.mitreTechniques).not.toContain("T1046");
    }
  });
});

describe("Elastic proxy documents", () => {
  it("keeps clients, destinations, ports and names apart, each in its own fields", () => {
    const r = parseSiemUpload(
      ndjson([
        proxyDoc({ ms: 1, src: "192.0.2.10", dst: "203.0.113.20", name: "files.example.com" }),
        proxyDoc({ ms: 2, src: "192.0.2.11", dst: "203.0.113.20", name: "files.example.com" }),
        proxyDoc({ ms: 3, src: "192.0.2.11", dst: "203.0.113.20", name: "files.example.com" }),
        proxyDoc({ ms: 4, src: "192.0.2.11", dst: "203.0.113.20", port: 8443, name: "files.example.com" }),
        proxyDoc({ ms: 5, src: "192.0.2.11", dst: "203.0.113.20", name: "other.example.com" }),
      ]),
    );
    expect(r.events).toHaveLength(4);
    expect(r.dropped).toBe(0);
    const first = r.events.find((e) => e.srcIp === "192.0.2.10");
    expect(first).toMatchObject({ dstIp: "203.0.113.20", port: 443, asset: "egress01", severity: "Low" });
    expect(first?.description).toContain("192.0.2.10");
    expect(first?.description).toContain("203.0.113.20:443");
    expect(first?.description).toContain("files.example.com");
    expect(r.events[0].count).toBe(2);
  });

  it("states an answer only when a standard field gives it", () => {
    const base = { src: "192.0.2.10", dst: "203.0.113.20" };
    const r = parseSiemUpload(
      ndjson([
        proxyDoc({ ...base, ms: 1, type: ["connection", "denied"] }),
        proxyDoc({ ...base, ms: 2, type: ["connection", "allowed"] }),
        proxyDoc({ ...base, ms: 3 }),
      ]),
    );
    expect(r.events).toHaveLength(3);
    const text = (ms: number): string => r.events.find((e) => e.timestamp === at(ms))!.description;
    expect(text(1)).toContain("[answer: denied]");
    expect(text(2)).toContain("[answer: allowed]");
    expect(text(3)).not.toContain("answer");
    // The attacker-address raise reads a refusal here, so a refused scan is not raised (#4029).
    expect(r.events.find((e) => e.timestamp === at(1))?.canonical?.event).toMatchObject({
      category: "network",
      action: "denied",
    });
  });

  it("keeps refused and allowed lines apart by the log's own text", () => {
    const base = { src: "192.0.2.10", dst: "203.0.113.20" };
    const r = parseSiemUpload(
      ndjson([
        proxyDoc({ ...base, ms: 1, message: "TCP_DENIED CONNECT files.example.com" }),
        proxyDoc({ ...base, ms: 2, message: "TCP_TUNNEL CONNECT files.example.com" }),
      ]),
    );
    expect(r.events).toHaveLength(2);
  });

  it("keeps two different alerts between the same two addresses apart", () => {
    const base = { src: "192.0.2.10", dst: "203.0.113.20" };
    const r = parseSiemUpload(
      ndjson([
        proxyDoc({ ...base, ms: 1, message: "ET POLICY curl user agent" }),
        proxyDoc({ ...base, ms: 2, message: "ET MALWARE beacon check-in" }),
      ]),
    );
    expect(r.events).toHaveLength(2);
  });

  it("links the row's indicators to the row", () => {
    const r = parseSiemUpload(ndjson([proxyDoc({ ms: 1, src: "192.0.2.10", dst: "203.0.113.20" })]));
    const ip = r.iocs.find((i) => i.value === "203.0.113.20");
    expect(ip?.sourceAggKeys).toContain(r.events[0].aggKey);
  });
});

describe("a mixed upload", () => {
  const mixed = (): object[] => [
    ...execDocs({ seq: 7, args: ["id"] }),
    windowsDoc(50),
    proxyDoc({ ms: 60, src: "192.0.2.10", dst: "203.0.113.20" }),
    { "@timestamp": at(70), message: "plain record", host: { name: "misc01" } },
  ];

  it("reads each record by its own path", () => {
    const r = parseSiemUpload(ndjson(mixed()));
    expect(r.total).toBe(8);
    expect(r.kept).toBe(4);
    expect(r.dropped).toBe(0);
    expect(r.hostname).toBe("db01");
    const texts = r.events.map((e) => e.description).join("\n");
    expect(texts).toContain("cmd=id");
    expect(texts).toContain("whoami");
    expect(texts).toContain("203.0.113.20:443");
    expect(texts).toContain("plain record");
  });

  it("gives the present result when no record has a new shape", () => {
    const rest = [
      windowsDoc(50),
      { "@timestamp": at(70), message: "plain record", source: { ip: "192.0.2.10" } },
      // A Windows network record in the ECS layout stays with the Windows reader.
      {
        "@timestamp": at(80),
        winlog: { channel: "Microsoft-Windows-Sysmon/Operational", computer_name: "WS-01", event_id: 3 },
        source: { ip: "192.0.2.10" },
        destination: { ip: "203.0.113.20", port: 443 },
      },
      // An application's own upload log stays with the upload rules.
      {
        "@timestamp": at(90),
        message: "upload rejected",
        upload: { decision: "rejected", filename: "a.php" },
        decision: "rejected",
        filename: "a.php",
        client_ip: "192.0.2.10",
        source: { ip: "192.0.2.10" },
        destination: { ip: "203.0.113.20" },
      },
    ];
    expect(parseSiemUpload(ndjson(rest))).toEqual(parseSiemExport(ndjson(rest)));
  });

  it("keeps the marks of rejected script uploads beside audit records", () => {
    const uploads = [0, 10, 20, 30].map((s) => ({
      TimeGenerated: at(s * 1000),
      Computer: "web01",
      Xff: "203.0.113.9:50123",
      FileName: `art${s}.aspx`,
      Decision: "rejected",
      Type: "AppUpload_CL",
    }));
    const alone = parseSiemExport(ndjson(uploads)).events;
    const mixedRows = parseSiemUpload(ndjson([...execDocs({ seq: 7, args: ["id"] }), ...uploads])).events;
    expect(alone.some((e) => e.severity === "Medium" && /upload filter probing/.test(e.description))).toBe(
      true,
    );
    expect(mixedRows.filter((e) => e.asset === "web01")).toEqual(alone);
  });

  it("names each record by its position in the upload", () => {
    const r = parseSiemUpload(ndjson(mixed()));
    const event = r.events.find((e) => e.description.includes("whoami"));
    expect(event?.canonical?.evidence.rawRecords[0].locator).toBe("row:5");
  });

  it("obeys the row limit over all parts and reports what it cut", () => {
    const debug = createImportDebugRecorder();
    const r = parseSiemUpload(ndjson(mixed()), { maxEvents: 2, debug });
    expect(r.events).toHaveLength(2);
    expect(r.groups - r.kept).toBe(2);
    expect(debug.summary().omitted.over_event_cap).toBe(2);
  });

  it("builds the same rows from a file read in parts", async () => {
    // Every first document of an event comes before every second one, so more events are open than held.
    const events = Array.from({ length: OPEN_EVENTS_MAX + 20 }, (_, i) =>
      execDocs({ seq: i + 1, args: ["tool", `f${i % 9}x`], ms: i }),
    );
    const docs = [...mixed(), ...events.map((d) => d[0]), ...events.map((d) => d[1]), ...mixed()];
    for (const [i, list] of [mixed(), docs, execDocs({ seq: 7, args: ["id"] })].entries()) {
      const path = join(dir, `f${i}.jsonl`);
      await writeFile(path, ndjson(list));
      expect(await parseSiemJsonLinesFile(path)).toEqual(parseSiemUpload(ndjson(list)));
    }
  });
});
