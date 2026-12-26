import { describe, it, expect } from "vitest";
import { parseSecurityOnion, securityOnionSeverity } from "../../src/analysis/securityOnionImport.js";

// Security Onion Console (SOC) events as the browser extension pushes them: each row is one
// EventRecord.payload (flattened ECS, FLAT dotted keys) with the extension's _id/_index metadata
// and a _Source stamp ("Security Onion <view>").
function soAlert(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    _id: "ru5",
    _index: "so:.ds-logs-suricata-so-2026.06.19-000001",
    _Source: "Security Onion Alerts",
    "@timestamp": "2026-06-19T20:08:15.970Z",
    "event.module": "suricata",
    "event.severity_label": "high",
    "rule.name": "ET MALWARE Agent Tesla CnC Exfil via TCP",
    "rule.uuid": "2063399",
    "source.ip": "10.0.0.5",
    "source.port": 51000,
    "destination.ip": "203.0.113.9",
    "destination.port": 443,
    ...over,
  };
}

describe("securityOnionSeverity", () => {
  it("maps event.severity_label to a forensic severity", () => {
    expect(securityOnionSeverity({ "event.severity_label": "critical" })).toBe("Critical");
    expect(securityOnionSeverity({ "event.severity_label": "high" })).toBe("High");
    expect(securityOnionSeverity({ "event.severity_label": "medium" })).toBe("Medium");
    expect(securityOnionSeverity({ "event.severity_label": "low" })).toBe("Low");
    expect(securityOnionSeverity({ "event.severity_label": "informational" })).toBe("Info");
  });
  it("falls back to the numeric Suricata priority (event.severity), then a sensible default", () => {
    expect(securityOnionSeverity({ "event.severity": 1, "rule.name": "x" })).toBe("High");
    expect(securityOnionSeverity({ "event.severity": 3, "rule.name": "x" })).toBe("Low");
    expect(securityOnionSeverity({ "rule.name": "x" })).toBe("Medium"); // an alert fired, no label
    expect(securityOnionSeverity({})).toBe("Info"); // no signal at all
  });
});

describe("parseSecurityOnion", () => {
  it("preserves the alert's own severity from event.severity_label (the bug: was Info)", () => {
    const r = parseSecurityOnion(JSON.stringify([soAlert()]));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("High");
    expect(e.description).toContain("ET MALWARE Agent Tesla CnC Exfil via TCP");
    expect(e.description).toContain("10.0.0.5:51000 → 203.0.113.9:443");
    expect(e.sources).toEqual(["Security Onion"]);
    expect(e.timestamp).toBe("2026-06-19T20:08:15.970Z");
    expect(e.srcIp).toBe("10.0.0.5");
    expect(e.dstIp).toBe("203.0.113.9");
    const ips = r.iocs.filter((i) => i.type === "ip").map((i) => i.value);
    expect(ips).toContain("10.0.0.5");
    expect(ips).toContain("203.0.113.9");
  });

  it("keeps per-row severity across a mixed batch (high + medium)", () => {
    const rows = [
      soAlert(),
      soAlert({
        "event.severity_label": "medium",
        "rule.name": "ET SCAN Potential SSH Scan OUTBOUND",
        "rule.uuid": "2003068",
      }),
    ];
    const r = parseSecurityOnion(JSON.stringify(rows));
    const sevs = r.events.map((e) => e.severity).sort();
    expect(sevs).toEqual(["High", "Medium"]);
  });

  it("extracts MITRE from ECS threat fields and app-layer IOCs (dns/url/hash)", () => {
    const r = parseSecurityOnion(
      JSON.stringify([
        soAlert({
          "threat.technique.id": ["T1071.001"],
          "dns.query": "evil-c2.example.com",
          "url.full": "http://evil-c2.example.com/a",
          "file.hash.sha256": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        }),
      ]),
    );
    const e = r.events[0];
    expect(e.mitreTechniques).toContain("T1071.001");
    expect(r.iocs.some((i) => i.type === "domain" && i.value === "evil-c2.example.com")).toBe(true);
    expect(r.iocs.some((i) => i.type === "url")).toBe(true);
    expect(r.iocs.some((i) => i.type === "hash")).toBe(true);
  });

  it("maps an SO bundled-Kibana ECS doc by its label, not the credential-laden message blob", () => {
    // The real shape from SO's Kibana (elastic adapter): flat dotted ECS keys; the raw eve (incl. a
    // captured password) lives only in `message`. Severity must come from event.severity_label, and
    // the description must use rule.name — never the message blob.
    const row = {
      _id: "OHjM",
      _index: ".ds-logs-import-so-2026.06.07-000001",
      "@timestamp": "2026-02-03T16:14:02.382Z",
      "event.module": "suricata",
      "event.dataset": "suricata.alert",
      "event.severity_label": "high",
      "event.severity": 3,
      "rule.severity": 1,
      "rule.name": "ET MALWARE Agent Tesla CnC Exfil via TCP",
      "source.ip": "10.2.3.101",
      "source.port": 54050,
      "destination.ip": "162.241.123.75",
      "destination.port": 47037,
      "import.id": "0f42",
      message: '{"alert":{"severity":1},"payload_printable":"Password: hunter2"}',
    };
    const r = parseSecurityOnion(JSON.stringify([row]));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("High"); // event.severity_label, not Info
    expect(e.description).toContain("ET MALWARE Agent Tesla CnC Exfil via TCP");
    expect(e.description).not.toContain("Password"); // never dump the message blob
    expect(e.description).not.toContain("hunter2");
    expect(e.srcIp).toBe("10.2.3.101");
    expect(e.dstIp).toBe("162.241.123.75");
    expect(e.sources).toEqual(["Security Onion"]);
  });

  it("returns no events for an empty batch", () => {
    expect(parseSecurityOnion("[]").events).toHaveLength(0);
  });
});

describe("parseSecurityOnion — IOC provenance", () => {
  it("tags a domain IOC's sourceAggKeys with its row's aggKey", () => {
    const row = {
      "@timestamp": "2026-01-01T00:00:00Z",
      "rule.name": "DNS query to known-bad domain",
      "dns.query": "evil.example.com",
      "source.ip": "10.0.0.5",
      "destination.ip": "10.0.0.1",
      "host.name": "WKSTN-1",
    };
    const parsed = parseSecurityOnion(JSON.stringify([row]));
    expect(parsed.events).toHaveLength(1);
    const domainIoc = parsed.iocs.find((i) => i.type === "domain" && i.value === "evil.example.com");
    expect(domainIoc?.sourceAggKeys).toEqual([parsed.events[0].aggKey]);
    expect(domainIoc?.sourceAggKeys?.length).toBe(1);
  });

  it("tags two different rows' domain IOCs with their own distinct aggKeys", () => {
    const rows = [
      {
        "@timestamp": "2026-01-01T00:00:00Z",
        "rule.name": "DNS query to known-bad domain A",
        "dns.query": "evil-a.example.com",
        "source.ip": "10.0.0.5",
        "destination.ip": "10.0.0.1",
        "host.name": "WKSTN-1",
      },
      {
        "@timestamp": "2026-01-01T00:05:00Z",
        "rule.name": "DNS query to known-bad domain B",
        "dns.query": "evil-b.example.com",
        "source.ip": "10.0.0.6",
        "destination.ip": "10.0.0.2",
        "host.name": "WKSTN-2",
      },
    ];
    const parsed = parseSecurityOnion(JSON.stringify(rows));
    expect(parsed.events).toHaveLength(2);
    const iocA = parsed.iocs.find((i) => i.type === "domain" && i.value === "evil-a.example.com");
    const iocB = parsed.iocs.find((i) => i.type === "domain" && i.value === "evil-b.example.com");
    const eventA = parsed.events.find((e) => e.description.includes("domain A"));
    const eventB = parsed.events.find((e) => e.description.includes("domain B"));
    expect(eventA).toBeDefined();
    expect(eventB).toBeDefined();
    expect(eventA?.aggKey).not.toBe(eventB?.aggKey);
    expect(iocA?.sourceAggKeys).toEqual([eventA?.aggKey]);
    expect(iocB?.sourceAggKeys).toEqual([eventB?.aggKey]);
    expect(iocA?.sourceAggKeys).not.toEqual(iocB?.sourceAggKeys);
  });
});

// #4174: Security Onion prints the rule title for a refused share access and an allowed one alike. A
// Sigma alert holds the matched Windows record under `event_data`; a Hunt row is that record itself.
describe("a refused Windows share access in Security Onion (#4174)", () => {
  const REFUSED = "Network share access refused";
  const parse = (...rows: object[]) => parseSecurityOnion(JSON.stringify(rows)).events;
  const alert = (over: Record<string, unknown>) => ({
    _Source: "Security Onion Alerts",
    "@timestamp": "2099-01-02T03:04:05Z",
    "event.module": "sigma",
    "event.severity_label": "high",
    "rule.name": "SMB Create Remote File Admin Share",
    ...over,
  });
  const matched = (outcome: string, keyword: string, code = "5140") => ({
    "event_data.event.code": code,
    "event_data.event.outcome": outcome,
    "event_data.winlog.channel": "Security",
    "event_data.winlog.keywords": [keyword],
  });
  const title = "SMB Create Remote File Admin Share [sigma]";

  it("a refused and an allowed Sigma alert are two rows, both still High", () => {
    const events = parse(
      alert(matched("failure", "Audit Failure")),
      alert(matched("success", "Audit Success")),
    );
    expect(events.map((e) => e.description).sort()).toEqual([
      `Security Onion alert: ${title}`,
      `Security Onion alert: [${REFUSED}] ${title}`,
    ]);
    expect(events.map((e) => e.severity)).toEqual(["High", "High"]);
  });

  it("two refused alerts are one counted row", () => {
    const row = alert(matched("failure", "Audit Failure"));
    expect(parse(row, row).map((e) => e.count)).toEqual([2]);
  });

  it.each([
    [
      "the keyword alone",
      { "event_data.event.code": "5145", "event_data.winlog.keywords": ["Audit Failure"] },
    ],
    ["the outcome alone", { "event_data.event.code": "5145", "event_data.event.outcome": "failure" }],
    [
      "a nested record",
      { event_data: { event: { code: "5145", outcome: "failure" }, winlog: { channel: "Security" } } },
    ],
  ])("reads the mark from %s", (_name, fields) => {
    expect(parse(alert(fields))[0].description).toBe(
      `Security Onion alert: [Network share access check denied] ${title}`,
    );
  });

  it("an alert's own outcome is not taken for the matched record's", () => {
    const [event] = parse(alert({ "event_data.event.code": "5140", "event.outcome": "failure" }));
    expect(event.description).toBe(`Security Onion alert: ${title}`);
  });

  it("another Windows event with a failure mark keeps its text", () => {
    const [event] = parse(alert(matched("failure", "Audit Failure", "4663")));
    expect(event.description).toBe(`Security Onion alert: ${title}`);
  });

  it("a Hunt row whose title is a very long Windows message still says refused", () => {
    const hunt = (outcome: string) => ({
      _Source: "Security Onion Hunt",
      "@timestamp": "2099-01-02T03:04:05Z",
      message: `A network share object was accessed. ${"Share Information ".repeat(50)}`,
      "event.code": "5140",
      "event.outcome": outcome,
      "winlog.channel": "Security",
    });
    const events = parse(hunt("failure"), hunt("success"));
    expect(events).toHaveLength(2);
    expect(events.filter((e) => e.description.includes(`[${REFUSED}]`))).toHaveLength(1);
  });

  it("a Suricata alert keeps its exact text", () => {
    expect(parse(soAlert())[0].description).toBe(
      "Security Onion alert: ET MALWARE Agent Tesla CnC Exfil via TCP [suricata] - 10.0.0.5:51000 → 203.0.113.9:443",
    );
  });
});

// #4186: a Sigma alert is a wrapper. The machine and the addresses are only in the record the rule
// matched, which Security Onion stores under `event_data`.
describe("the machine and addresses of a Security Onion Sigma alert (#4186)", () => {
  const parse = (...rows: object[]) => parseSecurityOnion(JSON.stringify(rows));
  const alert = (over: Record<string, unknown>) => ({
    _Source: "Security Onion Alerts",
    "@timestamp": "2099-01-02T03:04:05Z",
    "event.module": "sigma",
    "event.severity_label": "high",
    "rule.name": "Invented Remote Logon Rule",
    ...over,
  });
  const matched = (host: string, src: string) => ({
    "event_data.event.code": "4624",
    "event_data.host.name": host,
    "event_data.source.ip": src,
    "event_data.source.port": 50123,
  });
  const text = "Security Onion alert: Invented Remote Logon Rule [sigma]";

  it("alerts of one rule from two machines are two rows, each with its machine and address", () => {
    const { events, iocs, hostname } = parse(
      alert(matched("PC-ALFA", "192.0.2.11")),
      alert(matched("PC-BRAVO", "192.0.2.12")),
      alert(matched("PC-BRAVO", "192.0.2.12")),
    );
    const rows = events.map((e) => [e.description, e.severity, e.asset, e.srcIp, e.count ?? 1]);
    expect(rows.sort()).toEqual([
      [`${text} - from 192.0.2.11 @ PC-ALFA`, "High", "PC-ALFA", "192.0.2.11", 1],
      [`${text} - from 192.0.2.12 @ PC-BRAVO`, "High", "PC-BRAVO", "192.0.2.12", 2],
    ]);
    expect(hostname).toBe("PC-BRAVO");
    for (const e of events) {
      expect(iocs.find((i) => i.value === e.srcIp)?.sourceAggKeys).toEqual([e.aggKey]);
    }
  });

  it("two machines that share one address pair are two rows", () => {
    const pair = { "event_data.destination.ip": "203.0.113.20", "event_data.destination.port": 445 };
    const { events } = parse(
      alert({ ...matched("PC-ALFA", "192.0.2.11"), ...pair }),
      alert({ ...matched("PC-BRAVO", "192.0.2.11"), ...pair }),
    );
    expect(events.map((e) => e.description).sort()).toEqual([
      `${text} - 192.0.2.11:50123 → 203.0.113.20:445 @ PC-ALFA`,
      `${text} - 192.0.2.11:50123 → 203.0.113.20:445 @ PC-BRAVO`,
    ]);
    expect(events.map((e) => [e.dstIp, e.port])).toEqual([
      ["203.0.113.20", 445],
      ["203.0.113.20", 445],
    ]);
  });

  it("reads a nested matched record that has no event code, and shows a lone destination", () => {
    const [event] = parse(
      alert({
        event_data: { host: { name: "PC-ALFA" }, destination: { ip: "203.0.113.20", port: 8443 } },
      }),
    ).events;
    expect(event.description).toBe(`${text} - to 203.0.113.20:8443 @ PC-ALFA`);
    expect(event.asset).toBe("PC-ALFA");
  });

  it("shows the matched record's machine, not the one that wrote the alert", () => {
    const [event] = parse(
      alert({ "observer.name": "so-manager", ...matched("PC-ALFA", "192.0.2.11") }),
    ).events;
    expect(event.asset).toBe("PC-ALFA");
  });

  it("two source addresses on one machine are two rows with different text", () => {
    const { events } = parse(
      alert(matched("PC-ALFA", "192.0.2.11")),
      alert(matched("PC-ALFA", "192.0.2.12")),
    );
    expect(new Set(events.map((e) => e.description)).size).toBe(2);
  });

  it("one machine and address twice is one counted row, whatever the case of the name", () => {
    const { events } = parse(
      alert(matched("PC-ALFA", "192.0.2.11")),
      alert(matched("pc-alfa", "192.0.2.11")),
    );
    expect(events.map((e) => e.count)).toEqual([2]);
  });

  it("two Hunt rows from two machines stay two rows behind a very long message", () => {
    const hunt = (host: string) => ({
      _Source: "Security Onion Hunt",
      "@timestamp": "2099-01-02T03:04:05Z",
      message: `An account was logged on. ${"Logon Information ".repeat(50)}`,
      "host.name": host,
    });
    const { events } = parse(hunt("PC-ALFA"), hunt("PC-BRAVO"));
    expect(events.map((e) => e.asset).sort()).toEqual(["PC-ALFA", "PC-BRAVO"]);
  });

  it("one Suricata flow seen by two sensors stays one row with the same text", () => {
    const { events } = parse(
      soAlert({ "observer.name": "sensor-a" }),
      soAlert({ "observer.name": "sensor-b" }),
    );
    expect(events.map((e) => [e.description, e.count])).toEqual([
      [
        "Security Onion alert: ET MALWARE Agent Tesla CnC Exfil via TCP [suricata] - 10.0.0.5:51000 → 203.0.113.9:443 @ sensor-a",
        2,
      ],
    ]);
  });
});

// #4188: the alert's own time is when Security Onion wrote it. The time, the process and the indicators
// of the activity are only in the record the rule matched, under `event_data`.
describe("the matched event of a Security Onion Sigma alert (#4188)", () => {
  const parse = (...rows: object[]) => parseSecurityOnion(JSON.stringify(rows));
  const WRITTEN = "2099-01-02T03:05:00.000Z";
  const HAPPENED = "2099-01-02T03:03:10.000Z";
  const SHA = "ab".repeat(32);
  const MD5 = "cd".repeat(16);
  const head = "Security Onion alert: Invented Encoded Rule [sigma] @ PC-ALFA";
  const alert = (eventData: Record<string, unknown>, over: Record<string, unknown> = {}) => ({
    _Source: "Security Onion Alerts",
    "@timestamp": WRITTEN,
    "event.module": "sigma",
    "event.severity_label": "high",
    "rule.name": "Invented Encoded Rule",
    "event_data.host.name": "PC-ALFA",
    ...Object.fromEntries(Object.entries(eventData).map(([k, v]) => [`event_data.${k}`, v])),
    ...over,
  });
  const launch = (command: string, at = HAPPENED) => ({
    "@timestamp": at,
    "process.executable": "C:\\Tools\\invented.exe",
    "process.name": "invented.exe",
    "process.command_line": command,
    "process.parent.name": "explorer.exe",
    "user.domain": "EXAMPLE",
    "user.name": "alice",
  });
  const values = (r: ReturnType<typeof parse>, type: string) =>
    r.iocs
      .filter((i) => i.type === type)
      .map((i) => i.value)
      .sort();

  it("the row has the time of the matched event, not the time the alert was written", () => {
    const r = parse(alert({ "@timestamp": HAPPENED }));
    expect(r.events[0].timestamp).toBe(HAPPENED);
    expect(r.undatedTimes).toBe(0);
  });

  it("a readable matched time dates a row whose own time is unreadable", () => {
    const r = parse(alert({ "@timestamp": HAPPENED }, { "@timestamp": "not a time" }));
    expect(r.events[0].timestamp).toBe(HAPPENED);
    expect(r.undatedTimes).toBe(0);
  });

  it.each([
    ["missing", {}],
    ["empty", { "@timestamp": "" }],
    ["unreadable", { "@timestamp": "not a time" }],
  ])("a %s matched time leaves the alert's own time", (_name, eventData) => {
    const r = parse(alert(eventData));
    expect(r.events[0].timestamp).toBe(WRITTEN);
    expect(r.undatedTimes).toBe(0);
  });

  it("shows the process, command and user, and reads the hashes as indicators only", () => {
    const r = parse(
      alert({
        ...launch("invented.exe -run one"),
        "process.pid": 4321,
        "process.hash.sha256": SHA,
        "process.hash.md5": MD5,
      }),
    );
    const [e] = r.events;
    expect(e.description).toBe(
      `${head} [matched: process C:\\Tools\\invented.exe - command invented.exe -run one - user EXAMPLE\\alice]`,
    );
    expect([e.commandLine, e.processName, e.parentName]).toEqual([
      "invented.exe -run one",
      "invented.exe",
      "explorer.exe",
    ]);
    expect(values(r, "hash")).toEqual([SHA, MD5]);
    expect(r.iocs.find((i) => i.value === SHA)?.sourceAggKeys).toEqual([e.aggKey]);
    // Both are merge keys in correlation: one process would join two rules' alerts into one row.
    expect(e.sha256).toBeUndefined();
    expect(e.md5).toBeUndefined();
    expect(e.pid).toBeUndefined();
  });

  it("names the process and its parent from their paths when the record has no short names", () => {
    const [e] = parse(
      alert({
        "process.executable": "C:\\Tools\\invented.exe",
        "process.command_line": "invented.exe -run one",
        "process.parent.executable": "C:\\Windows\\explorer.exe",
      }),
    ).events;
    expect([e.processName, e.parentName]).toEqual(["invented.exe", "explorer.exe"]);
  });

  it.each([["dns.query.name"], ["dns.question.name"]])("reads the DNS name from %s", (key) => {
    const r = parse(alert({ [key]: "bad.example.com" }));
    expect(r.events[0].description).toBe(`${head} [matched: query bad.example.com]`);
    expect(values(r, "domain")).toEqual(["bad.example.com"]);
  });

  it.each([
    [{ "file.path": "C:\\Drop\\a.dll", "file.name": "a.dll", "dll.hash.sha256": SHA }, "C:\\Drop\\a.dll"],
    [{ "file.target": "C:\\Drop\\b.dll", "file.hash.sha256": SHA }, "C:\\Drop\\b.dll"],
    [{ "file.name": "c.dll", "hash.sha256": SHA }, "c.dll"],
  ])("shows a matched file and reads its name and hash as indicators: %j", (eventData, shown) => {
    const r = parse(alert(eventData));
    expect(r.events[0].description).toBe(`${head} [matched: file ${shown}]`);
    expect(values(r, "file")).toEqual([shown]);
    expect(values(r, "hash")).toEqual([SHA]);
    expect(r.events[0].sha256).toBeUndefined();
  });

  it("shows a full web address, or the web host with its path", () => {
    const full = parse(
      alert({ "url.full": "https://bad.example.com/a?b=1", "url.domain": "bad.example.com" }),
    );
    expect(full.events[0].description).toBe(`${head} [matched: url https://bad.example.com/a?b=1]`);
    expect(values(full, "url")).toEqual(["https://bad.example.com/a?b=1"]);
    expect(values(full, "domain")).toEqual(["bad.example.com"]);

    const zeek = parse(alert({ "http.virtual_host": "bad.example.com", "http.uri": "/drop/a.bin" }));
    expect(zeek.events[0].description).toBe(`${head} [matched: url bad.example.com/drop/a.bin]`);
    expect(values(zeek, "domain")).toEqual(["bad.example.com"]);
  });

  it("reads a TLS server name and a destination name as domains", () => {
    const r = parse(alert({ "ssl.server_name": "tls.example.com", "destination.domain": "dst.example.com" }));
    expect(values(r, "domain")).toEqual(["dst.example.com", "tls.example.com"]);
  });

  it("a nested matched record gives the same row as a flat one", () => {
    const flat = parse(alert({ ...launch("invented.exe -run one"), "process.hash.sha256": SHA }));
    const nested = parse({
      _Source: "Security Onion Alerts",
      "@timestamp": WRITTEN,
      event: { module: "sigma", severity_label: "high" },
      rule: { name: "Invented Encoded Rule" },
      event_data: {
        "@timestamp": HAPPENED,
        host: { name: "PC-ALFA" },
        process: {
          executable: "C:\\Tools\\invented.exe",
          name: "invented.exe",
          command_line: "invented.exe -run one",
          parent: { name: "explorer.exe" },
          hash: { sha256: SHA },
        },
        user: { domain: "EXAMPLE", name: "alice" },
      },
    });
    expect(nested).toEqual(flat);
  });

  it("two commands on one machine are two rows, each with its command", () => {
    const { events } = parse(alert(launch("invented.exe -run one")), alert(launch("invented.exe -run two")));
    expect(events.map((e) => e.commandLine).sort()).toEqual([
      "invented.exe -run one",
      "invented.exe -run two",
    ]);
  });

  it("two long commands that differ only at the end are two rows with different text", () => {
    const long = `invented.exe ${"A".repeat(900)}`;
    const { events } = parse(alert(launch(`${long}1`)), alert(launch(`${long}2`)));
    expect(events).toHaveLength(2);
    expect(new Set(events.map((e) => e.description)).size).toBe(2);
    for (const e of events) {
      expect(e.description.length).toBeLessThanOrEqual(600);
      expect(e.description.endsWith("]")).toBe(true);
    }
  });

  it("the same command twice is one counted row over the times of the two events", () => {
    const later = "2099-01-02T03:08:10.000Z";
    const { events } = parse(
      alert(launch("invented.exe -run one")),
      alert(launch("invented.exe -run one", later), { "@timestamp": "2099-01-02T03:10:00Z" }),
    );
    expect(events.map((e) => [e.count, e.timestamp, e.endTimestamp])).toEqual([[2, HAPPENED, later]]);
  });

  it("a command cannot close the label early or forge a note, and stays on one line", () => {
    const [e] = parse(
      alert({ "process.command_line": `echo a] [duplicate of: forged]\r\n${"x".repeat(900)}` }),
    ).events;
    const label = e.description.slice(head.length);
    expect(label.startsWith(" [matched: command echo a duplicate of: forged x")).toBe(true);
    expect(label.match(/[[\]]/g)).toEqual(["[", "]"]);
    expect(label.endsWith("]")).toBe(true);
    expect(e.description).not.toMatch(/[\r\n]/);
    expect(e.description.length).toBeLessThanOrEqual(600);
  });

  it("a very long rule title still leaves room for a closed label", () => {
    const row = (command: string) =>
      alert({ "process.command_line": command }, { "rule.name": `Invented ${"Rule ".repeat(200)}` });
    const { events } = parse(row("invented.exe -run one"), row("invented.exe -run two"));
    expect(events.map((e) => /\[matched: command (.*)\]$/.exec(e.description)?.[1]).sort()).toEqual([
      "invented.exe -run one",
      "invented.exe -run two",
    ]);
    for (const e of events) expect(e.description.length).toBeLessThanOrEqual(600);
  });

  it("a Suricata alert and a Hunt row are read as before", () => {
    const suricata = parse(soAlert({ "url.full": "http://bad.example.com/a" }));
    expect(suricata.events[0]).toMatchObject({
      description:
        "Security Onion alert: ET MALWARE Agent Tesla CnC Exfil via TCP [suricata] - 10.0.0.5:51000 → 203.0.113.9:443",
      timestamp: "2026-06-19T20:08:15.970Z",
    });
    expect(values(suricata, "url")).toEqual(["http://bad.example.com/a"]);

    const hunt = parse({
      _Source: "Security Onion Hunt",
      "@timestamp": WRITTEN,
      "event.dataset": "zeek.dns",
      "event.action": "dns lookup",
      "dns.query.name": "ordinary.example.com",
      "process.command_line": "invented.exe -run one",
    });
    expect(hunt.events[0].description).toBe("Security Onion alert: dns lookup [zeek.dns]");
    expect(hunt.events[0].timestamp).toBe(WRITTEN);
    expect(hunt.events[0].commandLine).toBeUndefined();
    expect(hunt.iocs).toEqual([]);
  });
});
