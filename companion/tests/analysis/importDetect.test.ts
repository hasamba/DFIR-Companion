import { describe, it, expect } from "vitest";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { detectImportKind, detectImportKindEx } from "../../src/analysis/importDetect.js";
import { detectImportWithCustom } from "../../src/analysis/importDecision.js";
import { buildImporter } from "../../src/analysis/declarativeImporter.js";
import { EXAMPLE_IMPORTER_SPEC, parseImporterSpec } from "../../src/analysis/importerSpec.js";
import { accessRow, blobRecord, diagWafRow, jsonl, wafRow } from "../helpers/appGatewayFixtures.js";

const j = (o: unknown): string => JSON.stringify(o);
const ndjson = (...o: unknown[]): string => o.map((x) => JSON.stringify(x)).join("\n");

describe("detectImportKind — JSON formats", () => {
  it("ecar: EDR Common Activity Record NDJSON (not siem/network)", () => {
    expect(
      detectImportKind(
        "ecar.json",
        ndjson({
          timestamp_ms: 1715688049745,
          hostname: "WEB-BO-01",
          object: "FLOW",
          action: "CONNECT",
          properties: { src_ip: "1.2.3.4", dst_ip: "10.44.30.10" },
        }),
      ),
    ).toBe("ecar");
    expect(
      detectImportKind(
        "ecar.json",
        j([
          {
            timestamp_ms: 1715688049745,
            hostname: "WEB-BO-01",
            object: "PROCESS",
            action: "CREATE",
            properties: { command_line: "id" },
          },
        ]),
      ),
    ).toBe("ecar");
  });

  it("snort: fast-alert log (not generic log)", () => {
    const log = [
      "05/14-12:26:09.500 [**] [1:2009714:9] ET WEB_SERVER Possible SQL Injection [**] [Classification: web-application-attack] [Priority: 1] {TCP} 145.78.103.167:60278 -> 45.83.220.5:80",
      "05/14-12:08:14.605 [**] [1:366:1] PROTOCOL-ICMP PING [**] [Classification: icmp-event] [Priority: 3] {ICMP} 37.75.195.175 -> 45.83.220.5",
    ].join("\n");
    expect(detectImportKind("snort_alert.log", log)).toBe("snort");
  });

  it("memory: PE-sieve JSON report (#933 item 15)", () => {
    expect(
      detectImportKind(
        "pe-sieve-report.json",
        j({ pid: 1234, scanned: { total: 1, modified: { total: 0 } }, scans: [] }),
      ),
    ).toBe("memory");
  });

  it("sandbox: CAPE report.json", () => {
    expect(
      detectImportKind("report.json", j({ info: { id: 1 }, target: { file: {} }, signatures: [] })),
    ).toBe("sandbox");
  });
  it("sandbox: Falcon summary", () => {
    expect(detectImportKind("summary.json", j({ verdict: "malicious", threat_score: 90, sha256: "x" }))).toBe(
      "sandbox",
    );
  });
  it("aws: CloudTrail { Records: [...] }", () => {
    expect(
      detectImportKind(
        "ct.json",
        j({ Records: [{ eventName: "RunInstances", eventSource: "ec2.amazonaws.com" }] }),
      ),
    ).toBe("aws");
  });
  it("cloud: GCP protoPayload", () => {
    expect(
      detectImportKind(
        "gcp.json",
        j([{ protoPayload: { methodName: "x" }, logName: "projects/p/logs/cloudaudit.googleapis.com" }]),
      ),
    ).toBe("cloud");
  });
  it("cloud: Azure activity", () => {
    expect(
      detectImportKind("az.json", j([{ operationName: { value: "Microsoft.X/write" }, caller: "a@b.com" }])),
    ).toBe("cloud");
  });
  // #931 item 4: a Storage diagnostic-log record also satisfies the Activity Log check
  // (operationName + resourceId) — it MUST detect as the more specific kind, not "cloud", or it
  // silently mis-routes to the generic Activity Log importer.
  it("azurestoragelog: Storage diagnostic log record, not the generic Activity Log", () => {
    expect(
      detectImportKind(
        "storage.json",
        j([
          {
            time: "2024-01-01T00:00:00Z",
            resourceId: "/subscriptions/x/storageAccounts/a1/blobServices/default",
            category: "StorageRead",
            operationName: "GetBlob",
            identity: { type: "OAuth" },
          },
        ]),
      ),
    ).toBe("azurestoragelog");
  });
  // #3692: App Gateway access/WAF logs — a JSON Lines Log Analytics export (the issue's shape), a
  // legacy AzureDiagnostics row (which the Activity check would otherwise claim) and the
  // diagnostic-settings export wrapped in `records`.
  it("azureappgateway: AGWAccessLogs / AGWFirewallLogs JSON Lines and the legacy shapes", () => {
    expect(detectImportKind("AGWAccessLogs.jsonl", jsonl([accessRow(1), accessRow(2)]))).toBe(
      "azureappgateway",
    );
    expect(detectImportKind("AGWFirewallLogs.jsonl", jsonl([wafRow(1)]))).toBe("azureappgateway");
    expect(detectImportKind("AzureDiagnostics.json", j([diagWafRow(1)]))).toBe("azureappgateway");
    expect(detectImportKind("PT1H.json", JSON.stringify({ records: [blobRecord("access", 1)] }))).toBe(
      "azureappgateway",
    );
  });
  it("awsflowlog: default (v2) VPC Flow Log line", () => {
    const line =
      "2 123456789010 eni-1235b8ca 172.31.16.139 203.0.113.10 20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK";
    expect(detectImportKind("flowlogs.txt", line)).toBe("awsflowlog");
  });
  it("bulkextractorurl: a bulk_extractor url.txt feature file", () => {
    const text = [
      "# BULK_EXTRACTOR-Version: 2.0.0",
      "# Feature-Recorder: url",
      "48198832\thttps://example.com/path\tcontext here",
    ].join("\n");
    expect(detectImportKind("url.txt", text)).toBe("bulkextractorurl");
  });
  it("flossresult: a FLOSS -j results document", () => {
    const text = JSON.stringify({
      metadata: { file_path: "/samples/m.exe", version: "2.2.0" },
      strings: { decoded_strings: [{ string: "x", address: 1, decoded_at: 1, decoding_routine: 1 }] },
    });
    expect(detectImportKind("floss.json", text)).toBe("flossresult");
  });
  it("caparesult: a capa -j static results document", () => {
    const text = JSON.stringify({
      meta: {
        flavor: "static",
        sample: { md5: "a", sha1: "b", sha256: "c", path: "/samples/m.exe" },
      },
      rules: {},
    });
    expect(detectImportKind("capa.json", text)).toBe("caparesult");
  });
  it("olevbaresult: an olevba -j VBA/OLE macro static-analysis results document", () => {
    const text = JSON.stringify([
      { type: "MetaInformation", script_name: "olevba", version: "0.60.2" },
      { type: "OLE", file: "sample.doc", json_conversion_successful: true, macros: [], analysis: [] },
    ]);
    expect(detectImportKind("olevba.json", text)).toBe("olevbaresult");
  });
  it("mobsfpermission: a MobSF Android static-analysis report", () => {
    const text = JSON.stringify({
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      package_name: "com.example.sample",
      apkid: {},
      permissions: { "android.permission.CAMERA": { status: "dangerous", info: "i", description: "d" } },
    });
    expect(detectImportKind("mobsf.json", text)).toBe("mobsfpermission");
  });
  it("exporterflow: an nfdump -o ndjson exporter flow record", () => {
    const text = JSON.stringify({
      first: "2026-01-01T00:00:00.000",
      last: "2026-01-01T00:00:05.000",
      received: "2026-01-01T00:05:00.000",
      proto: 6,
      src4_addr: "10.0.0.5",
      dst4_addr: "203.0.113.9",
      in_bytes: 1000,
      in_packets: 10,
      export_sysid: 1,
    });
    expect(detectImportKind("flows.ndjson", text)).toBe("exporterflow");
  });
  it("sqliterowstate: a sqlite-dissect per-table commit-history CSV", () => {
    const text =
      '"File Source","Version","Page Version","Cell Source","Page Number","Location","Operation","File Offset","Row ID","body"\n' +
      '"DATABASE","0","0","B-Tree","3","0","Added","4096","1","hello"';
    expect(detectImportKind("history_message.csv", text)).toBe("sqliterowstate");
  });
  it("macfsevent: FSEventsParser's real All_FSEVENTS.tsv header", () => {
    const text =
      "id\tnode_id\tfs_uid\tfullpath\ttype\tflags\tapprox_dates_plus_minus_one_day\tsource\tsource_modified_time\n" +
      "1\t2\t3\tUsers/a/b.txt\tFileEvent;\tCreated;\t2024.03.15\t/src/0000\t2024-03-15T00:00:00Z";
    expect(detectImportKind("All_FSEVENTS.tsv", text)).toBe("macfsevent");
  });
  it("macspotlightusage: a mac_apt Spotlight store-item CSV", () => {
    const text =
      "ID,Date_Updated,kMDItemUseCount,kMDItemLastUsedDate\n1001,2024-03-01T00:00:00Z,3,2024-03-10T00:00:00Z";
    expect(detectImportKind("Spotlight.csv", text)).toBe("macspotlightusage");
  });
  it("m365: Unified Audit Log JSON", () => {
    expect(
      detectImportKind(
        "ual.json",
        j([{ Operation: "New-InboxRule", Workload: "Exchange", AuditData: "{}" }]),
      ),
    ).toBe("m365");
  });
  it("m365: Entra sign-in", () => {
    expect(
      detectImportKind(
        "signin.json",
        j([{ userPrincipalName: "u@x.com", status: { errorCode: 0 }, appDisplayName: "X" }]),
      ),
    ).toBe("m365");
  });
  it("okta: system log with eventType + published + actor", () => {
    expect(
      detectImportKind(
        "okta.json",
        j([
          {
            eventType: "user.session.start",
            published: "2026-05-02T10:00:00.000Z",
            actor: { alternateId: "jdoe@example.invalid" },
            outcome: { result: "SUCCESS" },
          },
        ]),
      ),
    ).toBe("okta");
  });
  it("okta: an eventType/published pair without an Okta envelope is not claimed", () => {
    expect(detectImportKind("other.json", j([{ eventType: "something", published: "2026-05-02" }]))).not.toBe(
      "okta",
    );
  });
  it("mdehunting: Defender advanced-hunting row (Timestamp + ActionType + DeviceName) (#2097)", () => {
    expect(
      detectImportKind(
        "Microsoft365DefenderEvents.json",
        j([{ Timestamp: "2026-01-02T00:00:00Z", ActionType: "LdapSearch", DeviceName: "h1.example.test" }]),
      ),
    ).toBe("mdehunting");
  });
  it("mdehunting: a bare Timestamp + ActionType pair is not claimed (#2097)", () => {
    expect(detectImportKind("x.json", j([{ Timestamp: "2026-01-02T00:00:00Z", ActionType: "X" }]))).not.toBe(
      "mdehunting",
    );
  });
  it("sentinellinux: Sentinel Syslog table row (SyslogMessage + Facility + HostName) (#2098)", () => {
    const row = {
      TimeGenerated: "2022-05-11T18:10:21.997Z",
      Computer: "host-a",
      HostName: "host-a",
      Facility: "user",
      SeverityLevel: "info",
      ProcessName: "auoms",
      SyslogMessage: 'type=AUOMS_EXECVE audit(1652292621.986:1): cmdline="whoami"',
      Type: "Syslog",
    };
    expect(detectImportKind("syslog.json", j([row]))).toBe("sentinellinux");
  });
  it("sentinellinux: VMConnection row (Direction + ProcessName + DestinationIp + port) (#2098)", () => {
    const row = {
      TimeGenerated: "2022-05-11T18:09:38.868Z",
      Computer: "host-a",
      Direction: "outbound",
      ProcessName: "java",
      SourceIp: "192.0.2.5",
      DestinationIp: "192.0.2.6",
      DestinationPort: 1389,
      Protocol: "tcp",
      Type: "VMConnection",
    };
    expect(detectImportKind("vmconnection.json", j([row]))).toBe("sentinellinux");
  });
  it("sentinellinux: a bare SyslogMessage without Facility is not claimed (#2098)", () => {
    expect(
      detectImportKind("x.json", j([{ TimeGenerated: "2022-05-11T18:09:38Z", SyslogMessage: "hi" }])),
    ).not.toBe("sentinellinux");
  });
  it("gws: Admin SDK Reports activity", () => {
    expect(
      detectImportKind(
        "gws.json",
        j({
          items: [
            {
              kind: "admin#reports#activity",
              id: { time: "2026-05-02T10:00:00.000Z", applicationName: "login" },
              actor: { email: "jdoe@example.invalid" },
              events: [{ type: "login", name: "login_success" }],
            },
          ],
        }),
      ),
    ).toBe("gws");
  });
  describe("gws: activities saved outside the API list (#4200)", () => {
    const activity = (app: string, name: string) => ({
      kind: "admin#reports#activity",
      id: { time: "2026-05-02T10:00:00.000Z", uniqueQualifier: "7", applicationName: app },
      actor: { email: "jdoe@example.com" },
      events: [{ type: app, name, parameters: [{ name: "note", value: "x" }] }],
    });
    const rows = [
      activity("login", "suspicious_login"),
      activity("admin", "ASSIGN_ROLE"),
      activity("drive", "download"),
      activity("token", "authorize"),
    ];
    const pretty = (r: unknown) => JSON.stringify(r, null, 2);

    // The detector reads the first record only.
    it.each(rows.map((r, i) => [r.id.applicationName, [...rows.slice(i), ...rows.slice(0, i)]] as const))(
      "one per line, one after another, and alone, with a %s record first",
      (_app, ordered) => {
        expect(detectImportKind("audit.json", ordered.map(j).join("\n"))).toBe("gws");
        expect(detectImportKind("audit.json", ordered.map(pretty).join("\n"))).toBe("gws");
        expect(detectImportKind("audit.json", j(ordered[0]))).toBe("gws");
        expect(detectImportKind("audit.json", pretty(ordered[0]))).toBe("gws");
      },
    );
    it("another product's object with an events list is still generic", () => {
      const other = { id: "batch-1", events: [{ type: "login", name: "suspicious_login" }] };
      expect(detectImportKind("audit.json", j(other))).toBe("siem");
      expect(detectImportKind("audit.json", j({ ...other, id: { time: "2026-05-02T10:00:00Z" } }))).toBe(
        "siem",
      );
    });
    it("API pages one after another, whatever the first page holds (#4206)", () => {
      const page = (...items: unknown[]) => ({ kind: "admin#reports#activities", etag: "e", items });
      const noItems = { kind: "admin#reports#activities", etag: "e" };
      const full = [page(rows[0], rows[1]), page(rows[2])];
      for (const pages of [full, [noItems, ...full], [page(), ...full]]) {
        expect(detectImportKind("audit.json", pages.map(j).join("\n"))).toBe("gws");
        expect(detectImportKind("audit.json", pages.map(pretty).join("\n"))).toBe("gws");
      }
    });
    it("another product's pages are still generic (#4206)", () => {
      const pods = { kind: "PodList", items: [{ metadata: { name: "pod-1" } }] };
      expect(detectImportKind("pods.json", [pods, pods].map(j).join("\n"))).toBe("siem");
    });
  });
  it("chainsaw: hunt output with document+rule", () => {
    expect(
      detectImportKind(
        "cs.json",
        j([{ group: "Sigma", document: { data: { Event: { System: {} } } }, rule: { name: "x" } }]),
      ),
    ).toBe("chainsaw");
  });
  it("chainsaw: raw evtx_dump { Event: { System } }", () => {
    expect(detectImportKind("evtx.json", ndjson({ Event: { System: { EventID: 1 }, EventData: {} } }))).toBe(
      "chainsaw",
    );
  });
  it("chainsaw: flat Sigma-mapping JSON (Velociraptor-shelled-out shape)", () => {
    expect(
      detectImportKind(
        "cs_flat.json",
        ndjson({
          EventTime: "2025-12-05T02:43:41Z",
          Detection: "Uncommon New Firewall Rule Added",
          Severity: "medium",
          "Rule Group": "Sigma",
          Computer: "WIN-01",
          Channel: "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
          EventID: 2097,
          SystemData: { EventID: 2097 },
          EventData: { RuleName: "x" },
          Authors: ["frack113"],
        }),
      ),
    ).toBe("chainsaw");
  });
  it("velociraptor: _Source-tagged rows", () => {
    expect(
      detectImportKind(
        "vr.json",
        ndjson({ _Source: "Windows.EventLogs.Evtx", System: { EventID: 1 }, EventData: {} }),
      ),
    ).toBe("velociraptor");
  });
  it("velociraptor: artifact map", () => {
    expect(detectImportKind("vr.json", j({ "Windows.Detection.Yara.Glob": [{ Rule: "x" }] }))).toBe(
      "velociraptor",
    );
  });
  it("velociraptor: Elastic-indexed push (artifact_* index / flattened Detection.* keys)", () => {
    expect(
      detectImportKind(
        "elastic.json",
        j([
          {
            _index: "artifact_detectraptor_windows_detection_mft",
            "@timestamp": "t",
            "Detection.StringHit": "PsExec.exe",
            "Artifact.keyword": "X",
          },
        ]),
      ),
    ).toBe("velociraptor");
    // No artifact_ index, but flattened Detection.* keys still mark it Velociraptor.
    expect(
      detectImportKind(
        "e.json",
        j([{ _index: "logs-foo", "Detection.StringHit": "x", "Artifact.keyword": "Y" }]),
      ),
    ).toBe("velociraptor");
  });
  it("NOT velociraptor: an Elasticsearch hit wrapper (`_source` object) is SIEM, not a `_Source` stamp (#1022)", () => {
    // Velociraptor's marker is `_Source`: a STRING naming the artifact. Elastic's `_source` is the hit
    // wrapper: an OBJECT holding the document. Same letters, different key, different meaning — the
    // case-insensitive lookup used to let the wrapper claim the file for Velociraptor.
    const hit = (event_id: number) => ({
      _index: "winlogbeat-7.10",
      _id: "abc",
      _source: {
        "@timestamp": "2017-03-20T06:33:40Z",
        log_name: "Security",
        computer_name: "DC1",
        event_id,
        event_data: { TargetUserName: "martin", LogonType: "3" },
      },
    });
    // Kibana table export, ES search response, bare hit array — every wrapper the SIEM importer reads.
    expect(detectImportKind("elastic.json", j({ data: [hit(4624), hit(4634)] }))).toBe("siem");
    expect(detectImportKind("search.json", j({ hits: { hits: [hit(4624)] } }))).toBe("siem");
    expect(detectImportKind("hits.json", j([hit(4624)]))).toBe("siem");
    // The real stamp still wins: a string `_Source` naming the artifact.
    expect(
      detectImportKind("vr.json", j([{ _Source: "Windows.System.Pslist", Name: "x.exe", Pid: 1, Ppid: 0 }])),
    ).toBe("velociraptor");
  });
  it("NOT velociraptor: a non-artifact Elastic index (MemProcFS mp_timeline) stays SIEM", () => {
    expect(
      detectImportKind(
        "mp.json",
        j([{ _index: "mp_timeline", "@timestamp": "t", desc: "x", action: "MOD", type: "REG" }]),
      ),
    ).toBe("siem");
  });
  it("securityonion: extension push (_Source 'Security Onion …') wins over the velociraptor _Source rule", () => {
    expect(
      detectImportKind(
        "so.json",
        j([
          {
            _id: "1",
            _index: "so:.ds-logs-suricata-so-2026.06.19-000001",
            _Source: "Security Onion Alerts",
            "@timestamp": "t",
            "event.module": "suricata",
            "event.severity_label": "high",
            "rule.name": "ET MALWARE x",
          },
        ]),
      ),
    ).toBe("securityonion");
  });
  it("securityonion: raw SOC API export (SO data-stream _index, no _Source stamp)", () => {
    expect(
      detectImportKind(
        "so.json",
        j([
          {
            _index: ".ds-logs-suricata-so-2026.06.19-000001",
            "@timestamp": "t",
            "event.module": "suricata",
            "rule.name": "ET SCAN x",
          },
        ]),
      ),
    ).toBe("securityonion");
  });
  it("NOT securityonion: a generic Elastic alert without SO markers stays SIEM", () => {
    expect(
      detectImportKind(
        "e.json",
        j([{ _index: "logs-generic", "@timestamp": "t", "rule.name": "x", message: "y" }]),
      ),
    ).toBe("siem");
  });
  it("securityonion: SO bundled-Kibana push (ECS event.severity_label, no top-level event_type)", () => {
    // The real shape pushed by the elastic adapter from SO's Kibana: flattened ECS dotted keys, the
    // raw eve only inside a `message` string. event.severity_label is the Security Onion tell.
    expect(
      detectImportKind(
        "elastic.json",
        j([
          {
            _id: "OHjM",
            _index: ".ds-logs-import-so-2026.06.07-000001",
            "@timestamp": "t",
            "event.module": "suricata",
            "event.dataset": "suricata.alert",
            "event.severity_label": "high",
            "event.severity": 3,
            "rule.name": "ET MALWARE Agent Tesla CnC Exfil via TCP",
            "source.ip": "10.2.3.101",
            "destination.ip": "162.241.123.75",
            "import.id": "0f42",
            message: '{"event_type":"alert","alert":{"severity":1}}',
          },
        ]),
      ),
    ).toBe("securityonion");
  });
  it("NOT securityonion: a raw Suricata eve.json record still routes to the network importer", () => {
    expect(
      detectImportKind(
        "eve.json",
        j([
          {
            timestamp: "t",
            event_type: "alert",
            src_ip: "10.0.0.1",
            dest_ip: "1.2.3.4",
            alert: { signature: "x", severity: 1 },
          },
        ]),
      ),
    ).toBe("network");
  });
  it("socrates: extension push stamped _Source SO-CRATES (not velociraptor)", () => {
    expect(
      detectImportKind(
        "socrates-1.json",
        j([{ _Source: "SO-CRATES", event_type: "alert", alert: { signature: "ET x" } }]),
      ),
    ).toBe("socrates");
  });
  it("socrates: YARA filealerts record", () => {
    expect(
      detectImportKind(
        "fa.json",
        j([{ event_type: "filealerts", filealerts: { rule_name: "X", sha256: "a" } }]),
      ),
    ).toBe("socrates");
  });
  it("socrates: Sigma alert record", () => {
    expect(
      detectImportKind(
        "sig.json",
        j([{ rule_title: "Suspicious PowerShell", rule_id: "r1", level: "high" }]),
      ),
    ).toBe("socrates");
  });
  it("network: a plain Suricata eve.json alert (no SO-CRATES markers) stays network", () => {
    expect(
      detectImportKind(
        "eve.json",
        j([{ event_type: "alert", src_ip: "1.2.3.4", alert: { signature: "ET x", severity: 1 } }]),
      ),
    ).toBe("network");
  });
  it("siem: a generic Windows event (no SO-CRATES markers) is not claimed by socrates", () => {
    expect(
      detectImportKind(
        "evt.json",
        j([
          {
            EventID: 4624,
            message: "An account was successfully logged on",
            "@timestamp": "2024-01-01T00:00:00Z",
          },
        ]),
      ),
    ).toBe("siem");
  });
  it("hayabusa: json-timeline", () => {
    expect(detectImportKind("hb.json", j([{ Timestamp: "t", RuleTitle: "x", Level: "high" }]))).toBe(
      "hayabusa",
    );
  });
  it("hayabusa: concatenated pretty-printed objects (json-timeline default, no array/commas)", () => {
    const rec = { Timestamp: "t", RuleTitle: "x", Level: "high", Computer: "h", EventID: 1 };
    const pretty = JSON.stringify(rec, null, 4);
    expect(detectImportKind("timeline.json", `${pretty}\n${pretty}\n`)).toBe("hayabusa");
  });
  it("hayabusa: Velociraptor Windows.Hayabusa.Rules variant (Title+Level+Channel, no RuleTitle/Mitre)", () => {
    // Content match wins even though the filename also looks like a Velociraptor export.
    const row = {
      Timestamp: "t",
      Computer: "WIN11",
      Channel: "Microsoft-Windows-Sysmon/Operational",
      EID: 1,
      Level: "high",
      Title: "Possible LOLBIN",
      RecordID: 9,
      Details: "Proc: x",
    };
    expect(detectImportKind("Velociraptor-Windows.Hayabusa.Rules-sample.json", ndjson(row))).toBe("hayabusa");
  });
  it("hayabusa: Velociraptor artifact-map export routes to the native importer (#1726)", () => {
    const row = {
      Timestamp: "t",
      Computer: "WIN11",
      Channel: "Security",
      EID: 1102,
      Level: "high",
      Title: "Log Cleared",
    };
    const text = JSON.stringify({ "Windows.Hayabusa.Rules": [row] });
    expect(detectImportKind("0004_0002_velo-flow_F.X.H_Windows.Hayabusa.Rules.json", text)).toBe("hayabusa");
  });
  it("velociraptor: artifact-named export with no content signature → filename hint (not 'siem')", () => {
    // Windows.Triage.HighValueMemory rows have no distinctive content keys → generic SIEM fallback,
    // but the Velociraptor-export filename routes them to the Velociraptor importer.
    const mem = {
      ProcessName: "cmd.exe",
      CommandLine: "cmd.exe",
      Pid: 2432,
      FullPath: "x.dmp",
      CrashDump: { sha256: "a".repeat(64) },
    };
    expect(detectImportKind("Velociraptor-Windows.Triage.HighValueMemory-sample.json", ndjson(mem))).toBe(
      "velociraptor",
    );
    // Same content under a non-Velociraptor name has no signal → stays the SIEM catch-all.
    expect(detectImportKind("dump.json", ndjson(mem))).toBe("siem");
  });
  it("network: Suricata eve.json", () => {
    expect(detectImportKind("eve.json", ndjson({ event_type: "alert", alert: { signature: "x" } }))).toBe(
      "network",
    );
  });
  it("network: Zeek json", () => {
    expect(detectImportKind("conn.json", ndjson({ _path: "notice", note: "x" }))).toBe("network");
  });
  it("network: Zeek PER-STREAM json with no _path (conn/dns/files/x509) — #197", () => {
    expect(
      detectImportKind(
        "conn.json",
        ndjson({
          ts: 1710770402.0,
          uid: "C1",
          "id.orig_h": "10.10.10.5",
          "id.resp_h": "10.0.2.50",
          proto: "tcp",
          conn_state: "S0",
        }),
      ),
    ).toBe("network");
    expect(
      detectImportKind(
        "dns.json",
        ndjson({
          ts: 1710770412.4,
          uid: "C2",
          "id.orig_h": "10.10.20.30",
          query: "cdn.onenote.net",
          qtype_name: "AAAA",
        }),
      ),
    ).toBe("network");
    expect(
      detectImportKind(
        "files.json",
        ndjson({ ts: 1710770420.1, fuid: "F1", mime_type: "application/x-dosexec", sha256: "a".repeat(64) }),
      ),
    ).toBe("network");
    expect(
      detectImportKind(
        "x509.json",
        ndjson({
          ts: 1710770430.2,
          id: "C3",
          fingerprint: "ab:cd",
          "certificate.serial": "01",
          "san.dns": ["x.test"],
        }),
      ),
    ).toBe("network");
  });
  it("NOT network: a plain {ts,message} record (no Zeek key) stays SIEM — #197 guard", () => {
    expect(detectImportKind("e.json", ndjson({ ts: 1710770402, message: "hello world" }))).toBe("siem");
  });
  it("thor: JSON-Lines findings", () => {
    expect(
      detectImportKind(
        "thor.json",
        ndjson({ time: "t", module: "Filescan", level: "Warning", message: "x" }),
      ),
    ).toBe("thor");
  });
  it("siem: Windows event JSON (catch-all)", () => {
    expect(
      detectImportKind("win.json", j({ data: [{ event_id: 4624, log_name: "Security", event_data: {} }] })),
    ).toBe("siem");
  });
  it("cybertriage: timeline JSONL (epoch + timestamp_desc + score)", () => {
    expect(
      detectImportKind(
        "tl.jsonl",
        ndjson({
          epoch_timestamp: 1769593923,
          event_timestamp: "2026-01-28T01:52:03",
          hostName: "win11",
          message: "/x",
          score: "None",
          timestamp_desc: "File Modified",
        }),
      ),
    ).toBe("cybertriage");
  });
  it("cybertriage: claimed ahead of the SIEM message catch-all", () => {
    expect(
      detectImportKind(
        "tl.json",
        j([
          {
            epoch_timestamp: 1769593923,
            message: "/x",
            scoreDescription: "Yara pattern detected",
            timestamp_desc: "Process Created",
          },
        ]),
      ),
    ).toBe("cybertriage");
  });
  it("memory: Volatility 3 pslist array (__children + ImageFileName)", () => {
    expect(
      detectImportKind(
        "pslist.json",
        j([{ __children: [], PID: 4, PPID: 0, ImageFileName: "System", CreateTime: "t" }]),
      ),
    ).toBe("memory");
  });
  it("memory: Volatility 3 netscan (LocalAddr + ForeignAddr)", () => {
    expect(
      detectImportKind(
        "netscan.json",
        j([
          {
            __children: [],
            Proto: "TCPv4",
            LocalAddr: "10.0.0.1",
            ForeignAddr: "8.8.8.8",
            State: "ESTABLISHED",
            PID: 4,
          },
        ]),
      ),
    ).toBe("memory");
  });
  it("memory: Volatility 3 malfind (Protection + Tag)", () => {
    expect(
      detectImportKind(
        "malfind.json",
        j([{ __children: [], PID: 4, Process: "x.exe", Protection: "PAGE_EXECUTE_READWRITE", Tag: "VadS" }]),
      ),
    ).toBe("memory");
  });
  it("memory: combined { plugin: rows } map — claimed ahead of the Velociraptor artifact-map", () => {
    expect(
      detectImportKind("vol.json", j({ "windows.pslist.PsList": [{ PID: 4, ImageFileName: "System" }] })),
    ).toBe("memory");
  });
  it("memory: Rekall JSON statement list", () => {
    expect(
      detectImportKind(
        "rekall.json",
        j([
          ["m", { tool_name: "rekall", plugin: { name: "pslist" } }],
          ["t", [], {}],
          ["r", { _EPROCESS: { name: "System" }, ppid: 0 }],
        ]),
      ),
    ).toBe("memory");
  });
  it("memory: Volatility 3 TEXT/grid renderer (banner + tab-separated header)", () => {
    const txt =
      "Volatility 3 Framework 2.28.0\n\nPID\tProcess\tProtection\tTag\n7352\tSearchHost.exe\tPAGE_EXECUTE_READWRITE\tVadS\t";
    expect(detectImportKind("malfind.txt", txt)).toBe("memory");
  });
  it("memory: MemProcFS findevil report (space-separated finding table)", () => {
    const findevil = [
      "   #    PID Process        Type            Address          Description",
      "-----------------------------------------------------------------------",
      "0000   8684 Velociraptor.e HIGH_ENTROPY    000000c001c00000 Entropy:[8.00]",
      "0004   6416 svchost.exe    YR_HACKTOOL     0000022a7a0b804e Windows_Hacktool_SharpDump_7c17d8b1 [0]",
    ].join("\n");
    expect(detectImportKind("findevil.txt", findevil)).toBe("memory");
  });
  it("memory: MemProcFS timeline_all.csv (Time,Type,Action,PID,Value32,Value64,Text,Pad)", () => {
    const csv =
      'Time,Type,Action,PID,Value32,Value64,Text,Pad\n"2026-06-03 08:57:15",NTFS,MOD,0,0x0,0x233820000,\\1\\Windows\\foo.etl,"  "';
    expect(detectImportKind("timeline_all.csv", csv)).toBe("memory");
  });
  it("memory: MemProcFS findevil.csv (PID,ProcessName,Type,Address,Description)", () => {
    const csv =
      'PID,ProcessName,Type,Address,Description\n6416,svchost.exe,YR_HACKTOOL,0x22a7a0b804e,"Windows_Hacktool_SharpDump_7c17d8b1 [0]"';
    expect(detectImportKind("findevil.csv", csv)).toBe("memory");
  });
  it("memory: MemProcFS yara.csv (MatchIndex,...,MemoryType,MemoryTag,...,ProcessName,...)", () => {
    const csv =
      'MatchIndex,Tags,Description,RuleAuthor,RuleVersion,MemoryType,MemoryTag,MemoryBaseAddress,ObjectAddress,PID,ProcessName,ProcessPath,CommandLine,User,Created,AddressCount,String0,Address0\n0,"","","Elastic Security","","Virtual Memory (VAD)","HEAP-00",22a7a000000,"",6416,svchost.exe,\\path,cmd,SYSTEM,"2026-06-03 08:31:44",1,abc,22a7a0b804e';
    expect(detectImportKind("yara.csv", csv)).toBe("memory");
  });
});

describe("detectImportKind — CSV formats", () => {
  it("kape: Prefetch (PECmd) header", () => {
    expect(
      detectImportKind(
        "pf.csv",
        "SourceFilename,ExecutableName,RunCount,LastRun\nx,Y.EXE,1,2023-01-01 00:00:00",
      ),
    ).toBe("kape");
  });
  it("kape: Amcache header", () => {
    expect(
      detectImportKind("am.csv", "ApplicationName,FullPath,SHA1,FileKeyLastWriteTimestamp\na,c:/x,abc,t"),
    ).toBe("kape");
  });
  it("kape: ShimCache WITH the executed/cacheentryposition discriminator", () => {
    expect(detectImportKind("shim.csv", "Path,LastModifiedTimeUTC,executed\nx,t,true")).toBe("kape");
    expect(detectImportKind("shim2.csv", "Path,LastModifiedTimeUTC,cacheentryposition\nx,t,0")).toBe("kape");
  });
  it("kape: acquisition copylog (#932 item 1) — the full documented header", () => {
    const header =
      "CopiedTimestamp,SourceFile,DestinationFile,FileSize,SourceFileSha1,DeferredCopy,CreatedOnUtc,ModifiedOnUtc,LastAccessedOnUtc,CopyDuration";
    expect(
      detectImportKind("20240501_copylog.csv", `${header}\nt,c:/a,d:/a,1,abc,false,t,t,t,00:00:01`),
    ).toBe("kape");
  });
  it("kape: acquisition skiplog (#932 item 1) — the full documented header, header-only detection matching copylog's own convention", () => {
    expect(
      detectImportKind("20240501_skiplog.csv", "SourceFile,SourceFileSha1,Reason\nc:/a,abc,Excluded"),
    ).toBe("kape");
    // An empty (header-only) skiplog is a valid match too — the Reason vocabulary is validated
    // during the actual scan (kapeAcquisitionLog.test.ts), never at detection time (Codex code
    // review finding #6: sampling rows at detection time rejected a genuinely empty skiplog).
    expect(detectImportKind("20240501_skiplog.csv", "SourceFile,SourceFileSha1,Reason")).toBe("kape");
  });
  it("#28: a generic CSV with only path + lastmodifiedtimeutc (no ShimCache discriminator) falls through to the AI CSV importer, not kape", () => {
    // Previously kapeSig's loose ShimCache branch claimed it as kape; parseKapeCsv found no
    // matching profile and returned 0 events — silently dropping every row. It must reach the AI
    // CSV analyzer (the `csv` fallback) so its rows are actually extracted into the timeline.
    expect(detectImportKind("generic.csv", "path,lastmodifiedtimeutc,extra\n/foo/bar,t,hello")).toBe("csv");
  });
  it("plaso: dynamic header", () => {
    expect(
      detectImportKind(
        "tl.csv",
        "datetime,timestamp_desc,source,message,parser\n2023-01-01T00:00:00+00:00,ctime,FILE,hi,filestat",
      ),
    ).toBe("plaso");
  });
  it("plaso: l2tcsv header", () => {
    expect(
      detectImportKind(
        "tl.csv",
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc\n01/01/2023,00:00:00,UTC,M,FILE,x,t,u,h,s,d",
      ),
    ).toBe("plaso");
  });
  it("hayabusa: csv-timeline header", () => {
    expect(
      detectImportKind(
        "hb.csv",
        "Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details\nt,c,Sec,4625,med,Failed,x",
      ),
    ).toBe("hayabusa");
  });
  it("m365: UAL CSV with AuditData column", () => {
    expect(
      detectImportKind("ual.csv", "RecordType,CreationDate,UserIds,Operations,AuditData\n8,t,u,Op,{}"),
    ).toBe("m365");
  });
  it("cybertriage: timeline CSV header", () => {
    expect(
      detectImportKind(
        "tl.csv",
        "event_timestamp,epoch_timestamp,message,timestamp_description,item_type,threat_level\n2026-01-28T01:52:03,1769593923,/x,File Modified,File,None",
      ),
    ).toBe("cybertriage");
  });
  it("velociraptor: Elastic Discover CSV export of DetectRaptor data", () => {
    const header =
      '"@timestamp",Artifact,"Artifact.keyword","Detection.Name","Detection.StringHit",_index,_Source';
    const row =
      '"May 7, 2026 @ 16:31:04.000",DetectRaptor.Windows.Detection.Amcache,DetectRaptor.Windows.Detection.Amcache,"Execution - PsExec",PsExec.exe,artifact_detectraptor_windows_detection_amcache,"-"';
    expect(detectImportKind("Untitled Discover session.csv", `${header}\n${row}`)).toBe("velociraptor");
  });
  it("csv: a generic Elastic CSV without Velociraptor columns stays the AI CSV importer", () => {
    expect(detectImportKind("e.csv", '"@timestamp",message,_index\nt,hi,logs-app')).toBe("csv");
  });
  it("csv: a generic comma table → AI CSV importer", () => {
    expect(detectImportKind("data.csv", "colA,colB,colC\n1,2,3\n4,5,6")).toBe("csv");
  });

  it("routes a single-column CSV with real depth to the CSV importer, not line-triage", () => {
    // The common shape is an IOC list: one header plus a run of hashes. As `log` it went to AI
    // line-triage and lost the header that says what the values ARE.
    const hashes = ["sha256", ...Array.from({ length: 12 }, (_, i) => `${i}`.repeat(64))].join("\n");
    expect(detectImportKind("iocs.csv", hashes)).toBe("csv");
  });

  it("does NOT claim a deep comma-less LOG as a single-column CSV", () => {
    // detectCsv is the last fallback, so every unrecognized text file reaches it and a comma-less
    // line parses as a one-column row. Depth alone claimed these and ate the first line as a header.
    const stack = Array.from(
      { length: 14 },
      (_, i) => `    at frame${i} (/srv/app/lib/mod${i}.js:${i}:3)`,
    ).join("\n");
    expect(detectImportKind("crash.txt", stack)).toBe("log");
    const tokens = Array.from({ length: 14 }, (_, i) => `worker-${i}-started`).join("\n");
    expect(detectImportKind("worker.log", tokens)).toBe("log"); // whitespace-free, but not a .csv
    const prose = ["Event", ...Array.from({ length: 14 }, (_, i) => `the worker restarted at ${i}:00`)];
    expect(detectImportKind("notes.csv", prose.join("\n"))).toBe("log"); // .csv, but values are prose
  });

  it("leaves a shallow single-column file as 'log'", () => {
    // The row floor is what keeps a scrap of prose out — an accidental single column has no depth.
    expect(detectImportKind("note.csv", "Subject\nthe host was rebuilt on Tuesday")).toBe("log");
  });
});

describe("detectImportKind — email", () => {
  const eml = [
    "Return-Path: <attacker@evil.example>",
    "Received: from mx.evil.example (mx.evil.example [203.0.113.7]) by mail.victim.com",
    "Authentication-Results: mail.victim.com; spf=fail; dkim=fail; dmarc=fail",
    'From: "IT Support" <attacker@evil.example>',
    "To: victim@victim.com",
    "Subject: Urgent: reset your password",
    "Date: Tue, 01 Dec 2017 08:00:00 +0000",
    "Message-ID: <abc@evil.example>",
    "MIME-Version: 1.0",
    "Content-Type: text/plain",
    "",
    "Click http://evil.example/login now.",
  ].join("\n");

  it("email: .eml RFC 822 header block", () => {
    expect(detectImportKind("phish.eml", eml)).toBe("email");
  });
  it("email: filename hint isn't required — content alone suffices", () => {
    expect(detectImportKind("message.txt", eml)).toBe("email");
  });
  it("email: .msg via OLE MAPI stream markers in mangled text", () => {
    const msg = "���__substg1.0_007D001F\x00F\x00r\x00o\x00m\x00:\x00 \x00a@b.com";
    expect(detectImportKind("evidence.msg", msg)).toBe("email");
  });
  it("email: .msg filename alone routes (binary body sniffs as nothing else)", () => {
    expect(detectImportKind("outlook.msg", "garbled binary payload with no markers")).toBe("email");
  });
  it("not email: a syslog with no email-only header stays 'log'", () => {
    expect(detectImportKind("auth.log", "From: someone\nNote: this is not an email\nrandom line")).toBe(
      "log",
    );
  });
});

describe("detectImportKind — Linux evidence sources (#62)", () => {
  it("auditd: raw audit.log / ausearch record format", () => {
    const log =
      'type=SYSCALL msg=audit(1490451217.272:270): arch=c000003e syscall=59 comm="cat" exe="/usr/bin/cat"\ntype=EXECVE msg=audit(1490451217.272:270): argc=2 a0="cat" a1="/etc/shadow"';
    expect(detectImportKind("audit.log", log)).toBe("auditd");
  });
  it("auditd: with ausearch separators / interpreted header", () => {
    const log =
      "----\ntime->Sat Mar 25 13:53:37 2017\ntype=USER_LOGIN msg=audit(1490451217.000:600): pid=1 uid=0 msg='op=login acct=\"root\" res=failed'";
    expect(detectImportKind("ausearch.txt", log)).toBe("auditd");
  });
  it("journald: journalctl -o json (claimed ahead of the SIEM message catch-all)", () => {
    expect(
      detectImportKind(
        "journal.json",
        ndjson({
          __REALTIME_TIMESTAMP: "1717200000000000",
          PRIORITY: "6",
          MESSAGE: "Failed password for root from 1.2.3.4",
          SYSLOG_IDENTIFIER: "sshd",
          _HOSTNAME: "h",
        }),
      ),
    ).toBe("journald");
  });
  it("sysdig: Falco alert JSON", () => {
    expect(
      detectImportKind(
        "falco.json",
        ndjson({
          time: "2024-06-01T00:00:00Z",
          rule: "Terminal shell in container",
          priority: "Warning",
          output: "shell spawned",
          output_fields: {},
        }),
      ),
    ).toBe("sysdig");
  });
  it("sysdig: sysdig -j event JSON (dotted evt.* keys)", () => {
    expect(
      detectImportKind(
        "capture.json",
        ndjson({
          "evt.num": 1,
          "evt.rawtime": 1717200000000000000,
          "proc.name": "curl",
          "evt.type": "connect",
        }),
      ),
    ).toBe("sysdig");
  });
  it("auditd: the readable form of `ausearch -i`, also with node= (#4237)", () => {
    const line = "type=USER_LOGIN msg=audit(03/21/26 08:15:30.250:7001) : pid=9 uid=root res=failed";
    expect(detectImportKind("ausearch.txt", `----\n${line}`)).toBe("auditd");
    expect(detectImportKind("ausearch.txt", `node=web01 ${line}`)).toBe("auditd");
    expect(
      detectImportKind("notes.txt", "The msg=audit(03/21/26 08:15:30.250:7001) stamp is local."),
    ).not.toBe("auditd");
  });
  it("auditd: the first record sits past the old 8 KB sniff window", () => {
    // A real audit.log opens with a boot banner and a run of records the regex does not match; a
    // file whose first `type=… msg=audit(…)` landed past 8 KB sniffed as a plain log and went to
    // AI line-triage instead of the auditd importer.
    const preamble = Array.from(
      { length: 400 },
      (_, i) => `node=host.example kernel: [${i}.000000] systemd: Starting user session ${i}`,
    ).join("\n");
    expect(preamble.length).toBeGreaterThan(8000);
    const log = `${preamble}\ntype=SYSCALL msg=audit(1490451217.272:270): arch=c000003e syscall=59 comm="cat"`;
    expect(detectImportKind("audit.log", log)).toBe("auditd");
  });

  it("auditd: records carry a leading node= (name_format / audisp-remote) (#3369)", () => {
    const log = [
      'node=web-01.example.test type=SYSCALL msg=audit(1764928800.123:4567): arch=c000003e syscall=59 success=yes exit=0 pid=2271 uid=0 comm="curl" exe="/usr/bin/curl"',
      'node=web-01.example.test type=EXECVE msg=audit(1764928800.123:4567): argc=2 a0="curl" a1="http://evil.example.test"',
    ].join("\n");
    expect(detectImportKind("audit.log", log)).toBe("auditd");
  });
  it("not auditd: free text that mentions node= and type= without an audit() stamp (#3369)", () => {
    expect(
      detectImportKind("app.log", "Jan  1 00:00:01 host-a app[1]: node=x type=foo reconfigured by admin"),
    ).not.toBe("auditd");
  });

  it("not auditd: a plain syslog with no audit records is the syslog importer", () => {
    expect(detectImportKind("auth.log", "Jan  1 00:00:01 host sshd[1]: Failed password for root")).toBe(
      "syslog",
    );
  });

  it("a one-line sshd auth.log is syslog (#3263)", () => {
    expect(
      detectImportKind(
        "auth.log",
        "Jan  1 10:00:00 host-a sshd[123]: Accepted password for alice from 198.51.100.7 port 22 ssh2",
      ),
    ).toBe("syslog");
  });
});

// #3240 — short inputs whose first line reads like a YARA match header ("Word path-ish-tail").
describe("detectImportKindEx — short inputs are not YARA results", () => {
  const header = "Receive Time,Serial,Type,Threat/Content Type,Source address,Destination address";
  const row = (n: number) =>
    `2026/01/01 10:00:${String(n % 60).padStart(2, "0")},00000000000${n % 10},THREAT,url,198.51.100.${n % 250},203.0.113.20`;
  // This header + rows is a PAN-OS THREAT export; since #3237 it goes to the PAN-OS importer. The
  // invariant this block guards is unchanged: a short CSV is never read as YARA output.
  it("a CSV header + one row with a '/' in the header is not yara (a PAN-OS export, #3237)", () => {
    expect(detectImportKindEx("export.csv", `${header}\n${row(1)}`).kind).toBe("panos");
  });
  it("the same CSV with 20 rows is still not yara", () => {
    const rows = Array.from({ length: 20 }, (_, i) => row(i + 1));
    expect(detectImportKindEx("export.csv", [header, ...rows].join("\n")).kind).toBe("panos");
  });
  it("the same shape with a non-PAN-OS header is csv, not yara", () => {
    const generic = "Received At,Host,Kind,Category/Sub,Source,Destination";
    expect(detectImportKindEx("export.csv", `${generic}\n${row(1)}`).kind).toBe("csv");
  });
  it("a one- or two-line sshd auth.log is syslog, not yara", () => {
    const l1 =
      "Jan  1 10:00:00 host-a sshd[123]: Accepted password for alice from 198.51.100.10 port 22 ssh2";
    const l2 = "Jan  1 10:00:05 host-a sshd[124]: Failed password for alice from 198.51.100.11 port 22 ssh2";
    expect(detectImportKindEx("auth.log", l1).kind).toBe("syslog");
    expect(detectImportKindEx("auth.log", `${l1}\n${l2}`).kind).toBe("syslog");
  });
});

describe("detectImportKind — Wazuh", () => {
  it("wazuh: JSON array of alerts (rule.level + rule.description + agent)", () => {
    expect(
      detectImportKind(
        "alerts.json",
        j([
          {
            timestamp: "2024-01-15T10:30:00.000+0000",
            rule: {
              level: 10,
              description: "Authentication failure",
              id: "5503",
              groups: ["authentication"],
            },
            agent: { id: "001", name: "web-server-01" },
          },
        ]),
      ),
    ).toBe("wazuh");
  });
  it("wazuh: NDJSON alerts", () => {
    expect(
      detectImportKind(
        "wazuh-alerts.json",
        ndjson({
          timestamp: "2024-01-15T10:30:00.000+0000",
          rule: { level: 7, description: "Suspicious activity", id: "9999" },
          agent: { id: "002", name: "linux-host" },
        }),
      ),
    ).toBe("wazuh");
  });
  it("wazuh: API export envelope { data: { affected_items: [...] } }", () => {
    expect(
      detectImportKind(
        "export.json",
        j({
          data: {
            affected_items: [
              {
                timestamp: "2024-01-15T10:30:00.000+0000",
                rule: { level: 12, description: "Malware detected", id: "87105" },
                agent: { id: "003", name: "endpoint-01" },
              },
            ],
            total_affected_items: 1,
          },
        }),
      ),
    ).toBe("wazuh");
  });
});

describe("detectImportKind — logs & edges", () => {
  it("log: a generic app log with no syslog/CSV framing falls back to AI line-triage", () => {
    expect(
      detectImportKind(
        "app.log",
        "app started ok\nprocessing batch 12\nWARN retrying connection\nrequest done in 42ms",
      ),
    ).toBe("log");
  });
  it("unknown: empty input", () => {
    expect(detectImportKind("x", "")).toBe("unknown");
  });
  it("unknown: malformed JSON", () => {
    expect(detectImportKind("x.json", "{ not valid json ")).toBe("unknown");
  });
  it("thehive: single case object", () => {
    expect(detectImportKind("case.json", j({ _type: "case", title: "Incident", severity: 3 }))).toBe(
      "thehive",
    );
  });
  it("thehive: array of alerts", () => {
    expect(detectImportKind("alerts.json", j([{ _type: "alert", title: "TOR login", severity: 2 }]))).toBe(
      "thehive",
    );
  });
  it("thehive: search result container { data: [...] }", () => {
    expect(detectImportKind("search.json", j({ data: [{ _type: "case", title: "x", severity: 1 }] }))).toBe(
      "thehive",
    );
  });
  it("thehive: observable array (dataType+data, ioc:true)", () => {
    expect(detectImportKind("obs.json", j([{ dataType: "ip", data: "1.2.3.4", ioc: true }]))).toBe("thehive");
  });
  it("NOT thehive: Elasticsearch hit wrapper with _source is skipped", () => {
    // An ES hit carrying a TheHive-like `_type` must NOT be detected as thehive.
    const esHit = { _type: "case", _source: { title: "x" }, _index: "thehive_cases", _id: "abc123" };
    expect(detectImportKind("es.json", j([esHit]))).not.toBe("thehive");
  });
});

describe("detectImportKind — Cisco ASA firewall syslog", () => {
  it("asa: %ASA-tagged syslog (not the generic log fallback)", () => {
    const log = [
      "<166>May 15 06:42:06 fw01 %ASA-6-302013: Built outbound TCP connection 1209723 for inside:10.30.20.30/45083 (45.62.114.1/21267) to outside:185.143.62.40/443 (185.143.62.40/443)",
      "<166>May 15 06:42:09 fw01 %ASA-6-302014: Teardown TCP connection 1209723 for inside:10.30.20.30/45083 to outside:185.143.62.40/443 duration 0:00:03 bytes 23625 TCP FINs",
    ].join("\n");
    expect(detectImportKind("cisco_asa.log", log)).toBe("asa");
  });
  it("NOT asa: a plain syslog (no %ASA tag) routes to the syslog importer, not asa", () => {
    const log = [
      "Jan  1 00:00:01 host sshd[1]: Failed password for root",
      "Jan  1 00:00:02 host sshd[1]: Failed password for admin",
      "Jan  1 00:00:03 host CRON[42]: pam_unix(cron:session): session opened for user root",
    ].join("\n");
    expect(detectImportKind("syslog.log", log)).toBe("syslog");
  });
});

describe("detectImportKind — plain syslog (RFC 5424 / RFC 3164)", () => {
  it("syslog: RFC 5424 rsyslog export (not the generic log fallback)", () => {
    const log = [
      "<30>1 2024-05-16T13:40:26.263976Z APP-MTX-01 app - - - alertbot: posting to slack with token xoxb-1-2-secret",
      "<86>1 2024-05-16T13:09:55.931460Z APP-MTX-01 sshd 161779 - - Accepted password for jordan.lee from 10.66.10.23",
      "<30>1 2024-05-16T13:01:44.688858Z APP-MTX-01 irqbalance 3122 - - NUMA node 0: balancing pass complete",
    ].join("\n");
    expect(detectImportKind("syslog.log", log)).toBe("syslog");
  });
  it("syslog: RFC 3164 BSD auth log", () => {
    const log = [
      "May 16 13:40:26 app01 sshd[1234]: Failed password for invalid user admin from 203.0.113.9",
      "May 16 13:40:28 app01 sshd[1235]: Failed password for invalid user admin from 203.0.113.9",
      "May 16 13:40:30 app01 sudo[900]: pam_unix(sudo:session): session opened for user root",
    ].join("\n");
    expect(detectImportKind("messages", log)).toBe("syslog");
  });
  it("asa STILL wins over syslog: an ASA export is claimed by its %ASA tag first", () => {
    const log = [
      "<166>May 15 06:42:06 fw01 %ASA-6-302013: Built outbound TCP connection for inside:10.30.20.30/45083 to outside:185.143.62.40/443",
      "<166>May 15 06:42:09 fw01 %ASA-6-302014: Teardown TCP connection duration 0:00:03 bytes 23625",
      "<164>May 15 06:42:11 fw01 %ASA-4-106023: Deny tcp src inside:10.30.10.27/60228 dst outside:42.5.45.223/23",
    ].join("\n");
    expect(detectImportKind("fw.log", log)).toBe("asa");
  });
});

describe("detectImportKind — combined access/proxy log", () => {
  it("combinedlog: by filename (web/proxy access log, not the generic log fallback)", () => {
    const line =
      '10.30.20.11 - - [14/May/2024:19:00:00 +0000] "GET /status HTTP/1.1" 200 83 "-" "Prometheus/2.47.0"';
    expect(detectImportKind("web_access.log", line)).toBe("combinedlog");
    expect(detectImportKind("proxy_access.log", line)).toBe("combinedlog");
  });
  it("combinedlog: by content signature (no filename hint)", () => {
    const log = [
      '10.30.10.14 - arjun.mehta@corp.com [15/May/2024:06:42:01 +0000] "CONNECT vault.io:443 HTTP/1.1" 200 163 "-" "Wget/1.21.3"',
      '10.30.20.11 - - [14/May/2024:19:00:00 +0000] "GET /status HTTP/1.1" 200 83 "-" "Prometheus/2.47.0"',
    ].join("\n");
    expect(detectImportKind("dump.txt", log)).toBe("combinedlog");
  });
  it("NOT combinedlog: a plain syslog routes to the syslog importer, not combinedlog", () => {
    const log = [
      "Jan  1 00:00:01 host sshd[1]: Failed password for root",
      "Jan  1 00:00:02 host sshd[1]: Accepted password for admin",
      "Jan  1 00:00:03 host CRON[42]: pam_unix(cron:session): session opened for user root",
    ].join("\n");
    expect(detectImportKind("auth.log", log)).toBe("syslog");
  });
});

describe("detectImportKind — Windows Event Log XML", () => {
  const evtxXml = `<?xml version="1.0" encoding="utf-8"?>
<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>
  <Channel>Security</Channel><Computer>DC01</Computer><TimeCreated SystemTime="2024-05-14T12:00:00Z"/></System>
  <EventData><Data Name="TargetUserName">jdoe</Data></EventData>
</Event></Events>`;
  it("evtxxml: Event Viewer / wevtutil XML export", () => {
    expect(detectImportKind("windows_event_security.xml", evtxXml)).toBe("evtxxml");
  });
  it("evtxxml: namespace-stripped envelope still detected", () => {
    expect(
      detectImportKind("sysmon.xml", "<Events><Event><System><EventID>1</EventID></System></Event></Events>"),
    ).toBe("evtxxml");
  });
  it("NOT evtxxml: arbitrary HTML/XML is left to the log fallback", () => {
    expect(detectImportKind("page.xml", "<note><to>You</to><from>Me</from></note>")).toBe("log");
  });
});

describe("detectImportKind — shell history", () => {
  it("bashhistory: by filename", () => {
    expect(detectImportKind("nina.kapoor.bash_history", "ls\nid\nwhoami")).toBe("bashhistory");
    expect(detectImportKind("0001_root.zsh_history", "ls")).toBe("bashhistory");
  });
  it("bashhistory: by #epoch content signature", () => {
    expect(detectImportKind("dump.txt", "#1715688062\ncat /etc/fstab\n#1715691267\nls -la")).toBe(
      "bashhistory",
    );
  });
  it("NOT bashhistory: a plain syslog is syslog", () => {
    expect(
      detectImportKind(
        "auth.log",
        "Jan  1 00:00:01 host sshd[1]: Failed password for root\nJan  1 00:00:02 host sshd[1]: Failed password for admin",
      ),
    ).toBe("syslog");
  });
});

function exampleImporter() {
  const r = parseImporterSpec(EXAMPLE_IMPORTER_SPEC);
  if (!r.ok) throw new Error("bad example");
  return buildImporter(r.spec);
}
const MDE = "Timestamp,DeviceName,ActionType,FileName,Severity\n2026-06-10T12:00:00Z,H,A,f.exe,High";

describe("detectImportWithCustom precedence", () => {
  const imps = new Map([["mde-advanced-hunting", exampleImporter()]]);

  it("builtin-first: a custom importer claims a file that would otherwise fall back to csv", () => {
    expect(detectImportKind("ah.csv", MDE)).toBe("csv"); // built-in fallback today
    expect(detectImportWithCustom("ah.csv", MDE, imps, "builtin-first")).toBe("mde-advanced-hunting");
  });

  it("builtin-first: a confident built-in still wins over a custom importer", () => {
    const siem = JSON.stringify([{ EventID: 4624, Channel: "Security" }]);
    expect(detectImportWithCustom("x.json", siem, imps, "builtin-first")).toBe("siem");
  });

  it("velociraptor: pslist/pstree NDJSON (CallChain + Pid, no _Source)", () => {
    const row = {
      Pid: "1004",
      Ppid: "592",
      Name: "svchost.exe",
      Exe: "C:\\Windows\\System32\\svchost.exe",
      CommandLine: "svchost.exe -k netsvcs",
      StartTime: "2026-06-12T11:12:45Z",
      EndTime: "0001-01-01T00:00:00Z",
      CallChain: "svchost.exe",
      PSTree: null,
    };
    expect(detectImportKind("F.D8M0V5UIO64QE.H.json", ndjson(row))).toBe("velociraptor");
  });

  it("velociraptor: netstat NDJSON (Laddr + Lport + Status, no _Source)", () => {
    const row = {
      Pid: "1004",
      Name: "svchost.exe",
      Family: "TCP",
      Type: "SOCK_STREAM",
      Laddr: "0.0.0.0",
      Lport: "445",
      Raddr: "",
      Rport: "0",
      Status: "LISTEN",
      Timestamp: "2026-06-12T11:15:00Z",
    };
    expect(detectImportKind("Netstat.json", ndjson(row))).toBe("velociraptor");
  });

  it("detects a bare MFT artifact export (no _Source) as velociraptor, not siem", () => {
    const text = j([
      {
        OSPath: "C:\\Windows\\evil.exe",
        Created0x10: "2026-06-01T00:00:00Z",
        LastModified0x10: "2026-06-01T00:00:00Z",
        InUse: true,
        FileName: "evil.exe",
      },
    ]);
    expect(detectImportKind("mft.json", text)).toBe("velociraptor");
  });

  it("detects a bare USN journal export (no _Source) as velociraptor, not siem", () => {
    const text = j([
      {
        OSPath: "C:\\Users\\x\\f.docx",
        Usn: 12345,
        Reason: "FILE_CREATE|CLOSE",
        TimeStamp: "2026-06-01T00:00:00Z",
        FileName: "f.docx",
      },
    ]);
    expect(detectImportKind("usn.json", text)).toBe("velociraptor");
  });

  it("external-first: a custom importer can override even a specific built-in", () => {
    const r = parseImporterSpec({
      ...EXAMPLE_IMPORTER_SPEC,
      id: "my-evtx",
      match: { format: "json", requireKeys: ["EventID"], priority: 1 },
    });
    if (!r.ok) throw new Error("bad");
    const m = new Map([["my-evtx", buildImporter(r.spec)]]);
    const siem = JSON.stringify([{ EventID: 4624, Channel: "Security" }]);
    expect(detectImportWithCustom("x.json", siem, m, "external-first")).toBe("my-evtx");
  });
});

// #1392: the macOS-persistence sniffer claimed ANY upload opening with the bplist0 magic, so every
// binary plist that reached the text path became a launchd row. The text path now refuses the magic
// ahead of detection (importIngest resolveImportKind); the detector itself must not claim it either,
// or a direct caller would mint the same mislabel.
describe("detectImportKind — a whole-upload binary plist is not a launchd plist (#1392)", () => {
  const BPLIST = "bplist00\u00d4\u0001\u0002\u0003\u0004\u0005\u0006$archiver$objects$top$version";
  it("never returns macospersist for a bare bplist0 body, whatever the name", () => {
    for (const name of [
      "com.apple.LSSharedFileList.RecentDocuments.sfl2",
      "com.evil.agent.plist",
      "x.bookmark",
    ]) {
      expect(detectImportKind(name, BPLIST), name).not.toBe("macospersist");
    }
  });
  it("still claims an XML plist by content", () => {
    expect(
      detectImportKind(
        "anything.txt",
        '<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>x</string></dict></plist>',
      ),
    ).toBe("macospersist");
  });
});

// #2592 — CrowdStrike Falcon sensor exports (synthetic rows).
describe("crowdstrike: Falcon sensor exports", () => {
  const ls = {
    "#event_simpleName": "ProcessRollup2",
    aid: "abc",
    ComputerName: "WS-01",
    CommandLine: "cmd.exe",
  };
  const fdr = { event_simpleName: "NetworkConnectIP4", aid: "abc", RemoteAddressIP4: "203.0.113.10" };
  it("detects a JSON array, NDJSON and an FDR NDJSON file", () => {
    expect(detectImportKind("export.json", JSON.stringify([ls, ls]))).toBe("crowdstrike");
    expect(detectImportKind("export.ndjson", `${JSON.stringify(ls)}\n${JSON.stringify(ls)}`)).toBe(
      "crowdstrike",
    );
    expect(detectImportKind("fdr.jsonl", `${JSON.stringify(fdr)}\n${JSON.stringify(fdr)}`)).toBe(
      "crowdstrike",
    );
  });
  it("detects a CSV export with #event_simpleName or event_simpleName headers", () => {
    const csv = "#event_simpleName,aid,ComputerName,CommandLine\nProcessRollup2,abc,WS-01,cmd.exe\n";
    expect(detectImportKind("export.csv", csv)).toBe("crowdstrike");
    const fdrCsv = "event_simpleName,aid,RemoteAddressIP4\nNetworkConnectIP4,abc,203.0.113.10\n";
    expect(detectImportKind("fdr.csv", fdrCsv)).toBe("crowdstrike");
  });
  it("does not claim a row with neither aid nor ComputerName", () => {
    const row = { "#event_simpleName": "ProcessRollup2", timestamp: "1731400000000", CommandLine: "cmd.exe" };
    expect(detectImportKind("export.json", JSON.stringify([row]))).not.toBe("crowdstrike");
    expect(detectImportKind("x.csv", "event_simpleName,timestamp\nDnsRequest,1\n")).not.toBe("crowdstrike");
  });
});

// #4274: a table of `aureport`, claimed by its heading at the start of the file.
describe("detectImportKind — aureport tables (#4274)", () => {
  const RULE = "=".repeat(40);
  const table = (title: string, columns: string, rows: string[], eol = "\n"): string =>
    ["", title, RULE, `# date time ${columns}`, RULE, ...rows, ""].join(eol);
  const auth = (date: string, eol?: string): string =>
    table(
      "Authentication Report",
      "acct host term exe success event",
      [`1. ${date} 08:15:30 dana 198.51.100.7 ssh /usr/sbin/sshd no 101`],
      eol,
    );

  const reports: [string, string, string][] = [
    ["Authentication Report", "acct host term exe success event", "dana ? ssh /usr/sbin/sshd yes 1"],
    ["Event Report", "event type auid success", "2 USER_LOGIN 1000 no"],
    ["File Report", "file syscall success exe auid event", "/etc/crontab openat yes /usr/bin/vi 1000 3"],
    ["Executable Report", "exe term host auid event", "/usr/bin/rclone pts0 ? 1000 4"],
    ["TTY Report", "event auid term sess comm data", '5 1000 pts0 1 bash "ls"'],
    ["Response to Anomaly Report", "type success event", "RESP_ALERT yes 6"],
  ];
  it.each(reports)("claims a %s, and the reader reads its row", (title, columns, tail) => {
    for (const eol of ["\n", "\r\n"]) {
      const text = table(title, columns, [`1. 04/13/2026 10:00:00 ${tail}`], eol);
      expect(detectImportKind("report.txt", text)).toBe("auditd");
      expect(parseAuditdLog(text).events).toHaveLength(1);
    }
  });

  it.each(["04/13/2026", "25/12/26", "03/04/26", "13.04.2026", "2026-04-13"])(
    "claims the date form %s, which the reader keeps",
    (date) => {
      expect(detectImportKind("report.txt", auth(date, "\r\n"))).toBe("auditd");
      expect(parseAuditdLog(auth(date)).events).toHaveLength(1);
    },
  );

  it("does not claim a date the reader cannot read, so the file is not refused as empty", () => {
    const text = auth("13-Apr-2026");
    expect(parseAuditdLog(text).events).toHaveLength(0);
    expect(detectImportKind("report.txt", text)).toBe("log");
  });

  const row = "1. 04/13/2026 10:00:00 dana ? ssh /usr/sbin/sshd no 101";
  it.each([
    ["a numbered to-do list", "1. 04/13/2026 10:00:00 call the owner\n2. 04/13/2026 11:00:00 image the disk"],
    ["rows without a heading", row],
    ["another tool's Login Report", `Login Report\n${RULE}\nUser  Time\n${RULE}\n${row}`],
    ["a heading below case notes", `Notes from the host\n${auth("04/13/2026")}`],
    [
      "a report with no events",
      table("Authentication Report", "acct host term exe success event", [
        "<no events of interest were found>",
      ]),
    ],
    [
      "a summary report",
      `\nSummary Report\n${"=".repeat(22)}\nRange of time in logs: 04/13/2026 10:00:00.000 - 04/13/2026 11:00:00.000`,
    ],
  ])("does not claim %s", (_name, text) => {
    expect(detectImportKind("report.txt", text)).not.toBe("auditd");
  });

  it("leaves a Velociraptor row that quotes a report to Velociraptor", () => {
    const quoted = JSON.stringify({ _Source: "Linux.Sys.Bash", Stdout: auth("04/13/2026") });
    expect(detectImportKind("rows.json", quoted)).toBe("velociraptor");
  });
});
