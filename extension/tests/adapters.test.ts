import { describe, it, expect, afterEach } from "vitest";
import { adapterForUrl, adapterForPage, adapterById, ADAPTERS } from "../src/adapters/registry.js";
import { splunkAdapter } from "../src/adapters/splunk.js";
import { velociraptorAdapter, velociraptorSourceLabel } from "../src/adapters/velociraptor.js";
import { elasticAdapter } from "../src/adapters/elastic.js";
import { crowdstrikeAdapter } from "../src/adapters/crowdstrike.js";
import { securityOnionAdapter } from "../src/adapters/securityonion.js";
import { socratesAdapter } from "../src/adapters/socrates.js";
import { volwebAdapter, volwebSourceLabel } from "../src/adapters/volweb.js";
import { parseResponseBodies, decodeCapturedBodies, zipColumnsRows, unflattenDotted, inflateBase64Json, MAX_INFLATED_BYTES } from "../src/adapters/extractUtils.js";
import { deflateSync, gzipSync } from "node:zlib";

describe("adapterForUrl", () => {
  it("matches Splunk by host, app path, and :8000", () => {
    expect(adapterForUrl("https://splunk.corp.local/en-US/app/search/search")?.id).toBe("splunk");
    expect(adapterForUrl("https://siem.example.com/en-US/app/search/search")?.id).toBe("splunk");
    expect(adapterForUrl("http://10.0.0.5:8000/en-US/app/search/search")?.id).toBe("splunk");
  });

  it("matches Velociraptor by host, /app/index.html, and :8889", () => {
    expect(adapterForUrl("https://velociraptor.corp:8889/app/index.html")?.id).toBe("velociraptor");
    expect(adapterForUrl("https://ir.example.com/app/index.html#/host")?.id).toBe("velociraptor");
    expect(adapterForUrl("https://10.0.0.9:8889/api/v1/GetTable")?.id).toBe("velociraptor");
  });

  it("matches Elastic/Kibana by host, app path, and :5601/:9200", () => {
    expect(adapterForUrl("https://kibana.corp/app/discover")?.id).toBe("elastic");
    expect(adapterForUrl("https://logs.example.com/app/security/alerts")?.id).toBe("elastic");
    expect(adapterForUrl("http://10.0.0.3:5601/app/discover")?.id).toBe("elastic");
    expect(adapterForUrl("http://10.0.0.3:9200/myindex/_search")?.id).toBe("elastic");
    expect(adapterForUrl("https://manager.example/kibana/app/discover")?.id).toBe("elastic");
  });

  it("matches CrowdStrike Falcon by host", () => {
    expect(adapterForUrl("https://falcon.crowdstrike.com/activity/detections")?.id).toBe("crowdstrike");
    expect(adapterForUrl("https://falcon.us-2.crowdstrike.com/investigate")?.id).toBe("crowdstrike");
  });

  it("matches Security Onion Console by hash route", () => {
    expect(adapterForUrl("https://manager.example/#/hunt?q=*")?.id).toBe("securityonion");
    expect(adapterForUrl("https://so.corp.local/#/alerts")?.id).toBe("securityonion");
    expect(adapterForUrl("https://10.0.0.2/#/dashboards")?.id).toBe("securityonion");
  });

  it("does not match non-data SOC hash routes or near-miss view names", () => {
    expect(adapterForUrl("https://manager.example/#/grid")).toBeNull();
    expect(adapterForUrl("https://manager.example/#/alertsfoo")).toBeNull();
    // #/detections is the rule CATALOG (Sigma rule definitions, not events); #/cases is case
    // management — neither is event-bearing, so the push button must not appear there.
    expect(adapterForUrl("https://manager.example/#/detections")).toBeNull();
    expect(adapterForUrl("https://manager.example/#/cases")).toBeNull();
  });

  it("returns null for unrecognized sites and non-http schemes", () => {
    expect(adapterForUrl("https://example.com/foo")).toBeNull();
    expect(adapterForUrl("https://news.ycombinator.com/")).toBeNull();
    expect(adapterForUrl("chrome://extensions")).toBeNull();
    expect(adapterForUrl("not a url")).toBeNull();
  });

  it("matches SO-CRATES by socrates.html path on any host/port", () => {
    expect(adapterForUrl("http://localhost:9888/socrates.html?file=0f42226f5606dbd73815a49fb8184c26")?.id).toBe("socrates");
    expect(adapterForUrl("http://localhost:8000/socrates.html")?.id).toBe("socrates");
    expect(adapterForUrl("https://socrates.corp.local/socrates.html?pcap=abc")?.id).toBe("socrates");
    expect(adapterForUrl("http://localhost:9888/index.html")).toBeNull();
  });

  it("matches VolWeb by host and case/evidence detail paths", () => {
    expect(adapterForUrl("https://volweb.corp.local/cases/3")?.id).toBe("volweb");
    expect(adapterForUrl("https://forensics.example.com/evidences/12")?.id).toBe("volweb");
    expect(adapterForUrl("https://10.0.0.4/evidences/7/")?.id).toBe("volweb");
  });

  it("does not match VolWeb's list pages (no id) on a generic host", () => {
    expect(adapterForUrl("https://forensics.example.com/cases")).toBeNull();
    expect(adapterForUrl("https://forensics.example.com/evidences")).toBeNull();
  });

  it("adapterById resolves and the registry holds the seven tools", () => {
    expect(ADAPTERS.map((a) => a.id).sort()).toEqual(["crowdstrike", "elastic", "securityonion", "socrates", "splunk", "velociraptor", "volweb"]);
    expect(adapterById("splunk")?.label).toBe("Splunk");
    expect(adapterById("securityonion")?.label).toBe("Security Onion");
    expect(adapterById("socrates")?.label).toBe("SO-CRATES");
    expect(adapterById("volweb")?.label).toBe("VolWeb");
    expect(adapterById("nope")).toBeNull();
  });
});

// Minimal Document stand-in — matchDom implementations only touch .title / getElementById /
// querySelector, so a hand-rolled fake (no jsdom dependency) is enough to unit-test them.
function fakeDoc(opts: { title?: string; ids?: string[]; selectors?: string[] } = {}): Document {
  const { title = "", ids = [], selectors = [] } = opts;
  return {
    title,
    getElementById: (id: string) => (ids.includes(id) ? ({} as Element) : null),
    querySelector: (sel: string) => (selectors.includes(sel) ? ({} as Element) : null),
  } as unknown as Document;
}

describe("adapter.matchDom (pure, per-adapter DOM signatures)", () => {
  it("elastic: recognizes Kibana's #kibana-body root, chrome data-test-subj, or a Kibana/Elastic title", () => {
    expect(elasticAdapter.matchDom!(fakeDoc({ ids: ["kibana-body"] }))).toBe(true);
    expect(elasticAdapter.matchDom!(fakeDoc({ selectors: ['[data-test-subj="kibanaChrome"]'] }))).toBe(true);
    expect(elasticAdapter.matchDom!(fakeDoc({ title: "Discover - Kibana" }))).toBe(true);
    expect(elasticAdapter.matchDom!(fakeDoc({ title: "Discover - Elastic" }))).toBe(true);
    expect(elasticAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
  });

  it("velociraptor: recognizes the GUI's fixed 'Velociraptor' document title", () => {
    expect(velociraptorAdapter.matchDom!(fakeDoc({ title: "Velociraptor" }))).toBe(true);
    expect(velociraptorAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
  });

  it("splunk / crowdstrike / securityonion / socrates / volweb: recognize their product name in the title", () => {
    expect(splunkAdapter.matchDom!(fakeDoc({ title: "Search | Splunk" }))).toBe(true);
    expect(splunkAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
    expect(crowdstrikeAdapter.matchDom!(fakeDoc({ title: "Detections | Falcon" }))).toBe(true);
    expect(crowdstrikeAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
    expect(securityOnionAdapter.matchDom!(fakeDoc({ title: "Security Onion Console" }))).toBe(true);
    expect(securityOnionAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
    expect(socratesAdapter.matchDom!(fakeDoc({ title: "SO-CRATES" }))).toBe(true);
    expect(socratesAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
    expect(volwebAdapter.matchDom!(fakeDoc({ title: "VolWeb" }))).toBe(true);
    expect(volwebAdapter.matchDom!(fakeDoc({ title: "Home" }))).toBe(false);
  });
});

describe("adapterForPage (URL match first, DOM signature as fallback)", () => {
  it("detects Kibana on an unrecognized host/path via its DOM signature (issue #76 acceptance criteria)", () => {
    expect(adapterForUrl("https://analytics.corp.internal/soc/")).toBeNull();
    expect(adapterForPage("https://analytics.corp.internal/soc/", fakeDoc({ ids: ["kibana-body"] }))?.id).toBe("elastic");
    expect(adapterForPage("https://analytics.corp.internal/soc/", fakeDoc({ title: "Discover - Kibana" }))?.id).toBe("elastic");
  });

  it("detects a self-hosted Velociraptor on an arbitrary host via its DOM signature", () => {
    expect(adapterForUrl("https://ops.corp.internal/")).toBeNull();
    expect(adapterForPage("https://ops.corp.internal/", fakeDoc({ title: "Velociraptor" }))?.id).toBe("velociraptor");
  });

  it("URL match still takes precedence over a conflicting DOM signature", () => {
    // Splunk-by-URL, but the injected doc's title happens to say "Kibana" — matchUrl must win.
    expect(adapterForPage("https://splunk.corp.local/en-US/app/search/search", fakeDoc({ title: "Kibana" }))?.id).toBe("splunk");
  });

  it("falls back to URL-only behavior when no Document is supplied", () => {
    expect(adapterForPage("https://splunk.corp.local/en-US/app/search/search")?.id).toBe("splunk");
    expect(adapterForPage("https://example.com/foo")).toBeNull();
  });

  it("returns null for an unrecognized site even with a doc that matches nothing", () => {
    expect(adapterForPage("https://example.com/foo", fakeDoc({ title: "Example Domain" }))).toBeNull();
  });

  it("returns null for non-http schemes and invalid URLs regardless of the doc", () => {
    expect(adapterForPage("chrome://extensions", fakeDoc({ title: "Velociraptor" }))).toBeNull();
    expect(adapterForPage("not a url", fakeDoc({ title: "Velociraptor" }))).toBeNull();
  });

  it("a matchDom that throws does not break detection by a later adapter", () => {
    // splunk/velociraptor/securityonion/socrates are all tried (in registry order) before elastic,
    // and are all title-only matchers — a `.title` getter that always throws makes every one of
    // them throw. Detection must still fall through to elastic, whose matchDom checks
    // getElementById() first (no title access needed to succeed here).
    const throwingTitleDoc = {
      getElementById: (id: string) => (id === "kibana-body" ? ({} as Element) : null),
      querySelector: () => null,
      get title(): string { throw new Error("boom"); },
    } as unknown as Document;
    expect(adapterForPage("https://analytics.corp.internal/soc/", throwingTitleDoc)?.id).toBe("elastic");
  });
});

describe("splunk.extractRows", () => {
  it("returns the results array from the json envelope, adding Timestamp from _time when absent", () => {
    const body = { preview: false, init_offset: 0, results: [{ _time: "t1", host: "h1" }, { _time: "t2", host: "h2" }], fields: [] };
    expect(splunkAdapter.extractRows("/services/search/v2/jobs/x/results", body)).toEqual([
      { _time: "t1", host: "h1", Timestamp: "t1" },
      { _time: "t2", host: "h2", Timestamp: "t2" },
    ]);
  });

  it("does not overwrite an existing Timestamp field", () => {
    const body = { results: [{ _time: "splunk-time", Timestamp: "hayabusa-time", host: "h1" }] };
    expect(splunkAdapter.extractRows("u", body)).toEqual([{ _time: "splunk-time", Timestamp: "hayabusa-time", host: "h1" }]);
  });

  it("extracts Details from _raw (¦ separator, CSV-quoted) when Splunk failed to extract the column", () => {
    // Splunk's custom-csv sourcetype often drops the Details column for Hayabusa events because
    // the value contains commas inside a quoted CSV field. _raw has the full original line.
    const raw = '"2025-02-20 17:47:55.306 +02:00","Proc Access (Sysmon Alert)","high","win10.windomain.local","Sysmon","10","23892","SrcProc: lsass.exe ¦ TgtProc: osqueryd.exe ¦ Access: 0xffff","","R123"';
    const body = { results: [{ _time: "2025-02-20T15:47:55.306Z", RuleTitle: "Proc Access (Sysmon Alert)", _raw: raw }] };
    const rows = splunkAdapter.extractRows("u", body) as Record<string, unknown>[];
    expect(rows[0].Details).toBe("SrcProc: lsass.exe ¦ TgtProc: osqueryd.exe ¦ Access: 0xffff");
  });

  it("extracts Details from _raw (| separator, older Hayabusa) when Splunk failed to extract the column", () => {
    const raw = '"2025-02-20 17:47:55.306 +02:00","Proc Access","high","win10","Sysmon","10","23892","SrcProc: lsass.exe | TgtProc: osqueryd.exe | Access: 0xffff","","R123"';
    const body = { results: [{ _time: "2025-02-20T15:47:55.306Z", _raw: raw }] };
    const rows = splunkAdapter.extractRows("u", body) as Record<string, unknown>[];
    expect(rows[0].Details).toBe("SrcProc: lsass.exe | TgtProc: osqueryd.exe | Access: 0xffff");
  });

  it("extracts Details from unquoted _raw (Splunk stripped CSV quoting)", () => {
    const raw = "2025-02-20 17:47:55.306 +02:00,Proc Access,high,win10,Sysmon,10,23892,SrcProc: lsass.exe ¦ TgtProc: osqueryd.exe,,R123";
    const body = { results: [{ _time: "2025-02-20T15:47:55.306Z", _raw: raw }] };
    const rows = splunkAdapter.extractRows("u", body) as Record<string, unknown>[];
    expect(rows[0].Details).toBe(raw);
  });

  it("does not overwrite an existing Details field extracted by Splunk", () => {
    const body = { results: [{ _time: "t1", Details: "already-extracted", _raw: '"whatever ¦ something"' }] };
    const rows = splunkAdapter.extractRows("u", body) as Record<string, unknown>[];
    expect(rows[0].Details).toBe("already-extracted");
  });

  it("extracts Details when _raw is the events-endpoint OBJECT { value, … } (not a plain string)", () => {
    // The /v2/jobs/<sid>/events endpoint returns _raw as { value, trunc, tokens, segment_tree };
    // String(_raw) would be "[object Object]" so the separator regex must read _raw.value.
    const line = '"2025-02-20 17:47:55.306 +02:00","Proc Access (Sysmon Alert)","high","win10.windomain.local","Sysmon","10","23892","SrcProc: lsass.exe ¦ TgtProc: osqueryd.exe ¦ Access: 0xffff","","R123"';
    const body = {
      results: [
        { _time: "2025-02-20T15:47:55.306Z", RuleTitle: "Proc Access (Sysmon Alert)", _raw: { value: line, trunc: false, tokens: [], segment_tree: {} } },
      ],
    };
    const rows = splunkAdapter.extractRows("/splunkd/__raw/x/v2/jobs/1781903213.27/events", body) as Record<string, unknown>[];
    expect(rows[0].Details).toBe("SrcProc: lsass.exe ¦ TgtProc: osqueryd.exe ¦ Access: 0xffff");
    expect(rows[0].Timestamp).toBe("2025-02-20T15:47:55.306Z");
  });

  it("zips the json_rows variant (fields + rows)", () => {
    const body = { fields: [{ name: "host" }, { name: "count" }], rows: [["h1", "3"], ["h2", "5"]] };
    expect(splunkAdapter.extractRows("u", body)).toEqual([{ host: "h1", count: "3" }, { host: "h2", count: "5" }]);
  });

  it("returns null when there are no results", () => {
    expect(splunkAdapter.extractRows("u", { preview: true, results: [] })).toBeNull();
    expect(splunkAdapter.extractRows("u", "nope")).toBeNull();
  });
});

describe("velociraptor.extractRows", () => {
  it("zips columns onto { cell: [...] } rows (GetTable shape)", () => {
    const body = { columns: ["Name", "Pid"], rows: [{ cell: ["svchost.exe", "1234"] }, { cell: ["cmd.exe", "5678"] }] };
    expect(velociraptorAdapter.extractRows("/api/v1/GetTable", body)).toEqual([
      { Name: "svchost.exe", Pid: "1234" },
      { Name: "cmd.exe", Pid: "5678" },
    ]);
  });

  it("zips columns onto raw-array rows", () => {
    const body = { columns: ["A", "B"], rows: [["1", "2"]] };
    expect(velociraptorAdapter.extractRows("u", body)).toEqual([{ A: "1", B: "2" }]);
  });

  it("parses the GUI GetTable { json: '[...]' } cell format and zips it", () => {
    const body = {
      columns: ["EventTime", "Computer", "EventID", "Message"],
      rows: [{ json: '["2026-06-03T07:56:13Z","WIN11.windomain.local",4103,"CommandInvocation(Out-Default)"]' }],
    };
    expect(velociraptorAdapter.extractRows("/api/v1/GetTable", body)).toEqual([
      { EventTime: "2026-06-03T07:56:13Z", Computer: "WIN11.windomain.local", EventID: 4103, Message: "CommandInvocation(Out-Default)" },
    ]);
  });

  it("un-flattens dotted GUI column names into nested objects (Detection.Name)", () => {
    const body = {
      columns: ["EventTime", "Detection.Name", "EventID"],
      rows: [{ json: '["2026-06-03T08:28:58Z","T1567.002-Execution of Exfiltration Programs",4688]' }],
    };
    expect(velociraptorAdapter.extractRows("/api/v1/GetTable", body)).toEqual([
      { EventTime: "2026-06-03T08:28:58Z", Detection: { Name: "T1567.002-Execution of Exfiltration Programs" }, EventID: 4688 },
    ]);
  });

  it("passes a bare array through", () => {
    expect(velociraptorAdapter.extractRows("u", [{ x: 1 }])).toEqual([{ x: 1 }]);
  });

  it("skips GUI-internal tables (notebook selector + column value-count facet)", () => {
    // Velociraptor renders these through GetTable too — they must not shadow the results grid.
    const notebookList = {
      columns: ["NotebookId", "Name", "Collaborators"],
      rows: [{ json: '["N.ABC","hayabusa",null]' }, { json: '["N.DEF","Notebook",null]' }],
    };
    expect(velociraptorAdapter.extractRows("/api/v1/GetTable", notebookList)).toBeNull();
    expect(velociraptorAdapter.extractRows("u", [{ NotebookId: "N.ABC", Name: "x" }])).toBeNull();
    // Column value-count facet: { value, idx, c }.
    expect(velociraptorAdapter.extractRows("u", [
      { value: "Windows Defender Threat Detected", idx: 0, c: 4 },
      { value: "Proc Access (Sysmon Alert)", idx: 78, c: 1775 },
    ])).toBeNull();
    // A real artifact row that merely has a "value" column among many others is NOT skipped.
    expect(velociraptorAdapter.extractRows("u", [
      { EventTime: "2026-06-03T08:06:56Z", Computer: "WIN11", value: "x", Message: "m" },
    ])).toEqual([{ EventTime: "2026-06-03T08:06:56Z", Computer: "WIN11", value: "x", Message: "m" }]);
    // Flow / collection list (the "collected artifacts" table always shown above a flow's results).
    expect(velociraptorAdapter.extractRows("/api/v1/GetTable", {
      columns: ["State", "FlowId", "Artifacts", "Rows"],
      rows: [{ json: '["ERROR","F.D8M0V5UIO64QE.H",["Windows.Detection.Malfind"],17345]' }],
    })).toBeNull();
    expect(velociraptorAdapter.extractRows("u", [{ HuntId: "H.123", artifacts: ["X"] }])).toBeNull();
  });

  it("returns null on an unrecognized shape", () => {
    expect(velociraptorAdapter.extractRows("u", { foo: "bar" })).toBeNull();
  });
});

// #3218: an empty results grid must be told apart from "not a result" and from an empty UI table.
describe("velociraptor.isEmptyResult", () => {
  const isEmpty = (url: string, body: unknown) => velociraptorAdapter.isEmptyResult!(url, body);

  it("is true for a results envelope with zero rows", () => {
    expect(isEmpty("/api/v1/GetTable", { columns: ["Name"], rows: [] })).toBe(true);
    expect(isEmpty("/api/v1/GetTable", { columns: ["Name"] })).toBe(true);
    expect(isEmpty("/api/v1/GetHuntResults", { columns: ["Name", "Pid"], rows: [] })).toBe(true);
  });

  it("is false when there are rows, or the body is not a results envelope", () => {
    expect(isEmpty("/api/v1/GetTable", { columns: ["Name"], rows: [{ cell: ["x"] }] })).toBe(false);
    expect(isEmpty("/api/v1/GetTable", {})).toBe(false);
    expect(isEmpty("/api/v1/GetTable", { rows: [] })).toBe(false);
    expect(isEmpty("/api/v1/GetTable", { columns: [], rows: [] })).toBe(false);
    expect(isEmpty("/api/v1/GetTable", [])).toBe(false);
    expect(isEmpty("/api/v1/GetTable", null)).toBe(false);
    expect(isEmpty("/api/v1/GetTable", { columns: ["Name"], rows: "x" })).toBe(false);
  });

  it.each([
    [["State", "FlowId", "Artifacts"]],
    [["_Flow", "Name"]],
    [["_ArtifactsWithResults"]],
    [["HuntId", "artifacts"]],
    [["NotebookId", "Name"]],
    [["Name", "Collaborators"]],
    [["value", "idx", "c"]],
  ])("is false for an empty GUI-internal table %j", (columns) => {
    expect(isEmpty("/api/v1/GetTable", { columns, rows: [] })).toBe(false);
  });

  it("is false for the flow list endpoint", () => {
    expect(isEmpty("/api/v1/GetClientFlows/C.123", { columns: ["Name"], rows: [] })).toBe(false);
  });
});

// A forged DFIR_CAPTURE_MSG can name columns whatever the attacker likes. zipColumnsRows /
// unflattenDotted must never let a "__proto__"/"constructor"/"prototype" column (or dotted segment)
// reach a global/object prototype (CWE-1321); benign dotted columns must still nest exactly as before.
describe("extractUtils prototype-pollution hardening (untrusted column names)", () => {
  afterEach(() => { delete (Object.prototype as Record<string, unknown>).polluted; });

  it("zipColumnsRows: a '__proto__' column is stored inert, not applied as the row's prototype", () => {
    const rows = zipColumnsRows({ columns: ["__proto__", "_Source"], rows: [[{ polluted: true }, "art"]] }) as Record<string, unknown>[];
    expect(Object.getPrototypeOf(rows[0])).toBe(Object.prototype);                     // prototype not swapped
    expect(Object.prototype.hasOwnProperty.call(rows[0], "__proto__")).toBe(true);     // kept as an inert own key
    expect((rows[0] as { polluted?: unknown }).polluted).toBeUndefined();              // not inherited onto the row
    expect(rows[0]._Source).toBe("art");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();                  // global prototype untouched
  });

  it("unflattenDotted: a dotted '__proto__.polluted' key does not pollute Object.prototype", () => {
    const out = unflattenDotted({ "__proto__.polluted": true, "_Source": "art" });
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();                  // Object.prototype clean
    expect(Object.prototype.hasOwnProperty.call(out, "__proto__.polluted")).toBe(true); // inert flat own key
    expect(out._Source).toBe("art");
  });

  it("unflattenDotted: benign dotted columns still unflatten to the nested shape", () => {
    expect(unflattenDotted({ "Detection.Name": "x", "System.Computer": "DC01" }))
      .toEqual({ Detection: { Name: "x" }, System: { Computer: "DC01" } });
  });
});

describe("velociraptorSourceLabel", () => {
  it("prefers the GetTable artifact= param (results tab)", () => {
    expect(velociraptorSourceLabel({ apiUrl: "/api/v1/GetTable?flow_id=F.1&artifact=Windows.Hayabusa.Rules&rows=10" }))
      .toBe("Windows.Hayabusa.Rules");
  });
  it("falls back to a row's _Source (notebook VQL)", () => {
    expect(velociraptorSourceLabel({ rows: [{ _Source: "Custom.MyHunt", x: 1 }] })).toBe("Custom.MyHunt");
  });
  it("reads the combo-box artifact from the page's <select>/<input> values (results tab, no param)", () => {
    expect(velociraptorSourceLabel({ domInputs: ["Search clients", "10", "DetectRaptor.Windows.Detection.Applications"] }))
      .toBe("DetectRaptor.Windows.Detection.Applications");
  });
  it("accepts artifact names containing a / source separator", () => {
    expect(velociraptorSourceLabel({ domInputs: ["Windows.Network.NetstatEnriched/Netstat"] }))
      .toBe("Windows.Network.NetstatEnriched/Netstat");
    expect(velociraptorSourceLabel({ domInputs: ["Custom.DFIR.RDPLateralMovementDetection/ExplicitCredentialLogons"] }))
      .toBe("Custom.DFIR.RDPLateralMovementDetection/ExplicitCredentialLogons");
  });
  it("reads the artifact from a unique notebook-cell heading (notebook tab)", () => {
    expect(velociraptorSourceLabel({
      pageUrl: "https://h:5888/app/index.html?org_id=root#/notebooks/N.ABC",
      domHeadings: ["DetectRaptor.Windows.Detection.Evtx"],
    })).toBe("DetectRaptor.Windows.Detection.Evtx");
  });
  it("falls back to the notebook id when no heading, or headings are ambiguous", () => {
    expect(velociraptorSourceLabel({ pageUrl: "https://h:5888/app/index.html?org_id=root#/fullscreen/notebooks/N.D8G0LA8MEASII" }))
      .toBe("notebook N.D8G0LA8MEASII");
    // Two different artifact headings → ambiguous → notebook id, not a guess.
    expect(velociraptorSourceLabel({
      pageUrl: "https://h/#/notebooks/N.XYZ",
      domHeadings: ["DetectRaptor.Windows.Detection.Evtx", "Windows.Hayabusa.Rules"],
    })).toBe("notebook N.XYZ");
  });
  it("returns empty when nothing identifies the source", () => {
    expect(velociraptorSourceLabel({ domInputs: ["Search clients", "10"], pageUrl: "https://h/#/collected/C.x/F.y/results" })).toBe("");
  });

  it("is wired onto the adapter (adapter.sourceLabel is used by the content script)", () => {
    expect(typeof velociraptorAdapter.sourceLabel).toBe("function");
    expect(velociraptorAdapter.sourceLabel!({
      apiUrl: "", pageUrl: "https://h/app/index.html?org_id=root#/notebooks/N.ABC", domInputs: [], domHeadings: [], rows: [],
    })).toBe("notebook N.ABC");
  });
});

describe("elastic.extractRows", () => {
  it("flattens hits.hits to _source with id/index metadata", () => {
    const body = { hits: { hits: [{ _id: "1", _index: "logs", _source: { msg: "a" } }] } };
    expect(elasticAdapter.extractRows("/logs/_search", body)).toEqual([{ _id: "1", _index: "logs", msg: "a" }]);
  });

  it("unwraps the Kibana bsearch rawResponse wrapper", () => {
    const body = { result: { rawResponse: { hits: { hits: [{ _id: "9", _source: { a: 1 } }] } } } };
    expect(elasticAdapter.extractRows("/internal/bsearch", body)).toEqual([{ _id: "9", _index: undefined, a: 1 }]);
  });

  it("unwraps the async-search strategy envelope (/internal/search/ese → response.hits.hits)", () => {
    // The exact shape Kibana's ese strategy returns: the ES _async_search body under `response`.
    const body = {
      id: "FmxTeDA…==", is_partial: false, is_running: false,
      start_time_in_millis: 1781543631529, completion_time_in_millis: 1781543631603,
      response: {
        took: 74, timed_out: false, _shards: { total: 27, successful: 27, skipped: 0, failed: 0 },
        hits: { total: { value: 39 }, hits: [{ _id: "d1", _index: "velociraptor", _source: { "Detection.Name": "Execution - PsExec" } }] },
      },
    };
    expect(elasticAdapter.extractRows("/internal/search/ese", body)).toEqual([
      { _id: "d1", _index: "velociraptor", "Detection.Name": "Execution - PsExec" },
    ]);
  });

  it("flattens docvalue `fields` when _source is disabled (each value a single-element array)", () => {
    // mp_timeline-style hit: index has _source off, so Kibana returns `fields` arrays, not _source.
    const body = {
      response: {
        hits: {
          hits: [{
            _id: "M_cWzJ4", _index: "mp_timeline",
            fields: {
              date: ["2026-06-03T08:42:12.000Z"],
              desc: ["HKU\\S-1-5-21\\Software\\Trigona\\Wallpaper"],
              action: ["MOD"], type: ["REG"], ver: ["5.16"], num: [0],
              tags: ["a", "b"], // genuine multi-value stays an array
            },
          }],
        },
      },
    };
    expect(elasticAdapter.extractRows("/internal/search/ese", body)).toEqual([{
      _id: "M_cWzJ4", _index: "mp_timeline",
      date: "2026-06-03T08:42:12.000Z",
      desc: "HKU\\S-1-5-21\\Software\\Trigona\\Wallpaper",
      action: "MOD", type: "REG", ver: "5.16", num: 0, tags: ["a", "b"],
    }]);
  });

  it("prefers _source over fields, and falls back to fields only when _source is empty/absent", () => {
    const withSource = { hits: { hits: [{ _id: "1", _source: { a: 1 }, fields: { a: [9] } }] } };
    expect(elasticAdapter.extractRows("u", withSource)).toEqual([{ _id: "1", _index: undefined, a: 1 }]);
    const emptySource = { hits: { hits: [{ _id: "2", _source: {}, fields: { a: [7] } }] } };
    expect(elasticAdapter.extractRows("u", emptySource)).toEqual([{ _id: "2", _index: undefined, a: 7 }]);
  });

  it("returns null when there are no hits", () => {
    expect(elasticAdapter.extractRows("u", { hits: { hits: [] } })).toBeNull();
    expect(elasticAdapter.extractRows("u", { took: 5 })).toBeNull();
  });
});

describe("parseResponseBodies", () => {
  it("parses a single JSON document", () => {
    expect(parseResponseBodies('{"a":1}')).toEqual([{ a: 1 }]);
    expect(parseResponseBodies('[1,2,3]')).toEqual([[1, 2, 3]]);
  });

  it("parses streamed NDJSON (one object per line — Kibana bsearch)", () => {
    const ndjson = '{"id":0,"result":{"rawResponse":{"hits":{"hits":[{"_id":"1","_source":{"a":1}}]}}}}\n'
      + '{"id":1,"result":{"rawResponse":{"hits":{"hits":[{"_id":"2","_source":{"a":2}}]}}}}';
    const bodies = parseResponseBodies(ndjson);
    expect(bodies).toHaveLength(2);
    expect((bodies[0] as { id: number }).id).toBe(0);
    expect((bodies[1] as { id: number }).id).toBe(1);
  });

  it("skips blank and non-JSON lines, returns [] for empty input", () => {
    expect(parseResponseBodies("")).toEqual([]);
    expect(parseResponseBodies("   \n  ")).toEqual([]);
    expect(parseResponseBodies('not json\n{"a":1}\n\nalso not json')).toEqual([{ a: 1 }]);
  });

  it("end-to-end: NDJSON bsearch bodies accumulate rows through elastic.extractRows", () => {
    // Mirrors what the content script does: parse the captured body, then run extractRows per object.
    const ndjson = '{"id":0,"result":{"rawResponse":{"hits":{"hits":[{"_id":"1","_index":"logs","_source":{"msg":"a"}}]}}}}\n'
      + '{"id":1,"result":{"rawResponse":{"hits":{"hits":[{"_id":"2","_index":"logs","_source":{"msg":"b"}}]}}}}';
    const rows = parseResponseBodies(ndjson).flatMap((b) => elasticAdapter.extractRows("/internal/bsearch", b) ?? []);
    expect(rows).toEqual([
      { _id: "1", _index: "logs", msg: "a" },
      { _id: "2", _index: "logs", msg: "b" },
    ]);
  });
});

describe("decodeCapturedBodies (compressed bfetch — remote/Cloud Kibana)", () => {
  const item = (id: number, src: Record<string, unknown>) => ({
    id, result: { rawResponse: { hits: { hits: [{ _id: String(id), _source: src }] } } },
  });

  it("passes plain JSON and NDJSON straight through", async () => {
    expect(await decodeCapturedBodies('{"a":1}')).toEqual([{ a: 1 }]);
    const nd = JSON.stringify(item(0, { a: 1 })) + "\n" + JSON.stringify(item(1, { a: 2 }));
    expect(await decodeCapturedBodies(nd)).toHaveLength(2);
  });

  it("decodes a zlib-deflate base64 NDJSON stream (each line is base64(deflate(JSON)))", async () => {
    const line0 = deflateSync(Buffer.from(JSON.stringify(item(0, { msg: "a" })))).toString("base64");
    const line1 = deflateSync(Buffer.from(JSON.stringify(item(1, { msg: "b" })))).toString("base64");
    const bodies = await decodeCapturedBodies(line0 + "\n" + line1);
    const rows = bodies.flatMap((b) => elasticAdapter.extractRows("/internal/bsearch", b) ?? []);
    expect(rows).toEqual([
      { _id: "0", _index: undefined, msg: "a" },
      { _id: "1", _index: undefined, msg: "b" },
    ]);
  });

  it("decodes the { id, result: '<base64>' } compressed-wrapper variant", async () => {
    const inner = { rawResponse: { hits: { hits: [{ _id: "9", _source: { z: 1 } }] } } };
    const wrapper = JSON.stringify({ id: 0, result: deflateSync(Buffer.from(JSON.stringify(inner))).toString("base64") });
    const bodies = await decodeCapturedBodies(wrapper);
    const rows = bodies.flatMap((b) => elasticAdapter.extractRows("/internal/bsearch", b) ?? []);
    expect(rows).toEqual([{ _id: "9", _index: undefined, z: 1 }]);
  });

  it("also handles gzip-compressed lines", async () => {
    const line = gzipSync(Buffer.from(JSON.stringify(item(0, { g: 1 })))).toString("base64");
    const rows = (await decodeCapturedBodies(line)).flatMap((b) => elasticAdapter.extractRows("u", b) ?? []);
    expect(rows).toEqual([{ _id: "0", _index: undefined, g: 1 }]);
  });

  // #430: inflateBase64Json read the whole DecompressionStream with `new Response(stream).text()`,
  // which materializes the entire output before anything can look at its size. The input reaches
  // it from a page-forgeable DFIR_CAPTURE_MSG — the same untrusted channel the DANGEROUS_KEYS
  // guard exists for — and the hook's 8 MB cap does not apply, because a script in the page's MAIN
  // world can post the message itself and never goes through the hook.
  describe("decompression bomb guard", () => {
    // ~800 KB of JSON from a ~2 KB input: high ratio, and deliberately VALID JSON so that without
    // the cap it inflates and parses successfully. A bomb of nulls would return null either way
    // and the test would pass for the wrong reason.
    const inflatesTo = JSON.stringify(new Array(400_000).fill(0));
    const bomb = deflateSync(Buffer.from(inflatesTo)).toString("base64");

    it("aborts past the cap and returns null instead of materializing the output", async () => {
      expect(bomb.length).toBeLessThan(16 * 1024);              // tiny input...
      expect(inflatesTo.length).toBeGreaterThan(500 * 1024);    // ...large output
      expect(await inflateBase64Json(bomb, 64 * 1024)).toBeNull();
    });

    it("is the cap doing it, not the payload — the same bytes decode under a larger cap", async () => {
      const decoded = await inflateBase64Json(bomb, 4 * 1024 * 1024);
      expect(Array.isArray(decoded)).toBe(true);
      expect((decoded as unknown[]).length).toBe(400_000);
    });

    it("still decodes an ordinary payload, at a small cap and at the production one", async () => {
      const payload = { rawResponse: { hits: { hits: [{ _id: "1", _source: { ok: true } }] } } };
      const line = deflateSync(Buffer.from(JSON.stringify(payload))).toString("base64");
      expect(await inflateBase64Json(line, 64 * 1024)).toEqual(payload);
      expect(await inflateBase64Json(line)).toEqual(payload);
    });

    it("caps at 64 MB by default — far above a real bfetch response, far below a heap", () => {
      expect(MAX_INFLATED_BYTES).toBe(64 * 1024 * 1024);
    });
  });

  it("returns [] for empty input and skips undecodable lines", async () => {
    expect(await decodeCapturedBodies("")).toEqual([]);
    expect(await decodeCapturedBodies("   ")).toEqual([]);
    // A short non-base64, non-JSON line is skipped, not thrown.
    expect(await decodeCapturedBodies("garbage!!")).toEqual([]);
  });
});

describe("crowdstrike.extractRows", () => {
  it("returns the events array", () => {
    const body = { events: [{ id: "e1" }, { id: "e2" }] };
    expect(crowdstrikeAdapter.extractRows("/loggingapi/x", body)).toEqual(body.events);
  });

  it("returns resources when they are objects, not an id-list", () => {
    expect(crowdstrikeAdapter.extractRows("/detects/v2", { resources: [{ detection_id: "d1" }] })).toEqual([{ detection_id: "d1" }]);
    expect(crowdstrikeAdapter.extractRows("/detects/v1/queries", { resources: ["id1", "id2"] })).toBeNull();
  });

  it("returns null with no rows", () => {
    expect(crowdstrikeAdapter.extractRows("u", { meta: {}, errors: [] })).toBeNull();
  });
});

describe("securityonion.extractRows", () => {
  it("flattens events[].payload with _id/_index metadata (SOC EventSearchResults)", () => {
    const body = {
      totalEvents: 2,
      events: [
        {
          id: "ru5", source: "so:.ds-logs-suricata-so-2026.06.19-000001",
          timestamp: "2026-06-19T20:08:15.970Z", score: 0,
          payload: { "@timestamp": "2026-06-19T20:08:15.970Z", "rule.name": "ET MALWARE Win32/Trojan", "source.ip": "10.0.0.5", "event.module": "suricata" },
        },
        {
          id: "rv6", source: "so:.ds-logs-zeek-so-2026.06.19-000017",
          timestamp: "2026-06-19T20:09:00.000Z", score: 0,
          payload: { "@timestamp": "2026-06-19T20:09:00.000Z", "destination.ip": "1.2.3.4", "event.module": "zeek" },
        },
      ],
      metrics: {},
    };
    expect(securityOnionAdapter.extractRows("/api/events/?query=x", body)).toEqual([
      { _id: "ru5", _index: "so:.ds-logs-suricata-so-2026.06.19-000001", "@timestamp": "2026-06-19T20:08:15.970Z", "rule.name": "ET MALWARE Win32/Trojan", "source.ip": "10.0.0.5", "event.module": "suricata" },
      { _id: "rv6", _index: "so:.ds-logs-zeek-so-2026.06.19-000017", "@timestamp": "2026-06-19T20:09:00.000Z", "destination.ip": "1.2.3.4", "event.module": "zeek" },
    ]);
  });

  it("carries the record timestamp only when payload lacks a time field", () => {
    const body = { events: [{ id: "a", source: "idx", timestamp: "2026-06-19T00:00:00Z", payload: { "rule.name": "x" } }] };
    expect(securityOnionAdapter.extractRows("u", body)).toEqual([
      { _id: "a", _index: "idx", "rule.name": "x", timestamp: "2026-06-19T00:00:00Z" },
    ]);
  });

  it("returns null for metrics-only / empty-events / non-object responses", () => {
    expect(securityOnionAdapter.extractRows("u", { totalEvents: 0, events: [], metrics: { "rule.name": [{ keys: ["X"], value: 5 }] } })).toBeNull();
    expect(securityOnionAdapter.extractRows("u", { metrics: {} })).toBeNull();
    expect(securityOnionAdapter.extractRows("u", "nope")).toBeNull();
  });

  it("tolerates a missing payload and passes a non-object element through", () => {
    expect(securityOnionAdapter.extractRows("u", { events: [{ id: "a", source: "idx" }] })).toEqual([{ _id: "a", _index: "idx" }]);
    expect(securityOnionAdapter.extractRows("u", { events: ["raw"] })).toEqual(["raw"]);
  });

  it("lets a payload field override the synthetic _id/_index metadata (spread precedence)", () => {
    expect(securityOnionAdapter.extractRows("u", { events: [{ id: "x", source: "y", payload: { _id: "real", "rule.name": "r" } }] }))
      .toEqual([{ _id: "real", _index: "y", "rule.name": "r" }]);
  });
});

describe("securityOnionAdapter.sourceLabel", () => {
  it("derives the SOC view name from the page hash", () => {
    expect(securityOnionAdapter.sourceLabel!({ apiUrl: "/api/events/", pageUrl: "https://manager.example/#/hunt?q=*", domInputs: [], domHeadings: [], rows: [] })).toBe("Security Onion Hunt");
    expect(securityOnionAdapter.sourceLabel!({ apiUrl: "", pageUrl: "https://manager.example/#/alerts", domInputs: [], domHeadings: [], rows: [] })).toBe("Security Onion Alerts");
  });
  it("returns empty when no SOC data view is in the hash", () => {
    expect(securityOnionAdapter.sourceLabel!({ apiUrl: "", pageUrl: "https://manager.example/#/grid", domInputs: [], domHeadings: [], rows: [] })).toBe("");
  });
});

describe("socrates.extractRows / matchUrl / sourceLabel", () => {
  it("returns the array from an /api/events body", () => {
    const body = [
      { event_type: "alert", timestamp: "t", alert: { signature: "ET MALWARE x" } },
      { event_type: "dns", dns: { rrname: "evil.example" } },
    ];
    expect(socratesAdapter.extractRows("/api/events?md5=x&type=alert", body)).toEqual(body);
  });

  it("returns the array from an /api/sigma-alerts body", () => {
    const body = [{ rule_title: "Suspicious PowerShell", rule_id: "r1", level: "high", mitre_techniques: "T1059.001" }];
    expect(socratesAdapter.extractRows("/api/sigma-alerts?md5=x", body)).toEqual(body);
  });

  it("returns null for an empty array, a non-array body, and filters non-objects", () => {
    expect(socratesAdapter.extractRows("/api/events", [])).toBeNull();
    expect(socratesAdapter.extractRows("/api/events", { events: [] })).toBeNull();
    expect(socratesAdapter.extractRows("/api/events", [1, "x", { event_type: "alert" }])).toEqual([{ event_type: "alert" }]);
  });

  it("sourceLabel is SO-CRATES and apiPatterns cover both feeds", () => {
    expect(socratesAdapter.sourceLabel?.({ apiUrl: "/api/events", pageUrl: "http://x/socrates.html", domInputs: [], domHeadings: [], rows: [] })).toBe("SO-CRATES");
    expect([...socratesAdapter.apiPatterns]).toEqual(["/api/events", "/api/sigma-alerts"]);
  });
});

describe("volweb.extractRows", () => {
  it("returns the artefacts array from the plugin-detail envelope", () => {
    const body = { name: "windows.pslist.PsList", artefacts: [{ PID: 4, ImageFileName: "System" }, { PID: 88, ImageFileName: "smss.exe" }] };
    expect(volwebAdapter.extractRows("/api/evidence/12/plugin/windows.pslist.PsList/", body)).toEqual(body.artefacts);
  });

  it("returns the artefacts array from the timeliner (unfiltered) variant", () => {
    const body = { name: "windows.netscan.NetScan", artefacts: [{ LocalAddr: "10.0.0.5" }] };
    expect(volwebAdapter.extractRows("/api/evidence/12/plugin/windows.netscan.NetScan/artefacts/", body)).toEqual(body.artefacts);
  });

  it("returns null when artefacts is empty or missing, and for non-object bodies", () => {
    expect(volwebAdapter.extractRows("u", { name: "x", artefacts: [] })).toBeNull();
    expect(volwebAdapter.extractRows("u", { name: "x" })).toBeNull();
    expect(volwebAdapter.extractRows("u", "nope")).toBeNull();
  });
});

describe("volwebSourceLabel", () => {
  it("derives the plugin name from the plugin-artefacts API URL", () => {
    expect(volwebSourceLabel({ apiUrl: "/api/evidence/12/plugin/windows.pslist.PsList/" })).toBe("windows.pslist.PsList");
  });
  it("derives the plugin name from the timeliner artefacts URL variant", () => {
    expect(volwebSourceLabel({ apiUrl: "/api/evidence/12/plugin/windows.netscan.NetScan/artefacts/" })).toBe("windows.netscan.NetScan");
  });
  it("returns empty when the URL doesn't carry a plugin name", () => {
    expect(volwebSourceLabel({ apiUrl: "/api/evidence/12/plugins/" })).toBe("");
    expect(volwebSourceLabel({})).toBe("");
  });
  it("is wired onto the adapter", () => {
    expect(typeof volwebAdapter.sourceLabel).toBe("function");
  });
});

// #3249: the view part of a Velociraptor page address; a change clears the captured rows.
describe("velociraptorAdapter.routeKey", () => {
  const base = "https://velociraptor.lab.test/app/index.html";
  it("returns the hash route without its query", () => {
    expect(velociraptorAdapter.routeKey?.(`${base}#/collected/C.1/F.1/results`)).toBe("#/collected/C.1/F.1/results");
    expect(velociraptorAdapter.routeKey?.(`${base}#/notebooks/N.ABC`)).toBe("#/notebooks/N.ABC");
    expect(velociraptorAdapter.routeKey?.(`${base}#/host`)).toBe("#/host");
    expect(velociraptorAdapter.routeKey?.(`${base}#/collected/C.1/F.1/results?page=2`)).toBe(
      "#/collected/C.1/F.1/results",
    );
  });
  it("returns an empty key for an address it cannot read", () => {
    expect(velociraptorAdapter.routeKey?.("not a url")).toBe("");
  });
});
