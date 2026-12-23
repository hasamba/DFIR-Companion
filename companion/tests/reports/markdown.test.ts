import { describe, it, expect } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { TYPE_SEED_PREFIX } from "../../src/analysis/incidentTypes.js";

describe("renderMarkdownReport uncertainty ledger (#73)", () => {
  it("renders the uncertainty ledger, weakest status first, with basis and gap", () => {
    const state = emptyState("c1");
    state.uncertainties = [
      { topic: "credential theft", status: "confirmed", basis: "Mimikatz on DC01", gap: "" },
      { topic: "attribution", status: "speculated", basis: "TTP overlap", gap: "pivot the C2 infra via CTI" },
    ];
    const md = renderMarkdownReport(state);
    expect(md).toContain("### Analytical confidence — uncertainty ledger");
    expect(md).toContain("🟠 Speculated");
    expect(md).toContain("✅ Confirmed");
    expect(md).toContain("pivot the C2 infra via CTI");
    // Weakest status (speculated) must appear before the confirmed row.
    expect(md.indexOf("attribution")).toBeLessThan(md.indexOf("credential theft"));
  });

  it("shows a placeholder when no uncertainties were assessed", () => {
    const md = renderMarkdownReport(emptyState("c1"));
    expect(md).toContain("### Analytical confidence — uncertainty ledger");
    expect(md).toContain("Not assessed yet — run synthesis.");
  });
});

describe("renderMarkdownReport — indicators removed by the IOC exclude list (#2151)", () => {
  const finding = (extra: Record<string, unknown> = {}) => ({
    id: "f1",
    severity: "High" as const,
    title: "Beacon",
    description: "d",
    relatedIocs: [],
    mitreTechniques: [],
    sourceScreenshots: [],
    firstSeen: "2026-05-28T10:00:00.000Z",
    lastUpdated: "2026-05-28T10:00:00.000Z",
    status: "open" as const,
    ...extra,
  });

  it("names each removed indicator on its own line, flattened onto that line", () => {
    const state = emptyState("c1");
    state.findings.push(
      finding({ excludedIocRefs: [{ value: "host.lan\n# injected", type: "domain", ruleId: "r1" }] }),
    );
    const md = renderMarkdownReport(state);
    const line = md.split("\n").find((l) => l.startsWith("- Indicators removed by the IOC exclude list:"));
    expect(line).toBeDefined();
    expect(line).toContain("host.lan");
    expect(md).not.toMatch(/^# injected/m);
  });

  it("adds nothing for a finding without removed indicators", () => {
    const state = emptyState("c1");
    state.findings.push(finding());
    expect(renderMarkdownReport(state)).not.toContain("IOC exclude list:");
  });
});

describe("renderMarkdownReport", () => {
  it("cites each finding's supporting forensic events as a numbered footnote list (#222)", () => {
    const state = emptyState("c1");
    state.findings.push({
      id: "f1",
      severity: "High",
      title: "Lateral movement",
      description: "PsExec used",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "2026-05-28T10:00:00.000Z",
      lastUpdated: "2026-05-28T10:00:00.000Z",
      status: "open",
      relatedEventIds: ["e1", "e2"],
    });
    state.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-28T09:00:00.000Z",
        description: "PsExec service installed on DC01",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: ["f1"],
        sourceScreenshots: [],
      },
      {
        id: "e2",
        timestamp: "2026-05-28T09:05:00.000Z",
        description: "PsExec connected to FS01",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: ["f1"],
        sourceScreenshots: [],
      },
    );

    const md = renderMarkdownReport(state);
    expect(md).toContain("Cited events: [1] e1, [2] e2");
    expect(md).toContain("[1] 2026-05-28T09:00:00.000Z [High] PsExec service installed on DC01");
    expect(md).toContain("[2] 2026-05-28T09:05:00.000Z [High] PsExec connected to FS01");
  });

  it("falls back to the reverse relatedFindingIds link when a finding has no relatedEventIds of its own (#222)", () => {
    const state = emptyState("c1");
    state.findings.push({
      id: "f1",
      severity: "High",
      title: "Legacy finding",
      description: "no citations field",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "2026-05-28T10:00:00.000Z",
      lastUpdated: "2026-05-28T10:00:00.000Z",
      status: "open",
    });
    state.forensicTimeline.push({
      id: "e9",
      timestamp: "2026-05-28T09:00:00.000Z",
      description: "legacy backlinked event",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: ["f1"],
      sourceScreenshots: [],
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("Cited events: [1] e9");
  });

  it("renders the derived technical sections under the template structure", () => {
    const state = emptyState("c1");
    state.lastSummary = "Host WIN-01 compromised via phishing.";
    state.findings.push({
      id: "f1",
      severity: "Critical",
      title: "Ransomware",
      description: "encryptor dropped",
      relatedIocs: ["i1"],
      mitreTechniques: ["T1486"],
      sourceScreenshots: ["000005_t.webp"],
      firstSeen: "2026-05-28T10:00:00.000Z",
      lastUpdated: "2026-05-28T10:05:00.000Z",
      status: "confirmed",
    });
    state.iocs.push({ id: "i1", type: "hash", value: "abc123", firstSeen: "2026-05-28T10:00:00.000Z" });
    state.timeline.push({
      timestamp: "2026-05-28T10:00:00.000Z",
      windowSequence: 1,
      description: "Reviewed file system",
      sourceScreenshots: ["000005_t.webp"],
    });
    state.mitreTechniques.push({ id: "T1486", name: "Data Encrypted for Impact", findingIds: ["f1"] });

    const md = renderMarkdownReport(state);
    expect(md).toContain("# Incident Investigation Report");
    expect(md).toContain("## 2 Executive summary");
    expect(md).toContain("Host WIN-01 compromised");
    expect(md).toContain("### 3.1 Incident timeline");
    expect(md).toContain("### 4.3 Findings");
    expect(md).toContain("Ransomware");
    expect(md).toContain("### 4.5 Customer exposure");
    expect(md).toContain("### 4.6 MITRE ATT&CK");
    expect(md).toContain("T1486");
    // The investigation timeline and the attachments section are no longer in the report.
    expect(md).not.toContain("Investigation timeline");
    expect(md).not.toContain("## 6 Attachments");
    // The incident timeline no longer carries an Evidence column.
    expect(md).not.toContain("| Time | Count | Severity | Event | MITRE | Findings | Evidence |");
  });

  it("renders the adversary-group hints subsection (4.6.1) with the not-attribution caveat", () => {
    const state = emptyState("c1");
    // Common techniques several real groups share → at least one hint clears the 3-overlap default.
    state.findings.push({
      id: "f1",
      severity: "High",
      title: "intrusion",
      description: "",
      relatedIocs: [],
      mitreTechniques: ["T1566", "T1059.001", "T1078", "T1003", "T1021", "T1053"],
      sourceScreenshots: [],
      firstSeen: "2026-05-28T10:00:00.000Z",
      lastUpdated: "2026-05-28T10:00:00.000Z",
      status: "open",
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("#### 4.6.1 Adversary group hints");
    expect(md).toContain("not attribution");
    expect(md).toContain("| Group | Aliases | Overlap (exact) | Overlapping techniques |");
    expect(md).toContain("exact sub-technique match"); // the legend explaining bold
    expect(md).toMatch(/https:\/\/attack\.mitre\.org\/groups\/G\d{4}\//);
  });

  it("renders the Likely playbook subsection (4.6.2) with a per-step breakdown and its source (#230)", () => {
    const state = emptyState("c1");
    // Conti's documented chain, in order — a 100% sequence match.
    const chain = ["T1566.001", "T1059.001", "T1003.001", "T1021.002", "T1486"];
    chain.forEach((t, i) => {
      state.forensicTimeline.push({
        id: `e${i}`,
        timestamp: `2026-05-28T10:0${i}:00.000Z`,
        description: t,
        severity: "High",
        mitreTechniques: [t],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WKSTN01",
      });
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("#### 4.6.2 Likely playbook");
    expect(md).toContain("not attribution");
    expect(md).toContain("Conti");
    expect(md).toContain("**100%**");
    expect(md).toContain("| # | Step | Tactic | Status | Evidence |");
    expect(md).toContain("✅ matched");
    // Links back to the advisory the chain was distilled from.
    expect(md).toMatch(/\[source\]\(https:\/\/www\.cisa\.gov\//);
  });

  it("names an unobserved playbook step as an evidence gap (4.6.3) (#230)", () => {
    const state = emptyState("c1");
    // Conti's chain with the LSASS step absent — matched either side, so the chain still holds.
    const chain = ["T1566.001", "T1059.001", "T1021.002", "T1486"];
    chain.forEach((t, i) => {
      state.forensicTimeline.push({
        id: `e${i}`,
        timestamp: `2026-05-28T10:0${i}:00.000Z`,
        description: t,
        severity: "High",
        mitreTechniques: [t],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WKSTN01",
      });
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("#### 4.6.3 Evidence gaps — what this case is missing");
    expect(md).toContain("Unobserved playbook step");
    expect(md).toContain("T1003.001");
    // The gap must state the two readings — not-happened vs not-collected — never just "missing".
    expect(md).toMatch(/did not happen, or the evidence for (it|them) was not collected/i);
  });

  it("renders a complete-silence timeline gap in the §3.3 coverage section", () => {
    const state = emptyState("c1");
    // Dense one-minute cadence, then a 2-hour blackout, then activity resumes — one source.
    let ms = Date.parse("2026-05-28T08:00:00.000Z");
    for (let i = 0; i < 8; i++) {
      state.forensicTimeline.push({
        id: `a${i}`,
        timestamp: new Date(ms).toISOString(),
        description: "logon",
        severity: "Info",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        sources: ["EventLog"],
      });
      ms += 60_000;
    }
    state.forensicTimeline.push({
      id: "b0",
      timestamp: "2026-05-28T10:07:00.000Z",
      description: "logon",
      severity: "Info",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: ["EventLog"],
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("### 3.3 Timeline coverage");
    expect(md).toContain("complete silence");
    expect(md).toContain("lead, not proof"); // the caveat
    expect(md).toContain("| Severity | Gap | Duration | Silent sources | Still active |");
  });

  it("shows a placeholder for adversary hints when the case has no techniques", () => {
    const md = renderMarkdownReport(emptyState("c9"));
    expect(md).toContain("#### 4.6.1 Adversary group hints");
    expect(md).toContain("No techniques identified yet");
  });

  it("includes every template chapter and shows placeholders for empty human sections", () => {
    const md = renderMarkdownReport(emptyState("c9"));
    for (const heading of [
      "## 1 Report metadata",
      "## 1.1 Report revisions",
      "## 1.3 Disclaimer and reading guide",
      "### 1.3.1 Timestamps",
      "### 1.3.2 Statements of probability",
      "### 1.3.3 Statements of confidence",
      "## 1.4 Intended audience",
      "## 2 Executive summary",
      "## 2.2 Investigation limitations",
      "## 2.3 Investigation goals and targets",
      "## 2.4 Glossary of terms",
      "## 3 Timeline of events",
      "### 3.1 Incident timeline",
      "### 3.2 Narrative timeline",
      "### 3.3 Timeline coverage",
      "## 4 Investigation",
      "## 5 Conclusions and recommendations",
    ]) {
      expect(md).toContain(heading);
    }
    // Empty human-only sections get the to-be-completed placeholder.
    expect(md).toContain("To be completed by the investigator");
    // Incident ID is optional — omitted entirely when not set (no case-id fallback).
    expect(md).not.toContain("**Incident ID:**");
    // Distribution list is optional — omitted entirely when empty.
    expect(md).not.toContain("## 1.2 Distribution list");
    // Business Impact Analysis is human-only and optional — omitted when not written.
    expect(md).not.toContain("## 2.1 Business Impact Analysis");
    // These sections were dropped from the report entirely.
    expect(md).not.toContain("Investigation timeline");
    expect(md).not.toContain("Investigation threads");
    expect(md).not.toContain("## 6 Attachments");
    // Revisions auto-seed a 1.0 row even with no human input.
    expect(md).toContain("| 1.0 |");
  });

  it("makes incident ID and distribution optional, and supports multiple people", () => {
    const meta = emptyReportMeta();
    meta.investigators = ["Jane Doe", "John Roe"];
    meta.reviewer = "Riley Reviewer";
    meta.incidentManager = "Morgan Manager";

    const md = renderMarkdownReport(emptyState("c1"), meta);
    expect(md).toContain("**Investigators:** Jane Doe, John Roe");
    expect(md).toContain("**Reviewer:** Riley Reviewer");
    expect(md).toContain("**Incident manager:** Morgan Manager");
    expect(md).not.toContain("**Incident ID:**");

    // With an incident id and a single investigator, the label is singular and the line shows.
    const meta2 = emptyReportMeta();
    meta2.incidentId = "INC-42";
    meta2.investigators = ["Solo Investigator"];
    meta2.distribution = [{ name: "Ellie", role: "CISO", method: "email" }];
    const md2 = renderMarkdownReport(emptyState("c1"), meta2);
    expect(md2).toContain("**Incident ID:** INC-42");
    expect(md2).toContain("**Investigator:** Solo Investigator");
    expect(md2).toContain("## 1.2 Distribution list");
    expect(md2).toContain("| Ellie | CISO | email |");
  });

  it("renders the optional company name and logo on the title page (above the title)", () => {
    const logo =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    const meta = emptyReportMeta();
    meta.companyName = "Acme DFIR";
    meta.companyLogo = logo;
    const md = renderMarkdownReport(emptyState("c1"), meta);
    expect(md).toContain(`![Acme DFIR logo](${logo})`);
    expect(md).toContain("**Acme DFIR**");
    // Branding sits before the report title.
    expect(md.indexOf(logo)).toBeLessThan(md.indexOf("# Incident Investigation Report"));

    // Both are optional — a default (empty) meta emits no image and no company line.
    const plain = renderMarkdownReport(emptyState("c1"));
    expect(plain).not.toContain("![");
    expect(plain).not.toContain("data:image/");
  });

  it("lists compromised assets with their related IoCs (4.2)", () => {
    const s = emptyState("c1");
    const hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    s.iocs.push({ id: "i1", type: "hash", value: hash, firstSeen: "" });
    s.findings.push({
      id: "f1",
      severity: "Critical",
      title: "RW",
      description: "",
      relatedIocs: ["i1"],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "",
      lastUpdated: "",
      status: "confirmed",
    });
    s.forensicTimeline.push({
      id: "e1",
      timestamp: "",
      description: "encryptor",
      severity: "Critical",
      mitreTechniques: [],
      relatedFindingIds: ["f1"],
      sourceScreenshots: [],
      asset: "WIN-01",
      sha256: hash,
    });

    const md = renderMarkdownReport(s);
    expect(md).toContain("### 4.2 Compromised assets");
    expect(md).toContain("| WIN-01 | host |");
    expect(md).toContain(hash); // related IoC value listed

    // Empty case shows the placeholder, not a table.
    expect(renderMarkdownReport(emptyState("c9"))).toContain("_No compromised assets identified yet._");
  });

  it("includes the Business Impact Analysis only when the investigator writes one", () => {
    expect(renderMarkdownReport(emptyState("c1"))).not.toContain("## 2.1 Business Impact Analysis");
    const meta = emptyReportMeta();
    meta.businessImpact = "Email and file services were down for 6 hours.";
    const md = renderMarkdownReport(emptyState("c1"), meta);
    expect(md).toContain("## 2.1 Business Impact Analysis");
    expect(md).toContain("Email and file services were down for 6 hours.");
  });

  it("auto-calculates the glossary from the report text unless overridden", () => {
    const state = emptyState("c1");
    state.attackerPath =
      "Initial access via phishing, credentials dumped from LSASS, then ransomware deployed.";
    const md = renderMarkdownReport(state);
    expect(md).toContain("## 2.4 Glossary of terms");
    expect(md).toContain("| LSASS |");
    expect(md).toContain("| phishing |");
    expect(md).toContain("| ransomware |");

    // A human glossary overrides the auto-derived one.
    const meta = emptyReportMeta();
    meta.glossary = [{ term: "CUSTOM", explanation: "only this" }];
    const overridden = renderMarkdownReport(state, meta);
    expect(overridden).toContain("| CUSTOM | only this |");
    expect(overridden).not.toContain("| LSASS |");
  });

  it("lets human ReportMeta override the executive summary and add recommendations", () => {
    const state = emptyState("c1");
    state.lastSummary = "AI-generated summary that should be overridden.";
    const meta = emptyReportMeta();
    meta.organization = "ExampleCorp";
    meta.investigators = ["Jane Doe"];
    meta.executiveSummary = "Human-authored executive summary.";
    meta.recommendations = ["Deploy EDR to all endpoints", "Rotate domain admin credentials"];
    meta.glossary = [{ term: "EDR", explanation: "Endpoint Detection and Response" }];

    const md = renderMarkdownReport(state, meta);
    expect(md).toContain("**Organization:** ExampleCorp");
    expect(md).toContain("**Investigator:** Jane Doe");
    expect(md).toContain("Human-authored executive summary.");
    expect(md).not.toContain("AI-generated summary that should be overridden.");
    expect(md).toContain("Deploy EDR to all endpoints");
    expect(md).toContain("| EDR | Endpoint Detection and Response |");
  });

  it("renders the disclaimer by default and omits it when turned off", () => {
    const withDisclaimer = renderMarkdownReport(emptyState("c1"));
    expect(withDisclaimer).toContain("Statements of probability");

    const meta = emptyReportMeta();
    meta.includeDisclaimer = false;
    const without = renderMarkdownReport(emptyState("c1"), meta);
    expect(without).not.toContain("Statements of probability");
  });

  it("renders the attack path and incident timeline ordered by event time", () => {
    const state = emptyState("c1");
    state.attackerPath = "Initial access via phishing, then PsExec lateral movement, then ransomware.";
    state.forensicTimeline.push(
      {
        id: "e2",
        timestamp: "2026-05-20T15:00:00Z",
        description: "Ransomware encryptor executed",
        severity: "Critical",
        mitreTechniques: ["T1486"],
        relatedFindingIds: ["f1"],
        sourceScreenshots: ["s2.webp"],
      },
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "Phishing email opened",
        severity: "High",
        mitreTechniques: ["T1566"],
        relatedFindingIds: [],
        sourceScreenshots: ["s1.webp"],
      },
    );

    const md = renderMarkdownReport(state);
    expect(md).toContain("### 4.1 Attack path");
    expect(md).toContain("PsExec lateral movement");
    expect(md).toContain("### 3.1 Incident timeline");
    expect(md).toContain("Phishing email opened");
    expect(md.indexOf("Phishing email opened")).toBeLessThan(md.indexOf("Ransomware encryptor executed"));
  });

  it("escapes pipe characters in MITRE table cells", () => {
    const state = emptyState("c2");
    state.mitreTechniques.push({ id: "T1003", name: "OS Credential Dumping | LSASS", findingIds: ["f1"] });
    const md = renderMarkdownReport(state);
    expect(md).toContain("OS Credential Dumping \\| LSASS");
  });

  it("#12: neutralizes newlines in table cells so a multi-line value doesn't break the table into spurious rows", () => {
    // A multi-line revision comment reaches cellMd via the revisions table. The \n ends the GFM
    // row; the text after becomes bogus extra rows with empty trailing cells. The fix collapses
    // \r\n into a space so the row stays a single row.
    const state = emptyState("c2");
    const meta = emptyReportMeta();
    meta.revisions = [
      { version: "1.0", date: "2026-05-22", author: "Analyst", comments: "Initial\r\ndraft\nwith newlines" },
    ];
    const md = renderMarkdownReport(state, meta);
    // The revisions row must be a single line; the newlines collapsed to a space.
    const row = md.split("\n").find((l) => l.includes("Initial") && l.includes("draft"));
    expect(row).toBeDefined();
    expect(row!).toContain("Initial draft with newlines");
    // No spurious extra rows from the newlines.
    const bogus = md.split("\n").filter((l) => /^\| draft \|/.test(l) || /^\| with newlines/.test(l));
    expect(bogus).toHaveLength(0);
  });

  it("sorts findings by severity (Critical first)", () => {
    const state = emptyState("c1");
    const mk = (id: string, sev: "Critical" | "Low") => ({
      id,
      severity: sev,
      title: id,
      description: "",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open" as const,
    });
    state.findings.push(mk("low1", "Low"), mk("crit1", "Critical"));
    const md = renderMarkdownReport(state);
    expect(md.indexOf("crit1")).toBeLessThan(md.indexOf("low1"));
  });

  it("renders key investigative questions and the IOC section", () => {
    const state = emptyState("c1");
    state.keyQuestions.push(
      {
        id: "q1",
        question: "What was the initial access vector?",
        status: "answered",
        answer: "phishing email",
        pointer: "finding f3",
      },
      {
        id: "q2",
        question: "Was there lateral movement?",
        status: "unknown",
        answer: "",
        pointer: "collect 4624 logs on targets",
      },
    );
    state.iocs.push({
      id: "i1",
      type: "ip",
      value: "10.0.0.5",
      firstSeen: "2026-05-20T09:00:00Z",
      // A verdict makes it a real INDICATOR — a bare, unenriched value is now an observation and
      // reduced to a count, not listed in the indicators table.
      enrichments: [{ source: "AbuseIPDB", verdict: "malicious", fetchedAt: "2026-05-20T09:00:00Z" }],
    });

    const md = renderMarkdownReport(state);
    expect(md).toContain("### 4.7 Key investigative questions");
    expect(md).toContain("What was the initial access vector?");
    expect(md).toContain("collect 4624 logs on targets");
    expect(md).toContain("### 4.4 Indicators of compromise");
    expect(md).toContain("10.0.0.5");
  });

  it("falls back to recommended next steps as draft recommendations when none are authored", () => {
    const state = emptyState("c1");
    state.nextSteps.push(
      {
        id: "n1",
        priority: "critical",
        action: "Pull Security.evtx on ALClient07",
        rationale: "confirm initial access",
        pointer: "event e3",
      },
      { id: "n2", priority: "high", action: "Detonate Bubeus.exe", rationale: "find C2", pointer: "ioc i2" },
    );
    const md = renderMarkdownReport(state);
    expect(md).toContain("## 5 Conclusions and recommendations");
    expect(md).toContain("CRITICAL");
    expect(md).toContain("Pull Security.evtx on ALClient07");
    expect(md).toContain("Detonate Bubeus.exe");
  });

  it("does not render investigation threads (removed from the report)", () => {
    const state = emptyState("c1");
    state.openThreads.push(
      {
        id: "t1",
        description: "trace lateral movement",
        status: "open",
        openedAt: "2026-05-20T10:00:00Z",
        closedAt: null,
      },
      {
        id: "t2",
        description: "identify C2 domain",
        status: "closed",
        openedAt: "2026-05-20T10:00:00Z",
        closedAt: "2026-05-20T12:00:00Z",
      },
    );
    const md = renderMarkdownReport(state);
    expect(md).not.toContain("Investigation threads");
    expect(md).not.toContain("trace lateral movement");
    expect(md).not.toContain("identify C2 domain");
  });

  it("does not render the answered-questions block in conclusions", () => {
    const state = emptyState("c1");
    state.keyQuestions.push({
      id: "q1",
      question: "What was the initial access vector?",
      status: "answered",
      answer: "phishing email",
      pointer: "f3",
    });
    const md = renderMarkdownReport(state);
    expect(md).not.toContain("Answered investigation questions");
  });

  it("includes customer exposure when provided", () => {
    const md = renderMarkdownReport(emptyState("c1"), undefined, {
      checkedAt: "2026-06-08T12:00:00Z",
      providers: ["Have I Been Pwned"],
      targets: { domains: ["example.com"], emails: ["alice@example.com"] },
      results: [
        {
          provider: "Have I Been Pwned",
          targetType: "email",
          target: "alice@example.com",
          email: "alice@example.com",
          breach: "Adobe",
          breachDate: "2013-10-04",
          exposedData: ["Email addresses", "Passwords"],
          secretPresent: true,
        },
      ],
      errors: [],
    });

    expect(md).toContain("### 4.5 Customer exposure");
    expect(md).toContain("Have I Been Pwned");
    expect(md).toContain("credential material present");
  });

  it("shows only found exposure rows — clean 'checked, no breach' rows are dropped", () => {
    const md = renderMarkdownReport(emptyState("c1"), undefined, {
      checkedAt: "2026-06-08T12:00:00Z",
      providers: ["Have I Been Pwned"],
      targets: { domains: [], emails: ["alice@example.com", "bob@example.com"] },
      results: [
        {
          provider: "Have I Been Pwned",
          targetType: "email",
          target: "alice@example.com",
          email: "alice@example.com",
          breach: "Adobe",
        },
        {
          provider: "Have I Been Pwned",
          targetType: "email",
          target: "bob@example.com",
          email: "bob@example.com",
        }, // clean → dropped
      ],
      errors: [],
    });

    // Assert on the table-row form (`email:<target>`), which only appears in a rendered row —
    // both addresses also appear in the "Customer emails:" targets line, so a bare contains is ambiguous.
    expect(md).toContain("email:alice@example.com");
    expect(md).not.toContain("email:bob@example.com");
  });

  it("renders 'no exposures found' when every checked target is clean", () => {
    const md = renderMarkdownReport(emptyState("c1"), undefined, {
      checkedAt: "2026-06-08T12:00:00Z",
      providers: ["Have I Been Pwned"],
      targets: { domains: [], emails: ["clean@example.com"] },
      results: [
        {
          provider: "Have I Been Pwned",
          targetType: "email",
          target: "clean@example.com",
          email: "clean@example.com",
        },
      ],
      errors: [],
    });

    expect(md).toContain("_No customer exposures found._");
  });

  it("renders the §4.9 beacon candidates section — placeholder when none, a row for a periodic channel", () => {
    const empty = emptyState("c1");
    const mdEmpty = renderMarkdownReport(empty);
    expect(mdEmpty).toContain("### 4.9 Beacon candidates");
    expect(mdEmpty).toContain("_No periodic outbound channels detected in the network events._");

    const beaconing = emptyState("c1");
    const start = Date.parse("2026-05-28T00:00:00.000Z");
    for (let i = 0; i < 6; i++) {
      beaconing.forensicTimeline.push({
        id: `n${i}`,
        timestamp: new Date(start + i * 60_000).toISOString(),
        description: "WIN-01 → 185.10.20.30",
        severity: "Info",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
        dstIp: "185.10.20.30",
        port: 443,
        action: "network_send",
      });
    }
    const md = renderMarkdownReport(beaconing);
    expect(md).toContain("### 4.9 Beacon candidates");
    expect(md).toContain("185.10.20.30:443");
    expect(md).toContain("WIN-01");
    expect(md).not.toContain("_No periodic outbound channels detected");
  });

  it("§4.9 shows the process, the host count and why a candidate is High (#3391)", () => {
    const st = emptyState("c1");
    const start = Date.parse("2026-05-28T00:00:00.000Z");
    for (let i = 0; i < 6; i++) {
      st.forensicTimeline.push({
        id: `n${i}`,
        timestamp: new Date(start + i * 60_000).toISOString(),
        description: "",
        severity: "Low",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
        dstIp: "10.1.2.3",
        port: 445,
        processName: "C:\\x\\evil|svc.exe",
        action: "network_send",
      });
    }
    st.iocs.push({
      id: "i1",
      type: "ip",
      value: "10.1.2.3",
      firstSeen: "2026-05-28T00:00:00.000Z",
      enrichments: [{ source: "TestIntel", verdict: "suspicious", fetchedAt: "2026-05-28T00:00:00.000Z" }],
    });
    const md = renderMarkdownReport(st);
    expect(md).toContain("| Severity | Source | Process | Destination | Hosts |");
    expect(md).toContain("| High (bad reputation) | WIN-01 |");
    expect(md).toContain("evil\\|svc.exe");
    expect(md).toContain("| 10.1.2.3:445 | 1 |");
  });

  it("renders the narrative timeline section from state when populated, placeholder when empty", () => {
    const empty = emptyState("c1");
    const mdEmpty = renderMarkdownReport(empty);
    expect(mdEmpty).toContain("### 3.2 Narrative timeline");
    expect(mdEmpty).toContain("_Narrative not yet generated");

    const withNarrative = emptyState("c1");
    withNarrative.narrativeTimeline =
      "At 09:00 UTC the attacker sent a phishing email.\n\nThis led to execution of a malicious macro.";
    const mdWithNarrative = renderMarkdownReport(withNarrative);
    expect(mdWithNarrative).toContain("### 3.2 Narrative timeline");
    expect(mdWithNarrative).toContain("At 09:00 UTC the attacker sent a phishing email.");
    expect(mdWithNarrative).not.toContain("_Narrative not yet generated");
  });

  it("renders the Hypotheses section when hypotheses are passed (#140), concluded ones first", () => {
    const s = emptyState("c1");
    const now = "2026-06-22T00:00:00.000Z";
    const hyp = [
      {
        id: "h1",
        title: "Open lead",
        description: "",
        expectedOutcome: "proxy logs showing a click",
        status: "open" as const,
        relatedTechniques: ["T1566"],
        relatedEventIds: ["e1"],
        relatedIocIds: [],
        contradictingEventIds: [],
        discriminator: "",
        exhausted: false,
        exhaustedReason: "",
        assignee: "",
        notes: "",
        source: "analyst" as const,
        analystTouched: true,
        needsReview: false,
        reviewReason: "",
        alternativeIds: [],
        excludedEvidence: [],
        createdAt: now,
        updatedAt: now,
        statusHistory: [],
      },
      {
        id: "h2",
        title: "Initial access was phishing",
        description: "macro-laden attachment",
        expectedOutcome: "",
        status: "supported" as const,
        relatedTechniques: [],
        relatedEventIds: ["e2", "e3"],
        relatedIocIds: ["i1"],
        assignee: "",
        notes: "confirmed via prefetch",
        source: "synthesis" as const,
        contradictingEventIds: [],
        discriminator: "",
        exhausted: false,
        exhaustedReason: "",
        analystTouched: false,
        needsReview: false,
        reviewReason: "",
        alternativeIds: [],
        excludedEvidence: [],
        sourceKey: "synth:abc",
        createdAt: now,
        updatedAt: now,
        statusHistory: [],
      },
    ];
    const md = renderMarkdownReport(
      s,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      hyp,
    );
    expect(md).toContain("## Hypotheses");
    expect(md).toContain("### Initial access was phishing — Supported");
    expect(md).toContain(
      "**Expected outcome (what would prove or disprove this):** proxy logs showing a click",
    );
    expect(md).toContain("**Analyst notes:** confirmed via prefetch");
    expect(md).toContain("2 supporting events");
    // Concluded (supported) hypothesis is rendered before the still-open one.
    expect(md.indexOf("Initial access was phishing")).toBeLessThan(md.indexOf("Open lead"));
  });

  it("omits the Hypotheses section when there are none", () => {
    expect(renderMarkdownReport(emptyState("c1"))).not.toContain("## Hypotheses");
  });

  it("surfaces refuted/exhausted hypotheses as negative knowledge and renders a dated status history (#95)", () => {
    const s = emptyState("c1");
    const now = "2026-06-22T00:00:00.000Z";
    const hyp = [
      {
        id: "h1",
        title: "Initial access was an unpatched VPN CVE",
        description: "",
        expectedOutcome: "",
        status: "refuted" as const,
        relatedTechniques: [],
        relatedEventIds: [],
        relatedIocIds: [],
        contradictingEventIds: [],
        discriminator: "",
        exhausted: false,
        exhaustedReason: "",
        assignee: "",
        notes: "VPN was fully patched at time of breach.",
        source: "analyst" as const,
        analystTouched: true,
        needsReview: false,
        reviewReason: "",
        alternativeIds: [],
        excludedEvidence: [],
        createdAt: now,
        updatedAt: "2026-06-23T00:00:00.000Z",
        statusHistory: [
          { status: "open" as const, changedAt: now },
          { status: "refuted" as const, changedAt: "2026-06-23T00:00:00.000Z" },
        ],
      },
      {
        id: "h2",
        title: "Attacker persisted via a scheduled task",
        description: "",
        expectedOutcome: "",
        status: "open" as const,
        relatedTechniques: [],
        relatedEventIds: [],
        relatedIocIds: [],
        contradictingEventIds: [],
        discriminator: "",
        exhausted: true,
        exhaustedReason: "2 hunt(s) for its expected outcome came back empty",
        assignee: "",
        notes: "",
        source: "analyst" as const,
        analystTouched: true,
        needsReview: false,
        reviewReason: "",
        alternativeIds: [],
        excludedEvidence: [],
        createdAt: now,
        updatedAt: now,
        statusHistory: [{ status: "open" as const, changedAt: now }],
      },
    ];
    const md = renderMarkdownReport(
      s,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      hyp,
    );
    expect(md).toContain("**Negative knowledge — ruled out.**");
    expect(md).toContain(
      "- **[Refuted]** Initial access was an unpatched VPN CVE — VPN was fully patched at time of breach.",
    );
    expect(md).toContain(
      "- **[Exhausted]** Attacker persisted via a scheduled task — 2 hunt(s) for its expected outcome came back empty",
    );
    expect(md).toContain("### Attacker persisted via a scheduled task — Open ⊘ Exhausted");
    expect(md).toContain("**Status history:** Open (2026-06-22) → Refuted (2026-06-23)");
  });

  describe("geographic distribution section (#133)", () => {
    it("renders a §4.10 table for geo-located IPs", () => {
      const s = emptyState("c1");
      s.iocs.push({
        id: "i1",
        type: "ip",
        value: "8.8.8.8",
        firstSeen: "2026-01-01T00:00:00Z",
        enrichments: [
          {
            source: "GeoIP",
            verdict: "unknown",
            fetchedAt: "2026-01-01T00:00:00Z",
            lat: 37.4,
            lon: -122.1,
            country: "US",
            city: "Mountain View",
            tags: ["AS15169"],
          },
        ],
      });
      s.forensicTimeline.push({
        id: "e1",
        timestamp: "2026-01-02T10:00:00Z",
        description: "Suspicious outbound connection to 8.8.8.8",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        dstIp: "8.8.8.8",
        sources: ["Suricata"],
      });
      const md = renderMarkdownReport(s);
      expect(md).toContain("### 4.10 Geographic distribution");
      expect(md).toContain("8.8.8.8");
      expect(md).toContain("US");
    });

    it("renders a placeholder when there are no geo-located IPs", () => {
      const md = renderMarkdownReport(emptyState("c1"));
      expect(md).toContain("### 4.10 Geographic distribution");
      expect(md).toContain("No geo-located IP addresses");
    });

    it("renders country-level in the City cell for an approximate (no city) marker", () => {
      const s = emptyState("c1");
      s.iocs.push({
        id: "i1",
        type: "ip",
        value: "1.2.3.4",
        firstSeen: "2026-01-01T00:00:00Z",
        enrichments: [
          {
            source: "GeoIP",
            verdict: "unknown",
            fetchedAt: "2026-01-01T00:00:00Z",
            country: "DE",
          },
        ],
      });
      const md = renderMarkdownReport(s);
      expect(md).toContain("### 4.10 Geographic distribution");
      expect(md).toContain("country-level");
    });
  });

  describe("IOC composite risk column (#63)", () => {
    it("renders a Risk column with the tier + top factor", () => {
      const s = emptyState("c1");
      s.iocs.push({
        id: "i1",
        type: "ip",
        value: "9.9.9.9",
        firstSeen: "t0",
        enrichments: [
          { source: "VirusTotal", verdict: "malicious", fetchedAt: "" },
          { source: "AbuseIPDB", verdict: "malicious", fetchedAt: "" },
        ],
      });
      s.forensicTimeline.push({
        id: "e1",
        timestamp: "2026-01-01T00:00:00Z",
        description: "C2 to 9.9.9.9",
        severity: "Critical",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        srcIp: "9.9.9.9",
        sources: ["EDR", "FW"],
      });
      const md = renderMarkdownReport(s);
      expect(md).toContain("| ID | Type | Value | First seen | Sources | Risk |");
      expect(md).toContain("**critical**");
    });
  });

  describe("synthesis coverage footnote (#62)", () => {
    const coverage = {
      inWindow: 412,
      considered: 287,
      omittedBudget: 120,
      omittedLegitimate: 5,
      omittedScope: 0,
      omittedHighSeverity: 8,
      omittedInfo: 0,
      omittedCloudOperations: 3,
      periodMediumCut: null,
      groupEntries: 0,
      groupedEvents: 0,
      foldedCopies: 0,
      busyPeriodStart: "",
      busyPeriodEnd: "",
      busyPeriodReason: "",
      sentInBusyPeriod: 0,
      sentOutsideBusyPeriod: 0,
      signInSeatsOutsideBusyPeriod: 0,
      promptTokensEstimate: 61000,
    };

    it("renders the coverage section when a snapshot is passed", () => {
      const md = renderMarkdownReport(
        emptyState("c1"),
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        [],
        coverage,
      );
      expect(md).toContain("### 3.4 Synthesis coverage");
      expect(md).toContain("considered 287 of 412");
      expect(md).toContain("safety-net backfill");
      expect(md).toContain("3 cloud operations not sent to the AI"); // #2585
    });

    it("omits the coverage section by default (no snapshot passed)", () => {
      const md = renderMarkdownReport(emptyState("c1"));
      expect(md).not.toContain("### 3.4 Synthesis coverage");
    });
  });

  describe("model performance footnote (#74)", () => {
    const modelPerf = {
      synthModel: "anthropic/claude-sonnet-5",
      findingsCount: 12,
      highSeverityBackfillCount: 2,
      parseRetries: 1,
    };

    // NOTE the argument count: modelPerf is the LAST parameter, with master's `lateralPaths`
    // immediately before it. These are positional, so an off-by-one silently passes the snapshot
    // as lateralPaths and leaves modelPerf undefined — the footnote then never renders.
    it("renders the model-performance section when a snapshot is passed", () => {
      const md = renderMarkdownReport(
        emptyState("c1"),
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        [],
        undefined,
        undefined,
        modelPerf,
      );
      expect(md).toContain("### 3.5 Model performance");
      expect(md).toContain("anthropic/claude-sonnet-5");
      expect(md).toContain("12 findings");
      expect(md).toContain("safety net");
    });

    it("adds the second-opinion agreement clause when recorded", () => {
      const withSecondOpinion = {
        ...modelPerf,
        secondOpinionPerf: {
          modelA: "anthropic/claude-sonnet-5",
          modelB: "openai/gpt-5",
          referee: "",
          agreementCount: 8,
          deltaCount: 2,
          agreementRate: 0.8,
          at: "2026-07-18T10:05:00.000Z",
        },
      };
      const md = renderMarkdownReport(
        emptyState("c1"),
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        [],
        undefined,
        undefined,
        withSecondOpinion,
      );
      expect(md).toContain("openai/gpt-5");
      expect(md).toContain("80% agreement");
    });

    it("omits the model-performance section by default (no snapshot passed)", () => {
      const md = renderMarkdownReport(emptyState("c1"));
      expect(md).not.toContain("### 3.5 Model performance");
    });
  });
});

describe("renderMarkdownReport — IOC section leads with indicators (eval follow-up)", () => {
  it("lists real indicators in the table and reduces observations to a count", () => {
    const state = emptyState("c1");
    state.iocs = [
      {
        id: "i-ind",
        type: "domain",
        value: "evil-c2.example",
        firstSeen: "2026-01-01T00:00:00Z",
        enrichments: [{ source: "VirusTotal", verdict: "malicious", fetchedAt: "2026-01-01T00:00:00Z" }],
      },
      {
        id: "i-obs",
        type: "file",
        value: "C:\\Windows\\System32\\notepad.exe",
        firstSeen: "2026-01-01T00:00:00Z",
      },
    ];
    const md = renderMarkdownReport(state);
    expect(md).toContain("evil-c2.example"); // the indicator is in the table
    expect(md).not.toContain("notepad.exe"); // the observation is not listed as an indicator
    expect(md).toMatch(/Plus 1 observation\(s\)/); // …it is a count instead
  });
});

describe("#1266 -- the IOC table and the geo table both say (client-reported)", () => {
  it("suffixes the value in the IOC table only for a client-reported IOC", () => {
    const state = emptyState("c1");
    state.iocs.push(
      {
        id: "i1",
        type: "ip",
        value: "198.51.100.23",
        firstSeen: "2026-05-28T09:00:00.000Z",
        provenance: "client-reported",
      },
      { id: "i2", type: "ip", value: "8.8.8.8", firstSeen: "2026-05-28T09:00:00.000Z" },
    );
    const md = renderMarkdownReport(state);
    expect(md).toContain("| i1 | ip | 198.51.100.23 (client-reported) |");
    expect(md).toContain("| i2 | ip | 8.8.8.8 |");
  });
});

describe("#1266 -- the geo table suffixes the IP, not the severity", () => {
  it("renders (client-reported) on the IP cell of a client-reported pin", () => {
    const state = emptyState("c1");
    state.iocs.push({
      id: "i1",
      type: "ip",
      value: "198.51.100.23",
      firstSeen: "2026-05-28T09:00:00.000Z",
      provenance: "client-reported",
      enrichments: [
        { source: "GeoIP", verdict: "unknown", fetchedAt: "t", lat: 37.4, lon: -122.1, country: "US" },
      ],
    });
    const md = renderMarkdownReport(state);
    const geoSection = md.slice(md.indexOf("### 4.10 Geographic distribution"));
    expect(geoSection).toContain("| 198.51.100.23 (client-reported) | US |");
  });
});

// #1461: an IP that three loader command lines named is a lead the loader was TOLD about, not a
// peer the host reached. Wherever the report renders a network IOC it says so; a plain IOC (a
// Sysmon EID 3 DestinationIp) keeps today's wording.
describe("#1461 -- a mentioned network IOC reads as a reference on every report surface", () => {
  const NOTE = "referenced in free text; no network record";
  function twoIps() {
    const state = emptyState("c1");
    state.iocs.push(
      { id: "i-plain", type: "ip", value: "203.0.113.5", firstSeen: "2026-05-28T09:00:00.000Z" },
      {
        id: "i-ment",
        type: "ip",
        value: "91.191.209.46",
        firstSeen: "2026-05-28T09:00:00.000Z",
        provenance: "mentioned",
      },
    );
    return state;
  }

  it("4.4 IOC table suffixes the mentioned value only", () => {
    const md = renderMarkdownReport(twoIps());
    expect(md).toContain(`| i-ment | ip | 91.191.209.46 (${NOTE}) |`);
    expect(md).toContain("| i-plain | ip | 203.0.113.5 |");
  });

  it("4.2 compromised-assets cell suffixes the mentioned IoC only", () => {
    const state = twoIps();
    state.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-28T09:00:00.000Z",
        description: "Sysmon EID 3 to 203.0.113.5:443",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
        dstIp: "203.0.113.5",
      },
      {
        id: "e2",
        timestamp: "2026-05-28T09:01:00.000Z",
        description: "loader.exe --reported-meterpreter-stage 91.191.209.46:12385",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
      },
    );
    const md = renderMarkdownReport(state);
    const assets = md.slice(md.indexOf("### 4.2 Compromised assets"), md.indexOf("### 4.3 Findings"));
    expect(assets).toContain(`91.191.209.46 (${NOTE})`);
    expect(assets).toMatch(/203\.0\.113\.5(?! \()/);
  });

  it("4.10 geo table suffixes the IP cell of a mentioned pin only", () => {
    const state = twoIps();
    const geo = {
      source: "GeoIP",
      verdict: "unknown" as const,
      fetchedAt: "t",
      lat: 42.7,
      lon: 23.3,
      country: "BG",
    };
    state.iocs = state.iocs.map((i) => ({ ...i, enrichments: [geo] }));
    const md = renderMarkdownReport(state);
    const geoSection = md.slice(md.indexOf("### 4.10 Geographic distribution"));
    expect(geoSection).toContain(`| 91.191.209.46 (${NOTE}) | BG |`);
    expect(geoSection).toContain("| 203.0.113.5 | BG |");
  });
});

// #1474: the Sources cell's "(⊕ N)" is the corroboration marker. A mentioned IOC referenced by two
// importers is not corroborated by two tools — both parsed the same script — so the cell keeps the
// tool names and says "referenced" instead of "⊕".
describe("#1474 -- the IOC table never marks a mention as corroborated", () => {
  function twoTools(provenance?: "mentioned") {
    const state = emptyState("c1");
    state.iocs.push({
      id: "i1",
      type: "ip",
      value: "91.191.209.46",
      firstSeen: "2026-05-28T09:00:00.000Z",
      enrichments: [
        { source: "VT", verdict: "malicious", score: "12/90", fetchedAt: "2026-02-11T00:00:00Z" },
      ],
      ...(provenance ? { provenance } : {}),
    });
    for (const [id, source] of [
      ["e1", "Hayabusa"],
      ["e2", "Chainsaw"],
    ] as const) {
      state.forensicTimeline.push({
        id,
        timestamp: "2026-05-28T09:01:00.000Z",
        description: "loader.exe --reported-meterpreter-stage 91.191.209.46 --port 12385",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
        sources: [source],
      });
    }
    return state;
  }

  it("a mentioned IOC lists its tools as references, with no ⊕", () => {
    const md = renderMarkdownReport(twoTools("mentioned"));
    const row = md.split("\n").find((l) => l.startsWith("| i1 |")) ?? "";
    expect(row).toContain("| Chainsaw, Hayabusa (referenced in 2) |");
    expect(row).not.toContain("⊕");
  });

  it("the same IOC from a network record keeps the ⊕ marker (the control)", () => {
    const md = renderMarkdownReport(twoTools());
    const row = md.split("\n").find((l) => l.startsWith("| i1 |")) ?? "";
    expect(row).toContain("| Chainsaw, Hayabusa (⊕ 2) |");
  });
});

describe("renderMarkdownReport — changed after first recorded (#2141)", () => {
  const base = {
    timestamp: "2026-05-20T09:00:00Z",
    severity: "Medium" as const,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
  const timelineRows = (md: string) => md.split("\n").filter((l) => l.startsWith("| 2026-05-20"));
  const cells = (row: string) => row.split(/(?<!\\)\|/).length;

  it("notes the prior text on the Event cell, escaped inside that one cell", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(
      { ...base, id: "e0", description: "never revised" },
      {
        ...base,
        id: "e1",
        description: "text B",
        revisions: [
          {
            at: "2026-10-13T09:00:00Z",
            source: "fileB.csv",
            description: { from: "a|b\n<script>x</script>" },
            severity: { from: "High", to: "Medium" },
          },
        ],
      },
    );
    const [plain, revised] = timelineRows(renderMarkdownReport(state));
    expect(plain).not.toContain("changed after first recorded");
    expect(revised).toContain("text B [changed after first recorded: 1 change");
    expect(revised).toContain("fileB.csv");
    expect(revised).toContain("a\\|b");
    expect(revised).not.toContain("\n");
    expect(cells(revised)).toBe(cells(plain));
  });
});

describe("renderMarkdownReport type-seed marker (#2621)", () => {
  const seeded = () => {
    const state = emptyState("c1");
    state.keyQuestions.push({
      id: "q1",
      question: `${TYPE_SEED_PREFIX} Confirm or deny: Ransomware note present`,
      status: "unknown",
      answer: "",
      pointer: "",
    });
    return state;
  };

  it("keeps the internal marker out of the goals bullets and the key-questions table", () => {
    const state = seeded();
    const md = renderMarkdownReport(state);
    expect(md).toContain("- Confirm or deny: Ransomware note present");
    expect(md).toContain("| Confirm or deny: Ransomware note present |");
    expect(md).not.toContain("[type-seed]");
    // The stored record keeps the marker: merge-mode dedup matches the exact stored text.
    expect(state.keyQuestions[0].question).toBe(
      `${TYPE_SEED_PREFIX} Confirm or deny: Ransomware note present`,
    );
  });
});
