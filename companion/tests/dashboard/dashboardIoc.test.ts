import { describe, expect, it } from "vitest";
import type { IocApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-ioc.js — IOC verdicts, de-duplication, display order and ATT&CK links (#415).

const ioc = loadDashboardModule<IocApi>("dashboard-ioc.js", ["dashboard-escape.js"]);

// "We looked and found nothing" and "we never looked" are different answers, and callers rely on
// the difference: `undefined` means unenriched, "unknown" means enriched-but-inconclusive.
describe("worstIocVerdict", () => {
  it("returns the worst verdict present, malicious first", () => {
    const enrichments = [{ verdict: "harmless" }, { verdict: "malicious" }, { verdict: "suspicious" }];
    expect(ioc.worstIocVerdict({ enrichments })).toBe("malicious");
    expect(ioc.worstIocVerdict({ enrichments: [{ verdict: "harmless" }, { verdict: "suspicious" }] })).toBe(
      "suspicious",
    );
  });

  it("distinguishes never-enriched from enriched-and-inconclusive", () => {
    expect(ioc.worstIocVerdict({})).toBeUndefined();
    expect(ioc.worstIocVerdict({ enrichments: [] })).toBeUndefined();
    expect(ioc.worstIocVerdict({ enrichments: [{ verdict: "unknown" }] })).toBe("unknown");
  });

  // indexOf returns -1 for a verdict outside the ranking, which sorts it ABOVE malicious. Recorded
  // because it means a provider inventing a new verdict string wins every comparison.
  it("ranks an unrecognised verdict above malicious", () => {
    expect(
      ioc.worstIocVerdict({ enrichments: [{ verdict: "malicious" }, { verdict: "catastrophic" }] }),
    ).toBe("catastrophic");
  });
});

describe("iocFlagged", () => {
  it("is true for malicious or suspicious, false otherwise", () => {
    expect(ioc.iocFlagged({ enrichments: [{ verdict: "malicious" }] })).toBe(true);
    expect(ioc.iocFlagged({ enrichments: [{ verdict: "suspicious" }] })).toBe(true);
    expect(ioc.iocFlagged({ enrichments: [{ verdict: "harmless" }, { verdict: "unknown" }] })).toBe(false);
    expect(ioc.iocFlagged({})).toBe(false);
  });
});

// The key falls back to type:value when there is no id, which is what makes two independently
// imported copies of the same indicator collapse into one row.
describe("dedupeIocsById", () => {
  it("keeps the first of each id, then of each type:value", () => {
    const out = ioc.dedupeIocsById([
      { id: "1", value: "a" },
      { id: "1", value: "b" },
      { type: "ip", value: "10.0.0.1" },
      { type: "ip", value: "10.0.0.1" },
    ]);
    expect(out).toHaveLength(2);
    expect(out[0].value).toBe("a");
  });

  it("treats the same value under different types as distinct", () => {
    expect(
      ioc.dedupeIocsById([
        { type: "domain", value: "x" },
        { type: "url", value: "x" },
      ]),
    ).toHaveLength(2);
  });

  it("returns a new array and leaves the input alone", () => {
    const input = [{ id: "1" }];
    expect(ioc.dedupeIocsById(input)).not.toBe(input);
  });
});

describe("sortIocsForDisplay", () => {
  it("sorts by type, then value case-insensitively", () => {
    const sorted = ioc.sortIocsForDisplay([
      { type: "ip", value: "b" },
      { type: "domain", value: "z" },
      { type: "ip", value: "A" },
    ]);
    expect(sorted.map((i) => `${i.type}:${i.value}`)).toEqual(["domain:z", "ip:A", "ip:b"]);
  });

  it("orders exactly as localeCompare does, including case, accents and missing fields", () => {
    const values = [
      "b",
      "B",
      "a",
      "\u00c1",
      "a10",
      "a2",
      "",
      undefined,
      "_x",
      "C:\\a",
      "192.0.2.10",
      "192.0.2.9",
    ];
    const rows = values.flatMap((value, i) =>
      ["ip", "IP", undefined].map((type) => ({ type, value, id: `${i}` })),
    );
    const expected = [...rows].sort(
      (a, b) =>
        (a.type || "").localeCompare(b.type || "") ||
        (a.value || "").localeCompare(b.value || "", undefined, { sensitivity: "base" }),
    );
    expect(ioc.sortIocsForDisplay(rows)).toEqual(expected);
  });

  it("does not mutate its input", () => {
    const input = [{ type: "b" }, { type: "a" }];
    expect(ioc.sortIocsForDisplay(input)).not.toBe(input);
    expect(input[0].type).toBe("b");
  });
});

describe("attackUrl", () => {
  it("builds a technique URL, and a sub-technique URL when given one", () => {
    expect(ioc.attackUrl("T1059")).toBe("https://attack.mitre.org/techniques/T1059/");
    expect(ioc.attackUrl("T1059.001")).toBe("https://attack.mitre.org/techniques/T1059/001/");
  });

  it("normalises case and surrounding whitespace", () => {
    expect(ioc.attackUrl("  t1059.001 ")).toBe("https://attack.mitre.org/techniques/T1059/001/");
  });

  it("returns null for anything that is not a technique id", () => {
    for (const bad of ["T105", "T10590", "TA0001", "1059", "", null]) expect(ioc.attackUrl(bad)).toBeNull();
  });
});

describe("mitreLinks", () => {
  it("links what it can and renders the rest as escaped text", () => {
    const html = ioc.mitreLinks(["T1059.001", "not-a-technique"]);
    expect(html).toContain('href="https://attack.mitre.org/techniques/T1059/001/"');
    expect(html).toContain('rel="noopener"');
    expect(html).toContain("not-a-technique");
    expect(html).not.toContain('href="https://attack.mitre.org/techniques/not');
  });

  it("escapes an id that is not a technique, since it reaches the page as text", () => {
    expect(ioc.mitreLinks(["<img src=x>"])).toBe("&lt;img src=x&gt;");
  });

  it("renders an empty string for no techniques", () => {
    expect(ioc.mitreLinks([])).toBe("");
    expect(ioc.mitreLinks(null)).toBe("");
  });
});

// Word-boundary matching against a free-text score, so "t1059" does not match inside "T10590".
// The tag is regex-escaped first, which matters because tags contain dots.
describe("scoreCoversTag", () => {
  it("matches on a word boundary, case-insensitively", () => {
    expect(ioc.scoreCoversTag("covers T1059 and more", "t1059")).toBe(true);
    expect(ioc.scoreCoversTag("T1059.001 specifically", "t1059.001")).toBe(true);
  });

  it("does not match inside a longer token", () => {
    expect(ioc.scoreCoversTag("T10590", "t1059")).toBe(false);
  });

  it("escapes regex metacharacters in the tag rather than interpreting them", () => {
    expect(ioc.scoreCoversTag("a.c", "a.c")).toBe(true);
    expect(ioc.scoreCoversTag("abc", "a.c")).toBe(false);
  });

  it("treats an empty tag as covered, so an untagged score is not reported as a gap", () => {
    expect(ioc.scoreCoversTag("anything", "")).toBe(true);
    expect(ioc.scoreCoversTag("anything", null)).toBe(true);
  });
});

describe("verdictColor", () => {
  it.each([
    ["malicious", "var(--c-ff6b6b)"],
    ["suspicious", "var(--c-ffd93b)"],
    ["harmless", "var(--c-6bcb77)"],
    ["unknown", "var(--c-9aa4b2)"],
    [undefined, "var(--c-9aa4b2)"],
  ])("%s -> %s", (verdict, colour) => expect(ioc.verdictColor(verdict)).toBe(colour));
});

describe("enrichBadges", () => {
  const withEnrichment = (e: Record<string, unknown>) => ioc.enrichBadges({ enrichments: [e] });

  it("colours a badge by verdict and names the source", () => {
    const html = withEnrichment({ source: "virustotal", verdict: "malicious" });
    expect(html).toContain("virustotal");
    expect(html).toContain("var(--c-ff6b6b)");
  });

  it("escapes a source name, which comes from provider configuration", () => {
    expect(withEnrichment({ source: '<img src=x onerror="x">', verdict: "unknown" })).not.toContain("<img");
  });

  // The same three-state distinction worstIocVerdict makes, rendered: absent means "not enriched
  // yet" and shows nothing, an empty array means "we asked and the providers had nothing" and says
  // so. Collapsing the two would tell an analyst an unchecked indicator was clean.
  it("separates not-yet-enriched from checked-and-empty", () => {
    expect(ioc.enrichBadges({})).toBe("");
    expect(ioc.enrichBadges({ enrichments: [] })).toContain("checked, no intel");
  });

  // The IP-context providers (reverse DNS, WHOIS, GeoIP, Shodan) all report verdict "unknown"
  // because they supply context rather than a threat call. When they returned data, the literal
  // word "unknown" is dropped so the badge reads as information and not as a failed lookup.
  it("omits the word unknown when an unknown-verdict provider returned data", () => {
    expect(withEnrichment({ source: "whois", verdict: "unknown", score: "AS13335" })).not.toContain(
      "unknown",
    );
    expect(withEnrichment({ source: "whois", verdict: "unknown", score: "AS13335" })).toContain(
      "whois: AS13335",
    );
    expect(withEnrichment({ source: "whois", verdict: "unknown" })).toContain("whois: unknown");
  });

  // #933 item 18: a relay platform (MISP / OpenCTI / YETI) holds records other parties created, so its
  // badge says who — or that the record names nobody. Aggregate / first-party providers ARE the
  // origin and their badge is unchanged. Names are remote text and are escaped.
  it("says who created a relayed record, or that nobody is named", () => {
    expect(
      withEnrichment({ source: "MISP", verdict: "malicious", originKind: "relay", origins: ["abuse.ch"] }),
    ).toContain("MISP: malicious — created by abuse.ch");
    expect(
      withEnrichment({
        source: "MISP",
        verdict: "malicious",
        originKind: "relay",
        origins: ["a", "b"],
        moreOrigins: 3,
      }),
    ).toContain("created by a, b +3 more");
    expect(
      withEnrichment({ source: "OpenCTI", verdict: "malicious", originKind: "relay", origins: [] }),
    ).toContain("OpenCTI: malicious — origin not recorded");
    expect(withEnrichment({ source: "MISP", verdict: "malicious" })).toContain(
      "MISP: malicious — origin not recorded",
    ); // legacy relay
    expect(
      withEnrichment({ source: "MISP", verdict: "malicious", originKind: "relay", origins: ["<b>x</b>"] }),
    ).not.toContain("<b>");
    const vt = withEnrichment({
      source: "VirusTotal",
      verdict: "malicious",
      originKind: "aggregate",
      origins: ["VirusTotal"],
    });
    expect(vt).not.toContain("created by");
    expect(vt).not.toContain("origin not recorded");
    expect(withEnrichment({ source: "GeoIP", verdict: "unknown", score: "DE" })).not.toContain("origin");
  });

  it("wraps the badge in a link when the provider gave one, escaping the URL", () => {
    const html = withEnrichment({ source: "vt", verdict: "malicious", link: 'https://x/"onmouseover=y' });
    expect(html).toContain('href="https://x/&quot;onmouseover=y"');
    expect(html).toContain('rel="noopener"');
  });

  // Tags already named in the score would read as duplicated, so they are dropped — and at most
  // three survive, which is a display cap rather than a data one.
  it("drops tags the score already covers and caps the rest at three", () => {
    const covered = withEnrichment({ source: "s", verdict: "malicious", score: "T1059", tags: ["T1059"] });
    expect(covered).not.toContain("—");
    const many = withEnrichment({ source: "s", verdict: "malicious", tags: ["t1", "t2", "t3", "t4"] });
    expect(many).toContain("— t1, t2, t3</span>");
    expect(many).not.toContain("t4");
  });
});

// The three noise lenses default ON. On a fresh case nothing is enriched, corroborated or flagged
// yet, so each of them independently matches nothing — and together they hid every IOC the import
// had just extracted. The panel then counted them in its heading and listed none: "0 of 7 IOCs".
// They are a de-noising aid the product turns on by itself, not a filter the analyst asked for, so
// when they would empty a non-empty set they stand down. #876
describe("applyIocNoiseFilters", () => {
  const fresh = [
    { id: "i1", value: "203.0.113.10", enrichments: [] },
    { id: "i2", value: "evil.test", enrichments: [] },
  ];
  const allOn = {
    hideFpNoIntel: true,
    showSignalIocsOnly: true,
    hideSystemPaths: false,
    isFalsePositive: () => false,
    isFlagged: () => false,
    corroboration: () => 0,
    isSystemPath: () => false,
  };

  it("stands down when the lenses would hide every IOC", () => {
    const out = ioc.applyIocNoiseFilters(fresh, allOn);
    expect(out.visible).toHaveLength(2);
    expect(out.suppressed).toBe(true);
  });

  it("keeps an IOC a provider could not check (a quota pause) out of the no-intel lens", () => {
    const list = [
      ...fresh,
      { id: "i3", value: "bad.test", enrichments: [{ verdict: "malicious" }] },
      {
        id: "i4",
        value: "203.0.113.11",
        enrichments: [],
        intelChecks: { NetAPI: { outcome: "error", at: "t", detail: "resumes at 2026-12-22 00:00 UTC" } },
      },
    ];
    const out = ioc.applyIocNoiseFilters(list, { ...allOn, showSignalIocsOnly: false });
    expect(out.visible.map((i) => i.id)).toEqual(["i3", "i4"]);
  });

  it("filters normally when something survives", () => {
    const mixed = [...fresh, { id: "i3", value: "bad.test", enrichments: [{ verdict: "malicious" }] }];
    const out = ioc.applyIocNoiseFilters(mixed, allOn);
    expect(out.visible.map((i) => i.id)).toEqual(["i3"]);
    expect(out.suppressed).toBe(false);
  });

  it("does not claim to have suppressed anything when the input was already empty", () => {
    // Nothing to reveal — an empty case is empty, and saying a filter hid it would be a lie.
    const out = ioc.applyIocNoiseFilters([], allOn);
    expect(out.visible).toEqual([]);
    expect(out.suppressed).toBe(false);
  });

  it("leaves the list untouched when every lens is off", () => {
    const out = ioc.applyIocNoiseFilters(fresh, {
      ...allOn,
      hideFpNoIntel: false,
      showSignalIocsOnly: false,
    });
    expect(out.visible).toHaveLength(2);
    expect(out.suppressed).toBe(false);
  });

  // The fallback exists because "nothing is enriched yet" is a state of the CASE. An IOC the
  // analyst marked false positive is a judgement about that IOC, and no amount of missing
  // enrichment makes it an indicator again — restoring it would also hand it back to bulk copy,
  // enrichment and hunt actions.
  it("never restores an IOC the analyst marked false positive", () => {
    const fps = [
      { id: "i1", value: "known-good.test", enrichments: [] },
      { id: "i2", value: "also-good.test", enrichments: [] },
    ];
    const out = ioc.applyIocNoiseFilters(fps, { ...allOn, isFalsePositive: () => true });
    expect(out.visible).toEqual([]);
    expect(out.suppressed).toBe(false);
  });

  it("keeps a false positive hidden while restoring the rest", () => {
    const mixed = [
      { id: "fp", value: "known-good.test", enrichments: [] },
      { id: "i2", value: "203.0.113.10", enrichments: [] },
    ];
    const out = ioc.applyIocNoiseFilters(mixed, { ...allOn, isFalsePositive: (i) => i.id === "fp" });
    expect(out.visible.map((i) => i.id)).toEqual(["i2"]);
    expect(out.suppressed).toBe(true);
  });

  // Unlike "signal only" on a fresh case, this lens DID have something to match. Reporting nothing
  // is the honest answer, and the panel already offers the toggle to turn it off.
  it("never restores an IOC hidden by the system-path lens", () => {
    const sys = [{ id: "i1", value: "C:/Windows/System32/svchost.exe", enrichments: [] }];
    const out = ioc.applyIocNoiseFilters(sys, { ...allOn, hideSystemPaths: true, isSystemPath: () => true });
    expect(out.visible).toEqual([]);
    expect(out.suppressed).toBe(false);
  });

  it("still hides OS system paths when other IOCs survive", () => {
    const list = [
      { id: "i1", value: "C:/Windows/System32/svchost.exe", enrichments: [{ verdict: "harmless" }] },
      { id: "i2", value: "evil.test", enrichments: [{ verdict: "malicious" }] },
    ];
    const out = ioc.applyIocNoiseFilters(list, {
      ...allOn,
      hideSystemPaths: true,
      isSystemPath: (i) => String(i.value).includes("System32"),
    });
    expect(out.visible.map((i) => i.id)).toEqual(["i2"]);
    expect(out.suppressed).toBe(false);
  });
});

describe("iocNoiseNoticeHtml", () => {
  it("says nothing when the lenses did their normal job", () => {
    expect(ioc.iocNoiseNoticeHtml(false, 7)).toBe("");
  });

  it("names the count and why the filters stood down", () => {
    // The count is what is ON SCREEN. With false positives still excluded that can be fewer than
    // the case total, and claiming "all 7" over five rows would be wrong.
    const html = ioc.iocNoiseNoticeHtml(true, 5);
    expect(html).toContain("Showing 5 IOCs");
    expect(html).toContain("would have hidden");
    expect(html).toContain("ioc-noise-notice");
  });

  it("keeps the singular readable", () => {
    expect(ioc.iocNoiseNoticeHtml(true, 1)).toContain("Showing 1 IOC —");
  });
});

describe("intelWhenChip — when the verdict applies (#933 item 19)", () => {
  it("a scan date is a visible chip; the title lists every fact; an undated hit says so", () => {
    const dated = ioc.intelWhenChip({
      source: "VirusTotal",
      verdict: "malicious",
      fetchedAt: "2026-05-01T12:00:00.000Z",
      temporal: {
        verdictMeasuredAt: "2026-04-30T10:00:00.000Z",
        firstSubmittedAt: "2019-03-01T00:00:00.000Z",
      },
    });
    expect(dated.chip).toBe(" · scan 2026-04-30");
    expect(dated.title).toContain("verdict measured by the latest scan: 2026-04-30");
    expect(dated.title).toContain(
      "first submitted to the provider: 2019-03-01 (a submission date, not when it came to exist)",
    );
    expect(dated.title).toContain("lookup ran 2026-05-01");
    const window = ioc.intelWhenChip({
      source: "AbuseIPDB",
      verdict: "harmless",
      fetchedAt: "2026-05-01T12:00:00.000Z",
      temporal: {
        queryWindow: { from: "2026-01-31T12:00:00.000Z", to: "2026-05-01T12:00:00.000Z" },
        reportCount: 0,
      },
    });
    expect(window.chip).toBe(" · window 2026-01-31→2026-05-01");
    const undated = ioc.intelWhenChip({
      source: "X",
      verdict: "malicious",
      fetchedAt: "2026-05-01T12:00:00.000Z",
    });
    expect(undated.chip).toBe(" · looked up 2026-05-01");
    expect(undated.title).toContain("the provider reports no dates: current reputation");
    const badge = ioc.enrichBadges({
      enrichments: [
        {
          source: "VirusTotal",
          verdict: "malicious",
          fetchedAt: "2026-05-01T12:00:00.000Z",
          temporal: { verdictMeasuredAt: '2026-04-30" onmouseover="x' },
        },
      ],
    });
    // a date is the first ten characters of an ISO string; the payload after them never reaches the attribute
    expect(badge).toContain('title="verdict measured by the latest scan: 2026-04-30');
    expect(badge).not.toContain("onmouseover");
  });
});

// #2543: a cloud identity IOC (`other`) never gets a threat-intel verdict, so "Signal only" hid it as
// soon as any other IOC was enriched. The user's rule: an IOC extracted from a High/Critical event
// (its `extractedFrom` link), or one the analyst labelled, is signal. Never "any linked event" and
// never "any MITRE tag" — every binary hash is an IOC and process rows carry tags (CLAUDE.md §7).
describe("Signal only keeps IOCs extracted from a High event, and labelled ones (#2543)", () => {
  const events = [
    { id: "eHigh", severity: "High" },
    { id: "eCrit", severity: "Critical" },
    { id: "eLow", severity: "Low" },
    { id: "eMed", severity: "Medium" },
    { id: "eInfo", severity: "Info" },
  ];
  const highIds = ioc.highSeverityEventIds(events);
  const labelled = new Set(["labelled"]);
  const list = [
    { id: "enriched", type: "ip", value: "203.0.113.10", enrichments: [{ verdict: "harmless" }] },
    {
      id: "highLinked",
      type: "other",
      value: "arn:aws:iam::111122223333:user/dev",
      extractedFrom: ["eHigh"],
    },
    { id: "lowLinked", type: "other", value: "AKIAIOSFODNN7EXAMPLE", extractedFrom: ["eLow", "eInfo"] },
    { id: "medLinked", type: "hash", value: "d41d8cd98f00b204e9800998ecf8427e", extractedFrom: ["eMed"] },
    { id: "labelled", type: "other", value: "quiet-policy" },
    { id: "unlinked", type: "other", value: "other-policy" },
  ];
  const opts = {
    hideFpNoIntel: true,
    showSignalIocsOnly: true,
    hideSystemPaths: false,
    isFlagged: () => false,
    corroboration: () => 0,
    isPinnedSignal: ioc.iocPinnedSignal({ forensicTimeline: events }, (i) =>
      labelled.has(String(i.id)) ? "attacker" : null,
    ),
  };

  it("collects only High and Critical event ids", () => {
    expect([...highIds].sort()).toEqual(["eCrit", "eHigh"]);
    expect(ioc.highSeverityEventIds(null).size).toBe(0);
  });

  it("keeps the High-linked and the labelled IOC beside an enriched one; drops Low/Medium/unlinked", () => {
    const out = ioc.applyIocNoiseFilters(list, opts);
    expect(out.visible.map((i) => i.id)).toEqual(["enriched", "highLinked", "labelled"]);
    expect(out.suppressed).toBe(false);
  });

  it("a Critical link counts too; an IOC with no link never does", () => {
    expect(ioc.iocLinkedToHighEvent({ extractedFrom: ["eCrit"] }, highIds)).toBe(true);
    expect(ioc.iocLinkedToHighEvent({ value: "x" }, highIds)).toBe(false);
  });

  it("with no label lookup and no state, nothing is pinned", () => {
    const pinned = ioc.iocPinnedSignal(null, null);
    expect(list.filter(pinned)).toEqual([]);
  });

  it("a pinned IOC the analyst marked false positive stays hidden", () => {
    const out = ioc.applyIocNoiseFilters(list, { ...opts, isFalsePositive: (i) => i.id === "highLinked" });
    expect(out.visible.map((i) => i.id)).not.toContain("highLinked");
  });
});

describe("intelWhenChip — validity and the data licence in the hover text", () => {
  it("names the validity end and the provider's licence credit, escaped in the badge", () => {
    const e = {
      source: "NetAPI",
      verdict: "malicious",
      fetchedAt: "2026-12-21T10:00:00.000Z",
      validity: { from: "2026-12-21T10:00:00.000Z", until: "2026-12-22T10:00:00.000Z" },
      licence:
        'Data: NetAPI (https://netapi.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/) "x',
    };
    const when = ioc.intelWhenChip(e);
    expect(when.title).toContain("valid until 2026-12-22");
    expect(when.title).toContain("CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)");
    const badge = ioc.enrichBadges({ enrichments: [e] });
    expect(badge).toContain("CC BY 4.0");
    expect(badge).not.toContain('/) "x');
  });
});

describe("enrichBadges — providers that did not check the IOC", () => {
  it("names a provider paused on its quota, with the resume time, instead of 'checked, no intel'", () => {
    const paused = {
      enrichments: [],
      intelChecks: {
        NetAPI: {
          outcome: "error",
          at: "2026-12-21T10:00:00Z",
          detail: "NetAPI daily limit reached: not checked, NetAPI resumes at 2026-12-22 00:00 UTC",
        },
      },
    };
    const only = ioc.enrichBadges(paused);
    expect(only).toContain("NetAPI not checked (NetAPI daily limit reached");
    expect(only).toContain("2026-12-22 00:00 UTC");
    expect(only).not.toContain("checked, no intel");
    const withOthers = ioc.enrichBadges({ ...paused, enrichedBy: ["AbuseIPDB"] });
    expect(withOthers).toContain("checked, no intel");
    expect(withOthers).toContain("NetAPI not checked");
    expect(ioc.enrichBadges({ enrichments: [], enrichedBy: ["AbuseIPDB"] })).not.toContain("not checked (");
  });

  it("says that an internal name was not looked up outside, beside what a local service answered", () => {
    const intelChecks = { "internal-name": { outcome: "not-queried", at: "t" } };
    expect(ioc.enrichBadges({ intelChecks })).toContain("not looked up outside: internal name");
    const local = ioc.enrichBadges({ intelChecks, enrichments: [], enrichedBy: ["MISP"] });
    expect(local).toContain("checked, no intel");
    expect(local).toContain("not looked up outside: internal name");
  });

  it("names the paused provider on an IOC no provider has answered for yet", () => {
    const html = ioc.enrichBadges({
      intelChecks: { NetAPI: { outcome: "error", at: "t", detail: "resumes at 2026-12-22 00:00 UTC" } },
    });
    expect(html).toContain("NetAPI not checked (resumes at 2026-12-22 00:00 UTC)");
    expect(ioc.enrichBadges({})).toBe("");
  });

  it("escapes the reason", () => {
    const html = ioc.enrichBadges({
      enrichments: [],
      intelChecks: { "X|Y": { outcome: "error", at: "t", detail: "<img src=x onerror=1>" } },
    });
    expect(html).toContain("X / Y not checked");
    expect(html).not.toContain("<img");
  });
});
