import { describe, it, expect } from "vitest";
import {
  checkEvidenceSafety,
  evidenceSafetyActivity,
  evidenceSafetyLines,
  withEvidenceSafetyHtmlBanner,
  withEvidenceSafetyMarkdownBanner,
  EVIDENCE_SAFETY_BANNER_MAX,
  type EvidenceSafetyFinding,
} from "../../src/reports/evidenceSafety.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { CSP_NONCE_PLACEHOLDER } from "../../src/http/securityHeaders.js";

// #1006: the last check at the door of a human-readable export. It asks the finished output only
// about the case's own recorded values, so a template's legitimate link never trips it.

function ev(id: string, description: string, asset?: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-05-01T00:00:00Z",
    description,
    severity: "High",
    asset,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

function caseWithIocs(): InvestigationState {
  const state = emptyState("c1");
  state.iocs.push(
    { id: "i1", type: "ip", value: "203.0.113.9", firstSeen: "2026-05-01T00:00:00Z" },
    { id: "i2", type: "domain", value: "evil.example", firstSeen: "2026-05-01T00:00:00Z" },
    { id: "i3", type: "url", value: "https://evil.example/drop.ps1", firstSeen: "2026-05-01T00:00:00Z" },
    { id: "i4", type: "other", value: "actor@evil.example", firstSeen: "2026-05-01T00:00:00Z" },
    { id: "i5", type: "hash", value: "d41d8cd98f00b204e9800998ecf8427e", firstSeen: "2026-05-01T00:00:00Z" },
  );
  return state;
}

describe("checkEvidenceSafety — live indicators", () => {
  it("passes a correctly defanged document", () => {
    const out =
      "Beacon to 203[.]0[.]113[.]9 then hxxps://evil[.]example/drop.ps1 from actor[@]evil[.]example; hash d41d8cd98f00b204e9800998ecf8427e";
    expect(checkEvidenceSafety(caseWithIocs(), out)).toEqual([]);
  });

  it("names every case IOC that reaches the output live", () => {
    const out = "Beacon to 203.0.113.9 then https://evil.example/drop.ps1 from actor@evil.example";
    const values = checkEvidenceSafety(caseWithIocs(), out).map((f) => f.value);
    expect(values).toEqual(
      expect.arrayContaining([
        "203.0.113.9",
        "evil.example",
        "https://evil.example/drop.ps1",
        "actor@evil.example",
      ]),
    );
    expect(values).not.toContain("d41d8cd98f00b204e9800998ecf8427e"); // a hash is not clickable
  });

  it("does not match an IP or a domain inside a longer token", () => {
    const state = emptyState("c1");
    state.iocs.push(
      { id: "i1", type: "ip", value: "10.0.0.1", firstSeen: "2026-05-01T00:00:00Z" },
      { id: "i2", type: "domain", value: "evil.example", firstSeen: "2026-05-01T00:00:00Z" },
    );
    expect(
      checkEvidenceSafety(state, "host 10.0.0.10 and 110.0.0.1; notevil.example; evil.example.net"),
    ).toEqual([]);
    // ...but a sentence-ending dot after the value is not part of it.
    expect(checkEvidenceSafety(state, "It called evil.example.").map((f) => f.value)).toEqual([
      "evil.example",
    ]);
  });

  it("reports each value once however often it appears", () => {
    const out = "203.0.113.9 203.0.113.9 203.0.113.9";
    expect(checkEvidenceSafety(caseWithIocs(), out)).toHaveLength(1);
  });
});

describe("checkEvidenceSafety — unescaped evidence", () => {
  it("passes when case markup is escaped or unicode-escaped", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(
      ev("e1", 'attack </script><script>alert(1)</script> <img src=x onerror="alert(2)">'),
    );
    const escaped =
      "attack &lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt; &lt;img src=x onerror=&quot;alert(2)&quot;&gt;";
    const jsonEmbed =
      'attack \\u003c/script>\\u003cscript>alert(1)\\u003c/script> \\u003cimg src=x onerror="alert(2)">';
    expect(
      checkEvidenceSafety(state, `<html><script nonce="n">var x=1;</script>${escaped}${jsonEmbed}</html>`),
    ).toEqual([]);
  });

  it("names the raw script tag, handler and javascript: URL that survived", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(ev("e1", "attack <script>alert(1)</script>", "WIN-01"));
    state.findings.push({
      id: "f1",
      title: '<img src=x onerror="alert(2)">',
      description: "see javascript:alert(3) in the link",
      severity: "High",
      confidence: 50,
      mitreTechniques: [],
      relatedEventIds: [],
      relatedIocs: [],
      sourceScreenshots: [],
      firstSeen: "2026-05-01T00:00:00Z",
      lastUpdated: "2026-05-01T00:00:00Z",
      status: "open",
    });
    state.findings[0].description = 'see <a href="javascript:alert(3)">the link</a>';
    const out =
      '<p>attack <script>alert(1)</script></p><p><img src=x onerror="alert(2)"></p><a href="javascript:alert(3)">the link</a>';
    const found = checkEvidenceSafety(state, out);
    expect(found.every((f) => f.kind === "unescaped-evidence")).toBe(true);
    expect(found.map((f) => f.value)).toEqual(
      expect.arrayContaining([
        "<script>alert(1)",
        '<img src=x onerror="alert(2)">',
        '<a href="javascript:alert(3)">the link',
      ]),
    );
  });

  it("is not tripped by the template's own script tag or by plain evidence text", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(ev("e1", "powershell -enc AAAA ran on WIN-01"));
    const out = `<html><script nonce="${CSP_NONCE_PLACEHOLDER}">window.onload=function(){}</script><p>powershell -enc AAAA ran on WIN-01</p></html>`;
    expect(checkEvidenceSafety(state, out)).toEqual([]);
  });

  it("can be switched off for a plain-text format", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(ev("e1", "attack <script>alert(1)</script>"));
    expect(checkEvidenceSafety(state, "attack <script>alert(1)</script>", { unescaped: false })).toEqual([]);
    expect(checkEvidenceSafety(state, "attack <script>alert(1)</script>")).not.toEqual([]);
  });
});

describe("checkEvidenceSafety and its warning agree with the defang pass on domains (#1909)", () => {
  function stateWithDomain(value: string): InvestigationState {
    const state = emptyState("c1");
    state.iocs.push({ id: "i1", type: "domain", value, firstSeen: "2026-05-01T00:00:00Z" });
    return state;
  }

  it("does not name a bare domain live in the warning itself", () => {
    const lines = evidenceSafetyLines(
      checkEvidenceSafety(stateWithDomain("evil.example"), "to evil.example"),
    );
    expect(lines[0]).toContain("evil[.]example");
    expect(lines[0]).not.toContain("evil.example");
  });

  it("checks the live core of a wildcard domain IOC", () => {
    const state = stateWithDomain("*.evil.example");
    expect(checkEvidenceSafety(state, "beacon to evil.example").map((f) => f.value)).toEqual([
      "*.evil.example",
    ]);
    expect(checkEvidenceSafety(state, "beacon to evil[.]example")).toEqual([]);
    const lines = evidenceSafetyLines(checkEvidenceSafety(state, "beacon to evil.example"));
    expect(lines[0]).not.toContain("evil.example");
  });
});

describe("the warning", () => {
  const findings = checkEvidenceSafety(
    caseWithIocs(),
    "203.0.113.9 https://evil.example/drop.ps1 evil.example actor@evil.example",
  );

  it("names the values defanged, so the warning is not itself the leak", () => {
    const lines = evidenceSafetyLines(findings);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^4 live indicator\(s\) not defanged: /);
    expect(lines[0]).toContain("203[.]0[.]113[.]9");
    expect(lines[0]).toContain("hxxps://evil[.]example/drop.ps1");
    expect(lines[0]).not.toContain("203.0.113.9");
    expect(lines[0]).not.toContain("https://");
  });

  it("caps the values it lists and counts the rest", () => {
    const state = emptyState("c1");
    const out: string[] = [];
    for (let i = 0; i < EVIDENCE_SAFETY_BANNER_MAX + 3; i++) {
      state.iocs.push({
        id: `i${i}`,
        type: "ip",
        value: `198.51.100.${i + 1}`,
        firstSeen: "2026-05-01T00:00:00Z",
      });
      out.push(`198.51.100.${i + 1}`);
    }
    const [line] = evidenceSafetyLines(checkEvidenceSafety(state, out.join(" ")));
    expect(line).toContain(`${EVIDENCE_SAFETY_BANNER_MAX + 3} live indicator(s)`);
    expect(line).toContain(", and 3 more");
  });

  it("stamps an HTML banner first under <body>, styled through the CSP nonce, and leaves a clean document alone", () => {
    const html = "<!doctype html>\n<html><head></head>\n<body>\n<main>x</main></body></html>";
    const stamped = withEvidenceSafetyHtmlBanner(html, findings);
    expect(stamped.indexOf('class="evidence-safety"')).toBeGreaterThan(stamped.indexOf("<body>"));
    expect(stamped.indexOf('class="evidence-safety"')).toBeLessThan(stamped.indexOf("<main>"));
    expect(stamped).toContain(`<style nonce="${CSP_NONCE_PLACEHOLDER}">`);
    expect(stamped).not.toMatch(/\sstyle\s*=/i);
    expect(stamped).toContain("Evidence-safety warning");
    expect(stamped).toContain("203[.]0[.]113[.]9");
    expect(withEvidenceSafetyHtmlBanner(html, [])).toBe(html);
  });

  it("escapes a raw markup fragment inside the HTML banner", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(ev("e1", "attack <script>alert(1)</script>"));
    const raw = "<body><p>attack <script>alert(1)</script></p></body>";
    const stamped = withEvidenceSafetyHtmlBanner(raw, checkEvidenceSafety(state, raw));
    const banner = stamped.slice(stamped.indexOf('class="evidence-safety"'), stamped.indexOf("</div>"));
    expect(banner).toContain("&lt;script&gt;alert(1)");
    expect(banner).not.toContain("<script>");
  });

  it("prepends a Markdown blockquote with each line as inline code, and leaves a clean document alone", () => {
    const md = "# Incident Report\n\nBody.";
    const stamped = withEvidenceSafetyMarkdownBanner(md, findings);
    expect(stamped.startsWith("> **")).toBe(true);
    expect(stamped).toContain("> - `4 live indicator(s) not defanged: ");
    expect(stamped.endsWith(md)).toBe(true);
    expect(withEvidenceSafetyMarkdownBanner(md, [])).toBe(md);
  });

  it("writes one activity line naming the format", () => {
    const entry = evidenceSafetyActivity("docx", evidenceSafetyLines(findings));
    expect(entry.category).toBe("export");
    expect(entry.action).toBe("evidence-safety-warning");
    expect(entry.detail).toMatch(/^docx export produced with a warning — 4 live indicator/);
  });
});

// #3906: a flagged fragment can span line breaks (the tag matcher crosses them). The Markdown banner
// put it in one inline-code line, so a newline ended the blockquote and forged a heading or list.
describe("the warning stays on one line per kind (#3906)", () => {
  function unescaped(value: string): EvidenceSafetyFinding[] {
    return [{ kind: "unescaped-evidence", value }];
  }

  function bannerLines(stamped: string): string[] {
    return stamped.slice(0, stamped.indexOf("\n\n")).split("\n");
  }

  it.each([
    ["LF", "\n"],
    ["CRLF", "\r\n"],
    ["U+2028", "\u2028"],
    ["U+2029", "\u2029"],
    ["NEL", "\u0085"],
  ])("keeps a %s inside a fragment from forging a heading in the Markdown banner", (_name, br) => {
    const stamped = withEvidenceSafetyMarkdownBanner("# R", unescaped(`<b onx=1>\`${br}# Forged${br}- x`));
    const head = bannerLines(stamped);
    expect(head.every((line) => line.startsWith(">"))).toBe(true);
    expect(stamped.split(/\r?\n|\r|\u2028|\u2029|\u0085/)).not.toContain("# Forged");
    expect(stamped.split(/\r?\n|\r|\u2028|\u2029|\u0085/)).not.toContain("- x");
    expect(stamped.endsWith("\n# R")).toBe(true);
  });

  it("returns warning lines with no line break in them", () => {
    const lines = evidenceSafetyLines([
      ...unescaped("<img src=x onerror=alert(1)>\r\nfoo\u2028bar"),
      { kind: "live-indicator", value: "203.0.113.9" },
    ]);
    expect(lines).toHaveLength(2);
    for (const line of lines) expect(line).not.toMatch(/[\r\n\u2028\u2029\u0085\v\f]/);
    expect(lines[1]).toContain("<img src=x onerror=alert(1)> foo bar");
  });

  it("still detects a multi-line fragment and keeps its raw value", () => {
    const state = emptyState("c1");
    state.forensicTimeline.push(ev("e1", "web log <img src=x onerror=alert(1)>\nfoo"));
    const out = "<p>web log <img src=x onerror=alert(1)>\nfoo</p>";
    const values = checkEvidenceSafety(state, out).map((f) => f.value);
    expect(values.some((v) => v.includes("\n"))).toBe(true);
  });
});

// #3787: on a large case the check froze the server — one RegExp per IOC and one `includes` per
// tag fragment, each over the whole multi-MB output. It is now one pass per question; these pin
// the speed and that the verdicts did not move.
describe("checkEvidenceSafety at scale (#3787)", () => {
  // The rule the scanner replaced, kept as the oracle it must agree with.
  function oracle(value: string, output: string): boolean {
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(?<![\\w.@-])${escaped}(?![\\w-]|\\.\\w)`).test(output);
  }

  function liveValues(state: InvestigationState, output: string): string[] {
    return checkEvidenceSafety(state, output, { unescaped: false }).map((f) => f.value);
  }

  it("finishes 5000 domain + 5000 IPv4 IOCs and 20000 tag-carrying events over 5 MB quickly", () => {
    const state = emptyState("c1");
    for (let i = 0; i < 5000; i++) {
      state.iocs.push({ id: `d${i}`, type: "domain", value: `host${i}.example.com`, firstSeen: "" });
      state.iocs.push({
        id: `p${i}`,
        type: "ip",
        value: `198.51.${i % 256}.${(i * 7) % 256}`,
        firstSeen: "",
      });
    }
    for (let i = 0; i < 20_000; i++) {
      state.forensicTimeline.push(ev(`e${i}`, `<script>alert(${i})</script> <img src=x onerror=a${i}>`));
    }
    const output = "lorem &lt;script&gt;alert(1) host-x.example.org 198[.]51[.]1[.]1 <p>para</p> ".repeat(
      70_000,
    );
    const t0 = Date.now();
    expect(checkEvidenceSafety(state, output)).toEqual([]);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it("agrees with the bounded-regex rule on every boundary context", () => {
    const values = [
      "192.0.2.1",
      "evil.example",
      "*.evil.example",
      "c2_node.evil.example",
      "xn--e1afmkfd.example",
      "пример.example",
    ];
    const contexts = [
      "192.0.2.10",
      "192.0.2.1",
      "at 192.0.2.1.",
      "x192.0.2.1",
      "notevil.example",
      "evil.example.net",
      "sub.evil.example",
      "evil.example.",
      "evil.example,",
      "(evil.example)",
      "user@evil.example",
      "evil.example@x",
      "evil.example-x",
      "evil.example..",
      "evil.example.-",
      "https://evil.example/path",
      "EVIL.example",
      "*.evil.example",
      "c2_node.evil.example",
      "xn--e1afmkfd.example",
      "пример.example",
      "xпример.example",
      "evil.example_1",
      "-evil.example",
      ".evil.example",
      "evil.example\n",
      "",
    ];
    for (const value of values) {
      for (const context of contexts) {
        const state = emptyState("c1");
        state.iocs.push({ id: "i", type: "domain", value, firstSeen: "" });
        const core = value.replace(/^[^A-Za-z0-9_]+|[^A-Za-z0-9_]+$/g, "");
        const live = liveValues(state, context).length === 1;
        expect({ value, context, live }).toEqual({ value, context, live: oracle(core, context) });
      }
    }
  });

  it("reports live indicators in the case's IOC order, once each", () => {
    const state = emptyState("c1");
    state.iocs.push(
      { id: "a", type: "ip", value: "192.0.2.7", firstSeen: "" },
      { id: "b", type: "domain", value: "beta.example", firstSeen: "" },
      { id: "c", type: "domain", value: "alpha.example", firstSeen: "" },
      { id: "d", type: "ip", value: "192.0.2.7", firstSeen: "" },
    );
    expect(liveValues(state, "alpha.example then beta.example then 192.0.2.7")).toEqual([
      "192.0.2.7",
      "beta.example",
      "alpha.example",
    ]);
  });

  it("names a raw fragment repeated across many events exactly once", () => {
    const state = emptyState("c1");
    for (let i = 0; i < 1000; i++) state.forensicTimeline.push(ev(`e${i}`, "dropped <img src=x onerror=a>"));
    state.forensicTimeline.push(ev("s", "<SCRIPT>alert(1)"), ev("t", "<onx=1>"));
    const out = checkEvidenceSafety(state, "<html><script>alert(1) <img src=x onerror=a> <onx=1></html>");
    expect(out).toEqual([
      { kind: "unescaped-evidence", value: "<img src=x onerror=a>" },
      { kind: "unescaped-evidence", value: "<onx=1>" },
    ]);
  });
});

// #3847: #3787 left three branches scanning the whole output once per IOC — URLs and emails by
// `includes`, and a domain core that is not `[\w.-]` (an IDN) by its own look-around RegExp.
// A proxy case with thousands of URL IOCs froze an export for seconds. These pin the speed and
// that each verdict still matches the per-IOC rule it replaced.
describe("checkEvidenceSafety at scale for URL, email and IDN-domain IOCs (#3847)", () => {
  function boundedOracle(value: string, output: string): boolean {
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(?<![\\w.@-])${escaped}(?![\\w-]|\\.\\w)`).test(output);
  }

  function liveValues(state: InvestigationState, output: string): string[] {
    return checkEvidenceSafety(state, output, { unescaped: false }).map((f) => f.value);
  }

  // Text that carries the characters the URL, email and IDN values start with, so the scan has
  // real candidate positions to reject, not just spaces.
  const FILLER =
    "GET hxxps://www[.]example/index.html from host-x by user.name at bücher[.]example " +
    "https://www.example.org/docs/page?id=1 mail user.name@example.org ü-ß <p>para</p> ";

  function timed(state: InvestigationState, output: string): { live: string[]; ms: number } {
    const t0 = Date.now();
    const live = liveValues(state, output);
    return { live, ms: Date.now() - t0 };
  }

  it("finishes 10000 URL IOCs sharing a long prefix over 5 MB quickly and finds the live ones", () => {
    const state = emptyState("c1");
    for (let i = 0; i < 10_000; i++) {
      state.iocs.push({
        id: `u${i}`,
        type: "url",
        value: `https://www.example.org/docs/page?id=${i + 1000}&drop=payload.ps1`,
        firstSeen: "",
      });
    }
    const live = [
      "https://www.example.org/docs/page?id=1007&drop=payload.ps1",
      "https://www.example.org/docs/page?id=10999&drop=payload.ps1",
    ];
    const output = FILLER.repeat(30_000) + `see ${live[1]} and x${live[0]}`;
    const { live: found, ms } = timed(state, output);
    expect(found).toEqual(live);
    expect(ms).toBeLessThan(2000);
  });

  it("finishes 2000 IDN domain IOCs over 5 MB quickly and finds the live ones", () => {
    const state = emptyState("c1");
    for (let i = 0; i < 2000; i++) {
      state.iocs.push({ id: `d${i}`, type: "domain", value: `bücher${i}.example`, firstSeen: "" });
    }
    const output = FILLER.repeat(30_000) + " (bücher17.example) bücher1999.example. xbücher5.example";
    const { live, ms } = timed(state, output);
    expect(live).toEqual(["bücher17.example", "bücher1999.example"]);
    expect(ms).toBeLessThan(2000);
  });

  it("finishes 2000 email IOCs over 5 MB quickly and finds the live ones", () => {
    const state = emptyState("c1");
    for (let i = 0; i < 2000; i++) {
      state.iocs.push({ id: `m${i}`, type: "other", value: `user.name${i}@example.org`, firstSeen: "" });
    }
    const output = FILLER.repeat(30_000) + " from user.name42@example.org and xuser.name7@example.org";
    const { live, ms } = timed(state, output);
    expect(live).toEqual(["user.name7@example.org", "user.name42@example.org"]);
    expect(ms).toBeLessThan(2000);
  });

  it("agrees with the per-IOC rules on every edge context", () => {
    const urls = ["https://www.example.org/a", "https://www.example.org/a/b", "http://bücher.example/x"];
    const emails = ["actor@evil.example", "ü@bücher.example"];
    const domains = ["bücher.example", "*.bücher.example", "пример.example", "a+b.example"];
    const contexts = [
      "",
      "xhttps://www.example.org/a",
      "https://www.example.org/a/b",
      "https://www.example.org/",
      "go http://bücher.example/x.",
      "xactor@evil.example",
      "actor@evil.example.net",
      "ü@bücher.example",
      "übücher.example",
      "bücher.example.net",
      "bücher.example. end",
      "bücher.example",
      "notbücher.example",
      "xbücher.example then (bücher.example)",
      "bücher.example-x bücher.example,",
      "@bücher.example",
      ".bücher.example",
      "*.bücher.example",
      "sub.пример.example",
      "пример.example_",
      "a+b.example",
      "xa+b.example.",
    ];
    for (const context of contexts) {
      for (const value of urls) {
        const state = emptyState("c1");
        state.iocs.push({ id: "u", type: "url", value, firstSeen: "" });
        const live = liveValues(state, context).length === 1;
        expect({ value, context, live }).toEqual({ value, context, live: context.includes(value) });
      }
      for (const value of emails) {
        const state = emptyState("c1");
        state.iocs.push({ id: "m", type: "other", value, firstSeen: "" });
        const live = liveValues(state, context).length === 1;
        expect({ value, context, live }).toEqual({ value, context, live: context.includes(value) });
      }
      for (const value of domains) {
        const state = emptyState("c1");
        state.iocs.push({ id: "d", type: "domain", value, firstSeen: "" });
        const core = value.replace(/^[^A-Za-z0-9_]+|[^A-Za-z0-9_]+$/g, "");
        const live = liveValues(state, context).length === 1;
        expect({ value, context, live }).toEqual({ value, context, live: boundedOracle(core, context) });
      }
    }
  });
});
