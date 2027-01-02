import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { STATIC_ASSETS } from "../../src/http/staticAssets.js";
import type { EscapeApi } from "./dashboardApi.js";
import type { DashboardGlobals } from "../helpers/dashboardModule.js";
import { declaredFunctions, loadDashboardModule } from "../helpers/dashboardModule.js";

// The contract shared by all eight helper modules extracted from dashboard.html in #415.
//
// The per-module suites next door test what the functions DO. This one tests that they are wired:
// loaded by the page, served by the server, published under their namespace, and — for `esc` —
// still identical to the two other copies of it in the tree. Every failure mode here is silent in
// a browser. A module missing from STATIC_ASSETS 404s and the page simply loses 95 functions; a
// function declared but left out of its namespace is invisible until something calls it.

const DASHBOARD = new URL("../../../public/dashboard.html", import.meta.url);

/** file -> the `window.Dfir*` name it publishes. */
const MODULES: Record<string, string> = {
  "dashboard-escape.js": "DfirEscape",
  "dashboard-time.js": "DfirTime",
  "dashboard-text.js": "DfirText",
  "dashboard-glyphs.js": "DfirGlyphs",
  "dashboard-filters.js": "DfirFilters",
  "dashboard-ioc.js": "DfirIoc",
  "dashboard-values.js": "DfirValues",
  "dashboard-fragments.js": "DfirFragments",
};
const FILES = Object.keys(MODULES);

describe.each(FILES)("%s", (file) => {
  it("loads as a classic script and publishes its namespace", () => {
    const globals = loadDashboardModule<DashboardGlobals>(
      file,
      FILES.filter((f) => f !== file),
    );
    expect(globals[MODULES[file]]).toBeTypeOf("object");
  });

  // The exact mistake #414 shipped: the module published only its top-level renderers, on the
  // assumption that the helpers had moved with their only callers. They had not — 46 bare calls
  // survived in the inline script and every one was a ReferenceError, while all 29 unit tests
  // passed because they exercised the module directly and never loaded the page.
  it("publishes every function it declares", () => {
    const globals = loadDashboardModule<DashboardGlobals>(
      file,
      FILES.filter((f) => f !== file),
    );
    const published = Object.keys(globals[MODULES[file]] as object);
    expect([...declaredFunctions(file)].sort()).toEqual([...published].sort());
  });

  it("is loaded by dashboard.html and served by the whitelist", async () => {
    const html = await readFile(DASHBOARD, "utf8");
    expect(html).toContain(`<script src="/js/${file}"></script>`);
    expect(STATIC_ASSETS[`/js/${file}`]).toBe("application/javascript; charset=utf-8");
  });

  // NOT `defer`, NOT `type="module"`. Both would run the file after the HTML is parsed, and
  // dashboard.html calls legendIcon() from a top-level statement during parsing — the symptom
  // would be legend icons silently absent. See public/js/dashboard-escape.js.
  it("is tagged synchronously, ahead of the inline script that calls into it", async () => {
    const html = await readFile(DASHBOARD, "utf8");
    const tag = new RegExp(`<script([^>]*)\\ssrc="/js/${file.replace(".", "\\.")}"`).exec(html);
    expect(tag, `no <script src="/js/${file}"> in dashboard.html`).not.toBeNull();
    expect(tag?.[1]).not.toMatch(/defer|type="module"|async/);
    // "Ahead of" is the half that actually orders execution, so it is checked by position rather
    // than inferred from the absence of `defer`. The 18k-line inline script is the last
    // <script nonce> block in the file.
    expect(html.indexOf(`src="/js/${file}"`)).toBeLessThan(html.lastIndexOf("<script nonce="));
  });
});

// `esc` now exists in three places: the inline script (661 call sites, which is why it could not
// move), js/diagnostics-panel.js (#414's copy) and js/dashboard-escape.js (this extraction's).
// #414 accepted the duplication on the grounds that a drift test is a better trade than making
// every escape call depend on a module load for an XSS-critical primitive (#387). That trade only
// holds while they are actually identical, and with three copies it holds less on its own.
describe("esc drift guard", () => {
  const COPIES = ["diagnostics-panel.js", "dashboard-escape.js"];

  /** The function's body with all whitespace flattened, so indentation is not the thing compared. */
  const bodyOf = (src: string, decl: string, endMarker: string): string => {
    const start = src.indexOf(decl);
    expect(start, `${decl} not found`).toBeGreaterThan(-1);
    const end = src.indexOf("}", src.indexOf(endMarker, start));
    return src
      .slice(start, end + 1)
      .split("\n")
      .map((l) => l.trim())
      .join("");
  };

  it.each(COPIES)("keeps %s's esc identical to the dashboard's inline one", async (copy) => {
    const [html, module] = await Promise.all([
      readFile(DASHBOARD, "utf8"),
      readFile(new URL(`../../../public/js/${copy}`, import.meta.url), "utf8"),
    ]);
    const args = ["function esc(s) {", ".replace(/>/g"] as const;
    expect(bodyOf(module, ...args)).toBe(bodyOf(html, ...args));
  });

  // escAttr was never guarded, and it is the one that matters for the attribute sinks #217 fixed:
  // it escapes BOTH quote flavours, and a copy that lost the single-quote replace would still pass
  // every test that only checks double quotes.
  it("keeps escAttr identical to the dashboard's inline one", async () => {
    const [html, module] = await Promise.all([
      readFile(DASHBOARD, "utf8"),
      readFile(new URL("../../../public/js/dashboard-escape.js", import.meta.url), "utf8"),
    ]);
    const args = ["function escAttr(s) {", '&#39;"'] as const;
    expect(bodyOf(module, ...args)).toBe(bodyOf(html, ...args));
  });

  it("still escapes both quote flavours, whichever copy runs", () => {
    const { esc, escAttr } = loadDashboardModule<EscapeApi>("dashboard-escape.js");
    expect(esc('<img src=x onerror="alert(1)">')).toBe("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(escAttr(`" onmouseover='x'`)).toBe("&quot; onmouseover=&#39;x&#39;");
    expect(esc(null)).toBe("");
    expect(esc(undefined)).toBe("");
    expect(esc(0)).toBe("0");
  });

  // #1004: 51 attribute sites interpolate `esc` (not `escAttr`) inside a double-quoted attribute.
  // A quote-blind esc let evidence text close the attribute and forge a sibling one; safe-dom
  // strips the on* handler but not the forged data-* attribute. esc itself must hold the line.
  it("cannot break out of a quoted attribute, so esc-in-attribute sites are safe on their own", () => {
    const { esc, escAttr } = loadDashboardModule<EscapeApi>("dashboard-escape.js");
    const evil = `x" onclick="alert(1)" data-id="other`;
    expect(`<div data-id="${esc(evil)}">`).toBe(
      '<div data-id="x&quot; onclick=&quot;alert(1)&quot; data-id=&quot;other">',
    );
    expect(esc("it's")).toBe("it&#39;s");
    expect(escAttr(evil)).toBe(esc(evil)); // escAttr is idempotent over esc's output
  });

  // #1050: the identity guard above covers the two copies that share the dashboard's shape. The
  // other copies (present.html, admin.html, mobile.html, command-palette.js, dashboard-text.js,
  // emailFormat.ts) each have their own shape, so they cannot be compared text-for-text — and one
  // of them stayed quote-blind through #1028's sweep because no test enumerated it. This one walks
  // the tree, evaluates every copy and RUNS it: a source check that only looked for the entity
  // text would pass a copy whose map still says &#39; while its regex stopped matching the quote.
  it("every esc copy in the tree, run on the five characters, escapes all five", async () => {
    const copies = await findEscCopies();
    expect(copies.map((c) => c.file).sort()).toEqual(ESC_COPIES);
    for (const { file, esc } of copies) {
      expect(esc(`&<>"'`), file).toBe("&amp;&lt;&gt;&quot;&#39;");
    }
  });

  // An AI finding title copies a raw U+202E from the payload's path ("…\<RLO>cod.3aka3.scr"), and
  // the browser then lays everything after it out right-to-left: the lead, the attack summary and
  // the "since your last review" row all read backwards. Every escaper shows the control instead.
  it("every esc copy shows a bidi control as a visible marker instead of obeying it", async () => {
    for (const { file, esc } of await findEscCopies()) {
      expect(esc("run (‮cod.3aka3.scr) by x"), file).toBe("run (&lt;RLO&gt;cod.3aka3.scr) by x");
      expect(esc("‪‫‬‭⁦⁧⁨⁩"), file).toBe(
        "&lt;LRE&gt;&lt;RLE&gt;&lt;PDF&gt;&lt;LRO&gt;&lt;LRI&gt;&lt;RLI&gt;&lt;FSI&gt;&lt;PDI&gt;",
      );
    }
  });
});

/** Every HTML escaper named `esc` in the tree. A copy that appears or disappears must be listed here. */
const ESC_COPIES = [
  "public/admin.html",
  "public/dashboard.html",
  "public/js/command-palette.js",
  "public/js/dashboard-escape.js",
  "public/js/dashboard-text.js",
  "public/js/diagnostics-panel.js",
  "public/mobile.html",
  "public/present.html",
  "src/integrations/notify/emailFormat.ts",
];

/** Finds each `function esc(` / `const esc = <fn>` under public/ and companion/src and evaluates it. */
async function findEscCopies(): Promise<{ file: string; esc: (s: string) => string }[]> {
  const roots = [new URL("../../../public/", import.meta.url), new URL("../../src/", import.meta.url)];
  const out: { file: string; esc: (s: string) => string }[] = [];
  for (const root of roots) {
    for (const entry of await readdir(root, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile() || !/\.(js|ts|html)$/.test(entry.name)) continue;
      // A Windows checkout has backslash paths and CRLF endings; the window search and the copy
      // list both assume the POSIX forms.
      const file = join(entry.parentPath, entry.name).replace(/\\/g, "/");
      const src = (await readFile(file, "utf8")).replace(/\r\n/g, "\n");
      const window = escSourceWindow(src);
      if (window === null) continue;
      const rel = file.slice(file.lastIndexOf(file.includes("/public/") ? "/public/" : "/src/") + 1);
      // The TS copy carries `s: string): string`; nothing else in any copy needs stripping.
      const js = window.replace(/:\s*string/g, "");
      const esc = runInNewContext(`${js}\nesc;`, {}, { filename: rel }) as (s: string) => string;
      out.push({ file: rel, esc });
    }
  }
  return out;
}

/**
 * The declaration's source: a `function esc(` runs to the first line holding only its closing
 * brace, a `const esc =` function to its terminating `;`. An object-literal `const` on the line above
 * (command-palette.js keeps its entity map there) is kept, so the copy evaluates on its own.
 */
function escSourceWindow(src: string): string | null {
  const m = /(?:function esc\(|const esc = (?=\(?\w+\)? =>|function\b))/.exec(src);
  if (!m) return null;
  const decl = m.index;
  const end = m[0].startsWith("function")
    ? decl + src.slice(decl).search(/\n\s*}\s*\n/) + 1 + src.slice(decl).match(/\n\s*}/)![0].length
    : src.indexOf(";\n", decl) + 1;
  const lineStart = src.lastIndexOf("\n", decl - 1) + 1;
  const prevStart = src.lastIndexOf("\n", lineStart - 2) + 1;
  const prev = src.slice(prevStart, lineStart);
  const start = /^\s*const \w+ = \{/.test(prev) ? prevStart : lineStart;
  return src.slice(start, end);
}

// The inline script keeps calling all 95 of these by bare name. A classic script's top-level
// declarations are global, so that works — but only while the file stays a classic script. An
// `export` or `import` anywhere in one of them silently reclassifies nothing in Node and breaks
// every call site in the browser, so it is worth failing here instead.
describe("the helper modules stay classic scripts", () => {
  it.each(FILES)("%s has no ESM syntax", async (file) => {
    const src = await readFile(new URL(`../../../public/js/${file}`, import.meta.url), "utf8");
    expect(src).not.toMatch(/^\s*(export|import)\s/m);
  });
});

// THE GUARANTEE THE WHOLE EXTRACTION RESTS ON.
//
// 95 function declarations were deleted from dashboard.html and 427 call sites were left pointing
// at them by bare name. Every one of those resolves only because the page loads these files as
// classic scripts first, and the cost of getting it wrong for one name is a ReferenceError the
// first time an analyst opens the panel that calls it — nothing at build time, nothing in any
// other suite, and in most cases nothing visible until the feature is used.
//
// So this loads the tagged scripts the way the browser does, in the order the page tags them, and
// checks both directions for every moved name: gone from the inline script, present as a global
// afterwards. Reading the tag list out of the HTML rather than hard-coding it means a module that
// is written and published but never tagged fails here too.
describe("every moved function still resolves at its call sites", () => {
  const MOVED = FILES.flatMap((f) => declaredFunctions(f)).filter(
    // esc/escAttr are the two the inline script deliberately kept (661 call sites, #414), so they
    // are copies rather than moves and must still be declared inline.
    (name) => name !== "esc" && name !== "escAttr",
  );

  // 99 at the extraction; 102 after the prose split (proseParagraphs / proseSentences / proseHtml)
  // joined the text and fragment helpers; 103 since uploadExtOf gave the two import entry points one
  // shared reading of a filename's extension (#673); 104 with yearClampChip, the timeline row's
  // year-clamp note (#739); 106 with applyIocNoiseFilters and iocNoiseNoticeHtml, which took the
  // IOC panel's three noise lenses out of the inline script so their "never empty a non-empty list"
  // rule could be tested directly (#876); 107 with deriveMitreRows, the client mirror of the
  // server's eventTechniques.ts, lifted out of render() so it could be run against the real server
  // function (#918); 111 with the four full-text search helpers (#928) — _canonValues/_evSearchParts
  // build the widened haystack, and _evMatchesNarrow/_iocMatchesNarrow are the pre-#928 predicates
  // kept so the EXCLUDE filter did not silently widen with search; 112 with originSuffix, the relay
  // badge's "created by …" / "origin not recorded" words (#933 item 18); 113 with intelWhenChip,
  // the badge's "when does this verdict apply" chip (#933 item 19); 114 with fmtDateTime, the
  // date+time formatter for a row whose instant could be days/weeks/months old (#1168); 115 with
  // looksLikeBinaryImportName, the client mirror of the server's binary login-item name gate that
  // routes a picked BTM/sfl2/loginitems file as bytes instead of text (#1301); 116 with
  // undecodedBinaryImportHint, the client mirror of the server's "known but not decoded" refusal
  // for the v1 SessionLoginItems.sfl (#1360); 117 with jobBarPercent, the Background jobs
  // popover's "how full is the bar" rule shared by the row builder and the in-place patch (#1428); 119
  // with iocFilterKey and resolveIocPage, the IOC pager's "a refresh keeps the page" rule (#1649); 124
  // with execSummaryHtml and its four helpers, the Executive Summary's fact strip and ledger; 128
  // with narrativeHtml and its three helpers, the Narrative Timeline's time rail; 131 with jobTime,
  // jobWhen and lastSynthesisLine, the Background jobs popover's "when did it run" line; 132 with
  // jobFilesHtml, the popover's list of every file a drop sweep covers; 135 with emptyStateHtml,
  // narrativeViewHtml and timelineEmptyHtml, the panels' empty-state sentence (#1765-#1768); 136 with
  // revisedChip, the timeline row's "changed after first recorded" note (#2141); 138 with etaText and
  // etaLeftText, the job row's "ETA 16:44 (in about 2 min)"; 140 with sigmaNotGradedHint and
  // sigmaHinted, the hover saying why a Sigma match did not grade (#2386); 142 with
  // superRepeatGroups and superGroupedHtml, the super-timeline's Group repeats view (#2391); 143
  // with iocEmptyStateText, the IOC panel's empty-state sentence (#2468); 146 with
  // highSeverityEventIds, iocLinkedToHighEvent and iocPinnedSignal, "Signal only" keeping an IOC extracted from a
  // High/Critical event (#2543); 146 with stripHostSuffix, the "@ HOST" removal both timelines share,
  // which also drops the " - " that only introduced the host; 148 with atharHref and
  // fingerprintLines, the "Athar (via Shodan)" match lines under an IOC badge (#3168); 149 with
  // atharEventsLine, what that verdict did to the linked events (#3169); 151 with
  // isServableEvidenceName and evidenceFileRef, which show a source the evidence route cannot serve
  // as text rather than a link (#3365); 152 with ageAgo, the one relative-time rule the six age
  // formatters now share (#3393); 153 with notCheckedLine, the providers that did not check an IOC;
  // 154 with isRuleFindingId, the findings a false-positive mark covers by exact title only (#4170); 155 with
  // iocTypeLabel, "ip" shown as "IP" now that CSS no longer upper-cases it; 156 with countText, real plurals for server text; 157 with
  // setHtmlKeepingOpen, a repaint that keeps the analyst's opened blocks.
  // The number is a vacuity guard, not a budget.
  it("moved 157 functions, so the check below is not vacuous", () => {
    expect(MOVED.length).toBe(157);
  });

  it("provides every one of them as a global once the tagged scripts have run", async () => {
    const html = await readFile(DASHBOARD, "utf8");
    const tagged = [...html.matchAll(/<script src="\/js\/([^"]+)"><\/script>/g)].map((m) => m[1]);
    const globals = loadDashboardModule<DashboardGlobals>(tagged[tagged.length - 1], tagged.slice(0, -1));
    const missing = MOVED.filter((name) => typeof globals[name] !== "function");
    expect(missing, "declared in a helper module but not reachable as a global").toEqual([]);
  });

  it("leaves no stale copy of them behind in the inline script", async () => {
    const html = await readFile(DASHBOARD, "utf8");
    const inline = html.match(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)?.join("\n") ?? "";
    const duplicated = MOVED.filter((name) => new RegExp(`^\\s{4}function ${name}\\s*\\(`, "m").test(inline));
    expect(duplicated, "moved out but still declared inline — the inline copy wins at runtime").toEqual([]);
  });

  // The two that did NOT move have to still be there, or the drift guard above is comparing a
  // module against nothing and passing.
  it("keeps esc and escAttr declared inline, where their 661 call sites are", async () => {
    const html = await readFile(DASHBOARD, "utf8");
    expect(html).toMatch(/^\s{4}function esc\(s\) \{/m);
    expect(html).toMatch(/^\s{4}function escAttr\(s\) \{/m);
  });
});
