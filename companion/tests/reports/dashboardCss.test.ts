import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { STATIC_ASSETS } from "../../src/http/staticAssets.js";

// THE STYLESHEET IS EIGHT FILES SINCE #415, and splitting one file into eight introduces exactly
// one failure mode that splitting cannot be blamed for anywhere else in the page.
//
// A byte-identity check on the concatenation proves the cascade is unchanged — same rules, same
// order, same bytes — and it is what the split was verified with. But it is INVARIANT to which part
// a given rule lands in, and it says nothing at all about a part that never loads. Both of those
// gaps meet at `@keyframes`, which resolves by NAME across the whole document rather than by
// document order. Drop one <link> and the seven that remain are still perfectly ordered; nothing is
// un-overridden, no region is unstyled, and any animation whose keyframe lived in the missing part
// simply stops.
//
// The case this was written for: `@keyframes spin`, cut into dashboard-timeline.css. Its ONLY
// consumer is `animation:spin 1s linear infinite` inside a data-safe-style attribute in the markup,
// which public/js/safe-dom.js hoists into a runtime stylesheet. So a grep for "spin" across the CSS
// finds the definition and no uses, and it reads as dead code to anyone regrouping these files.

/** `p` is a site-absolute path as the markup writes it, e.g. "/css/a11y.css". */
const url = (p: string) => new URL(`../../../public${p}`, import.meta.url);
const html = readFileSync(url("/dashboard.html"), "utf8");

/** Every `/css/` sheet the page links, in document order. The order IS the cascade. */
const linked = [...html.matchAll(/<link[^>]+href="(\/css\/[^"]+)"/g)].map((m) => m[1]);
const css = linked.map((h) => readFileSync(url(h), "utf8")).join("\n");

describe("the split stylesheet is wired the way the cascade needs", () => {
  it("drops the cluster separators wherever the grouping itself is dissolved", () => {
    const css = readFileSync(new URL("../../../public/css/dashboard-toolbar.css", import.meta.url), "utf8");
    // Below the narrow breakpoint .tb-group becomes display:contents, so a separator left behind
    // would float between controls that no longer read as clusters.
    const narrow = css.slice(css.indexOf("@media (max-width: 900px)"));
    expect(narrow).toMatch(/\.tb-sep\s*\{[^}]*display:\s*none/);
    expect(css).toMatch(/\.tb-sep\s*\{[^}]*width:\s*1px/);
  });

  it("links at least the eight dashboard parts, Watson's sheet and a11y", () => {
    // Guards the guard: every assertion below is vacuous if the extraction found nothing.
    expect(linked.length, "no /css/ links found — the regex or the markup moved").toBeGreaterThan(8);
    // The eight parts of the #415 split, then dashboard-watson.css (the Watson panel), linked last.
    expect(linked.filter((h) => h.startsWith("/css/dashboard-"))).toHaveLength(9);
    expect(linked.filter((h) => h.startsWith("/css/dashboard-")).at(-1)).toBe("/css/dashboard-watson.css");
  });

  it("serves every stylesheet it links", () => {
    // A miss here is a 404 in production while every test passes — the #415 recipe's step 2, and
    // the reason a11y.css and the eight parts are all explicit keys rather than a served directory.
    const unregistered = linked.filter((h) => !(h in STATIC_ASSETS));
    expect(unregistered, "linked but not in STATIC_ASSETS — 404 in production").toEqual([]);
  });

  it("links them in the same order they are registered", () => {
    // The parts are a pure byte split of one file, so a specificity tie that used to be resolved by
    // one rule sitting later in the file is now resolved by it sitting in a later PART. Registration
    // order is the readable record of that; if the two ever disagree, one of them is a typo.
    const registered = Object.keys(STATIC_ASSETS).filter((k) => k.startsWith("/css/dashboard-"));
    expect(linked.filter((h) => h.startsWith("/css/dashboard-"))).toEqual(registered);
  });

  it("keeps a11y.css last in the cascade", () => {
    // Documented at the link itself and enforced nowhere until now.
    expect(linked[linked.length - 1]).toBe("/css/a11y.css");
  });

  it("defines every keyframe any animation names, somewhere in the union", () => {
    const defined = new Set([...css.matchAll(/@keyframes\s+([A-Za-z_-][\w-]*)/g)].map((m) => m[1]));
    expect(defined.size, "no @keyframes found at all — this check would pass vacuously").toBeGreaterThan(0);

    // `animation-name: x` and the name slot of the `animation` shorthand, from the CSS...
    const used = new Set<string>();
    for (const m of css.matchAll(/animation-name:\s*([^;}]+)/g)) {
      for (const n of m[1].split(",")) used.add(n.trim());
    }
    // ...and from the markup's style / data-safe-style attributes, which is where `spin` lives and
    // the only reason this check is not a tautology over the CSS alone.
    for (const m of html.matchAll(/(?:data-safe-style|style)="([^"]*)"/g)) {
      for (const a of m[1].matchAll(/animation:\s*([A-Za-z_-][\w-]*)/g)) used.add(a[1]);
      for (const a of m[1].matchAll(/animation-name:\s*([A-Za-z_-][\w-]*)/g)) used.add(a[1]);
    }
    for (const m of css.matchAll(/animation:\s*([^;}]+)/g)) {
      // Shorthand: the name is the one token that is not a time, a count, or a known keyword.
      for (const tok of m[1].split(/[\s,]+/)) {
        if (
          !tok ||
          /^\d/.test(tok) ||
          /^(infinite|linear|ease|ease-in|ease-out|ease-in-out|alternate|alternate-reverse|reverse|normal|both|forwards|backwards|none|running|paused|step-start|step-end|cubic-bezier.*|steps.*|var.*)$/.test(
            tok,
          )
        ) {
          continue;
        }
        used.add(tok.replace(/[;{}]/g, ""));
      }
    }

    const missing = [...used].filter((n) => n && !defined.has(n));
    expect(
      missing,
      "an animation names a keyframe no linked stylesheet defines — a keyframe resolves by NAME " +
        "across the document, so this is what a dropped <link> costs, with nothing else to show for it",
    ).toEqual([]);
    // And the case that motivated the check is really covered, not merely absent.
    expect(used, "the data-safe-style spinner is the reason this reads the markup too").toContain("spin");
  });
});

// The toolbar settles ~7.5s after load — the AI status text arrives and the scope group reflows —
// and pushes <main> down under a reader who has already started reading. CLS measured 0.744 on
// desktop. The two toolbar selects already reserve a width; these two did not. #884.
describe("late-arriving toolbar content reserves its space", () => {
  it("reserves a width for the AI status pill", () => {
    expect(css).toMatch(/#aiStatus\s*\{[^}]*min-width:/);
  });

  it("reserves a height for the scope group, which can wrap to a second row", () => {
    expect(css).toMatch(/\.scope-group\s*\{[^}]*min-height:/);
  });
});

// Adding the viewport meta (#880) makes the narrow layout execute for the first time. Several
// children already collapsed at a breakpoint (.now-group, .hyp-rev-cols, .wiz-row) but the page's
// own two-column grid never did — at 375px it resolved to a 291px and a 112px column.
describe("the page grid collapses once the narrow layout can actually run", () => {
  it("drops main to a single column on a narrow viewport", () => {
    expect(css).toMatch(
      /@media[^{]*max-width:\s*900px[^{]*\{[^}]*main\s*\{[^}]*grid-template-columns:\s*(?:minmax\(\s*0\s*,\s*)?1fr/,
    );
  });
});

// #2457: every view except Now scrolled sideways at 375 and 768px. A bare `1fr` track is
// `minmax(auto, 1fr)`, so it grew to the widest section's min-content — the IOCs header, ~15
// controls in a flex row that could not wrap — and every section took that width (931px).
// The legend caption under the login graph was the last item wider than a 375px phone.
describe("the narrow layout cannot be pushed wider than the viewport (#2457)", () => {
  /** The body of the first `@media (max-width: <px>)` block that contains `selector`. */
  const narrowBlock = (px: number, selector: RegExp): string => {
    const re = new RegExp(`@media[^{]*max-width:\\s*${px}px[^{]*\\{((?:[^{}]*\\{[^}]*\\})*)[^{}]*\\}`, "g");
    const hit = [...css.matchAll(re)].map((m) => m[1]).find((body) => selector.test(body));
    return hit ?? "";
  };

  it("caps the single page column at the viewport width", () => {
    const body = narrowBlock(900, /\bmain\s*\{/);
    expect(body).toMatch(/\bmain\s*\{[^}]*grid-template-columns:\s*minmax\(\s*0\s*,\s*1fr\s*\)/);
  });

  it("lets a section shrink below its content's min-content width", () => {
    const body = narrowBlock(900, /main\s*>\s*section\s*\{/);
    expect(body).toMatch(/main\s*>\s*section\s*\{[^}]*min-width:\s*0/);
  });

  it("wraps a section header's controls instead of widening the section", () => {
    const body = narrowBlock(900, /(?:^|[\s}])h2\s*\{/);
    expect(body).toMatch(/(?:^|[\s}])h2\s*\{[^}]*flex-wrap:\s*wrap/);
  });

  it("lets the long login-graph legend caption wrap", () => {
    const body = narrowBlock(900, /\.lg-leg-item\s*\{/);
    expect(body).toMatch(/\.lg-leg-item\s*\{[^}]*white-space:\s*normal/);
  });

  // Once the sections stop growing, the two dense desktop tables are wider than a phone: the
  // findings grid has ~700px of fixed tracks, and a timeline row's 178px + 192px leading columns
  // squeeze its message column to 0, so a long value spilled to x=1149. Each scrolls on its own.
  it("scrolls the findings table inside its own box", () => {
    const body = narrowBlock(900, /#findings\s*\{/);
    expect(body).toMatch(/#findings\s*\{[^}]*overflow-x:\s*auto/);
  });

  it("scrolls the forensic timeline inside its own box and keeps its message column readable", () => {
    const body = narrowBlock(900, /#forensicTimeline\s*\{/);
    expect(body).toMatch(/#forensicTimeline\s*\{[^}]*overflow-x:\s*auto/);
    expect(body).toMatch(/#forensicTimeline\s+\.ev-col-content\s*\{[^}]*min-width:\s*\d+px/);
  });
});

/** The stylesheet with every @-rule block (media queries and the like) cut out: the base rules. */
function baseRules(raw: string): string {
  const sheet = raw.replace(/\/\*[\s\S]*?\*\//g, ""); // an "@" in a comment is not an at-rule
  let out = "";
  let i = 0;
  while (i < sheet.length) {
    const at = sheet.indexOf("@", i);
    if (at < 0) break;
    const open = sheet.indexOf("{", at);
    const semi = sheet.indexOf(";", at);
    out += sheet.slice(i, at);
    if (open < 0 || (semi >= 0 && semi < open)) {
      i = semi < 0 ? sheet.length : semi + 1; // @import / @charset: no block
      continue;
    }
    let depth = 1;
    let j = open + 1;
    for (; j < sheet.length && depth > 0; j++) depth += sheet[j] === "{" ? 1 : sheet[j] === "}" ? -1 : 0;
    i = j;
  }
  return out + sheet.slice(i);
}

// #3408: between 901 and ~1160px nothing capped the page's track, so at a 1024px window every view
// showing the IOCs or the timeline scrolled sideways (scrollWidth 1158). Two things set its width:
// the IOCs header controls, which only wrapped below 900px, and a long hex value in a timeline row
// with no break opportunity. Headers now wrap up to 1200px (measured clean at 1024-1440), and a
// timeline row breaks a long value at every width.
describe("a 1024px window does not scroll sideways (#3408)", () => {
  const base = baseRules(css);

  it("cuts the media blocks out (guards the guard)", () => {
    expect(base).not.toMatch(/@media/);
    expect(base).toMatch(/\bmain\s*\{[^}]*grid-template-columns:\s*1fr 1fr/);
  });

  it("wraps a section header's controls up to at least a 1200px window", () => {
    // Not at every width: wrapping drops a long subtitle under its title on a wide screen.
    const wrapsAt = [...css.matchAll(/@media[^{]*max-width:\s*(\d+)px[^{]*\{([^{}]*\{[^}]*\})*?[^{}]*?\}/g)]
      .filter((m) => /(?:^|[\s{}])h2\s*\{[^}]*flex-wrap:\s*wrap/.test(m[0]))
      .map((m) => Number(m[1]));
    expect(Math.max(0, ...wrapsAt)).toBeGreaterThanOrEqual(1200);
  });

  it("lets a long value in a timeline row break instead of widening the page", () => {
    expect(base).toMatch(/\.ev-col-content\s*\{[^}]*overflow-wrap:\s*anywhere/);
  });

  it("wraps every header's controls while the Watson panel takes width from the page", () => {
    // The 1200px query reads the window, but an open Watson panel takes ~360px of it, so a 1280px
    // window leaves the dashboard narrower than a 1024px one without the panel.
    expect(base).toMatch(/body\.watson-panel-open h2\s*\{[^}]*flex-wrap:\s*wrap/);
  });

  it("breaks a long hash in a cockpit card's finding chip, as its headline already does", () => {
    expect(base).toMatch(/\.now-stage-finding button\s*\{[^}]*overflow-wrap:\s*anywhere/);
  });
});

// #3410: with Velociraptor connected the open Watson panel's header holds a chip that does not
// shrink, and pushed the expand and close buttons ~97px off the panel, where the page cannot scroll.
describe("the Watson panel header keeps its buttons on screen (#3410)", () => {
  it("wraps the header row instead of overflowing it", () => {
    expect(baseRules(css)).toMatch(/\.watson-head\s*\{[^}]*flex-wrap:\s*wrap/);
  });
});

// fitToolbar() adds .icons-only when the toolbar would wrap, and the compacting rule sets
// font-size:0 on its buttons. #dashViewMenu lives inside #toolbarMain, so once its entries became
// real <button>s that rule started blanking every label in the popover.
describe("compacting the toolbar does not blank the view menu", () => {
  it("exempts the view-menu entries from the icons-only font collapse", () => {
    const rule = /\.toolbar-main\.icons-only button(?::not\([^)]*\))*\s*\{[^}]*font-size:\s*0/;
    const m = css.match(rule);
    expect(m, "the icons-only font-size:0 rule was not found").not.toBeNull();
    expect(m![0]).toContain(":not(.dv-item)");
  });
});

// The group labels (#1540) were approved on one condition: the toolbar gets no taller. Measured
// before and after, .toolbar-main stays 38px at 2560px and the header stays 116px — because the
// label is out of flow and draws into the gap the header already leaves above the scope row.
// Put the label back in flow and every one of those numbers grows by its line box.
describe("the toolbar group labels cost the row no height", () => {
  it("takes the label out of flow", () => {
    const rule = css.match(/\.tb-group-label\s*\{[^}]*\}/);
    expect(rule, ".tb-group-label has no rule").not.toBeNull();
    expect(rule![0], "an in-flow label makes the toolbar taller").toMatch(/position:\s*absolute/);
  });

  it("anchors the label to the group's centre, which every group shares", () => {
    // .toolbar-main centres its items, so a group holding a 38px <select> and one holding 31px
    // buttons only put their labels on the same line if the offset is measured from the centre.
    expect(css).toMatch(/\.tb-group-label\s*\{[^}]*top:\s*calc\(50%/);
  });

  it("lets a group wrap inside itself rather than stack the row", () => {
    // A .tb-group is atomic to flex line-breaking. Without an internal wrap a group that does not
    // fit moves to the next row whole, and a narrow window gets a tall stack of near-empty rows.
    expect(css).toMatch(/\.tb-group\s*\{[^}]*flex-wrap:\s*wrap/);
  });

  it("dissolves the grouping below the page's narrow breakpoint", () => {
    // Atomic groups cost a phone real height (measured: +11px at 700px, +40px at 375px). Below
    // 900px the grouping is undone with display:contents, which restores the pre-#1540 reflow.
    expect(css).toMatch(/@media[^{]*max-width:\s*900px[^{]*\{[^}]*\.tb-group\s*\{[^}]*display:\s*contents/);
  });

  // A Settings checkbox stretched to width 100% overflowed the pane (Settings → Updates scrolled sideways).
  it("keeps a Settings checkbox at its own size, after the full-width field rule", () => {
    const full = css.search(/\.sfield input, \.sfield select\s*\{[^}]*width:\s*100%/);
    const own = css.search(/\.sfield input\[type="checkbox"\][^{]*\{[^}]*width:\s*auto/);
    expect(full).toBeGreaterThan(-1);
    expect(own).toBeGreaterThan(full);
  });

  // .sfield-row's display:grid beat the hidden attribute, so the AWS-only trail bucket fields of the
  // cloud access check showed on a GCP or Microsoft account.
  it("lets a hidden Settings field row stay hidden, after the grid rule", () => {
    const grid = css.search(/\.sfield-row\s*\{[^}]*display:\s*grid/);
    const hidden = css.search(/\.sfield-row\[hidden\][^{]*\{[^}]*display:\s*none/);
    expect(grid).toBeGreaterThan(-1);
    expect(hidden).toBeGreaterThan(grid);
    expect(css).toMatch(/\.sfield-row3\[hidden\][^{]*\{[^}]*display:\s*none/);
  });

  // The Microsoft account form: Tenant ID has a hint line, Application ID none, so their boxes sat at
  // different heights; and its certificate textarea had no field styling at all.
  it("lines up the boxes of a Settings field row whatever the hint lines above them", () => {
    // A subgrid of label / box / note rows, so a note under one box does not push its neighbour down.
    expect(css).toMatch(
      /:is\(\.sfield-row, \.sfield-row3\) > \.sfield\s*\{[^}]*grid-row:\s*span 3;[^}]*grid-template-rows:\s*subgrid/,
    );
    expect(css).toMatch(/\.sfield\[hidden\]\s*\{[^}]*display:\s*none/);
  });

  it("styles a Settings textarea like the other fields", () => {
    expect(css).toMatch(
      /\.sfield textarea\s*\{[^}]*width:\s*100%[^}]*background:\s*var\(--bg-primary\)[^}]*border:\s*1px solid/,
    );
  });

  it("never leaves a label drawn over an empty group", () => {
    expect(css).toMatch(/\.tb-group:not\(:has\(> :not\(\.tb-group-label\)\)\)\s*\{[^}]*display:\s*none/);
  });
});
