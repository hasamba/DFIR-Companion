import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import {
  BUILT_IN_DASHBOARD_VIEWS,
  DASHBOARD_SECTION_IDS,
  getDashboardView,
  severityRank,
  meetsMinSeverity,
  builtInReportTemplateIds,
} from "../../src/analysis/dashboardViews.js";

describe("dashboardViews — seed integrity", () => {
  const sectionIds = new Set(DASHBOARD_SECTION_IDS);
  const templateIds = new Set(builtInReportTemplateIds());

  it("ships the phase cockpit plus the canonical views (the eighth is the #2670 threat hunt) with unique ids and names", () => {
    expect(BUILT_IN_DASHBOARD_VIEWS.map((v) => v.id)).toEqual([
      "now",
      "analyst",
      "lead",
      "executive",
      "triage",
      "report",
      "deep-dive",
      "hunt-prep",
      "threat-hunt",
    ]);
    const ids = BUILT_IN_DASHBOARD_VIEWS.map((v) => v.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("every view references only valid section ids, with no duplicates", () => {
    for (const view of BUILT_IN_DASHBOARD_VIEWS) {
      expect(view.sections.length, `${view.id} has sections`).toBeGreaterThan(0);
      expect(new Set(view.sections).size, `${view.id} has no duplicate sections`).toBe(view.sections.length);
      for (const id of view.sections) {
        expect(sectionIds.has(id), `${view.id} → ${id} is a known section`).toBe(true);
      }
    }
  });

  it("every registered section is visible in at least one built-in view", () => {
    // `applyViewLayout` treats "absent from the active view" as "hide it", so a section that is in
    // the registry but in NO built-in view is invisible in every profile — reachable only if the
    // analyst builds a custom view. Four panels shipped that way (Geo Map, Hunting Profile,
    // Suggested Fleet Hunts, MCP Analysis) before this test existed.
    //
    // The exception is a DATA-GATED panel: `applyViewLayout` skips any section carrying
    // `data-gate-open` and lets its own evidence gate decide, so those are correctly absent from
    // every curated list. The gate list is read from the markup rather than hardcoded, so adding a
    // gate to a panel does not silently widen the exemption.
    const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const gated = new Set(
      [...html.matchAll(/<section[^>]*\bdata-gate-open\b[^>]*>/g)]
        .map((m) => /id="(sec-[\w-]+)"/.exec(m[0])?.[1])
        .filter((id): id is string => !!id),
    );
    expect(gated.size, "the markup still gates at least one panel").toBeGreaterThan(0);

    const covered = new Set(BUILT_IN_DASHBOARD_VIEWS.flatMap((v) => v.sections));
    const orphans = DASHBOARD_SECTION_IDS.filter((id) => !covered.has(id) && !gated.has(id));
    expect(orphans, `sections in no built-in view: ${orphans.join(", ")}`).toEqual([]);
  });

  it("every view maps onto a built-in report template", () => {
    for (const view of BUILT_IN_DASHBOARD_VIEWS) {
      if (view.reportTemplateId !== undefined) {
        expect(templateIds.has(view.reportTemplateId), `${view.id} → ${view.reportTemplateId}`).toBe(true);
      }
    }
  });

  it("Now is the focused default while Analyst remains the densest existing workspace", () => {
    // sec-host-duplicates rides along with the cockpit, and it is the ONLY passenger: it is
    // data-gated in the markup, so it stays invisible until a pair is actually pending. Before it
    // was listed here the Now view hid it outright, and the merge buttons — the one thing that can
    // release a held synthesis — were unreachable from the default view.
    expect(getDashboardView("now")!.sections).toEqual(["sec-now", "sec-host-duplicates"]);
    const analyst = getDashboardView("analyst");
    expect(analyst).toBeDefined();
    // Curated to match the default onboarding layout — excludes the handful of sections that are
    // opt-in/secondary. Everything else is shown, in the app's canonical reading order.
    //
    // Query Translator and Investigation Log used to be excluded here too, on the same
    // opt-in/secondary reasoning. That was reversed by an explicit product decision: both were
    // reachable from NO built-in view at all, and the fix was to put them in the analyst's densest
    // workspace rather than only in Deep-Dive. Recommended Next Steps and Activity Log stay out
    // because they are already carried by other profiles (Lead/Triage/Hunt-Prep and Deep-Dive).
    const excluded = ["sec-next-steps", "sec-activity"];
    for (const id of excluded) {
      expect(analyst!.sections.includes(id), `analyst excludes ${id}`).toBe(false);
    }
    expect(analyst!.sections).toEqual([
      "sec-now",
      "sec-nlquery",
      "sec-exec",
      "sec-narrative",
      "sec-findings",
      "sec-deep-pass",
      "sec-sessions",
      "sec-timeline",
      "sec-hunt-workbench",
      "sec-huntprofile",
      "sec-fleet-collection",
      "sec-velohunts",
      "sec-super-timeline",
      "sec-jev-review",
      "sec-second-look",
      "sec-iocs",
      "sec-playbook",
      "sec-attack-path",
      "sec-kill-chain",
      "sec-phases",
      "sec-host-scope",
      "sec-host-duplicates",
      "sec-collection-generation-diff",
      "sec-hostranking",
      "sec-gaps",
      "sec-evidence-gaps",
      "sec-cloud-coverage",
      "sec-cloud-collect",
      "sec-swimlane",
      "sec-assets",
      "sec-login-graph",
      "sec-signin-leads",
      "sec-geomap",
      "sec-evidence",
      "sec-beacons",
      "sec-anomalies",
      "sec-exposure",
      "sec-questions",
      "sec-uncertainties",
      "sec-threads",
      "sec-mitre",
      "sec-adversary",
      "sec-playbook-match",
      "sec-d3fend",
      "sec-compliance",
      "sec-false-positive",
      "sec-source-trust",
      "sec-hypotheses",
      "sec-notebook",
      "sec-mcp",
      "sec-inv-log",
      "sec-custody",
      "sec-intel-retirement",
      "sec-remediation",
      "sec-campaign-scope",
      "sec-served-exposure",
      "sec-kerberoast-chain",
      "sec-tls-graph",
      "sec-handoff",
      "sec-sensitive-access",
      "sec-data-leaving",
      "sec-case-details",
    ]);
  });

  it("Lead and Executive filter to High+ severity; Executive caps to a top-N", () => {
    expect(getDashboardView("lead")!.filters?.minSeverity).toBe("High");
    expect(getDashboardView("executive")!.filters?.minSeverity).toBe("High");
    expect(getDashboardView("executive")!.filters?.topN).toBe(5);
    // Triage/Report/Deep-Dive/Hunt-Prep keep all severities visible.
    expect(getDashboardView("triage")!.filters?.minSeverity).toBeUndefined();
    expect(getDashboardView("deep-dive")!.filters?.minSeverity).toBeUndefined();
  });

  it("Executive hides IOCs and process/technical sections", () => {
    const exec = new Set(getDashboardView("executive")!.sections);
    expect(exec.has("sec-iocs")).toBe(false);
    expect(exec.has("sec-mitre")).toBe(false);
    expect(exec.has("sec-evidence")).toBe(false);
  });
});

describe("dashboardViews — severity helpers", () => {
  it("ranks severities most→least severe", () => {
    expect(severityRank("Critical")).toBe(0);
    expect(severityRank("High")).toBe(1);
    expect(severityRank("Info")).toBe(4);
    expect(severityRank("nonsense")).toBe(5); // unknown ranks last
  });

  it("meetsMinSeverity keeps items at or above the threshold", () => {
    expect(meetsMinSeverity("Critical", "High")).toBe(true);
    expect(meetsMinSeverity("High", "High")).toBe(true);
    expect(meetsMinSeverity("Medium", "High")).toBe(false);
    expect(meetsMinSeverity("Low", "Critical")).toBe(false);
  });

  it("fails open — no threshold, unknown threshold, or unknown severity shows the item", () => {
    expect(meetsMinSeverity("Low")).toBe(true);
    expect(meetsMinSeverity("Low", undefined)).toBe(true);
    expect(meetsMinSeverity("Low", "bogus")).toBe(true);
    expect(meetsMinSeverity("weird", "High")).toBe(true);
  });
});

describe("dashboardViews — getDashboardView", () => {
  it("returns the view by id, undefined for unknown", () => {
    expect(getDashboardView("triage")!.name).toBe("Triage");
    expect(getDashboardView("does-not-exist")).toBeUndefined();
  });
});

describe("sec-collection-plan registration (#347)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-collection-plan");
  });

  it("appears in the Triage and Hunt Prep profiles", () => {
    for (const id of ["triage", "hunt-prep"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-collection-plan`).toContain("sec-collection-plan");
    }
  });

  // Off by default, not removed: the panel, its data gate and its Settings checkbox all stay, and
  // an explicit tick still wins. Views leave data-gated sections alone, so Triage and Hunt Prep
  // listing it does not switch it back on.
  it("is hidden by default until the analyst turns it on", () => {
    const markup = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const def = markup.match(/\{ id: "sec-collection-plan",[^}]*\}/);
    expect(def?.[0]).toContain("defaultHidden: true");
    expect(markup).toMatch(/<section id="sec-collection-plan" data-gate-open=""/);
  });
});

describe("sec-now registration (#375)", () => {
  it("is registered and included in the focused Now and comprehensive Analyst profiles", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-now");
    expect(getDashboardView("now")!.sections[0]).toBe("sec-now");
    expect(getDashboardView("analyst")!.sections).toContain("sec-now");
  });
});

describe("sec-sessions registration (#229)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-sessions");
  });

  it("appears in the Analyst and Deep-Dive profiles", () => {
    for (const id of ["analyst", "deep-dive"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-sessions`).toContain("sec-sessions");
    }
  });
});

describe("sec-playbook-match registration (#230)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-playbook-match");
  });

  it("appears in the Analyst and Hunt Prep profiles", () => {
    for (const id of ["analyst", "hunt-prep"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-playbook-match`).toContain("sec-playbook-match");
    }
  });
});

describe("sec-host-scope registration (#553)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-host-scope");
  });

  // Registering the id is only half of it. A view's `sections` list IS what it shows, so a section
  // in no view is a section nobody sees: #553 shipped the panel, the markup and SECTION_DEFS entry
  // but put it in no profile, and every analyst on a built-in view got an empty slot where Scope &
  // Clearance should be. Same convention as #347 / #229 / #230.
  it("appears in the Analyst, Lead, Deep-Dive and Report profiles", () => {
    for (const id of ["analyst", "lead", "deep-dive", "report"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-host-scope`).toContain("sec-host-scope");
    }
  });
});

describe("sec-host-duplicates registration", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-host-duplicates");
  });

  // Same convention as sec-host-scope above, with one extra reason to hold: the header carries a
  // `hostDuplicatesBadge` whose click handler scrolls to `#sec-host-duplicates`. A profile that
  // omits the section leaves that badge visible and its scroll target hidden — the analyst is told
  // analysis is on hold and then sent to a panel that is not on the page. The panel renders to an
  // empty string when there is nothing pending, so carrying it costs nothing on a clean case.
  it("appears in the Analyst, Lead, Deep-Dive and Report profiles", () => {
    for (const id of ["analyst", "lead", "deep-dive", "report"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-host-duplicates`).toContain("sec-host-duplicates");
    }
  });
});

describe("sec-collection-generation-diff registration (#1128)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-collection-generation-diff");
  });

  // Same convention as sec-host-scope (#553): registering the id is only half of it, and a
  // section in no view is unreachable from every built-in profile.
  it("appears in the Analyst, Lead and Deep-Dive profiles", () => {
    for (const id of ["analyst", "lead", "deep-dive"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-collection-generation-diff`).toContain(
        "sec-collection-generation-diff",
      );
    }
  });
});

describe("sec-jev-review registration (#1540)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-jev-review");
  });

  // An investigative, analyst-facing surface: it re-grades the Info-graded super-timeline rows the
  // forensic timeline leaves out. That is bench work, hypothesis work and hunt-lead work — not a
  // lead's severity digest, not an executive brief, and not part of a written report, so it is in
  // those three profiles and no others.
  it("appears in the Analyst, Deep-Dive and Hunt Prep profiles", () => {
    for (const id of ["analyst", "deep-dive", "hunt-prep"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-jev-review`).toContain("sec-jev-review");
    }
  });

  it("stays out of the Executive and Report profiles", () => {
    for (const id of ["executive", "report"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} should not carry sec-jev-review`).not.toContain("sec-jev-review");
    }
  });
});

describe("sec-second-look registration (#1554)", () => {
  it("is a registered dashboard section", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-second-look");
  });

  // sec-jev-review's peer, and registered the same way for the same reason: it reads the raw
  // super-timeline archive and writes rows into the forensic record. That is bench work, hypothesis
  // work and hunt-lead work — not a lead's severity digest, not an executive brief, and not part of
  // a written report. It was a card inside Findings and the analyst could not find it twice over,
  // which is why it is a panel at all.
  it("appears in the Analyst, Deep-Dive and Hunt Prep profiles", () => {
    for (const id of ["analyst", "deep-dive", "hunt-prep"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} is missing sec-second-look`).toContain("sec-second-look");
    }
  });

  it("stays out of the Executive and Report profiles", () => {
    for (const id of ["executive", "report"]) {
      const view = BUILT_IN_DASHBOARD_VIEWS.find((v) => v.id === id)!;
      expect(view.sections, `${id} should not carry sec-second-look`).not.toContain("sec-second-look");
    }
  });

  // The two panels are peers, so they travel together: a profile that offers one and not the other
  // is the bug this pairing exists to catch.
  it("is offered wherever its peer is", () => {
    for (const view of BUILT_IN_DASHBOARD_VIEWS) {
      expect(
        view.sections.includes("sec-second-look"),
        `${view.id} offers one of the two archive-review panels but not the other`,
      ).toBe(view.sections.includes("sec-jev-review"));
    }
  });
});

// Regression: DASHBOARD_SECTION_IDS must mirror the page's SECTION_DEFS exactly.
//
// The spot-checks above are one `toContain` per section, added by whoever remembered. Five sections
// were added without one — sec-host-scope (#553), sec-geomap, sec-huntprofile, sec-velohunts and
// sec-mcp — and every one of them was silently unsaveable: `normalizeDashboardView` drops unknown
// ids without complaint, so the views editor offered a checkbox that unticked itself on save, and
// `applyViewLayout` (which rewrites SECTIONS_VIS_KEY from the active view on every page load) wiped
// the Settings → section-visibility checkbox on every refresh.
//
// Derived from the page rather than hand-listed, so a section added tomorrow fails HERE instead of
// silently losing its checkbox. Reported while testing #553 on 2026-08-14.
describe("dashboardViews — section registry mirrors the page", () => {
  const dashboardHtml = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

  const sectionDefIds = (): string[] => {
    const block = dashboardHtml.match(/const SECTION_DEFS = \[([\s\S]*?)\n {4}\];/);
    expect(block, "SECTION_DEFS block in dashboard.html").toBeTruthy();
    return [...block![1].matchAll(/id: "(sec-[a-z0-9-]+)"/g)].map((m) => m[1]);
  };

  it("registers every section the visibility editor offers, so none silently unticks on save", () => {
    const defs = sectionDefIds();
    expect(defs.length).toBeGreaterThan(30); // sanity: the scrape actually found the list
    const registered = new Set(DASHBOARD_SECTION_IDS);
    const unsaveable = defs.filter((id) => !registered.has(id));
    expect(
      unsaveable,
      `offered in SECTION_DEFS but dropped by normalizeDashboardView: ${unsaveable.join(", ")}`,
    ).toEqual([]);
  });

  it("registers nothing the page does not render, so a view cannot reference a dead section", () => {
    const defs = new Set(sectionDefIds());
    const orphans = DASHBOARD_SECTION_IDS.filter((id) => !defs.has(id));
    expect(orphans, `registered but absent from SECTION_DEFS: ${orphans.join(", ")}`).toEqual([]);
  });
});
