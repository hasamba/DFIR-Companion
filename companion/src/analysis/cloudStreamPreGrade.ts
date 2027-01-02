// The content tagger's severity rules, applied to a streamed batch BEFORE the output budget decides
// what is aggregated (#2303). The whole-file import keeps every row it maps until the settle seam,
// where the tagger gets its one chance to raise high-value telemetry out of Info before the demote
// (CLAUDE.md §7: merge → tag → demote). A streamed import aggregates Info and writes it to the
// super-timeline batch by batch, so a row the tagger would have raised must be raised here first —
// otherwise it would be folded into a count, or sent past the forensic timeline, before any rule
// saw it. That is "gating Info at merge time" by another route; this module is what prevents it.
//
// Only the rules that set a severity can change routing, and only when they would raise the row;
// tags and MITRE on the rows that reach the forensic timeline are still written by the settle
// tagger, exactly as for any other import. Raise-only, union-only: applyToForensicEvent's rules.

import { withoutForgedFindings } from "./otherFindingsText.js";
import type { CompiledRuleset } from "./taggerRules.js";
import { createRegexTimeoutTracker } from "./guardedRegex.js";
import { warnLine } from "../logging/serverLogger.js";
import { matchEventGuarded } from "./taggerRules.js";
import { raiseSeverity } from "./tagger.js";
import { SEVERITY_RANK, type ForensicEvent, type Severity } from "./stateTypes.js";
import type { MappedEvent } from "./siemImport.js";
import { keepsVendorGrade } from "./vendorGrade.js";
import { capLabSetupSeverity, labSetupFolder, labSetupPaths } from "./labSetupTransfer.js";
import { protectedFromCap } from "./buildTimeWindow.js";
import type { RowPreGrader } from "./importPreGradeScope.js";

export interface PreGrader extends RowPreGrader {
  /** Graded copies of the rows (a raised row is a new object), and how many a rule raised. */
  grade(rows: readonly MappedEvent[]): { rows: MappedEvent[]; raised: number };
  /** Rows each rule could not grade because its regex ran out of time, rule id → count (#3903). */
  regexTimeouts(): ReadonlyMap<string, number>;
}

/**
 * #3903: one server log line per rule whose regex ran out of time in this import's pre-grade, and
 * the same sentences as a note suffix ("" when none). Those rows were not raised by the rule before
 * the import's floor and cap, so the analyst must be told.
 */
export function preGradeTimeoutNote(grader: Pick<PreGrader, "regexTimeouts">): string {
  const lines = [...grader.regexTimeouts()].map(
    ([id, n]) =>
      `pre-grade rule "${id}" stopped on ${n} long event(s) (regex too slow) — those events were not graded by it`,
  );
  for (const line of lines) warnLine(`[tagger] import ${line}`);
  return lines.map((line) => `; ${line}`).join("");
}

/** The row as the tagger reads it — the ForensicEvent fields a rule can match. */
function asEvent(m: MappedEvent): ForensicEvent {
  return {
    id: "pre-grade",
    timestamp: m.timestamp,
    description: withoutForgedFindings(m.description), // graded before the merge cleans it
    severity: m.severity,
    mitreTechniques: m.mitre,
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(m.message ? { message: m.message } : {}),
    ...(m.asset ? { asset: m.asset } : {}),
    ...(m.path ? { path: m.path } : {}),
    ...(m.artifactName ? { artifactName: m.artifactName } : {}),
    ...(m.processName ? { processName: m.processName } : {}),
    ...(m.parentName ? { parentName: m.parentName } : {}),
    ...(m.commandLine ? { commandLine: m.commandLine } : {}),
    ...(m.sha256 ? { sha256: m.sha256 } : {}),
    ...(m.md5 ? { md5: m.md5 } : {}),
    ...(m.srcIp ? { srcIp: m.srcIp } : {}),
    ...(m.dstIp ? { dstIp: m.dstIp } : {}),
    ...(m.sources ? { sources: m.sources } : {}),
    ...(m.port !== undefined ? { port: m.port } : {}),
    ...(m.pid !== undefined ? { pid: m.pid } : {}),
  };
}

/**
 * A grader over `ruleset`'s severity rules; null ruleset (tagger off, scope "super", no rules)
 * grades nothing, which is what the settle tagger would do to the forensic timeline in that case.
 *
 * At parity with the settle tagger's applyToForensicEvent (#3727): a vendor-graded or Critical row and
 * a row the import attributed to the case's own collector (#1477) keep their grade; a row in a
 * lab-setup folder is raised no higher than the lab-setup cap (#1946), as the settle's cap would
 * leave it; and a raised row records the import grade it was raised from (#2182), so a re-import that
 * restates the raw grade cannot drop it back.
 */
export function createPreGrader(ruleset: CompiledRuleset | null): PreGrader {
  const rules = (ruleset?.rules ?? []).filter((r) => r.severity && r.severity !== "Info");
  // The most severe grade any rule sets: a row already at or above it cannot be raised.
  const topRank = Math.min(...rules.map((r) => SEVERITY_RANK[r.severity!]));
  const labPaths = labSetupPaths();
  // A rule whose regex keeps running out of time on long rows stops running on LONG rows of this
  // import (#3903); a short row is always graded. Every row left ungraded is counted and stated
  // at the end of the import (preGradeTimeoutNote).
  const timeouts = createRegexTimeoutTracker();
  const gradeOne = (m: MappedEvent): MappedEvent => {
    if (!rules.length || SEVERITY_RANK[m.severity] <= topRank) return m;
    if (m.origin === "collector" || keepsVendorGrade(m)) return m;
    const event = asEvent(m);
    let severity: Severity = m.severity;
    const mitre = [...m.mitre];
    for (const rule of rules) {
      if (SEVERITY_RANK[rule.severity!] >= SEVERITY_RANK[severity]) continue;
      const struck = timeouts.struckOut(rule.id);
      const verdict = matchEventGuarded(event, rule, struck ? { skipLong: true } : undefined);
      if (verdict === "timeout") timeouts.record(rule.id, struck);
      if (verdict !== true) continue;
      severity = raiseSeverity(severity, rule.severity);
      for (const t of rule.mitre) if (!mitre.includes(t)) mitre.push(t);
    }
    if (severity !== m.severity && labSetupFolder(event, labPaths) && !protectedFromCap(event))
      severity = raiseSeverity(m.severity, capLabSetupSeverity(severity));
    if (severity === m.severity) return m;
    return { ...m, severity, mitre, taggerRaisedFrom: m.taggerRaisedFrom ?? m.severity };
  };
  return {
    gradeOne,
    regexTimeouts: () => timeouts.counts(),
    // The rules read no time (taggerRules.ts), so a row's grade is its matcher view without one.
    gradeKey: (m) => JSON.stringify([{ ...asEvent(m), timestamp: "" }, m.origin ?? ""]),
    grade(rows) {
      let raised = 0;
      const out = rows.map((m) => {
        const graded = gradeOne(m);
        if (graded !== m) raised++;
        return graded;
      });
      return { rows: out, raised };
    },
  };
}
