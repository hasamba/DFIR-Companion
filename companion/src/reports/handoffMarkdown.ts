// The shift-handoff brief as Markdown (#1406) — the pasteable copy the dashboard hands to a shift
// log, and the report section's body. Lives in reports/ because the brief itself is analysis
// state and the analysis tier may not reach into the report helpers (ARCHITECTURE.md layering).

import type { Finding, Severity } from "../analysis/stateTypes.js";
import type { HandoffBrief, HandoffContainment } from "../analysis/handoffBrief.js";
import { STATE_LABEL } from "../analysis/containment.js";
import type { ContainmentState } from "../analysis/containmentStore.js";
import {
  blockMd,
  blockStructureMd,
  cellCodeMd,
  cellMd,
  displayQuestionText,
  flatLineMd,
  SYSTEM_CHECK_LABEL,
} from "./mdText.js";
import { breakLinkSyntaxMd } from "./mdInline.js";

const when = (iso: string): string => (iso ? iso.slice(0, 16).replace("T", " ") + " UTC" : "unknown");
const more = (n: number, what: string): string[] => (n > 0 ? [`- _… and ${n} more ${what}_`] : []);

/**
 * The brief as Markdown. `neutralizeHtml` (the default) also turns `<` and `>` into entities: the
 * pasteable copy lands in shift logs and chat tools that render raw HTML, where the report path's
 * own HTML escaping (reports/html.ts) is not in front of it. The report section passes false.
 */
export function renderHandoffMarkdown(b: HandoffBrief, opts: { neutralizeHtml?: boolean } = {}): string {
  const html = opts.neutralizeHtml ?? true;
  const ent = (s: string): string => (html ? s.replace(/</g, "&lt;").replace(/>/g, "&gt;") : s);
  // One escape per line, never two: the entity form for the pasteable copy, cellMd's backslash
  // escape (which also covers `<`, `>` and `&`) for the report section.
  const escaped = (s: string): string => (html ? ent(cellCodeMd(flatLineMd(s))) : cellMd(flatLineMd(s)));
  // Link and image syntax never goes live (#3786): cellMd already breaks it on the report path, the
  // pasteable copy breaks it here. `lit` keeps every bracket literal on the lines that always did.
  const line = (s: string): string => (html ? ent(breakLinkSyntaxMd(cellCodeMd(flatLineMd(s)))) : escaped(s));
  const lit = (s: string): string => literal(escaped(s));
  const block = (s: string): string => (html ? ent(breakLinkSyntaxMd(blockStructureMd(s))) : blockMd(s));
  const out: string[] = [];
  out.push(`## Handoff Brief — ${line(b.caseId)} (${when(b.generatedAt)})`, "");
  out.push(
    `_Derived from the case as of ${when(b.stateUpdatedAt)}${b.lastImport ? `; last import ${when(b.lastImport.at)} (${line(b.lastImport.kind)}${b.lastImport.source ? `, ${line(b.lastImport.source)}` : ""})` : "; no import recorded"}; a count is not a conclusion._`,
    "",
  );
  out.push("### From the outgoing analyst", "");
  if (!b.handoffNotes.length) out.push("_No handoff note recorded yet._", "");
  else {
    const [latest, ...earlier] = b.handoffNotes;
    out.push(`**${line(latest.author)}** — ${when(latest.timestamp)}`, "", block(latest.text), "");
    for (const n of earlier)
      out.push(
        `- _Earlier: ${line(n.author)}, ${when(n.timestamp)}_ — ${line(n.text.slice(0, 160))}${n.text.length > 160 ? "…" : ""}`,
      );
    if (earlier.length) out.push("");
    if (b.handoffNotesNotShown)
      out.push(`_… and ${b.handoffNotesNotShown} earlier note(s) in the notebook._`, "");
  }
  out.push("### What the case holds", "");
  const sev = (Object.keys(b.findings.bySeverity) as Severity[])
    .map((k) => `${k} ${b.findings.bySeverity[k]}`)
    .join(", ");
  out.push(`- Findings: ${state_(b.findings.byStatus)} — ${sev}`);
  out.push(
    `- IOCs: ${b.iocs.total}${b.iocs.unenriched ? ` (${b.iocs.unenriched} not yet checked by any provider)` : ""}`,
    "",
  );
  out.push("### Open", "");
  out.push(
    `**Findings still open (${b.findings.openTotal}; ${b.findings.inProgress} in progress, ${b.findings.unassigned} unassigned):**`,
    "",
  );
  if (!b.findings.open.length) out.push("- _none_");
  for (const f of b.findings.open)
    out.push(
      `- [${f.severity}] ${line(f.title)} \`${line(f.id)}\`${f.assignee ? ` — ${line(f.assignee)}` : ""}${f.workflowStatus ? ` (${line(f.workflowStatus)})` : ""}`,
    );
  out.push(...more(b.findings.openNotShown, "findings"), "");
  out.push("**Key questions not answered:**", "");
  if (!b.questions.length) out.push("- _none_");
  for (const q of b.questions)
    out.push(
      `- (${q.status}) ${q.system ? `${SYSTEM_CHECK_LABEL} ` : ""}${line(displayQuestionText(q.question))}${q.pointer ? ` — ${line(q.pointer)}` : ""}`,
    );
  out.push(...more(b.questionsNotShown, "questions"), "");
  out.push("**Hypotheses still open:**", "");
  if (!b.hypotheses.length) out.push("- _none_");
  for (const h of b.hypotheses) out.push(`- ${line(h.title)}`);
  out.push(...more(b.hypothesesNotShown, "hypotheses"), "");
  out.push("**Threads open:**", "");
  if (!b.threads.length) out.push("- _none_");
  for (const t of b.threads) out.push(`- ${line(t.description)} _(since ${when(t.openedAt)})_`);
  out.push(...more(b.threadsNotShown, "threads"), "");
  out.push("### Check next", "");
  if (!b.nextSteps.length) out.push("- _no critical or high next step recorded_");
  for (const n of b.nextSteps)
    out.push(
      `- [${line(n.priority)}] ${n.stale ? `${STALE_STEP} ` : ""}${line(n.action)}${n.pointer ? ` — ${line(n.pointer)}` : ""}`,
    );
  out.push(...more(b.nextStepsNotShown, "steps"), "");
  if (b.dismissals) out.push(...dismissalLines(b, line, lit));
  if (b.containment) out.push(...containmentLines(b.containment, line));
  out.push(...openWorkLines(b, lit)); // #3239
  return out.join("\n");
}

const STALE_STEP = "_(stale — its support was marked false positive)_";
// Link and image syntax in a dismissal's label or note stays literal text in a pasted shift log.
const literal = (s: string): string => s.replace(/[[\]()!]/g, (c) => `\\${c}`);

// #3233: the analyst's false-positive marks and the reason given for each, newest first.
function dismissalLines(b: HandoffBrief, line: (s: string) => string, lit: (s: string) => string): string[] {
  const out = ["### Recent dismissals (marked false positive)", ""];
  if (!b.dismissals?.length) out.push("- _none_");
  for (const d of b.dismissals ?? [])
    out.push(
      `- ${line(d.kind)}: ${lit(d.what)} — ${line(d.reason)}${d.note ? `: ${lit(d.note)}` : ""} _(${lit(d.by)}, ${when(d.at)})_`,
    );
  out.push(...more(b.dismissalsNotShown ?? 0, "dismissals"));
  if (b.automaticDismissals)
    out.push(`- _${b.automaticDismissals} automatic (IOC whitelist / NSRL) not listed_`);
  out.push("");
  return out;
}

// #3239: open unknowns that live in other panels — each section only when the brief carries it.
function openWorkLines(b: HandoffBrief, lit: (s: string) => string): string[] {
  const out: string[] = [];
  if (b.openCollections) {
    out.push("### Collection requests not yet satisfied", "");
    if (!b.openCollections.length) out.push("- _none_");
    for (const c of b.openCollections)
      out.push(`- ${lit(c.summary)}${c.question ? ` _(for: ${lit(c.question)})_` : ""}`);
    out.push(...more(b.openCollectionsNotShown ?? 0, "requests"), "");
  }
  if (b.huntsNotDeployed) {
    out.push("### Suggested hunts not yet deployed", "");
    if (!b.huntsNotDeployed.length) out.push("- _none_");
    for (const h of b.huntsNotDeployed)
      out.push(
        `- [${h.severity}] ${lit(h.title)}${h.targetHost ? ` — on ${lit(h.targetHost)}` : " — fleet-wide"}`,
      );
    out.push(...more(b.huntsNotDeployedNotShown ?? 0, "hunts"), "");
  }
  return out;
}

const state_ = (s: Record<Finding["status"], number>): string =>
  `${s.open + s.confirmed + s.dismissed} (${s.open} open, ${s.confirmed} confirmed, ${s.dismissed} dismissed)`;

// #3230: every state here is an analyst's record of an action taken outside the Companion.
function containmentLines(c: HandoffContainment, line: (s: string) => string): string[] {
  const label = (s: string): string => STATE_LABEL[s as ContainmentState] ?? s;
  const per = (m: Readonly<Record<string, number>>): string =>
    Object.entries(m)
      .filter(([, n]) => n > 0)
      .map(([s, n]) => `${n} ${label(s)}`)
      .join(", ") || "none";
  const out = ["", "### Containment (recorded by analysts)", ""];
  out.push(`- Hosts tracked: ${c.tracked.hosts} — ${per(c.hosts)}`);
  out.push(`- Accounts tracked: ${c.tracked.accounts} — ${per(c.accounts)}`, "");
  for (const r of c.rows)
    out.push(
      `- ${r.kind === "host" ? "Host" : "Account"} ${line(r.name)}: **${label(r.state)}** — ${line(r.by)}, ${when(r.since)}${r.proof ? ` (proof: ${line(r.proof)})` : ""}`,
    );
  out.push(...more(c.rowsNotShown, "subjects"));
  return out;
}
