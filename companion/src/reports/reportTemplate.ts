import { z } from "zod";
import type { InvestigationState } from "../analysis/stateTypes.js";
import type { ReportMeta } from "./reportMeta.js";
import { oneLineMd as escapedOneLineMd, flatLineMd } from "./mdText.js";
import { HUNT_REPORT_TEMPLATE_ID } from "../analysis/huntCase.js";

// A "report template" lets a DFIR team turn the fixed-format incident report into a
// client-facing deliverable WITHOUT hand-formatting: it controls report **branding** (accent
// colour, cover title/subtitle, running header & footer/confidentiality banner, whether the
// firm logo + name show), and **section layout** (which of the canonical report sections appear
// and in what order). The branding strings support a small, safe Handlebars-style placeholder
// syntax (`{{organization}}`, `{{#if incidentId}}…{{/if}}`) filled from the case's report
// metadata, so one template renders correctly across every case.
//
// Templates are GLOBAL (shared across cases, like case templates / triage bundles) and consumed
// by the Markdown renderer — the single source of truth — so the same layout/branding flows to
// the HTML and Word (.docx) exports automatically. This module is pure (no I/O): the schema,
// built-ins, section model, placeholder engine, and branding context. Persistence lives in
// `reportTemplateStore.ts`; per-case selection in `reportTemplateControl.ts`.

// The canonical, toggleable/reorderable report sections — at MAJOR-section granularity so a
// disabled or reordered section never orphans a numbered heading (e.g. "## 1 Report metadata"
// and its 1.1/1.2 subsections move together). The order here is the default report order.
export const REPORT_SECTION_DEFS = [
  { key: "titlePage", label: "Title / cover page" },
  { key: "reportMetadata", label: "1 · Report metadata (revisions, distribution, disclaimer)" },
  { key: "executiveSummary", label: "2 · Executive summary" },
  { key: "businessImpact", label: "2.1 · Business Impact Analysis" },
  { key: "investigationLimitations", label: "2.2 · Investigation limitations" },
  { key: "investigationGoals", label: "2.3 · Investigation goals & targets" },
  { key: "glossary", label: "2.4 · Glossary of terms" },
  { key: "timeline", label: "3 · Timeline of events" },
  { key: "investigation", label: "4 · Investigation (findings, IOCs, MITRE, chain of evidence)" },
  { key: "conclusions", label: "5 · Conclusions & recommendations" },
  { key: "sessions", label: "Attacker Sessions (the timeline as per-host chapters)" },
  { key: "hypotheses", label: "Hypotheses (what we investigated & concluded)" },
  { key: "playbook", label: "Response Playbook" },
  { key: "d3fend", label: "Mitigation & defensive countermeasures (ATT&CK + D3FEND)" },
  { key: "compliance", label: "Compliance Impact (control failures & notification obligations)" },
  { key: "notebook", label: "Analyst Notebook" },
  { key: "chainOfCustody", label: "Chain of Custody (per-artifact custody chain)" },
  // defaultEnabled: false — an EXISTING saved template (one that already lists sections) gains this
  // key switched off, so a client-facing Executive override does not sprout technical detonation
  // detail on upgrade. A fresh template with no section list still gets every section (#932 item 5).
  {
    key: "sandboxReports",
    label: "Sandbox reports (detonation results and sighting status)",
    defaultEnabled: false,
  },
  // Off by default for the same reason (#1024): an existing template does not sprout a review
  // table on upgrade; a fresh template gets it.
  {
    key: "intelRetirement",
    label: "Intel retirement review (findings whose intel is no longer actionable)",
    defaultEnabled: false,
  },
  // Off by default (#930 item 2): a per-recipient / per-host table belongs in a report the analyst
  // chose to carry it; an existing template does not sprout it on upgrade.
  {
    key: "campaignScope",
    label: "Campaign scope (per recipient and per host, from imported messages)",
    defaultEnabled: false,
  },
  // Off by default (#930 item 4): a per-resource exposure table belongs in a report the analyst
  // chose to carry it.
  {
    key: "servedExposure",
    label: "Served exposure (declared served locations: files, requests, what the server logged)",
    defaultEnabled: false,
  },
  // Off by default (#930 item 6): a per-service-account chain belongs in a report the analyst
  // chose to carry it.
  {
    key: "kerberoastChain",
    label: "Kerberoast chain (ticket requests, baseline, later use of the exact account)",
    defaultEnabled: false,
  },
  // Off by default (#930 item 7): a per-object access table belongs in a report the analyst
  // chose to carry it.
  {
    key: "sensitiveAccess",
    label:
      "Sensitive access (declared sensitive locations: object-access rows, candidates, what the rows establish)",
    defaultEnabled: false,
  },
  // Off by default (#3235) so an existing saved template does not sprout it; a fresh Standard template
  // and Technical Detail carry it. Not the Executive Brief: volume is not established exfiltration,
  // and a counsel-facing brief should not list ordinary sync traffic as "data leaving".
  {
    key: "dataLeaving",
    label:
      "Data leaving the network (bytes out per host, process and destination, from imported byte counters)",
    defaultEnabled: false,
  },
  // Off by default (#2560) so an existing saved template does not sprout it; the Standard template
  // (fresh) and Technical Detail carry it. Renders nothing for a case with no CloudTrail import.
  {
    key: "cloudWeaknesses",
    label: "AWS account weaknesses (from CloudTrail records: root use, Object Lock, data-event coverage)",
    defaultEnabled: false,
  },
  // Off by default (#2721), same reasoning as cloudWeaknesses: a fresh Standard template and Technical
  // Detail carry it. Renders nothing for a case with no AI Agent Forensics run.
  {
    key: "aiAgentForensics",
    label:
      "AI Agent Forensics (endpoint runs: inventory, hits with matched text, hashes, Sigma coverage, rules not run)",
    defaultEnabled: false,
  },
  // Opt-in EVERYWHERE (#1406): a shift-change surface — open threads, owners, the outgoing
  // analyst's note — is working state, not a deliverable, and must never appear in a report by
  // accident of "every section is what default means". Technical Detail switches it on explicitly.
  {
    key: "handoffBrief",
    label: "Handoff brief (open items, what to check next, the outgoing analyst's note)",
    defaultEnabled: false,
    alwaysOptIn: true,
  },
  // Opt-in EVERYWHERE (#969): a fresh template does not switch it on either, because the section
  // renders an analyst's recorded residual-risk status and must never appear in a report by
  // accident of "every section is what default means".
  {
    key: "remediationChecks",
    label: "Remediation checks (analyst-recorded residual risk with the receipt it names)",
    defaultEnabled: false,
    alwaysOptIn: true,
  },
  // Opt-in EVERYWHERE (#2670): a hunt summary in an incident report would read as a second verdict.
  // The built-in "Threat hunt summary" template switches it on, and a hunt case defaults to it.
  {
    key: "huntSummary",
    label:
      "Threat hunt summary (coverage, verdict within coverage, policy / new / rare items, client confirmations)",
    defaultEnabled: false,
    alwaysOptIn: true,
  },
] as const;

export type ReportSectionKey = (typeof REPORT_SECTION_DEFS)[number]["key"];

export const ALL_SECTION_KEYS: readonly ReportSectionKey[] = REPORT_SECTION_DEFS.map((s) => s.key);
/** Sections a fresh template leaves OFF too — opt-in everywhere (#969). */
export const ALWAYS_OPT_IN_SECTION_KEYS: readonly ReportSectionKey[] = REPORT_SECTION_DEFS.filter(
  (s) => "alwaysOptIn" in s && s.alwaysOptIn,
).map((s) => s.key);
const SECTION_KEY_SET = new Set<string>(ALL_SECTION_KEYS);

export interface ReportTemplateSection {
  key: ReportSectionKey;
  enabled: boolean;
}

export interface ReportReleaseRequirements {
  requiredSections: ReportSectionKey[];
  requireIndependentReview: boolean;
  requireEvidenceLinks: boolean;
}

export const DEFAULT_ACCENT = "#2d6cdf"; // mirrors the HTML report's historical accent
export const DEFAULT_COVER_TITLE = "Incident Investigation Report";
export const DEFAULT_TEMPLATE_ID = "standard";

const HEX_COLOR = /^#?[0-9a-f]{6}$/i;

// Coerce any input to a valid `#rrggbb` accent colour, falling back to the default. Accepts an
// optional leading `#` and any case; anything else (3-digit hex, named colour, junk) → default,
// so an analyst typo can never inject arbitrary text into the report stylesheet.
export function normalizeHexColor(value: unknown): string {
  if (typeof value !== "string") return DEFAULT_ACCENT;
  const v = value.trim();
  if (!HEX_COLOR.test(v)) return DEFAULT_ACCENT;
  return (v.startsWith("#") ? v : `#${v}`).toLowerCase();
}

const sectionSchema = z.object({
  key: z.string().catch(""),
  enabled: z.boolean().catch(true),
});

// Every field is lenient (`.catch`) so a partial/slightly-malformed payload normalizes instead
// of rejecting — same philosophy as the report-meta and AI response schemas.
export const reportTemplateSchema = z.object({
  id: z.string().catch(""),
  name: z.string().catch(""),
  description: z.string().catch(""),
  // Branding
  accentColor: z.preprocess(normalizeHexColor, z.string().catch(DEFAULT_ACCENT)),
  coverTitle: z.string().catch(DEFAULT_COVER_TITLE),
  coverSubtitle: z.string().catch(""),
  headerText: z.string().catch(""),
  footerText: z.string().catch(""),
  showLogo: z.boolean().catch(true),
  showCompanyName: z.boolean().catch(true),
  // Section layout
  sections: z.array(sectionSchema).catch([]),
  // Release governance (#383). Required sections must also be enabled; release preflight blocks
  // otherwise. Evidence-link coverage extends the always-on High/Critical claim gate to every
  // non-dismissed finding. Independent review is meaningful only with team authentication.
  releaseRequirements: z
    .object({
      requiredSections: z.array(z.string()).catch([]),
      requireIndependentReview: z.boolean().catch(false),
      requireEvidenceLinks: z.boolean().catch(false),
    })
    .catch({
      requiredSections: [],
      requireIndependentReview: false,
      requireEvidenceLinks: false,
    }),
});

type ParsedReportTemplate = z.infer<typeof reportTemplateSchema>;
export type ReportTemplate = Omit<ParsedReportTemplate, "releaseRequirements"> & {
  releaseRequirements: ReportReleaseRequirements;
};

// Normalize an arbitrary section list to FULL canonical coverage: keep provided (valid, deduped)
// keys in their given order so analyst reordering survives, then append any canonical section not
// yet listed (enabled, so a section added in a newer version is never silently hidden from an
// older saved template).
export function normalizeSections(input: unknown): ReportTemplateSection[] {
  const out: ReportTemplateSection[] = [];
  const seen = new Set<string>();
  if (Array.isArray(input)) {
    for (const raw of input) {
      const key = typeof raw?.key === "string" ? raw.key : "";
      if (!SECTION_KEY_SET.has(key) || seen.has(key)) continue;
      seen.add(key);
      out.push({ key: key as ReportSectionKey, enabled: raw?.enabled !== false });
    }
  }
  // A key the input did not list: enabled for a FRESH template (empty list — every section is what
  // "default" means), but for an existing template it takes the key's compatibility default, so a
  // section added after that template was saved does not switch itself on in a saved override.
  const fresh = out.length === 0;
  for (const def of REPORT_SECTION_DEFS) {
    if (!seen.has(def.key))
      out.push({
        key: def.key,
        enabled:
          "alwaysOptIn" in def && def.alwaysOptIn
            ? false
            : fresh || ("defaultEnabled" in def ? def.defaultEnabled !== false : true),
      });
  }
  return out;
}

// The ordered list of section keys a template wants rendered (enabled only).
export function orderedEnabledSections(template: ReportTemplate): ReportSectionKey[] {
  return normalizeSections(template.sections)
    .filter((s) => s.enabled)
    .map((s) => s.key);
}

// Whether a given canonical section is enabled in this template. Used to gate the per-section AI
// generators (executive summary, narrative) so a section the analyst disabled in their report
// template never spends tokens synthesizing content that won't be rendered (issue #168). Pure;
// a key missing from the saved sections defaults to enabled (via normalizeSections).
export function isReportSectionEnabled(template: ReportTemplate, key: ReportSectionKey): boolean {
  return orderedEnabledSections(template).includes(key);
}

// Coerce untrusted input (a file's contents or a POST body) into a valid ReportTemplate. Unknown
// keys are dropped, wrong-typed fields fall back to their default, sections get full coverage,
// and the trimmable text fields are trimmed. Never throws.
export function normalizeReportTemplate(input: unknown): ReportTemplate {
  const parsed = reportTemplateSchema.safeParse(input ?? {});
  const t = parsed.success ? parsed.data : reportTemplateSchema.parse({});
  return {
    ...t,
    id: t.id.trim(),
    name: t.name.trim(),
    description: t.description.trim(),
    accentColor: normalizeHexColor(t.accentColor),
    sections: normalizeSections(t.sections),
    releaseRequirements: {
      ...t.releaseRequirements,
      requiredSections: [...new Set(t.releaseRequirements.requiredSections)].filter(
        (key): key is ReportSectionKey => SECTION_KEY_SET.has(key),
      ),
    },
  };
}

// The template a THREAT HUNT case defaults to (#2670): hunt scope and verdict first, no incident
// chapters (kill chain, sessions, D3FEND), and the analyst notebook for the hunt's own notes.
export { HUNT_REPORT_TEMPLATE_ID };
const HUNT_TEMPLATE_ON: ReadonlySet<string> = new Set([
  "titlePage",
  "reportMetadata",
  "executiveSummary",
  "investigationLimitations",
  "huntSummary",
  "investigation",
  "conclusions",
  "notebook",
]);

export const HUNT_REPORT_TEMPLATE: ReportTemplate = normalizeReportTemplate({
  id: HUNT_REPORT_TEMPLATE_ID,
  name: "Threat hunt summary",
  description:
    "A proactive hunt's deliverable: scope and coverage, the verdict within coverage, policy / new / rare items, and what waits for the client.",
  accentColor: "#7a4cc2",
  coverTitle: "Threat Hunt Summary",
  coverSubtitle: "{{organization}}",
  footerText: "{{restrictions}}",
  // The hunt summary sits straight after the executive summary; every other section keeps its place.
  sections: REPORT_SECTION_DEFS.filter((d) => d.key !== "huntSummary").flatMap((d) => [
    { key: d.key, enabled: HUNT_TEMPLATE_ON.has(d.key) },
    ...(d.key === "executiveSummary" ? [{ key: "huntSummary", enabled: true }] : []),
  ]),
});

// The built-in shipped templates. The first ("standard") reproduces the historical fixed-format
// report exactly (all sections, default accent, no header/footer) so an un-templated case is
// byte-identical to before. The others demonstrate branding + section layout.
export const BUILT_IN_REPORT_TEMPLATES: readonly ReportTemplate[] = [
  normalizeReportTemplate({
    id: "standard",
    name: "Standard (full report)",
    description: "The complete AnttiKurittu-structured incident report — every section, default branding.",
    accentColor: DEFAULT_ACCENT,
    coverTitle: DEFAULT_COVER_TITLE,
  }),
  normalizeReportTemplate({
    id: "executive-brief",
    name: "Executive Brief",
    description: "A short client-facing brief: cover, executive summary, compliance impact, and conclusions.",
    accentColor: "#0b6e4f",
    coverTitle: "Incident Report — Executive Brief",
    coverSubtitle: "{{organization}}{{#if incidentId}} · {{incidentId}}{{/if}}",
    footerText: "{{restrictions}}",
    sections: [
      { key: "titlePage", enabled: true },
      { key: "reportMetadata", enabled: false },
      { key: "executiveSummary", enabled: true },
      { key: "businessImpact", enabled: true },
      { key: "investigationLimitations", enabled: false },
      { key: "investigationGoals", enabled: false },
      { key: "glossary", enabled: false },
      { key: "timeline", enabled: false },
      { key: "investigation", enabled: false },
      { key: "conclusions", enabled: true },
      // Off with the timeline and investigation sections: a per-host session table is operator
      // detail, and this template exists to keep the client-facing brief short.
      { key: "sessions", enabled: false },
      { key: "hypotheses", enabled: false },
      { key: "playbook", enabled: false },
      { key: "d3fend", enabled: false },
      { key: "compliance", enabled: true },
      { key: "notebook", enabled: false },
      // Off for the same reason as sessions: a per-artifact custody table is operator detail, and
      // this template exists to keep the client-facing brief short. The full report carries it.
      { key: "chainOfCustody", enabled: false },
      { key: "sandboxReports", enabled: false },
      { key: "intelRetirement", enabled: false },
      { key: "campaignScope", enabled: false },
      { key: "servedExposure", enabled: false },
      { key: "kerberoastChain", enabled: false },
      { key: "sensitiveAccess", enabled: false },
      { key: "dataLeaving", enabled: false },
      { key: "cloudWeaknesses", enabled: false },
      { key: "aiAgentForensics", enabled: false },
      { key: "handoffBrief", enabled: false },
      { key: "remediationChecks", enabled: false },
    ],
  }),
  normalizeReportTemplate({
    id: "technical-detailed",
    name: "Technical Detail",
    description: "Full technical report with a branded header/footer — for the responding team.",
    accentColor: "#1f6feb",
    coverTitle: "Technical Incident Investigation",
    coverSubtitle: "{{organization}}",
    headerText:
      "{{#if companyName}}{{companyName}} — {{/if}}Technical Investigation{{#if incidentId}} ({{incidentId}}){{/if}}",
    footerText: "{{restrictions}} · Generated by DFIR Companion",
    sections: [
      { key: "titlePage", enabled: true },
      { key: "reportMetadata", enabled: true },
      { key: "executiveSummary", enabled: true },
      { key: "businessImpact", enabled: false },
      { key: "investigationLimitations", enabled: true },
      { key: "investigationGoals", enabled: true },
      { key: "glossary", enabled: true },
      { key: "timeline", enabled: true },
      { key: "investigation", enabled: true },
      { key: "conclusions", enabled: true },
      { key: "sessions", enabled: true },
      { key: "hypotheses", enabled: true },
      { key: "playbook", enabled: true },
      { key: "d3fend", enabled: true },
      { key: "compliance", enabled: true },
      { key: "notebook", enabled: true },
      { key: "cloudWeaknesses", enabled: true },
      { key: "aiAgentForensics", enabled: true },
      { key: "dataLeaving", enabled: true },
      { key: "handoffBrief", enabled: true },
    ],
  }),
  HUNT_REPORT_TEMPLATE,
];

// The default template (a fresh copy each call, so callers can't mutate the shared constant).
export function defaultReportTemplate(): ReportTemplate {
  return normalizeReportTemplate(BUILT_IN_REPORT_TEMPLATES.find((t) => t.id === DEFAULT_TEMPLATE_ID) ?? {});
}

// The placeholder values available to a branding string. Derived from the human-authored report
// metadata + the case state. All values are plain strings (joined where multi-valued).
// `plain` is for surfaces that are not Markdown (the slide deck HTML-escapes its own text), so the
// Markdown backslash escapes would show up literally there.
export function buildBrandingContext(
  state: InvestigationState,
  meta: ReportMeta,
  opts: { plain?: boolean } = {},
): Record<string, string> {
  const oneLineMd = opts.plain ? flatLineMd : escapedOneLineMd;
  const investigators = meta.investigators.map(oneLineMd).filter(Boolean);
  // Treat the epoch default (a case with no recorded activity) as "no date".
  const date =
    state.updatedAt && !state.updatedAt.startsWith("1970-01-01") ? state.updatedAt.slice(0, 10) : "";
  return {
    organization: oneLineMd(meta.organization),
    companyName: oneLineMd(meta.companyName),
    incidentId: oneLineMd(meta.incidentId),
    restrictions: oneLineMd(meta.restrictions),
    tlp: oneLineMd(meta.restrictions),
    reviewer: oneLineMd(meta.reviewer),
    incidentManager: oneLineMd(meta.incidentManager),
    investigators: investigators.join(", "),
    caseId: state.caseId,
    date,
  };
}

// A tiny, safe Handlebars-style template engine for the branding strings. Supports:
//   {{key}}                      → the context value (unknown key → empty)
//   {{#if key}}…{{/if}}          → body shown when the value is truthy (non-empty string / true)
//   {{#unless key}}…{{/unless}}  → body shown when the value is falsy
// Blocks may nest. There are NO helpers, partials, or arbitrary code — the only operation is a
// lookup against the supplied context, and substituted values are NOT re-scanned (single pass),
// so case data can never inject template syntax. Output is Markdown text.
export function renderTemplateString(
  template: string,
  context: Record<string, string | number | boolean | undefined>,
): string {
  if (!template) return "";
  const truthy = (key: string): boolean => {
    const v = context[key];
    if (typeof v === "boolean") return v;
    if (typeof v === "number") return v !== 0;
    return typeof v === "string" && v.trim().length > 0;
  };
  // Innermost-first: the body cannot contain another opening block, so the regex matches the
  // deepest blocks first; the loop collapses outward until no block remains (guarded).
  const blockRe = /\{\{#(if|unless)\s+([\w.]+)\}\}((?:(?!\{\{#)[\s\S])*?)\{\{\/\1\}\}/;
  let out = template;
  for (let guard = 0; guard < 100 && blockRe.test(out); guard++) {
    out = out.replace(blockRe, (_m, kind: string, key: string, body: string) =>
      (kind === "if" ? truthy(key) : !truthy(key)) ? body : "",
    );
  }
  return out.replace(/\{\{\s*([\w.]+)\s*\}\}/g, (_m, key: string) => {
    const v = context[key];
    return v === undefined || v === null ? "" : String(v);
  });
}
