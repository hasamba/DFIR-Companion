// What decisionSurfaces.test.ts accepts: the surfaces that still show an item after its decision.

export const NOT_A_REMOVAL: Readonly<Record<string, string>> = {
  "clock-skew.json": "moves times; hides nothing",
  "host-duplicate-dismissals.json": "keeps two names apart; hides nothing",
  "legitimate.json": "the old name of false-positive.json",
  "finding-outcome.json": "adds the analyst's attack outcome to a finding; hides nothing",
  "remediation-boundaries.json": "adds the remediation receipts",
  "served-locations.json": "adds where the attacker's files were served",
  "sensitive-locations.json": "adds the sensitive locations",
  "ioc-attribution.json": "labels an indicator; only the block list leaves labelled ones out",
  "cloud-weaknesses.json": "adds the cloud account weaknesses",
};

export const NOTHING_TO_PREVIEW: Readonly<Record<string, string>> = {
  "second-look": "the seeded case has nothing in the super-timeline to look at again",
  "second-opinion-referee": "needs a finished second-opinion run",
  "view-summary": "summarizes the super-timeline, which the seeded case leaves empty",
  "memory-next-steps": "needs memory-forensics events",
  "extract-screenshot": "reads a picture, not the case",
  "jev-review": "the seeded case holds no rows for the decision model to grade",
  watson: "needs AI switched on, which would start runs that rewrite the seeded findings",
};

interface Keep {
  readonly decisions: readonly string[];
  readonly why: string;
}

const FP = ["false-positive event", "false-positive finding", "false-positive IOC"];
const SCOPE = ["out-of-scope event", "out-of-scope finding", "out-of-scope IOC"];
const ASSETS = ["removed asset", "renamed asset"];

const keeps = (why: string, decisions: readonly string[], ...names: string[]): [string, Keep][] =>
  names.map((name) => [name, { decisions, why }]);

/** Merged so one surface can be listed for more than one reason. */
function merged(entries: readonly [string, Keep][]): Record<string, Keep> {
  const out: Record<string, Keep> = {};
  for (const [name, keep] of entries) {
    const old = out[name];
    out[name] = old
      ? { decisions: [...old.decisions, ...keep.decisions], why: `${old.why}; ${keep.why}` }
      : keep;
  }
  return out;
}

const EXCLUDE_NOTE = "names the removed indicator on purpose: 'Indicators removed by the IOC exclude list'";

export const KEEPS: Readonly<Record<string, Keep>> = merged([
  ...keeps(
    "the stored case: the dashboard applies the marks itself",
    [...FP, ...SCOPE, "excluded IOC"],
    "GET /cases/:id/state",
  ),
  ...keeps("the list of marks", FP, "GET /cases/:id/false-positive"),
  ...keeps(
    "the record of what the analyst did",
    ["false-positive finding", "false-positive IOC"],
    "GET /cases/:id/activity-log",
  ),
  ...keeps("learns from the mark", ["false-positive finding"], "GET /cases/:id/learned-patterns"),
  ...keeps(
    "the handoff brief lists what was dismissed, as dismissed",
    ["false-positive finding", "false-positive IOC", "out-of-scope finding"],
    "GET /cases/:id/handoff",
  ),
  ...keeps(
    "the saved playbook, rebuilt by synthesis and by 'Sync from analysis' (checked below)",
    ["false-positive finding", "out-of-scope finding"],
    "GET /cases/:id/playbook",
  ),
  ...keeps(
    "a lookup per indicator, joined by the IOC tab to the rows it shows",
    ["false-positive IOC", "out-of-scope finding", "out-of-scope IOC"],
    "GET /cases/:id/ioc-provenance-chain",
  ),
  ...keeps(
    "revises the stored findings: the marks are named in the prompt and the merge applies marks and scope",
    ["false-positive finding", "false-positive IOC", "out-of-scope finding"],
    "AI synthesis",
    "AI second-opinion",
  ),
  ...keeps(
    "reads a new file against the stored records, which it updates by id",
    [...FP, ...SCOPE],
    "AI extract-csv",
    "AI extract-log",
  ),
  ...keeps("the list of exclusion rules", ["excluded IOC"], "GET /cases/:id/ioc-exclude"),
  ...keeps(
    EXCLUDE_NOTE,
    ["excluded IOC"],
    "GET /cases/:id/report/:file",
    "GET /cases/:id/report.docx",
    "GET /cases/:id/export/redacted",
    "GET report.html",
    "FILE report.md",
    "FILE report.html",
    "FILE state-export.json",
  ),
  // Open: the report's asset table applies the analyst's asset edits and these do not.
  ...keeps(
    "ranks the hosts the evidence names; ignores the asset edits",
    ASSETS,
    "GET /cases/:id/host-ranking",
  ),
  ...keeps(
    "the prompt's host list uses the names the evidence records; ignores the asset edits",
    ASSETS,
    ...[
      "synthesis",
      "second-opinion",
      "narrative",
      "executive-summary",
      "remediation-plan",
      "hypothesis-review",
      "explain-event",
      "velociraptor-hunts",
      "playbook-hunts",
    ].map((a) => `AI ${a}`),
  ),
]);
