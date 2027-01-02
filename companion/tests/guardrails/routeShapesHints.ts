// Bodies for routes that refuse every body routeContractSeed builds. A wrong field in a refused body
// never gets past the first check, so each route here is asked with one it accepts.
import { IMPORT_SAMPLES } from "./importSamples.js";
import type { Ids } from "./routeContractSeed.js";

const WHEN = "2026-05-14T12:00:00.000Z";
const HOST = "ACME-WS01";
const rows = [0, 1].map((i) => ({ host: HOST, addr: `203.0.113.${5 + i}`, minute: 10 + i }));

const SIGMA =
  "title: alpha\nlogsource:\n  product: windows\ndetection:\n  sel:\n    Image: run.exe\n  condition: sel\n";
const TAG_RULE =
  "alpha_rule:\n  description: alpha\n  query: message:alpha\n  severity: High\n  tags: [alpha]\n";

const BODIES: Readonly<Record<string, Record<string, unknown>>> = {
  "POST /cases/:id/server-set": { setId: "default" },
  "POST /cloud-accounts": { name: "alpha", provider: "aws" },
  "POST /cases/:id/cloud-accounts": { name: "alpha", provider: "aws" },
  "POST /notifications": { type: "webhook", name: "alpha", url: "https://tango.example/x" },
  "POST /ioc-whitelist": { match: "exact", pattern: "evil.example" },
  "POST /ioc-whitelist/import": { text: "pattern,match\nevil.example,exact\n" },
  "POST /cases/:id/hunt-query/validate": { query: "severity = High", scope: "forensic" },
  "POST /cases/:id/hunt-query/execute": { query: "severity = High", scope: "forensic" },
  "POST /cases/:id/hunt-query/saved": { name: "alpha", query: "severity = High", scope: "forensic" },
  "POST /cases/:id/hunt-library/preview": { query: "severity = High", scope: "forensic" },
  "POST /cases/:id/hunt-library/publish": { huntId: "p1", name: "alpha" },
  "POST /cases/:id/incident-type": { typeId: "ransomware" },
  "POST /cases/:id/hunt/client": { clientId: "C.1111111111111111" },
  "POST /cases/:id/password": { password: "alpha-password-1" },
  "POST /log-level": { level: "info" },
  "POST /dashboard-views": { name: "alpha", visibleSections: ["sec-findings"], sections: ["sec-findings"] },
  "POST /tools/custom": { name: "alpha", binary: "alpha", args: "{input}" },
  "POST /ai-agent/runs": { scopes: ["alpha"] },
  "POST /ai-agent/pack/rollback": { to: "bundled" },
  "POST /cases/:id/indicator-check": { text: "203.0.113.5\nevil.example\n" },
  "POST /cases/:id/remediation": {
    host: HOST,
    artifact: { kind: "domain", value: "evil.example" },
    remediatedAt: WHEN,
    at: WHEN,
  },
  "POST /cases/:id/sensitive-locations": { host: HOST, path: "C:\\alpha", kind: "folder" },
  "POST /cases/:id/watson/paste": { text: "alpha" },
  "POST /client-profiles/:pid/marks": { marks: [{ value: "evil.example", kind: "domain" }] },
  "POST /client-profiles/:pid/marks/import": { csv: "value,kind\nevil.example,domain\n" },
  "POST /settings/env": { updates: {} },
  "POST /diagnostics/preflight/control": { disabled: false },
  "POST /audit-export": { type: "webhook", url: "https://tango.example/x" },
  "PUT /velociraptor/bundles/:id/time-scope-param-names": {
    timeScopeParamNames: { start: "DateAfter", end: "DateBefore" },
  },
  "POST /cases/:id/velociraptor/hunt-jobs/:huntId/cancel": { velociraptor: "none" },
  "POST /cases/:id/sigma/compile": { yaml: SIGMA },
  "POST /cases/:id/sigma/dry-run": { yaml: SIGMA },
  "POST /cases/:id/super-timeline/label": { labels: ["alpha"] },
  "POST /cases/:id/lateral-path-dismissals": { hostIds: [HOST, "ACME-WS02"] },
  "PUT /tagger/rules": { yaml: TAG_RULE, text: TAG_RULE },
  "POST /tagger/rules/add": { yaml: TAG_RULE, rule: TAG_RULE },
  "POST /tagger/pack/file": { name: "alpha", rulesText: TAG_RULE },
  "POST /tagger/pack/rollback": { to: "bundled" },
  "PUT /sigma/disabled": { id: "alpha", disabled: true },
  "PUT /sigma/exclusions": { id: "alpha", field: "Image", value: "run.exe" },
  "POST /cases/:id/custody": { event: "collected", note: "alpha" },
  "POST /cases/:id/hunt-outcomes/report": { query: "SELECT * FROM info()" },
  "POST /cases": { caseId: "shapes-made", name: "alpha", investigator: "alice" },
  "PUT /importers/precedence": { precedence: "builtin-first" },
  "POST /cases/:id/containment": { kind: "host", name: HOST, at: WHEN, to: "network-isolated" },
  "POST /velociraptor/hunt": { vql: "SELECT * FROM info()", description: "alpha" },
  "PUT /cases/:id/remediation/:bid/status": { status: "checked-not-observed" },
};

/** The body for a route's key, or none. An import route takes the sample file of its format. */
export function shapeHint(key: string, ids: Ids): Record<string, unknown> | undefined {
  const sample = IMPORT_SAMPLES.find((s) => key === `POST /cases/:id/import-${s.kind}`);
  if (sample) return { text: sample.render(rows), filename: sample.file };
  if (key === "POST /cases/:id/false-positive/batch" || key === "POST /cases/:id/false-positive/preview")
    return { items: [{ kind: "event", ref: ids.eventId }] };
  return BODIES[key];
}
