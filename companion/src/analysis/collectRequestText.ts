// The plain-text evidence request an analyst hands to someone outside the tool (#3231): a mail admin,
// a cloud admin, the proxy team. It states the claim to test, the target, the log or artifact needed,
// the UTC window and a format the importers take — and nothing internal: no event, finding, question
// or step ids, no pointer or rationale (those cite ids). PURE — no I/O.

export interface CollectRequestInput {
  claim: string; // the question the request serves, or the step's action
  host: string;
  logSource?: string;
  artifact?: string;
  expectedOutcome?: string;
  windowText?: string; // "2026-11-02 08:00–18:00 UTC"
  missingText?: string; // "16:00–18:00 UTC" (the part an import has not covered yet)
}

// Event ids `<seq>e<n>` / `m12e4` / `e3`, finding ids `f3` / `f-auto-…`, question ids `q_…`, step ids `n2`.
const INTERNAL_ID = /\b(?:[a-z]{0,3}\d+e\d+|e\d+|f\d+|f-[a-z0-9-]+|q_[a-z0-9_]+|n\d+)\b/gi;

/** `text` with internal ids removed and the punctuation they leave behind tidied away. */
export function withoutInternalIds(text: string): string {
  return text
    .replace(INTERNAL_ID, "")
    .replace(/\(\s*[,;/\s]*\)/g, "")
    .replace(/\s+([,;.)?!])/g, "$1")
    .replace(/([(])\s+/g, "$1")
    .replace(/[,;]\s*([,;)])/g, "$1")
    .replace(/\(\s*,\s*/g, "(")
    .replace(/\s{2,}/g, " ")
    .trim();
}

const ACCOUNT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Formats the importers actually take (mkdocs-docs/reference/importing.md), keyed on the source text.
const FORMAT_HINTS: readonly [RegExp, string][] = [
  [
    /mailbox|inbox|exchange|m365|office ?365|microsoft 365|outlook|unified audit|sharepoint|onedrive|teams/i,
    "Microsoft 365 Unified Audit Log export (CSV or JSON)",
  ],
  [/cloudtrail|\baws\b/i, "AWS CloudTrail JSON"],
  [/\bgcp\b|google cloud|cloud audit|cloud logging/i, "GCP Cloud Audit Logs JSON (Cloud Logging export)"],
  [/google workspace|gmail|\bgws\b/i, "Google Workspace audit log export (JSON or CSV)"],
  [/entra|azure ad|\baad\b|sign-?in/i, "Entra ID sign-in or audit log export (JSON or CSV)"],
  [/\bokta\b/i, "Okta System Log JSON"],
  [/azure activity/i, "Azure Activity Log JSON"],
  [
    /evtx|event ?log|security\b|sysmon|\b4624\b|\b4688\b|windows/i,
    'Windows Event Log XML (Event Viewer "Save As XML" or wevtutil /f:xml) or an evtx_dump JSON export; a Velociraptor or KAPE collection also works',
  ],
  [
    /proxy|squid|web server|access log|apache|nginx/i,
    "the raw access log as text (Apache, nginx or Squid combined format)",
  ],
  [
    /firewall|fortigate|pan-?os|palo alto|asa|vpn/i,
    "the raw FortiGate, PAN-OS or Cisco ASA log as text or syslog",
  ],
  [
    /\$mft|prefetch|autoruns|registry|amcache|shimcache|velociraptor|kape/i,
    "a Velociraptor or KAPE collection of the host",
  ],
];

/** A format DFIR Companion can import for this source; a generic CSV/JSON line when nothing matches. */
export function importFormatHint(logSource: string | undefined, artifact: string | undefined): string {
  const text = `${logSource ?? ""} ${artifact ?? ""}`;
  return (
    FORMAT_HINTS.find(([re]) => re.test(text))?.[1] ??
    "a CSV or JSON export with UTC timestamps, one row per record"
  );
}

/** The request as plain text, one labelled line per fact. */
export function collectRequestText(r: CollectRequestInput): string {
  const target = r.host.trim();
  const source = [r.logSource, r.artifact && r.artifact !== r.logSource ? r.artifact : ""]
    .filter(Boolean)
    .join(" — ");
  const lines = [
    "Evidence request",
    `What we need to settle: ${withoutInternalIds(r.claim) || "(not stated)"}`,
    r.expectedOutcome ? `What it would show: ${withoutInternalIds(r.expectedOutcome)}` : "",
    `${ACCOUNT_RE.test(target) ? "Mailbox or account" : "Host"}: ${target}`,
    `Log or artifact needed: ${withoutInternalIds(source) || "(not stated)"}`,
    `Time window (UTC): ${r.windowText ?? "not specified"}`,
    r.missingText ? `Still missing: ${r.missingText} (we already hold the rest of the window)` : "",
    `Format we can import: ${importFormatHint(r.logSource, r.artifact)}`,
    "Please keep the timestamps in UTC and send the export unmodified.",
  ];
  return lines.filter(Boolean).join("\n");
}
