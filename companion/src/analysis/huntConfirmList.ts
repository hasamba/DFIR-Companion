import type { z } from "zod";
import { itemVerdict } from "./huntApprovalMatch.js";
import { answeringHostCount, itemLabel, type HuntInventory, type InventoryItem } from "./huntInventory.js";
import { markInputSchema, type Baseline, type MarkInput } from "./clientProfile.js";
import {
  collapseSessionTemp,
  decodeIdentity,
  encodeIdentity,
  identityChunks,
  type ConfirmPart,
  type ConfirmRow,
} from "./huntConfirmRows.js";

/**
 * The client's "please confirm" list (#2670). From THIS case's inventory: every item the reviewed
 * baseline does not settle (Unknown), rarest first, with its hosts, path and — where known — publisher
 * (unverified), hashes (SHA-256 and the usable Amcache SHA1) and verified signer. Exported as CSV (formula-injection guarded) and Markdown; the client's filled
 * CSV comes back in through parseClientCsv. PURE.
 */
export interface ConfirmCandidate {
  key: string;
  family: InventoryItem["family"];
  program: string;
  pathPattern: string;
  label: string;
  hostCount: number;
  /** The host keys hostCount counted (#3427), so a folded confirm row can count the union. */
  countedHostKeys: string[];
  hosts: string[];
  evidence: string[];
  publishers: string[];
  sha256: string[];
  /** Usable Amcache SHA1s (#2731): size recorded and within 30 MiB. */
  sha1: string[];
  /** Verified signers seen (#2731). */
  signers: string[];
  /** The one verified signer an approval can name: every host verified by it, nothing failed. */
  approvableSigner?: string;
  firstSeen: string;
  reason: string;
}

const HOSTS_LISTED = 20;

export function confirmCandidates(
  inv: HuntInventory,
  baseline: Baseline,
  answered: ReadonlySet<string>,
  now: string,
): ConfirmCandidate[] {
  const out: ConfirmCandidate[] = [];
  for (const item of Object.values(inv.items)) {
    const v = itemVerdict(baseline, { ...item, sha256: item.sha256 }, now);
    if (v.verdict !== "unknown") continue;
    const hosts = Object.values(item.hosts).map((h) => h.hostname);
    const keys = Object.keys(item.hosts);
    const answeredKeys = answered.size ? keys.filter((k) => answered.has(k)) : [];
    out.push({
      key: item.key,
      family: item.family,
      program: item.program,
      pathPattern: item.pathPattern,
      label: itemLabel(item),
      hostCount: answered.size ? answeringHostCount(item, answered) || hosts.length : hosts.length,
      countedHostKeys: answeredKeys.length ? answeredKeys : keys,
      hosts: hosts.sort().slice(0, HOSTS_LISTED),
      evidence: item.evidence,
      publishers: item.publishers,
      sha256: item.sha256,
      sha1: item.sha1 ?? [],
      signers: item.signers ?? [],
      ...signerOf(item),
      firstSeen: item.firstSeen,
      reason: v.reason,
    });
  }
  return out.sort((a, b) => a.hostCount - b.hostCount || a.label.localeCompare(b.label));
}

/** The signer an approval can name: one verified signer covering every host, nothing failed or capped. */
function signerOf(item: InventoryItem): { approvableSigner?: string } {
  const one = item.signers?.length === 1 ? item.signers[0] : undefined;
  const complete =
    item.unsignedHosts?.length === 0 &&
    item.signersCapped === false &&
    !item.signatureUnverified &&
    !item.identityConflict &&
    !item.hostOverflow;
  return one && complete ? { approvableSigner: one } : {};
}

/** One CSV cell: a leading =, +, -, @, tab or CR is neutralised so a spreadsheet never runs it. */
export function csvCell(v: string): string {
  const clean = v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, " ");
  const guarded = /^[=+\-@\t\r]/.test(clean) ? `'${clean}` : clean;
  return `"${guarded.replace(/"/g, '""')}"`;
}

/** How the CSV's path_pattern cell joins a row's folders (#3435). */
const PATH_JOIN = " ; ";

export const CONFIRM_COLUMNS = [
  "family",
  "program",
  "extension",
  "path_pattern",
  "host_count",
  "hosts",
  "evidence",
  "publisher_unverified",
  "sha256",
  "sha1",
  "signer_verified",
  "first_seen",
  "verdict",
  "note",
  "item_identity",
] as const;

/** One CSV line per confirm row (#3427); `item_identity` carries each underlying item's own identity. */
export function confirmListCsv(rows: readonly ConfirmRow[]): string {
  const lines = [CONFIRM_COLUMNS.join(",")];
  for (const r of rows) {
    // #3435: every folder of the row; a program too big for one identity cell spans several rows,
    // each with only its own items' folders, hashes and signer, so no cell outgrows a spreadsheet.
    const chunks = identityChunks(r.parts);
    for (const parts of chunks) {
      const paths = chunks.length === 1 ? r.paths : foldersOf(parts);
      lines.push(csvRowCells(r, parts, paths));
    }
  }
  return `${lines.join("\r\n")}\r\n`;
}

/** The distinct shown folders of some parts, as on the row. */
function foldersOf(parts: readonly ConfirmPart[]): string[] {
  return [
    ...new Set(parts.filter((p) => p.pathPattern).map((p) => collapseSessionTemp(p.pathPattern))),
  ].sort();
}

function csvRowCells(r: ConfirmRow, parts: readonly ConfirmPart[], paths: readonly string[]): string {
  const all = (pick: (p: ConfirmPart) => readonly string[]) => [...new Set(parts.flatMap(pick))];
  const signers = [...new Set(parts.map((p) => p.approvableSigner ?? ""))];
  return [
    r.families.join(" "),
    r.program,
    r.extension,
    paths.join(PATH_JOIN),
    String(r.hostCount),
    r.hosts.join(" "),
    r.evidence.join(" "),
    r.publishers.join(" | "),
    all((p) => p.sha256).join(" "),
    all((p) => p.sha1).join(" "),
    signers.length === 1 ? signers[0] : "",
    r.firstSeen,
    "",
    "",
    encodeIdentity(parts),
  ]
    .map(csvCell)
    .join(",");
}

const mdCell = (v: string): string => v.replace(/[\r\n]+/g, " ").replace(/([\\|`*_[\]<>])/g, "\\$1");

export function confirmListMarkdown(list: readonly ConfirmRow[], clientName: string): string {
  const head = [
    `# Please confirm — ${mdCell(clientName)}`,
    "",
    "Mark each item **Approved**, **Not allowed** or **Unknown**. Seeing a program never approves it. Publisher text is as the endpoint reported it and is not verified.",
    "",
    "| Program | Path | Hosts | Evidence | Publisher (unverified) | Verdict |",
    "|---|---|---|---|---|---|",
  ];
  const rows = list.map(
    (c) =>
      `| ${mdCell(c.program)} | ${mdCell(c.paths.length ? c.paths.join("; ") : "(no known path)")} | ${c.hostCount}: ${mdCell(c.hosts.join(", "))} | ${mdCell(c.evidence.join(", "))} | ${mdCell(c.publishers.join(" | "))} |  |`,
  );
  return [...head, ...rows, ""].join("\n");
}

/** Minimal RFC 4180 reader: quoted fields, doubled quotes, CRLF or LF. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else cell += ch;
  }
  if (cell || row.length) rows.push([...row, cell]);
  return rows.filter((r) => r.some((c) => c.trim()));
}

const VERDICTS: Record<string, MarkInput["verdict"]> = {
  approved: "approved",
  approve: "approved",
  yes: "approved",
  "not allowed": "not-allowed",
  "not-allowed": "not-allowed",
  notallowed: "not-allowed",
  blocked: "not-allowed",
  no: "not-allowed",
  unknown: "unknown",
};

const unguard = (v: string): string => (v.startsWith("'") && /^'[=+\-@\t\r]/.test(v) ? v.slice(1) : v).trim();

const listCell = (r: readonly string[], i: number): string[] =>
  i >= 0
    ? unguard(r[i] ?? "")
        .split(/\s+/)
        .filter(Boolean)
    : [];

export interface ClientCsvResult {
  marks: MarkInput[];
  skipped: { line: number; reason: string }[];
  /** Answered rows past the read limit, never imported (#3430). */
  notRead?: number;
}

/** An Approved row with no path is refused with the plain reason (#2747); any other bad row stays "invalid row". */
function rowRefusal(err: z.ZodError | undefined): string {
  const noPath = err?.issues.find((x) => x.code === "custom" && x.path[0] === "pathPattern");
  return noPath ? noPath.message : "invalid row";
}

/** A path cell joining folders (each starts with "\\"); a lone folder named "a ; b" is not one. */
const SEVERAL_FOLDERS_CELL = / ; \\/;
const SEVERAL_FOLDERS =
  "the path cell lists several folders and the item_identity column is missing; export the confirm list again and copy the answers into it";
const DAMAGED_IDENTITY =
  "the item_identity cell is empty or changed; export the confirm list again and copy the answers into it";

/** The marks of one answered row whose `item_identity` names its parts (#3427): one mark per part. */
function partMarks(parts: readonly ConfirmPart[], verdict: MarkInput["verdict"], note: string) {
  return parts.map((p) =>
    markInputSchema.safeParse({
      verdict,
      family: p.family,
      program: p.program,
      pathPattern: p.pathPattern,
      sha256: p.sha256,
      sha1: p.sha1,
      ...(p.approvableSigner ? { signer: p.approvableSigner } : {}),
      note,
    }),
  );
}

type Columns = Record<
  "family" | "program" | "path" | "verdict" | "note" | "sha" | "sha1" | "signer" | "identity",
  number
>;

/** The mark a row without a usable `item_identity` carries: the cells as written (first family if several). */
function cellMark(r: readonly string[], at: Columns, verdict: MarkInput["verdict"] | undefined) {
  return markInputSchema.safeParse({
    verdict,
    family: unguard(r[at.family] ?? "").split(/\s+/)[0] ?? "",
    program: unguard(r[at.program] ?? ""),
    pathPattern: at.path >= 0 ? unguard(r[at.path] ?? "") : "",
    sha256: listCell(r, at.sha),
    sha1: listCell(r, at.sha1),
    ...(at.signer >= 0 && unguard(r[at.signer] ?? "") ? { signer: unguard(r[at.signer] ?? "") } : {}),
    note: at.note >= 0 ? unguard(r[at.note] ?? "") : "",
  });
}

/** The client's filled confirm list → marks. Rows with no verdict are skipped (still pending). */
export function parseClientCsv(text: string, maxRows = 20_000): ClientCsvResult {
  const [header, ...rows] = parseCsv(text);
  const col = (name: string) => (header ?? []).map((h) => unguard(h).toLowerCase()).indexOf(name);
  const at: Columns = {
    family: col("family"),
    program: col("program"),
    path: col("path_pattern"),
    verdict: col("verdict"),
    note: col("note"),
    sha: col("sha256"),
    sha1: col("sha1"),
    signer: col("signer_verified"),
    identity: col("item_identity"),
  };
  const out: ClientCsvResult = { marks: [], skipped: [] };
  if (at.program < 0 || at.verdict < 0 || at.family < 0) {
    out.skipped.push({ line: 1, reason: "header must name family, program and verdict" });
    return out;
  }
  const past = rows.slice(maxRows).filter((r) => unguard(r[at.verdict] ?? "")).length;
  rows.slice(0, maxRows).forEach((r, i) => {
    const raw = unguard(r[at.verdict] ?? "").toLowerCase();
    if (!raw) return;
    const verdict = VERDICTS[raw];
    if (!verdict) return void out.skipped.push({ line: i + 2, reason: `unknown verdict "${raw}"` });
    const parts = at.identity >= 0 ? decodeIdentity(unguard(r[at.identity] ?? "")) : null;
    // A file exported with item_identity (#3427) must keep it: its display path may be a folded one
    // (`temp\1` and `temp\24` shown as `temp`), so the cells alone would answer for the wrong files.
    if (at.identity >= 0 && !parts) return void out.skipped.push({ line: i + 2, reason: DAMAGED_IDENTITY });
    // #3435: a folded row's cell names several folders; saved as one path it would match none of them.
    if (!parts && at.path >= 0 && SEVERAL_FOLDERS_CELL.test(unguard(r[at.path] ?? "")))
      return void out.skipped.push({ line: i + 2, reason: SEVERAL_FOLDERS });
    const note = at.note >= 0 ? unguard(r[at.note] ?? "") : "";
    for (const parsed of parts ? partMarks(parts, verdict, note) : [cellMark(r, at, verdict)]) {
      if (parsed.success) out.marks.push(parsed.data);
      else out.skipped.push({ line: i + 2, reason: rowRefusal(parsed.error) });
    }
  });
  // #3430: answered rows past the read limit were dropped without a word; count them for the analyst.
  if (past) out.notRead = past;
  return out;
}
