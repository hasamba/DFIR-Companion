// The script a REJECTED Run Command submitted (#4006). The Activity Log never carries a Run Command's
// script, except when the request fails to deserialise: `properties.statusMessage` then quotes the
// submitted value (`Error converting value "<script>" to type …`). That quote is adversary-controlled
// text, so it is bounded and neutralised before it reaches a row.

import { show } from "./azureComputeState.js";
import { keyDigest } from "./recordIdentity.js";
import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const EXCERPT_MAX = 300;
const EXCERPT_HEAD = 110;
const MESSAGE_MAX = 4000;
const QUOTED_RE = /Error converting value "([\s\S]*?)"(?= to type)/;
const QUOTED_CUT_RE = /Error converting value "([\s\S]+)$/; // a clipped statusMessage

// A statement that STARTS with a known offensive tool's image (a mention as an argument is not one):
// the same names tags.yaml grades by processName.
const TOOL_RE =
  /^(?:&\s*|\.\s+|python3?\s+)?(?:"((?:[^"]*[\\/])?(?:rubeus|certify|mimikatz|sharphound|secretsdump)\.(?:exe|py))"|((?:[^\s"']*[\\/])?(?:rubeus|certify|mimikatz|sharphound|secretsdump)\.(?:exe|py)))(?=\s|$)/i;

function parsedJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined; // not JSON: read as plain text
  }
}

/** Every `message` string of an ARM error body, outermost first. */
function messagesOf(v: unknown, depth = 0): string[] {
  if (depth > 4) return [];
  if (Array.isArray(v)) return v.flatMap((x) => messagesOf(x, depth + 1));
  if (!isObject(v)) return [];
  const own = str(getCI(v, "message"));
  return [
    ...(own ? [own] : []),
    ...messagesOf(getCI(v, "error"), depth + 1),
    ...messagesOf(getCI(v, "details"), depth + 1),
  ];
}

// A literal "\n" that starts a new statement. Split there for tool detection only: elsewhere it can
// be part of a path (C:\new), so the shown text is never rewritten on this alone.
const LITERAL_BREAK_RE =
  /(?:\\r)?\\n(?=\s*(?:[&.]\s|\.[\\/]|"?(?:rubeus|certify|mimikatz|sharphound|secretsdump)\.))/i;
// The quoted value still JSON-escaped as a whole: every backslash is an escape and one is doubled.
const ALL_ESCAPED_RE = /^(?:[^\\]|\\["\\nrt])*$/;

const unescapeOnce = (t: string): string => t.replace(/\\(["\\nrt])/g, (_m, c: string) => ESCAPES[c]);
const asSubmitted = (s: string): string =>
  !/[\r\n]/.test(s) && s.includes("\\\\") && ALL_ESCAPED_RE.test(s) ? unescapeOnce(s) : s;

const ESCAPES: Readonly<Record<string, string>> = { n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\" };

/** The messages of a failed record's error body, outermost first. */
export function azureStatusMessages(rec: Row): string[] {
  const raw = getCI(rec, "properties");
  const props = typeof raw === "string" ? parsedJson(raw) : raw;
  if (!isObject(props)) return [];
  const status = getCI(props, "statusMessage");
  if (isObject(status)) return messagesOf(status);
  const text = str(status);
  const json = parsedJson(text);
  if (json !== undefined) return messagesOf(json);
  // Still JSON-escaped (a clipped body): undo the escapes once.
  return [text.includes('\\"') ? unescapeOnce(text) : text];
}

export interface FailedRunCommandScript {
  /** Bounded, neutralised text for the row's description. */
  excerpt: string;
  /** The longer form, for the tagger and the analyst. */
  message: string;
  /** Set only when a statement runs a known offensive tool. */
  processName?: string;
  commandLine?: string;
  /** Keeps two different scripts two rows. */
  key: string;
}

/** The submitted script quoted by a failed Run Command's status message; null when there is none. */
export function azureFailedScript(rec: Row): FailedRunCommandScript | null {
  const quoted = azureStatusMessages(rec)
    .map((t) => (QUOTED_RE.exec(t) ?? QUOTED_CUT_RE.exec(t))?.[1] ?? "")
    .find((s) => s.trim());
  if (!quoted) return null;
  const script = asSubmitted(quoted);
  const statements = script
    .split(/[\r\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const flat = statements.join(" ; ");
  const tool = statements
    .flatMap((s) => s.split(LITERAL_BREAK_RE))
    .flatMap((s) => s.split(/[;|]|&&/))
    .map((s) => s.trim())
    .map((s) => ({ statement: s, match: TOOL_RE.exec(s) }))
    .find((c) => c.match);
  const image = tool?.match?.[1] ?? tool?.match?.[2];
  const toolHidden = tool && !flat.slice(0, EXCERPT_MAX).includes(tool.statement);
  const excerpt = toolHidden
    ? `${show(flat, EXCERPT_HEAD)} ${show(tool.statement, EXCERPT_MAX - EXCERPT_HEAD - 1)}`
    : show(flat, EXCERPT_MAX);
  return {
    excerpt,
    message: show(flat, MESSAGE_MAX),
    ...(tool && image ? { processName: show(image, 260), commandLine: show(tool.statement, 1000) } : {}),
    key: keyDigest(script),
  };
}
