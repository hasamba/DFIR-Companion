// Which clients a bundle hunt targets (#3387). Velociraptor's hunt() keeps ONE targeting condition:
// given os= it stores only the OS and silently drops include_labels AND exclude_labels (checked on a
// 0.77 server). Since every bundle has an OS (#3336), sending both meant every labelled run went to
// the whole fleet of that OS. So labels, when set, win: the OS clause is left out, the analyst is told,
// and each artifact's own OS check still applies. After the launch, the condition the server stored is
// read back and compared with what was asked for, so a target that differs is never silent again.

//
// A label is refused when the safe VQL charset would change it (#3791). Dropping it silently left an
// include list empty, so the hunt fell back to the OS clause and reached the whole fleet of that OS;
// rewriting it ("Dept (HR)" → "Dept HR") targeted a different label. Either way the analyst asked for
// fewer hosts than the hunt reached. sanitizeLabels stays as defence in depth for the VQL quoting.

import { normalizeOs, sanitizeLabels } from "./huntArtifactYaml.js";
import { HuntSpecError } from "./huntSpec.js";

export interface HuntTargetInput {
  includeLabels?: string[];
  excludeLabels?: string[];
  os?: string;
}

export interface HuntTargetPlan {
  clauses: string[];
  include: string[];
  exclude: string[];
  /** The OS the hunt would have named, left out because labels were set. */
  osLeftOut?: string;
}

const quoted = (labels: string[]) => `[${labels.map((l) => `'${l}'`).join(", ")}]`;

const MAX_LABEL_IN_MESSAGE = 80;
const UNSAFE_LABEL_CHAR = /[^A-Za-z0-9._\- ]/;

/** Throws HuntSpecError (a 400) when any non-blank label would be changed by sanitizeLabels. */
export function checkHuntLabels(raw: readonly unknown[] | undefined, kind: "include" | "exclude"): void {
  for (const entry of raw ?? []) {
    const label = String(entry ?? "").trim();
    if (!label || !UNSAFE_LABEL_CHAR.test(label)) continue;
    throw new HuntSpecError(
      `${kind} label ${JSON.stringify(label.slice(0, MAX_LABEL_IN_MESSAGE))} cannot be used in a hunt: ` +
        `labels may contain only letters A-Z, digits, space, ".", "_" and "-". The hunt was not started.`,
    );
  }
}

// A label list from a request body: an array of text, or one comma-separated string (#3892). Anything
// else is refused, never String()-coerced into a label ("1", "null", "[object Object]") nor dropped,
// which left the hunt aimed at the whole fleet of the bundle's OS.
const typeName = (v: unknown): string => {
  if (v === null) return "null";
  if (Array.isArray(v)) return "a list";
  const t = typeof v;
  return /^[aeiou]/.test(t) ? `an ${t}` : `a ${t}`;
};

/** Parses one request-body label field. Throws HuntSpecError (a 400) on non-text input. */
export function huntLabelList(value: unknown, kind: "include" | "exclude"): string[] {
  if (value === undefined || value === null) return [];
  if (typeof value === "string")
    return value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  if (!Array.isArray(value))
    throw new HuntSpecError(
      `${kind}Labels must be a list of label names or one comma-separated string. The hunt was not started.`,
    );
  return value
    .map((entry: unknown, i) => {
      if (typeof entry !== "string")
        throw new HuntSpecError(
          `${kind} label ${i + 1} must be text, got ${typeName(entry)}. The hunt was not started.`,
        );
      return entry.trim();
    })
    .filter(Boolean);
}

/** The run-bundle target from its request body, checked before anything launches (#3791). */
export function huntTargetFromBody(
  body: { includeLabels?: unknown; excludeLabels?: unknown } | undefined,
  os: ReturnType<typeof normalizeOs>,
): { includeLabels: string[]; excludeLabels: string[]; os?: ReturnType<typeof normalizeOs> } {
  const includeLabels = huntLabelList(body?.includeLabels, "include");
  const excludeLabels = huntLabelList(body?.excludeLabels, "exclude");
  checkHuntLabels(includeLabels, "include");
  checkHuntLabels(excludeLabels, "exclude");
  return os === undefined ? { includeLabels, excludeLabels } : { includeLabels, excludeLabels, os };
}

/** The hunt() clauses for a target: labels when any are set, otherwise the OS. */
export function huntTargetClauses(target: HuntTargetInput): HuntTargetPlan {
  checkHuntLabels(target.includeLabels, "include");
  checkHuntLabels(target.excludeLabels, "exclude");
  const include = sanitizeLabels(target.includeLabels);
  const exclude = sanitizeLabels(target.excludeLabels);
  const os = normalizeOs(target.os);
  const clauses = [
    ...(include.length ? [`include_labels=${quoted(include)}`] : []),
    ...(exclude.length ? [`exclude_labels=${quoted(exclude)}`] : []),
  ];
  if (!os) return { clauses, include, exclude };
  if (include.length || exclude.length) return { clauses, include, exclude, osLeftOut: os };
  return { clauses: [...clauses, `os='${os}'`], include, exclude };
}

/** What the analyst is told about a target the hunt condition could not express. */
export function osLeftOutNote(os: string): string {
  return (
    `labels were set, so the hunt targets the labels and names no OS: Velociraptor drops labels when a ` +
    `hunt also names an OS. A labelled host that is not ${os} also gets the hunt; artifacts with their ` +
    `own OS check skip it there`
  );
}

/** The read-back of a hunt's stored condition. The id is checked by the caller (H.…). */
export const huntConditionVql = (huntId: string): string =>
  `SELECT condition FROM hunts(hunt_id='${huntId}')`;

// A stored label list; an absent or empty field is no labels, anything else unreadable (undefined).
const labelsAt = (cond: Record<string, unknown>, key: string): string[] | undefined => {
  const field = cond[key];
  if (field === undefined || field === null) return [];
  if (typeof field !== "object") return undefined;
  const list = (field as { label?: unknown }).label;
  if (list === undefined || list === null) return [];
  return Array.isArray(list) ? list.map(String) : undefined;
};

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/**
 * A warning when the server stored labels other than the ones sent, or undefined when they match or
 * the condition could not be read (an unreadable read-back says nothing either way).
 */
export function huntConditionProblem(
  rows: readonly unknown[],
  plan: Pick<HuntTargetPlan, "include" | "exclude">,
): string | undefined {
  const cond = (rows[0] as { condition?: unknown } | undefined)?.condition;
  if (!cond || typeof cond !== "object") return undefined;
  const inc = labelsAt(cond as Record<string, unknown>, "labels");
  const exc = labelsAt(cond as Record<string, unknown>, "excluded_labels");
  if (!inc || !exc) return undefined;
  if (sameSet(inc, plan.include) && sameSet(exc, plan.exclude)) return undefined;
  const show = (l: string[]) => (l.length ? l.join(", ") : "none");
  return (
    `Velociraptor stored a different target than requested — include labels: ${show(inc)} ` +
    `(asked ${show(plan.include)}), exclude labels: ${show(exc)} (asked ${show(plan.exclude)}). ` +
    `Check the hunt in Velociraptor before it reaches more clients`
  );
}
