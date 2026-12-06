// Which clients a bundle hunt targets (#3387). Velociraptor's hunt() keeps ONE targeting condition:
// given os= it stores only the OS and silently drops include_labels AND exclude_labels (checked on a
// 0.77 server). Since every bundle has an OS (#3336), sending both meant every labelled run went to
// the whole fleet of that OS. So labels, when set, win: the OS clause is left out, the analyst is told,
// and each artifact's own OS check still applies. After the launch, the condition the server stored is
// read back and compared with what was asked for, so a target that differs is never silent again.

import { normalizeOs, sanitizeLabels } from "./huntArtifactYaml.js";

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

/** The hunt() clauses for a target: labels when any are set, otherwise the OS. */
export function huntTargetClauses(target: HuntTargetInput): HuntTargetPlan {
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
