// The exported functions that run over evidence text or over lists of events, and a way to call each.
// Members come from the modules: every module whose name says it masks, scrapes, decodes, tokenises,
// merges, correlates or groups. Their arguments are built from the declared parameter types.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";

export const SRC = join(import.meta.dirname, "..", "..", "src");
export const MODULES =
  /anon|defang|redact|scrap|token|deobfus|decode|extract|sanitiz|escape|merge|dedup|correlat|group|lateral|cluster|fold|aggreg|canonical/i;

export type Subject = "text" | "strings" | "events";
export type Arg = "subject" | "string" | "number" | "boolean" | "function" | "strings" | "set" | "map";

export interface Target {
  /** `module#name` */
  key: string;
  module: string;
  name: string;
  subject: Subject;
  args: Arg[];
}
export interface Unmade {
  key: string;
  subject: Subject;
  needs: string;
}

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name);
    if (e.isDirectory()) return files(full);
    return e.name.endsWith(".ts") && !e.name.endsWith(".d.ts") ? [full] : [];
  });

function subjectOf(type: string): Subject | null {
  if (type === "string") return "text";
  if (/^(readonly )?string\[\]$/.test(type)) return "strings";
  if (/^(readonly )?(ForensicEvent|SiemEvent|IOC|TimelineEvent)\[\]$/.test(type)) return "events";
  return null;
}

function argOf(type: string): Arg | null {
  if (type === "string" || type === "number" || type === "boolean") return type;
  if (type.includes("=>")) return "function";
  if (/^(readonly )?string\[\]$/.test(type)) return "strings";
  if (/^(Readonly)?Set<string>$/.test(type)) return "set";
  if (/^(Readonly)?Map</.test(type)) return "map";
  return null;
}

export function targets(): { made: Target[]; unmade: Unmade[] } {
  const made: Target[] = [];
  const unmade: Unmade[] = [];
  for (const path of files(SRC)) {
    const module = relative(SRC, path).split(sep).join("/");
    if (!MODULES.test(module.slice(module.lastIndexOf("/") + 1)) && !module.startsWith("dedup/")) continue;
    const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    for (const node of source.statements) {
      if (!ts.isFunctionDeclaration(node) || !node.name) continue;
      if (!node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
      const types = node.parameters.map((p) => p.type?.getText(source) ?? "");
      const subject = subjectOf(types[0] ?? "");
      const name = node.name.text;
      const key = `${module}#${name}`;
      if (!subject) {
        // A list of something this cannot build is named too; a single object is not a list.
        if (/\[\]$|Array</.test(types[0] ?? "")) unmade.push({ key, subject: "events", needs: types[0] });
        continue;
      }
      const required = node.parameters.filter((p) => !p.questionToken && !p.initializer);
      const rest = required.slice(1).map((p) => p.type?.getText(source) ?? "");
      const args = rest.map(argOf);
      const missing = rest.filter((_, i) => !args[i]);
      if (node.modifiers.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword))
        unmade.push({ key, subject, needs: "async" });
      else if (missing.length) unmade.push({ key, subject, needs: missing.join(", ") });
      else made.push({ key, module, name, subject, args: ["subject", ...(args as Arg[])] });
    }
  }
  return { made, unmade };
}

const argument: Record<Exclude<Arg, "subject">, () => unknown> = {
  string: () => "x",
  number: () => 0,
  boolean: () => false,
  function: () => () => "x",
  strings: () => [],
  set: () => new Set<string>(),
  map: () => new Map(),
};

export const call = (fn: (...a: unknown[]) => unknown, target: Target, subject: unknown): unknown =>
  fn(...target.args.map((a) => (a === "subject" ? subject : argument[a]())));

/** Runs that stress a scanner: one character, separators, nested brackets, dotted labels, openers. */
export const TEXT_SHAPES: readonly string[] = [
  "a",
  "1",
  "a ",
  ".",
  "-",
  "_",
  "\\",
  "/",
  ":",
  "=",
  '"',
  "'",
  "([{<",
  "a.",
  "a1-",
  "1.",
  "a:",
  "a=",
  "a@",
  "a\\",
  "/a",
  "%41",
  " -p ",
  "http://",
  "password=",
  "\n",
];

export const textOf = (shape: string, length: number): string =>
  shape.repeat(Math.ceil(length / shape.length));

const event = (i: number, shared: boolean): Record<string, unknown> => {
  const key = shared ? 1 : i;
  return {
    id: `e${i}`,
    timestamp: new Date(Date.UTC(2026, 4, 14, 12) + (shared ? 0 : i * 60_000)).toISOString(),
    description: shared ? "logon on ZULU-VICTOR-DC07" : `logon ${i} on ZULU-VICTOR-DC07`,
    severity: "High",
    mitreTechniques: ["T1110"],
    relatedFindingIds: [`f${key}`],
    sourceScreenshots: [],
    asset: shared ? "ZULU-VICTOR-DC07" : `ZULU-VICTOR-DC07-${i}`,
    sha256: shared ? "ab".repeat(32) : i.toString(16).padStart(64, "0"),
    path: shared ? "C:\\Windows\\Temp\\run.exe" : `C:\\Windows\\Temp\\run${i}.exe`,
    // An indicator list reads these three.
    type: "domain",
    value: shared ? "evil.example" : `a${i}.evil.example`,
    firstSeen: "",
  };
};

/** Events that all share every grouping key, and events that share none. */
export const LIST_SHAPES = ["shared", "distinct"] as const;

/**
 * `n` events, each counting the times one of its fields is read. Reads grow in step with a pass over
 * the list and with its square for a pass inside a pass, whatever the speed of the machine.
 */
export function countedEvents(n: number, shape: (typeof LIST_SHAPES)[number]) {
  const count = { reads: 0 };
  const list = Array.from({ length: n }, (_, i) => {
    return new Proxy(event(i, shape === "shared"), {
      get(target, property) {
        count.reads++;
        return target[property as string];
      },
    });
  });
  return { list, count };
}
