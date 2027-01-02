// GUARDRAIL: every operation an importer names is read, in every variant (succeeded, failed, done to
// itself): the record makes a row or is counted as left out, its time is the record's, a failed
// attempt does not read like a success, and two records that differ only at the END of a long name
// do not read the same.
import { readFileSync } from "node:fs";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness } from "./importHarness.js";
import {
  ENTRA_OPERATIONS,
  FAMILIES,
  RULE_TABLES,
  type Family,
  type Names,
  type Variant,
} from "./importOperations.js";

const source = (file: string): ts.SourceFile =>
  ts.createSourceFile(
    file,
    readFileSync(new URL(`../../src/analysis/${file}`, import.meta.url), "utf8"),
    ts.ScriptTarget.Latest,
    true,
  );

const walk = (node: ts.Node, visit: (n: ts.Node) => void): void => {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
};

/** The keys of a private `const NAME = { … }` operation table. */
function tableKeys(file: string, name: string): string[] {
  const keys: string[] = [];
  walk(source(file), (n) => {
    if (ts.isVariableDeclaration(n) && n.name.getText() === name && n.initializer)
      for (const p of (n.initializer as ts.ObjectLiteralExpression).properties)
        keys.push((p.name as ts.Identifier | ts.StringLiteral).text);
  });
  expect(keys.length, `${name} in ${file}`).toBeGreaterThan(5);
  return keys;
}

const PRIVATE_TABLES: Readonly<Record<string, [file: string, name: string]>> = {
  m365: ["m365Import.ts", "M365_OPS"],
  okta: ["oktaImport.ts", "OKTA_EVENTS"],
  gws: ["googleWorkspaceImport.ts", "GWS_EVENTS"],
};

const opsOf = (f: Family): readonly string[] => {
  const table = PRIVATE_TABLES[f.id];
  return table ? tableKeys(...table) : f.ops;
};

const NAMES: Names = { actor: "alice", target: "mallory", permission: "Mail.Read" };
// The ordinary length of a name in a large tenant; the two of each pair differ only at the end.
const STEM = "svc-acme-finance-reporting-connector-prod";
const LONG: Readonly<Record<keyof Names, readonly [string, string]>> = {
  actor: [`${STEM}-01`, `${STEM}-02`],
  target: [`${STEM}-01`, `${STEM}-02`],
  permission: ["RoleManagementPolicy.ReadWrite.AzureADGroup", "RoleManagementPolicy.ReadWrite.AzureADRole"],
};
const VARIANTS: Readonly<Record<string, Variant>> = {
  plain: { failed: false, self: false },
  failed: { failed: true, self: false },
  self: { failed: false, self: true },
  "self, failed": { failed: true, self: true },
};

let harness: ImportHarness;
beforeAll(async () => {
  harness = await startImportHarness();
});
afterAll(async () => {
  await harness?.stop();
});

/** Each operation at its own minute, so a row says which record it came from. */
const timeOf = (i: number): string => new Date(Date.UTC(2026, 4, 14, 12, i)).toISOString().slice(0, 19) + "Z";

interface Read {
  /** What the rows of each operation say, in the order of the operations. */
  said: string[];
  /** Rows dated at no record's time. */
  odd: string[];
  leftOut: number;
}

const cache = new Map<string, Promise<Read>>();
function read(f: Family, ops: readonly string[], names: Names, v: Variant): Promise<Read> {
  const records = ops.map((op, i) => f.record(op, names, v, timeOf(i)));
  const text = JSON.stringify(f.wrap ? f.wrap(records) : records);
  let found = cache.get(text);
  if (!found)
    cache.set(
      text,
      (found = harness.parse(f, text).then((p) => {
        const at = new Map(ops.map((_, i) => [timeOf(i).slice(0, 16), i]));
        const rows = ops.map(() => [] as string[]);
        const odd: string[] = [];
        for (const e of p.events) {
          const i = at.get(e.timestamp.slice(0, 16));
          if (i === undefined) odd.push(`${e.timestamp} ${e.description}`);
          else rows[i].push(e.description);
        }
        const omitted = Object.values({ ...p.skipped, ...p.omitted }).reduce((a, b) => a + b, 0);
        return { said: rows.map((r) => r.join("\n")), odd, leftOut: (p.counts.dropped ?? 0) + omitted };
      })),
    );
  return found;
}

describe("import operation sweep", () => {
  it("names an operation for every private table, every pattern rule and every Entra branch", () => {
    for (const [id, table] of Object.entries(PRIVATE_TABLES)) {
      const family = FAMILIES.find((f) => f.id === id)!;
      if (family.ops.length) expect([...family.ops].sort()).toEqual(tableKeys(...table).sort());
    }
    for (const { table, rules, ops } of RULE_TABLES)
      expect(
        rules.filter(([re]) => !ops.some((op) => re.test(op.toLowerCase()))).map(([re]) => `${table} ${re}`),
      ).toEqual([]);
    const branches: string[] = [];
    walk(source("entraAppChange.ts"), (n) => {
      if (!ts.isFunctionDeclaration(n) || n.name?.text !== "decodeEntraAppChanges") return;
      walk(n, (inner) => {
        if (ts.isRegularExpressionLiteral(inner))
          branches.push(inner.text.slice(1, inner.text.lastIndexOf("/")));
        else if (ts.isStringLiteral(inner) && ts.isBinaryExpression(inner.parent))
          branches.push(`^${inner.text}$`);
      });
    });
    expect(branches.length).toBeGreaterThan(8);
    const lower = ENTRA_OPERATIONS.map((o) => o.toLowerCase());
    expect(branches.filter((b) => !lower.some((op) => new RegExp(b).test(op)))).toEqual([]);
  });

  it(
    "reads every operation, says when it failed, and keeps long names apart",
    async () => {
      const broke = new Map<string, string>();
      for (const f of FAMILIES) {
        const ops = opsOf(f);
        const note = (law: string, i: number | string, detail: string) =>
          broke.set(`${law} | ${f.id} | ${typeof i === "number" ? ops[i] : i}`, detail);
        const rows: Record<string, string[]> = {};
        for (const [name, variant] of Object.entries(VARIANTS)) {
          const got = await read(f, ops, NAMES, variant);
          rows[name] = got.said;
          for (const row of got.odd) note("time", name, row);
          const gone = got.said.flatMap((s, i) => (s ? [] : [i]));
          if (gone.length > got.leftOut) for (const i of gone) note("gone", i, name);
          got.said.forEach((s, i) => {
            if (/\[object Object\]|\bundefined\b|\bNaN\b|Invalid Date/.test(s)) note("words", i, s);
          });
        }
        for (const [ok, failed] of [
          ["plain", "failed"],
          ["self", "self, failed"],
        ])
          (f.fails === false ? [] : rows[ok]).forEach((s, i) => {
            if (s && s === rows[failed][i]) note("failed reads as success", i, s);
          });
        // Only for a name the row shows at all: two short values then read differently.
        for (const [field, [a, b]] of Object.entries(LONG) as [keyof Names, readonly [string, string]][]) {
          for (const [name, variant] of Object.entries(VARIANTS)) {
            const short = await read(f, ops, { ...NAMES, [field]: `${NAMES[field]}x` }, variant);
            const one = await read(f, ops, { ...NAMES, [field]: a }, variant);
            const two = await read(f, ops, { ...NAMES, [field]: b }, variant);
            ops.forEach((_, i) => {
              if (short.said[i] !== rows[name][i] && one.said[i] === two.said[i])
                note(`long ${field} cut`, i, `${name}: ${one.said[i]}`);
            });
          }
        }
      }
      const detail = JSON.stringify(Object.fromEntries(broke), null, 1);
      expect([...broke.keys()], detail).toEqual([]);
    },
    timeBudget(60_000),
  );
});
