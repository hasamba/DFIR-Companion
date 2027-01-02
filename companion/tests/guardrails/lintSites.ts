// Every place one of the project's own lint rules speaks, named. Suppressions and `allow` lists are
// ignored: they cover a whole file, so a second fault beside a known one would pass them.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import * as parser from "@typescript-eslint/parser";
import { Linter, type Rule } from "eslint";
import { browserRules } from "../../eslint-rules/browser.mjs";
import { serverRules } from "../../eslint-rules/server.mjs";

const COMPANION = join(import.meta.dirname, "..", "..");
const REPO = join(COMPANION, "..");

export interface Site {
  rule: string;
  /** The file, then every function and call around the finding, outermost first. */
  key: string;
  /** True when the rule's own `allow` list covers the file. */
  allowed: boolean;
}

interface Node {
  type: string;
  parent?: Node;
  name?: string;
  id?: Node | null;
  key?: Node;
  callee?: Node;
  property?: Node;
  object?: Node;
}

const isFunction = (n: Node) => /Function(Declaration|Expression)$/.test(n.type);

/** `a.b.c(` read as `c`, so that a renamed receiver does not rename the site. */
const called = (n: Node | undefined): string => n?.property?.name ?? n?.name ?? "?";

function chainOf(node: Node): string {
  const parts: string[] = [];
  for (let n: Node | undefined = node; n; n = n.parent) {
    const p = n.parent;
    if (n.type === "ClassDeclaration") parts.unshift(n.id?.name ?? "class");
    if (!isFunction(n)) continue;
    if (p?.type === "CallExpression" || p?.type === "NewExpression") parts.unshift(`${called(p.callee)}()`);
    else parts.unshift(n.id?.name ?? p?.id?.name ?? p?.key?.name ?? "fn");
  }
  return parts.join(">") || "<top>";
}

/** The rule with every report also handed to `seen`. */
function watched(rule: Rule.RuleModule, seen: (node: Node) => void): Rule.RuleModule {
  return {
    meta: rule.meta,
    create(context) {
      const report = (descriptor: Rule.ReportDescriptor) => {
        seen((descriptor as unknown as { node: Node }).node);
        context.report(descriptor);
      };
      return rule.create(Object.create(context, { report: { value: report } }) as Rule.RuleContext);
    },
  };
}

interface Source {
  file: string;
  text: string;
  rules: Record<string, Rule.RuleModule>;
}

function sitesIn({ file, text, rules }: Source): Site[] {
  const linter = new Linter({ cwd: REPO });
  const typed = file.endsWith(".ts");
  const found: Site[] = [];
  const config = [
    {
      files: ["**/*.js", "**/*.ts"],
      languageOptions: {
        ecmaVersion: "latest" as const,
        sourceType: /^(?:import|export)\s/m.test(text) ? ("module" as const) : ("script" as const),
        ...(typed ? { parser } : {}),
      },
      settings: { dfirNoAllow: true },
      plugins: {
        dfir: {
          rules: Object.fromEntries(
            Object.entries(rules).map(([name, rule]) => {
              const allow = (rule.meta?.docs as { allow?: readonly string[] } | undefined)?.allow ?? [];
              const allowed = allow.some((suffix) => file.endsWith(suffix));
              const seen = (node: Node) =>
                found.push({ rule: name, key: `${file}#${chainOf(node)}`, allowed });
              return [name, watched(rule, seen)];
            }),
          ),
        },
      },
      rules: Object.fromEntries(Object.keys(rules).map((name) => [`dfir/${name}`, "error" as const])),
    },
  ];
  const messages = linter.verify(text, config, { filename: join(REPO, file), allowInlineConfig: false });
  const fatal = messages.find((m) => m.fatal);
  if (fatal) throw new Error(`${file}:${fatal.line} ${fatal.message}`);
  return found;
}

function filesUnder(dir: string, ext: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(ext) && !f.endsWith(".d.ts"))
    .map((f) => join(dir, f));
}

/** The inline scripts of a page, everything else blanked so that line numbers hold. */
function inlineScripts(html: string): string {
  const blank = (s: string) => s.replace(/[^\n]/g, " ");
  let out = "";
  let from = 0;
  for (const m of html.matchAll(/(<script(?![^>]*\bsrc=)[^>]*>)([\s\S]*?)<\/script>/g)) {
    const start = m.index + m[1].length;
    out += blank(html.slice(from, start)) + m[2];
    from = start + m[2].length;
  }
  return out + blank(html.slice(from));
}

/** The files a baseline covers: only there can ESLint stay green on a finding more, or a finding moved. */
function suppressedFiles(): Set<string> {
  const read = (name: string, under: string) =>
    Object.entries(JSON.parse(readFileSync(join(COMPANION, name), "utf8")) as Record<string, object>)
      .filter(([, rules]) => Object.keys(rules).some((rule) => rule.startsWith("dfir/")))
      .map(([file]) => under + file);
  return new Set([
    ...read("eslint-suppressions.json", "companion/"),
    ...read("eslint-suppressions.browser.json", ""),
  ]);
}

/**
 * Every source with a baseline or a file a rule lets through. `npm run lint` already fails on any
 * finding elsewhere, so there is nothing there that one file-wide entry could hide.
 */
export function lintedSources(): Source[] {
  const source = (path: string, rules: Source["rules"], text = readFileSync(path, "utf8")): Source => ({
    file: relative(REPO, path).replaceAll("\\", "/"),
    text: text.replaceAll("\r\n", "\n"),
    rules,
  });
  const server = serverRules;
  const browser = browserRules as Record<string, Rule.RuleModule>;
  const page = join(REPO, "public", "dashboard.html");
  const extension = { "no-zero-swallowing-default": server["no-zero-swallowing-default"] };
  const covered = suppressedFiles();
  const allows = Object.values(server).flatMap(
    (r) => (r.meta?.docs as { allow?: string[] } | undefined)?.allow ?? [],
  );
  const kept = (s: Source) => covered.has(s.file) || allows.some((suffix) => s.file.endsWith(suffix));
  const all = [
    ...filesUnder(join(COMPANION, "src"), ".ts").map((f) => source(f, server)),
    ...filesUnder(join(REPO, "public", "js"), ".js").map((f) => source(f, browser)),
    source(page, browser, inlineScripts(readFileSync(page, "utf8"))),
    ...filesUnder(join(REPO, "extension", "src"), ".ts").map((f) => source(f, extension)),
  ];
  return all.filter(kept);
}

export const lintSites = (sources: readonly Source[] = lintedSources()): Site[] => sources.flatMap(sitesIn);
