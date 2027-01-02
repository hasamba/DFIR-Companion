// The linting behind lintSites.ts. Plain JavaScript, so that a worker thread can load it: parsing
// the TypeScript is nearly all of the run time, and it is the same work spread over the cores.
import { join } from "node:path";
import { isMainThread, parentPort, workerData } from "node:worker_threads";
import * as parser from "@typescript-eslint/parser";
import { Linter } from "eslint";
import { browserRules } from "../../eslint-rules/browser.mjs";
import { serverRules } from "../../eslint-rules/server.mjs";

const REPO = join(import.meta.dirname, "..", "..", "..");

/** The rule sets a source names, by name, because a function cannot be sent to a thread. */
export const RULE_SETS = {
  server: serverRules,
  browser: browserRules,
  extension: { "no-zero-swallowing-default": serverRules["no-zero-swallowing-default"] },
};

const isFunction = (n) => /Function(Declaration|Expression)$/.test(n.type);

/** `a.b.c(` read as `c`, so that a renamed receiver does not rename the site. */
const called = (n) => n?.property?.name ?? n?.name ?? "?";

function chainOf(node) {
  const parts = [];
  for (let n = node; n; n = n.parent) {
    const p = n.parent;
    if (n.type === "ClassDeclaration") parts.unshift(n.id?.name ?? "class");
    if (!isFunction(n)) continue;
    if (p?.type === "CallExpression" || p?.type === "NewExpression") parts.unshift(`${called(p.callee)}()`);
    else parts.unshift(n.id?.name ?? p?.id?.name ?? p?.key?.name ?? "fn");
  }
  return parts.join(">") || "<top>";
}

/** The rule with every report also handed to `seen`. */
function watched(rule, seen) {
  return {
    meta: rule.meta,
    create(context) {
      const report = (descriptor) => {
        seen(descriptor.node);
        context.report(descriptor);
      };
      return rule.create(Object.create(context, { report: { value: report } }));
    },
  };
}

export function sitesIn({ file, text, rules: set }) {
  const rules = RULE_SETS[set];
  const linter = new Linter({ cwd: REPO });
  const typed = file.endsWith(".ts");
  const found = [];
  const config = [
    {
      files: ["**/*.js", "**/*.ts"],
      languageOptions: {
        ecmaVersion: "latest",
        sourceType: /^(?:import|export)\s/m.test(text) ? "module" : "script",
        ...(typed ? { parser } : {}),
      },
      settings: { dfirNoAllow: true },
      plugins: {
        dfir: {
          rules: Object.fromEntries(
            Object.entries(rules).map(([name, rule]) => {
              const allow = rule.meta?.docs?.allow ?? [];
              const allowed = allow.some((suffix) => file.endsWith(suffix));
              const seen = (node) => found.push({ rule: name, key: `${file}#${chainOf(node)}`, allowed });
              return [name, watched(rule, seen)];
            }),
          ),
        },
      },
      rules: Object.fromEntries(Object.keys(rules).map((name) => [`dfir/${name}`, "error"])),
    },
  ];
  const messages = linter.verify(text, config, { filename: join(REPO, file), allowInlineConfig: false });
  const fatal = messages.find((m) => m.fatal);
  if (fatal) throw new Error(`${file}:${fatal.line} ${fatal.message}`);
  return found;
}

if (!isMainThread && workerData?.lintSites) {
  parentPort.postMessage(workerData.lintSites.map(sitesIn));
}
