// ESLint for the code that runs in a browser: the dashboard's classic scripts (public/js) and the
// extension (extension/src). Run from the repository root: `npm run lint:browser`.
//
// The dashboard's scripts are not modules. They share one global scope, so a misspelled or deleted
// function is a ReferenceError at the click that reaches it (3bea7dd0c). `no-undef` catches that, given
// the list of names the scripts define for each other. That list is read from the scripts themselves, so
// there is nothing to maintain.

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parse } from "espree";
import globals from "globals";
import tseslint from "typescript-eslint";
import { browserRules } from "./eslint-rules/browser.mjs";
import { serverRules } from "./eslint-rules/server.mjs";

const PUBLIC = join(import.meta.dirname, "..", "public");
const SCRIPTS = join(PUBLIC, "js");

/** A page with everything but its inline scripts blanked, so a finding keeps its line and column. */
function inlineScripts(html) {
  const blank = (text) => text.replace(/[^\n]/g, " ");
  let out = "";
  let from = 0;
  for (const m of html.matchAll(/(<script(?![^>]*\bsrc=)(?![^>]*\btype=)[^>]*>)([\s\S]*?)<\/script>/g)) {
    const start = m.index + m[1].length;
    out += blank(html.slice(from, start)) + m[2];
    from = start + m[2].length;
  }
  return out + blank(html.slice(from));
}

const inlineProcessor = {
  meta: { name: "dfir-inline-scripts", version: "1" },
  preprocess: (html) => [{ text: inlineScripts(html), filename: "inline.js" }],
  postprocess: (messages) => messages.flat(),
};

const MODULE = /^(?:import|export)\s/m;
const MODULES = readdirSync(SCRIPTS, { recursive: true }).filter(
  (f) => f.endsWith(".js") && MODULE.test(readFileSync(join(SCRIPTS, f), "utf8")),
);

/** Every name a dashboard script declares at its top level or puts on `window`. */
function sharedNames() {
  const names = new Set();
  const addPattern = (p) => {
    if (p?.type === "Identifier") names.add(p.name);
    if (p?.type === "ObjectPattern") p.properties.forEach((x) => addPattern(x.value ?? x.argument));
    if (p?.type === "ArrayPattern") p.elements.forEach(addPattern);
  };
  const scripts = readdirSync(SCRIPTS).filter((f) => f.endsWith(".js"));
  const texts = [
    ...scripts.map((f) => readFileSync(join(SCRIPTS, f), "utf8")),
    inlineScripts(readFileSync(join(PUBLIC, "dashboard.html"), "utf8")),
  ];
  for (const text of texts) {
    const sourceType = MODULE.test(text) ? "module" : "script";
    for (const node of parse(text, { ecmaVersion: "latest", sourceType }).body) {
      if (node.id) names.add(node.id.name);
      for (const d of node.declarations ?? []) addPattern(d.id);
    }
    for (const [, name] of text.matchAll(/\b(?:window|globalThis|root|self)\.([A-Za-z_$][\w$]*)\s*=[^=]/g))
      names.add(name);
  }
  return Object.fromEntries([...names].map((n) => [n, "writable"]));
}

// Loaded by their own <script src>, or present only when a test imports the file under Node.
const LIBRARIES = { cytoscape: "readonly", L: "readonly", module: "readonly", require: "readonly" };

const errors = (...names) => Object.fromEntries(names.map((n) => [n, "error"]));

export default [
  {
    files: ["public/dashboard.html"],
    plugins: { inline: { processors: { scripts: inlineProcessor } } },
    processor: "inline/scripts",
  },
  {
    files: ["public/js/**/*.js", "public/dashboard.html/*.js"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "script",
      globals: { ...globals.browser, ...LIBRARIES, ...sharedNames() },
    },
    plugins: { dfir: { rules: browserRules } },
    rules: {
      ...errors(...Object.keys(browserRules).map((n) => `dfir/${n}`)),
      ...errors(
        "no-undef",
        "no-dupe-keys",
        "no-dupe-args",
        "no-dupe-else-if",
        "no-duplicate-case",
        "no-const-assign",
        "no-func-assign",
        "no-unreachable",
        "no-unsafe-finally",
        "no-unsafe-negation",
        "no-self-assign",
        "no-self-compare",
        "no-constant-binary-expression",
        "use-isnan",
        "valid-typeof",
        "no-fallthrough",
        "array-callback-return",
      ),
    },
  },
  {
    files: MODULES.map((f) => `public/js/${f.replaceAll("\\", "/")}`),
    languageOptions: { sourceType: "module" },
  },
  {
    files: ["extension/src/**/*.ts"],
    languageOptions: { parser: tseslint.parser },
    plugins: { dfir: { rules: serverRules } },
    rules: errors(
      "dfir/no-zero-swallowing-default",
      "no-dupe-keys",
      "no-self-compare",
      "no-constant-binary-expression",
      "array-callback-return",
    ),
  },
];
