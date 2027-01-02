// Every place one of the project's own lint rules speaks, named. Suppressions and `allow` lists are
// ignored: they cover a whole file, so a second fault beside a known one would pass them.
import { readdirSync, readFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join, relative } from "node:path";
import { Worker } from "node:worker_threads";
import { RULE_SETS, sitesIn } from "./lintSitesWorker.mjs";

const COMPANION = join(import.meta.dirname, "..", "..");
const REPO = join(COMPANION, "..");

export interface Source {
  file: string;
  text: string;
  rules: "server" | "browser" | "extension";
}

export interface Site {
  rule: string;
  /** The file, then every function and call around the finding, outermost first. */
  key: string;
  /** True when the rule's own `allow` list covers the file. */
  allowed: boolean;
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
  const page = join(REPO, "public", "dashboard.html");
  const covered = suppressedFiles();
  const allows = Object.values(RULE_SETS.server).flatMap(
    (r) => (r.meta?.docs as { allow?: string[] } | undefined)?.allow ?? [],
  );
  const kept = (s: Source) => covered.has(s.file) || allows.some((suffix) => s.file.endsWith(suffix));
  const all = [
    ...filesUnder(join(COMPANION, "src"), ".ts").map((f) => source(f, "server")),
    ...filesUnder(join(REPO, "public", "js"), ".js").map((f) => source(f, "browser")),
    source(page, "browser", inlineScripts(readFileSync(page, "utf8"))),
    ...filesUnder(join(REPO, "extension", "src"), ".ts").map((f) => source(f, "extension")),
  ];
  return all.filter(kept);
}

export const lintSites = (sources: readonly Source[] = lintedSources()): Site[] => sources.flatMap(sitesIn);

const WORKER = new URL("./lintSitesWorker.mjs", import.meta.url);
const MAX_THREADS = 4;

/** lintSites over every source, dealt out to one thread a core. The same findings, in the same order. */
export async function allLintSites(): Promise<Site[]> {
  const sources = lintedSources();
  const threads = Math.min(MAX_THREADS, availableParallelism());
  const results = await Promise.all(
    Array.from({ length: threads }, (_, t) => {
      const mine = sources.filter((_source, i) => i % threads === t);
      return new Promise<Site[][]>((done, failed) => {
        const worker = new Worker(WORKER, { workerData: { lintSites: mine } });
        worker.once("message", done);
        worker.once("error", failed);
        worker.once("exit", (code) => failed(new Error(`lint thread ${t} exited with ${code}`)));
      });
    }),
  );
  return sources.flatMap((_source, i) => results[i % threads]![Math.floor(i / threads)]!);
}
