// Load the Athar rule set (#3168): the bundled, pinned copy in data/athar-rules, or the folder
// DFIR_ATHAR_RULES_DIR names. The override wins only when it holds at least one valid rule; a missing
// or empty folder logs a warning naming it and falls back to the bundled copy. A rule that fails to
// parse is skipped and logged by file name — one bad rule never stops the others.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseRule } from "./ruleParse.js";
import type { AtharRule, AtharRuleSet } from "./types.js";

export const ATHAR_REPO_URL = "https://github.com/Athar-HQ/Athar";
export const DRL_NAME = "Detection Rule License 1.1";
export const DRL_URL = `${ATHAR_REPO_URL}/blob/main/LICENSE.Detection.Rules.md`;
const SOURCE_LINE = /^#\s*Athar upstream commit:\s*([0-9a-f]{40})\s*\(\d{4}-\d{2}-\d{2}\)/m;
const MAX_RULE_FILES = 5000;
const MAX_RULE_BYTES = 256 * 1024;

export interface RuleLog {
  warn(msg: string): void;
  info?(msg: string): void;
}

function isDir(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/** The bundled rule folder (holds `rules/`), next to the source tree or the packaged binary. */
export function bundledAtharDir(): string | undefined {
  const dirs: string[] = [];
  try {
    dirs.push(fileURLToPath(new URL("../../../data/athar-rules", import.meta.url)));
  } catch {
    // import.meta.url unavailable (some bundlers)
  }
  try {
    dirs.push(join(dirname(process.execPath), "data", "athar-rules"));
  } catch {
    // ignore
  }
  return dirs.find((d) => isDir(join(d, "rules")));
}

/** The pinned upstream commit recorded in the bundle's SOURCE file. */
export function bundledCommit(dir: string): string | undefined {
  try {
    return SOURCE_LINE.exec(readFileSync(join(dir, "SOURCE"), "utf8"))?.[1];
  } catch {
    return undefined;
  }
}

function listRuleFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const name of readdirSync(d).sort()) {
      if (out.length >= MAX_RULE_FILES) return;
      const p = join(d, name);
      if (isDir(p)) walk(p);
      else if (/\.ya?ml$/i.test(name)) out.push(p);
    }
  };
  walk(root);
  return out;
}

/** Load every rule file under `root`. */
export function loadRuleDir(root: string, origin: "bundled" | "override", commit?: string): AtharRuleSet {
  const bundled = origin === "bundled";
  const urlBase = bundled && commit ? `${ATHAR_REPO_URL}/blob/${commit}/rules/` : undefined;
  const rules: AtharRule[] = [];
  const skipped: AtharRuleSet["skipped"] = [];
  const activeOnly: string[] = [];
  for (const file of listRuleFiles(root)) {
    const path = relative(root, file).split(sep).join("/");
    let text: string;
    try {
      if (statSync(file).size > MAX_RULE_BYTES) {
        skipped.push({ path, reason: "file is too large" });
        continue;
      }
      text = readFileSync(file, "utf8");
    } catch (err) {
      skipped.push({ path, reason: (err as Error).message });
      continue;
    }
    const r = parseRule(text, path, { bundled, urlBase });
    if (r.kind === "rule") {
      // One rule id, one rule: a second file with the same id is a copy, not a second opinion.
      const dup = rules.find((x) => x.id === r.rule.id);
      if (dup) skipped.push({ path, reason: `same rule id as ${dup.path}` });
      else rules.push(r.rule);
    } else if (r.kind === "active") activeOnly.push(path);
    else skipped.push({ path, reason: r.reason });
  }
  return { rules, origin, dir: root, commit, skipped, activeOnly };
}

function logSet(set: AtharRuleSet, log: RuleLog): void {
  for (const s of set.skipped) log.warn(`Athar rules: skipped ${s.path} — ${s.reason}`);
  log.info?.(
    `Athar rules: ${set.rules.length} loaded from ${set.origin === "bundled" ? "the bundled set" : set.dir}` +
      ` (${set.activeOnly.length} need an active request and are left out, ${set.skipped.length} skipped)`,
  );
}

/** Load the rules the companion runs: the override folder when valid, else the bundled copy. */
export function loadAtharRules(
  env: NodeJS.ProcessEnv,
  log: RuleLog,
  bundledDir: string | undefined = bundledAtharDir(),
): AtharRuleSet {
  const override = env.DFIR_ATHAR_RULES_DIR?.trim();
  if (override) {
    if (!existsSync(override) || !isDir(override)) {
      log.warn(`Athar rules: DFIR_ATHAR_RULES_DIR folder ${override} is missing — using the bundled rules`);
    } else {
      const set = loadRuleDir(override, "override");
      if (set.rules.length) {
        logSet(set, log);
        return set;
      }
      for (const s of set.skipped) log.warn(`Athar rules: skipped ${s.path} — ${s.reason}`);
      log.warn(
        `Athar rules: DFIR_ATHAR_RULES_DIR folder ${override} holds no valid rule — using the bundled rules`,
      );
    }
  }
  if (!bundledDir) {
    log.warn("Athar rules: the bundled rule folder is missing — service fingerprinting is off");
    return { rules: [], origin: "bundled", dir: "", skipped: [], activeOnly: [] };
  }
  const set = loadRuleDir(join(bundledDir, "rules"), "bundled", bundledCommit(bundledDir));
  logSet(set, log);
  return set;
}
