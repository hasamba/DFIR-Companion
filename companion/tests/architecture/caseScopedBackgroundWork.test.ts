// #1866 (item 1): a per-case background starter must run its work in a case scope.
//
// #1855 gave every case incarnation a generation. Work captures it (runInCaseScope) and a write is
// refused once that case is deleted or replaced. Work that NEVER captured one is refused only while
// no case.json exists — so it can still write into a same-id successor. Inside a /cases/:id request
// the case gate captures for you, and every timer, promise tail and job started there inherits it.
// The gaps are the places that start per-case work OUTSIDE such a request:
//
//   1. recurring timers (setInterval) — a sweep started at boot, with no case in scope;
//   2. boot/poll sweeps over listCases() — each case's work must carry the generation just listed;
//   3. mutating routes outside /cases/:id — the case id rides in the body, a job id, a chat command.
//
// This test is a registry of all three. A new one fails here until someone classifies it: either it
// touches no case (say why), or it scopes its per-case work (and the file shows the helper). The
// escape hatch is the ledger below, with a reason — not a weaker pattern.
//
// The scope helpers (storage/caseIncarnation.ts): runInCaseScope, runInGenerationScope,
// captureCaseScope. Per-case in-memory state uses storage/caseKeyedState.ts.
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const SRC = join(__dirname, "..", "..", "src");
const SCOPE_HELPER = /\b(runInCaseScope|runInGenerationScope|captureCaseScope)\(/;

function sources(dir = SRC): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sources(full));
    else if (name.endsWith(".ts") && !name.endsWith(".d.ts")) out.push(full);
  }
  return out;
}

/** Source without line comments and block comments, so prose never counts as a call. */
function code(file: string): string {
  return readFileSync(file, "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
}

const rel = (file: string) => relative(SRC, file).replace(/\\/g, "/");
const FILES = sources().map((file) => ({ path: rel(file), text: code(file) }));

// ── 1. Recurring timers ────────────────────────────────────────────────────────────────────────
// file → how many setInterval calls it holds, and whether a tick does per-case work. "per-case"
// entries must scope that work per case (the file must use a scope helper).
const INTERVALS: Record<string, { count: number; kind: "global" | "per-case"; why: string }> = {
  "analysis/operationalCapacity.ts": { count: 1, kind: "global", why: "capacity sampling; writes no case" },
  "auth/writerGuard.ts": {
    count: 1,
    kind: "global",
    why: "writer-lock heartbeat; touches the lock beside the cases root, no case folder (#2278)",
  },
  "composition/captureAnalysis.ts": {
    count: 1,
    kind: "per-case",
    why: "flush sweep: each buffer drains in runInGenerationScope (its own incarnation)",
  },
  "composition/enrichment.ts": {
    count: 1,
    kind: "per-case",
    why: "health poller: each pending case resumes in runInGenerationScope",
  },
  "composition/maintenanceTasks.ts": {
    count: 5,
    kind: "global",
    why:
      "session sweep, delivery-staging sweep, update check; integrity sweep: reads only; " +
      "demo reseed: CaseStore.withSeedSlot",
  },
  "composition/scheduledBackups.ts": {
    count: 1,
    kind: "per-case",
    why: "interval backup: runInCaseScope with the listed generation (#4351)",
  },
  "http/rateLimiter.ts": { count: 11, kind: "global", why: "in-memory limiter sweeps" },
  "http/httpsStartup.ts": { count: 1, kind: "global", why: "daily HTTPS certificate renewal check (#2285)" },
  "composition/veloTempArtifactSweep.ts": {
    count: 1,
    kind: "global",
    why: "daily temporary-artifact sweep (#3334): Velociraptor server + per-set registry beside the cases root, no case",
  },
  "integrations/mcp/mcpDelivery.ts": {
    count: 2,
    kind: "global",
    why: "keep-alive and progress of one delivery, inside the request that started it",
  },
  "live/wsGate.ts": { count: 1, kind: "global", why: "socket heartbeat" },
  "routes/mcp.ts": { count: 1, kind: "global", why: "heartbeat inside a /cases/:id request (gate-scoped)" },
};

// ── 2. listCases() sweeps in composition/ ──────────────────────────────────────────────────────
// A sweep that starts per-case work must pass the LISTED generation (generationOf) into the scope,
// so a case created between the listing and the work is not adopted.
const LIST_SWEEPS: Record<string, string> = {
  "composition/captureAnalysis.ts": "#2249 restart resume of stranded captures, with generationOf(listed)",
  "composition/cloudCollectRecovery.ts":
    "#2311 startup: running collections marked interrupted per case, in scope with generationOf(listed)",
  "composition/dropFolder.ts": "scanCaseDrops per case, in scope with generationOf(listed)",
  "composition/watsonVeloRecovery.ts":
    "Watson phase 3 startup: stranded launching proposals marked uncertain per case, in scope with generationOf(listed)",
  "composition/scheduledBackups.ts": "scheduled backup per case, in scope with generationOf(listed)",
  "composition/ungradedRecovery.ts":
    "#2891 startup: rows waiting for the content tagger re-graded per case, in scope with generationOf(listed)",
  "composition/socratesJobRunner.ts":
    "#2408 startup: unfinished SO-CRATES jobs resumed or marked interrupted, in scope with generationOf(listed)",
  "composition/veloMonitors.ts": "startup resume arms each monitor in scope with generationOf(listed)",
  "composition/veloHuntStatusTimers.ts": "startup resume arms each hunt poll with generationOf(listed)",
  "composition/runtimeStores.ts": "audit export lists case ids only; its writes are global (cursors)",
  "composition/huntPeerCases.ts":
    "#2670 lists case ids only, to pick which earlier hunts may feed a hunt case; starts no per-case work",
};
const LIST_SWEEPS_WITHOUT_GENERATION = new Set([
  "composition/runtimeStores.ts",
  "composition/huntPeerCases.ts",
]);

// ── 3. Mutating routes outside the /cases/:id gate ─────────────────────────────────────────────
// "global:" touches no case folder. "creates:" makes a new incarnation (it stamps a generation).
// "scoped:" writes to a case, so its file must use a scope helper.
const OUTSIDE_GATE_GLOBAL_PREFIXES = [
  "/auth/", // team-auth rows (global store), not case folders
  "/settings/",
  "/audit-export",
  "/importers",
  "/clickup/",
  "/jira/",
  "/misp/",
  "/notion/",
  "/servicenow/",
  "/timesketch/",
  "/iris/",
  "/enrichment/",
  "/kev",
  "/mcp/",
  "/notifications",
  "/server-sets", // the global server set store beside the cases root, no case folder
  "/client-profiles", // #2670 client profiles beside the cases root, no case folder
  "/hunt-library", // #4388 the hunt library file beside the cases root, no case folder
  "/cloud-accounts", // the global cloud account vault beside the cases root, no case folder (#2307)
  "/diagnostics/",
  "/system/",
  "/log-level",
  "/update-check/",
  "/tagger/",
  "/sigma/", // installed Sigma releases + disabled list (#2204): server data folder, no case
  "/bundles",
  "/dashboard-views",
  "/report-templates",
  "/templates",
  "/ioc-whitelist",
  "/nsrl/",
  "/tools/",
];
const OUTSIDE_GATE: Record<string, string> = {
  "post /cases": "creates: createCase stamps a new generation",
  "post /cases/seed-demo": "creates: withSeedSlot stamps a new generation",
  "post /cases/import/encrypted": "creates: restore stamps a fresh generation before publish",
  "post /cases/import/zip": "creates: restore stamps a fresh generation before publish",
  "post /captures": "scoped: runInCaseScope on the body case id, before the first await",
  "post /velociraptor/run": "scoped: runInCaseScope on the body case id (audit line)",
  "post /velociraptor/hunt": "scoped: runInCaseScope on the body case id (audit line)",
  "post /api/jobs/:id/resume": "scoped: the resumed run runs in its job's case scope",
  "post /api/jobs/:id/cancel": "global: aborts a job; writes nothing under a case itself",
  "post /integrations/slack/command": "scoped: captureCaseScope once the case guard passed",
  "post /integrations/teams/command": "scoped: captureCaseScope once the case guard passed",
  "post /integrations/telegram/command": "scoped: captureCaseScope once the case guard passed",
  "post /velociraptor/hunt-results": "global: reads hunt rows from the server; no case write",
  "post /velociraptor/clients/refresh": "global: one set's fleet inventory file beside the cases root",
  "post /velociraptor/reconnect": "global: client reconnect",
  "post /crowdstrike/siem/test":
    "global: Settings test of the NG-SIEM client; starts and cancels one Falcon job, no case read or write",
  "post /velociraptor/collect-host": "global: launches a server collection; no case write",
  "post /velociraptor/collect-results": "global: reads collection rows; no case write",
  "post /velociraptor/bundles/:id/time-scope-preview": "global: preview only",
  "put /velociraptor/bundles/:id/time-scope-param-names": "global: bundle settings",
  "post /ai-agent/runs":
    "scoped: runInCaseScope on the body case id; with none, a new sweep case (createCase stamps a generation)",
  "post /ai-agent/pack/check": "global: stages a pack in the AI-agent pack folder beside the cases root",
  "post /ai-agent/pack/install": "global: the AI-agent pack folder beside the cases root, no case",
  "post /ai-agent/pack/rollback": "global: the AI-agent pack folder beside the cases root, no case",
};

function mutatingRoutesOutsideGate(): { key: string; file: string }[] {
  const found: { key: string; file: string }[] = [];
  const route = /\bapp\.(post|put|patch|delete)\(\s*["'`]([^"'`]+)["'`]/g;
  for (const { path, text } of FILES) {
    for (const m of text.matchAll(route)) {
      if (m[2].startsWith("/cases/:id")) continue;
      found.push({ key: `${m[1]} ${m[2]}`, file: path });
    }
  }
  return found;
}

describe("per-case background starters run in a case scope (#1866)", () => {
  it("every setInterval is classified, and a per-case one scopes its work", () => {
    const actual = new Map<string, number>();
    for (const { path, text } of FILES) {
      const count = (text.match(/\bsetInterval\(/g) ?? []).length;
      if (count > 0) actual.set(path, count);
    }
    const problems: string[] = [];
    for (const [path, count] of actual) {
      const entry = INTERVALS[path];
      if (!entry) problems.push(`${path}: ${count} new setInterval — classify it in INTERVALS`);
      else if (entry.count !== count)
        problems.push(`${path}: ${count} setInterval, ledger says ${entry.count} — classify the change`);
      else if (entry.kind === "per-case" && !SCOPE_HELPER.test(FILES.find((f) => f.path === path)!.text))
        problems.push(`${path}: per-case interval, but the file uses no case-scope helper`);
    }
    for (const path of Object.keys(INTERVALS))
      if (!actual.has(path)) problems.push(`${path}: no setInterval any more — drop the ledger entry`);
    expect(problems).toEqual([]);
  });

  it("every listCases() sweep in composition/ passes the listed generation into its scope", () => {
    const problems: string[] = [];
    const sweeping = FILES.filter((f) => f.path.startsWith("composition/") && /\.listCases\(\)/.test(f.text));
    for (const { path, text } of sweeping) {
      if (!LIST_SWEEPS[path]) {
        problems.push(`${path}: new listCases() sweep — scope each case with generationOf(listed)`);
        continue;
      }
      if (LIST_SWEEPS_WITHOUT_GENERATION.has(path)) continue;
      if (!/\bgenerationOf\(/.test(text) || !SCOPE_HELPER.test(text))
        problems.push(`${path}: sweeps listCases() but does not scope with the listed generation`);
    }
    for (const path of Object.keys(LIST_SWEEPS))
      if (!sweeping.some((f) => f.path === path))
        problems.push(`${path}: no sweep any more — drop the entry`);
    expect(problems).toEqual([]);
  });

  it("every mutating route outside /cases/:id is classified, and a scoped one uses a helper", () => {
    const problems: string[] = [];
    const routes = mutatingRoutesOutsideGate();
    for (const { key, file } of routes) {
      const path = key.slice(key.indexOf(" ") + 1);
      if (OUTSIDE_GATE_GLOBAL_PREFIXES.some((prefix) => path.startsWith(prefix)) && !OUTSIDE_GATE[key])
        continue;
      const why = OUTSIDE_GATE[key];
      if (!why) {
        problems.push(`${key} (${file}): outside the case gate — classify it in OUTSIDE_GATE`);
        continue;
      }
      if (why.startsWith("scoped:") && !SCOPE_HELPER.test(FILES.find((f) => f.path === file)!.text))
        problems.push(`${key} (${file}): classified scoped, but the file uses no case-scope helper`);
    }
    for (const key of Object.keys(OUTSIDE_GATE))
      if (!routes.some((r) => r.key === key))
        problems.push(`${key}: no such route any more — drop the entry`);
    expect(problems).toEqual([]);
  });

  it("the scan itself sees the routes it must (guards against a regex that matches nothing)", () => {
    const keys = mutatingRoutesOutsideGate().map((r) => r.key);
    expect(keys).toContain("post /captures");
    expect(keys).toContain("post /integrations/slack/command");
    expect(keys).toContain("post /velociraptor/run");
  });
});
