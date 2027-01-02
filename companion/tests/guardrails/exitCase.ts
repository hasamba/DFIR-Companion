// The seeded case and the drive over the route inventory that anonExits.test.ts and secretExits.test.ts
// share: every route is asked, so a new exit is used the day its route exists.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { pollFor } from "../helpers/poll.js";
import type { ExitServer, Stub } from "./exitHarness.js";
import type { Method } from "./routeInputHarness.js";

export const CASE = "exits";

// Invented people and machines, on words no route or prompt of the product uses.
export const SECRET = ["Wq7", "kiloTango9"].join("!");
export const CANARIES: Readonly<Record<string, string>> = {
  user: "peggy",
  host: "ACME-WKS-tango",
  domain: "initech.local",
  ip: "10.77.66.55",
  password: SECRET,
};

const AT = "2026-05-14T12:00:00Z";
/** Days apart, so the timeline has gaps for the gap analysis to work on. */
const at = (i: number) => `2026-05-${14 + i * 4}T12:00:00Z`;
const LINES = [
  `An account was successfully logged on. Account: INITECH\\peggy Source Network Address: ${CANARIES.ip}`,
  `Process Create: net user peggy ${SECRET} /add on ${CANARIES.host}.${CANARIES.domain}`,
  `Mail to peggy@${CANARIES.domain} from ${CANARIES.host}: C:\\Users\\peggy\\Downloads\\invoice.docm`,
];

export async function seedCase(server: ExitServer, caseId: string = CASE): Promise<void> {
  await server.ask("post", "/cases", { caseId, name: "n", investigator: "alice", aiProvider: null });
  await server.ask("post", `/cases/${caseId}/ai-control`, { enabled: true, includeNotebook: true });
  const state = {
    ...emptyState(caseId),
    forensicTimeline: LINES.map((description, i) => ({
      id: `e${i + 1}`,
      timestamp: at(i),
      description,
      severity: "High",
      mitreTechniques: ["T1078"],
      relatedFindingIds: ["f1"],
      sourceScreenshots: [],
      asset: `${CANARIES.host}.${CANARIES.domain}`,
    })),
    findings: [
      {
        id: "f1",
        severity: "High",
        title: `Logon by INITECH\\peggy on ${CANARIES.host}`,
        description: LINES.join(" "),
        relatedIocs: ["i1"],
        mitreTechniques: ["T1078"],
        sourceScreenshots: [],
        firstSeen: AT,
        lastUpdated: AT,
        status: "open",
      },
    ],
    iocs: [
      { id: "i1", type: "ip", value: CANARIES.ip, firstSeen: AT },
      { id: "i2", type: "domain", value: `${CANARIES.host}.${CANARIES.domain}`, firstSeen: AT },
    ],
    keyQuestions: [
      { id: "q1", question: `What did peggy do on ${CANARIES.host}?`, status: "open", answer: "" },
    ],
    attackerPath: LINES[0],
    lastSummary: LINES[1],
  };
  // The server may be creating the same database at this moment, and SQLite refuses the second one at once.
  const store = new StateStore(new CaseStore(server.casesRoot));
  await pollFor("the case database to be free for the seed", () =>
    store.save(state as never).then(
      () => true,
      (err: unknown) => {
        if (/database is locked/.test(String(err))) return null;
        throw err;
      },
    ),
  );
  const note = { text: `peggy said ${LINES[1]}`, title: "peggy", body: LINES[1] };
  await server.ask("post", `/cases/${caseId}/notebook`, note);
  await server.ask("post", `/cases/${caseId}/hypotheses`, { ...note, statement: LINES[0] });
  await server.ask("post", `/cases/${caseId}/comments`, { ...note, targetType: "event", targetId: "e1" });
}

const INVENTORY = new URL("../architecture/route-inventory.json", import.meta.url);

/** Every route of the server as recorded by routeInventory.test.ts, as [method, pattern]. */
export function allRoutes(): [Method, string][] {
  const { stack } = JSON.parse(readFileSync(INVENTORY, "utf8")) as { stack: string[] };
  return stack.flatMap((entry) => {
    const [, verb, paths] = /^ROUTE (GET|POST|PUT|PATCH|DELETE) (.+)$/.exec(entry) ?? [];
    return verb ? paths.split(",").map((p): [Method, string] => [verb.toLowerCase() as Method, p]) : [];
  });
}

/** Writing routes the drive does not ask, each with why. A pattern that matches no route fails the test. */
export const NOT_ASKED: readonly [RegExp, string][] = [
  [/^\/settings\//, "writes the server's settings, which would replace the ones the test set"],
  [/^\/auth\/|password|\/lock$|\/unlock$/, "locks the seeded case or the server"],
  [/\/(delete|archive|restore|restore-backup)$|\/cases\/seed-demo/, "removes or replaces the seeded case"],
  [/-login$|^\/mcp\/discover$/, "starts the analyst's own command-line tools on this machine"],
  [/\/sigma\/regrade$/, "re-grades the case against the whole Sigma corpus: slow, and no outgoing call"],
  [/\/import-(?!csv$|log$)[a-z0-9-]+$/, "the /import handler with the format forced; /import is asked"],
];

const PARAMS: Readonly<Record<string, string>> = {
  eid: "e1",
  eventId: "e1",
  findingId: "f1",
  qid: "q1",
  file: "report.md",
};

export const concrete = (pattern: string, caseId: string = CASE): string =>
  pattern
    .replace(/\(([^)]*)\)/g, "")
    .replace(/:([A-Za-z]+)/g, (_m, name: string) => (name === "id" ? caseId : (PARAMS[name] ?? "x1")))
    .replace(/\*/g, "x1");

/** Fields handlers read, filled so the most routes get past their own validation. */
export const BODY = {
  question: "what did peggy do",
  message: `what did peggy do on ${CANARIES.host}`,
  text: "what did peggy do",
  query: "peggy",
  request: "find logons by peggy",
  description: LINES[0],
  minSeverity: "Low",
  techniqueId: "T1078",
  kind: "event",
  ref: "e1",
  action: "synthesis",
  eventIds: ["e1"],
  findingId: "f1",
  ids: ["e1"],
  title: "peggy",
  name: "peggy",
  type: "ip",
  value: CANARIES.ip,
  labels: ["x"],
  csv: "time,host,user\n2026-05-14T12:00:00Z,ACME-WKS-tango,peggy\n",
  filename: "seed.log",
  enabled: true,
};

const READS_AT_ONCE = 6;

/**
 * Ask every route: the writes first, then the reads. With `atOnce` 1 each write that reached a model has its
 * jobs ended before the next one; a drive that does not need that order asks several at once.
 */
export async function askEveryRoute(server: ExitServer, stub: Stub, atOnce = 1): Promise<void> {
  const routes = allRoutes();
  const star = { eventId: "e1", label: "starred", add: true };
  await server.ask("post", `/cases/${CASE}/super-timeline/label`, star);
  const writes = routes.filter(
    ([method, path]) => method !== "get" && method !== "delete" && !NOT_ASKED.some(([re]) => re.test(path)),
  );
  // A case may ask the model 20 times a minute, so a refused route is asked again on a fresh case.
  let refused = await askWrites(server, stub, writes, CASE, atOnce);
  for (let i = 2; refused.length > 0 && i <= 4; i++) {
    await seedCase(server, `${CASE}${i}`);
    refused = await askWrites(server, stub, refused, `${CASE}${i}`, atOnce);
  }
  // Reads change nothing another read depends on, so they are asked side by side.
  const reads = routes.filter(([method]) => method === "get");
  const reader = async () => {
    for (let route = reads.shift(); route; route = reads.shift()) await server.ask("get", concrete(route[1]));
  };
  await Promise.all(Array.from({ length: READS_AT_ONCE }, reader));
}

/** Ask the writing routes of one case; returns those the rate limit refused. */
async function askWrites(
  server: ExitServer,
  stub: Stub,
  routes: [Method, string][],
  caseId: string,
  atOnce: number,
): Promise<[Method, string][]> {
  const refused: [Method, string][] = [];
  const queue = [...routes];
  const worker = async () => {
    for (let route = queue.shift(); route; route = queue.shift()) {
      const [method, path] = route;
      const before = stub.sent.length;
      const { status } = await server.ask(method, concrete(path, caseId), BODY);
      if (status === 429) refused.push(route);
      const startsWork = stub.sent.length > before || /synth|second|watson|\/import$|jev|deep/.test(path);
      if (atOnce === 1 && startsWork) await server.idle(caseId);
    }
  };
  await Promise.all(Array.from({ length: atOnce }, worker));
  await server.idle(caseId);
  return refused;
}

const SRC = join(import.meta.dirname, "..", "..", "src");
const CALLS = /\b(?:callAiJson|analyzeRestored|converseRestored)\(/;

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sources(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : [],
  );
}

export function sourceFiles(): { file: string; text: string }[] {
  return sources(SRC).map((f) => ({
    file: f.slice(SRC.length + 1).replace(/\\/g, "/"),
    text: readFileSync(f, "utf8"),
  }));
}

export const callsTheAi = (text: string): boolean => CALLS.test(text);
