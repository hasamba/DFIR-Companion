// The case decisionSurfaces.test.ts renders: one uniquely named item per analyst decision, and the
// request that takes that decision.
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { pollFor } from "../helpers/poll.js";
import type { ExitServer } from "./exitHarness.js";
import type { Method } from "./routeInputHarness.js";

export const CASE = "decisions";

export interface Decision {
  /** Whether a surface's text shows the marked item. The text is lower-cased. */
  readonly shows: (text: string) => boolean;
  /** The analyst's request(s), relative to the case. */
  readonly take: readonly (readonly [Method, string, object])[];
  /** The projection's side file this decision is stored in (FILTERED_STATE_SIDE_FILES). */
  readonly file?: string;
}

/** Text that belongs to the marked item and to nothing else in the case. */
const text = (marker: string) => (body: string) => body.includes(marker.toLowerCase());

/**
 * An ENTRY of a host list: a Markdown table row, a JSON asset, or a prompt line. Event rows keep the
 * host name as the evidence recorded it, so the bare name says nothing about an asset decision.
 */
const hostEntry = (name: string) => {
  const n = name.toLowerCase();
  const entry = new RegExp(
    `\\| ${n} \\| host \\||"name":"${n}","type":"host"|- ${n} \\(host\\)|<td>${n}</td>\\s*<td>host</td>`,
  );
  return (body: string) => entry.test(body);
};

const mark = (kind: string, ref: string) =>
  ["post", "/false-positive", { kind, ref, reason: "authorized-test" }] as const;

export const DECISIONS: Readonly<Record<string, Decision>> = {
  "false-positive event": {
    shows: text("marker-fpevent"),
    take: [mark("event", "e-fpevent")],
    file: "false-positive.json",
  },
  "false-positive finding": {
    shows: text("marker-fpfinding"),
    take: [mark("finding", "marker-fpfinding lead")],
    file: "false-positive.json",
  },
  "false-positive IOC": {
    shows: text("alpha.evil.example"),
    take: [mark("ioc", "alpha.evil.example")],
    file: "false-positive.json",
  },
  "out-of-scope event": {
    shows: text("marker-scope"),
    take: [["post", "/scope", { start: "2026-05-01T00:00:00Z", end: "2026-06-01T00:00:00Z" }]],
    file: "scope.json",
  },
  "out-of-scope finding": { shows: text("marker-oldfinding"), take: [], file: "scope.json" },
  "out-of-scope IOC": { shows: text("bravo.evil.example"), take: [], file: "scope.json" },
  "excluded IOC": {
    shows: text("charlie.evil.example"),
    take: [["post", "/ioc-exclude", { match: "exact", pattern: "charlie.evil.example" }]],
  },
  "removed asset": {
    shows: hostEntry("ACME-WKS-echo"),
    take: [["delete", "/asset-overrides/assets/host%3Aacme-wks-echo", {}]],
  },
  "renamed asset": {
    shows: hostEntry("ACME-WKS-foxtrot"),
    take: [["put", "/asset-overrides/assets/host%3Aacme-wks-foxtrot", { name: "ACME-WKS-juliet" }]],
  },
  "restored severity": {
    // The row of the capped finding still calls it Low.
    shows: (body) => /\blow\b[^\n]{0,80}marker-sevcap|marker-sevcap[^\n]{0,80}\blow\b/.test(body),
    take: [["post", "/findings/f-zsevcap/severity-restore", {}]],
  },
  "overridden outcome": {
    shows: (body) => /execution[^a-z\n]{0,6}observed/.test(body),
    take: [["patch", "/findings/f-zoutcome/outcome", { execution: "not-observed" }]],
    file: "finding-outcome.json",
  },
  "merged host": {
    shows: hostEntry("ACME-WKS-golf"),
    take: [["post", "/host-duplicates/merge", { canonical: "acme-wks-hotel", other: "acme-wks-golf" }]],
  },
};

interface Item {
  readonly id: string;
  readonly text: string;
  readonly at?: string;
  readonly host?: string;
  readonly ioc?: string;
  readonly finding?: string;
  readonly provenance?: string;
  /** Fields of the finding that differ from the others'. */
  readonly extra?: Readonly<Record<string, unknown>>;
}

/** Every item has its own event and finding, so hiding one hides nothing else. */
const ITEMS: readonly Item[] = [
  {
    id: "zsevcap",
    text: "marker-sevcap",
    extra: { severity: "Low", severityCap: { from: "Critical", to: "Low", gates: ["refutation"] } },
  },
  { id: "zoutcome", text: "marker-outcome", extra: { execution: "observed" } },
  { id: "zdismissed", text: "marker-dismissed", extra: { status: "dismissed" } },
  { id: "zclaimed", text: "beacon three", ioc: "delta.evil.example", provenance: "client-reported" },
  { id: "fpevent", text: "marker-fpevent", finding: "first lead" },
  { id: "fpfinding", text: "cleared lead", finding: "marker-fpfinding lead" },
  { id: "fpioc", text: "beacon one", ioc: "alpha.evil.example" },
  {
    id: "scope",
    text: "marker-scope",
    finding: "marker-oldfinding lead",
    at: "2025-01-05T10:00:00Z",
    ioc: "bravo.evil.example",
  },
  { id: "excluded", text: "beacon two", ioc: "charlie.evil.example" },
  { id: "echo", text: "service installed", host: "ACME-WKS-echo" },
  { id: "foxtrot", text: "task registered", host: "ACME-WKS-foxtrot" },
  { id: "golf", text: "driver loaded", host: "ACME-WKS-golf" },
  { id: "hotel", text: "account created", host: "ACME-WKS-hotel" },
  { id: "kept", text: "marker-kept" },
];

export async function seedDecisionCase(server: ExitServer): Promise<void> {
  await server.ask("post", "/cases", { caseId: CASE, name: "n", investigator: "alice", aiProvider: null });
  const at = (i: number) => `2026-05-14T1${i % 10}:0${Math.floor(i / 10)}:00Z`;
  const state = {
    ...emptyState(CASE),
    forensicTimeline: ITEMS.map((item, i) => ({
      id: `e-${item.id}`,
      timestamp: item.at ?? at(i),
      description: `Process Create: ${item.text}`,
      severity: "Critical",
      mitreTechniques: ["T1059"],
      relatedFindingIds: [`f-${item.id}`],
      sourceScreenshots: [],
      asset: item.host ?? "ACME-WKS-tango",
    })),
    findings: ITEMS.map((item, i) => ({
      id: `f-${item.id}`,
      severity: "Critical",
      title: item.finding ?? `${item.text} lead`,
      description: "Seen in the log.",
      relatedIocs: item.ioc ? [`i-${item.id}`] : [],
      mitreTechniques: ["T1059"],
      sourceScreenshots: [],
      firstSeen: item.at ?? at(i),
      lastUpdated: item.at ?? at(i),
      status: "open",
      ...item.extra,
    })),
    iocs: ITEMS.flatMap((item) =>
      item.ioc
        ? [
            {
              id: `i-${item.id}`,
              type: "domain",
              value: item.ioc,
              firstSeen: item.at ?? at(0),
              ...(item.provenance ? { provenance: item.provenance } : {}),
            },
          ]
        : [],
    ),
  };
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
  // What some AI actions need before they have anything to ask.
  await server.ask("post", `/cases/${CASE}/hypotheses`, { title: "alpha", statement: "alpha" });
  await server.ask("post", `/cases/${CASE}/tags`, {
    targetType: "event",
    targetId: "e-kept",
    label: "starred",
  });
}
