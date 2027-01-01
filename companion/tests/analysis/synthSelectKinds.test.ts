import { describe, it, expect, afterEach, vi } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { buildSynthesisPrompt } from "../../src/analysis/ai/synthesisPrompt.js";
import { selectSynthesisEventsAnnotated } from "../../src/analysis/synthSelect.js";
import { findBusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import { hourSpread } from "../../src/analysis/synthHourSpread.js";
import { kindReader, seatKinds, KIND_SEAT_SHARE, type KindSeats } from "../../src/analysis/synthSeatKinds.js";
import type { SelectionClass } from "../../src/analysis/ai/synthSelectClass.js";
import { LEGACY_UPGRADE_IMPORTER } from "../../src/analysis/canonicalEvent.js";
import { parseK8sAudit } from "../../src/analysis/k8sAuditImport.js";
import { stampLabelAddresses } from "../../src/analysis/labelAddressStamp.js";
import { isCloudOnlyCase } from "../../src/analysis/cloudOnlyCase.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #4294: a single Medium or High row that proves an attack step got no prompt line when thousands of
// rows of a few other kinds took every seat.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

// Letters, not digits: burst grouping folds numbers.
const word = (i: number): string =>
  [i % 26, Math.floor(i / 26) % 26, Math.floor(i / 676) % 26]
    .map((n) => String.fromCharCode(97 + n))
    .join("");

interface Extra extends Partial<ForensicEvent> {
  type?: string;
  op?: string;
  importer?: string;
  source?: string;
}

function ev(id: string, ms: number, severity: Severity, extra: Extra = {}): ForensicEvent {
  const { type, op, importer = "test", source = "test-log", ...rest } = extra;
  return {
    id,
    timestamp: new Date(BASE + ms).toISOString(),
    description: `Activity ${id.replace(/\d+/g, (n) => word(Number(n)))}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(type
      ? {
          canonical: {
            schemaVersion: 1,
            event: { category: "other", type, ...(op ? { action: op } : {}) },
            evidence: { rawRecords: [{ source, locator: "record:1" }] },
            producer: { importer, parserVersion: "1", mappingVersion: "test" },
          } as unknown as ForensicEvent["canonical"],
        }
      : {}),
    ...rest,
  };
}

const HOSTS = ["host-01", "host-02", "host-03"];

/** Two flooding kinds of High rows in one hour, and Medium web probes over 5.5 hours. */
function flood(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  const web = { type: "web-request", mitreTechniques: ["T1190"] };
  for (let i = 0; i < 2000; i++)
    out.push(ev(`inject-${i}`, i * 1_500, "High", { ...web, asset: HOSTS[i % 3] }));
  for (let i = 0; i < 400; i++)
    out.push(ev(`run-${i}`, i * 8_000, "High", { type: "process-start", mitreTechniques: ["T1059"] }));
  for (let i = 0; i < 1000; i++) out.push(ev(`probe-${i}`, i * 19_800 + 700, "Medium", { ...web }));
  return out;
}

const singles = (): ForensicEvent[] => [
  ev("scan", 40 * MINUTE, "Medium", { type: "port-scan-summary" }),
  ev("backup", 41 * MINUTE, "Medium", { type: "web-request", mitreTechniques: ["T1190", "T1552.001"] }),
  ev("secret", 42 * MINUTE, "Medium", { type: "vault-read", op: "secretget" }),
  ev("keys", 43 * MINUTE, "High", { type: "key-listing", mitreTechniques: ["T1552"] }),
  ev("mailbox", 44 * MINUTE, "High", { type: "mailbox-read", mitreTechniques: ["T1114.002"] }),
];
const SINGLE_IDS = singles().map((e) => e.id);

const timeline = (events: ForensicEvent[], pinned: ReadonlySet<string> = new Set()) =>
  createTimelineSelection({ ...emptyState("c4294"), forensicTimeline: events }, events, undefined, pinned);

const ids = (events: readonly ForensicEvent[]): string[] => events.map((e) => e.id);

const kindSeats = (shown: readonly ForensicEvent[] = []): KindSeats => ({
  ...kindReader(),
  membersOf: () => 1,
  shown,
  completions: new Map(),
});

const spreadOf = (events: readonly ForensicEvent[]) =>
  hourSpread({ events, membersOf: new Map(), hostOf: (raw) => raw.toLowerCase() });

const context = { opts: {}, getKevCatalog: async () => undefined };
const promptFor = async (events: ForensicEvent[]): Promise<string> =>
  (
    await buildSynthesisPrompt(context as never, {
      caseId: "c4294",
      state: { ...emptyState("c4294"), forensicTimeline: events },
      scope: { start: null, end: null },
      markers: [],
      inWindowEvents: events,
      scopedEvents: events,
      observationsBlock: "",
      notebookBlock: "",
      analystHypothesesBlock: "",
      refutedHypothesesBlock: "",
      priorHuntsBlock: "",
      playbookProgressBlock: "",
      incidentTypeBlock: "",
    })
  ).userPrompt;

afterEach(() => vi.unstubAllEnvs());

describe("a row that is the only one showing its evidence gets a line (#4294)", () => {
  const events = [...flood(), ...singles()];

  it.each([600, 400])("each single row is sent at %i rows", (cap) => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const t = timeline(events);
    t.fitTo(cap);
    expect(t.promptEvents).toHaveLength(cap);
    expect(ids(t.promptEvents)).toEqual(expect.arrayContaining(SINGLE_IDS));
    for (const id of SINGLE_IDS) {
      expect(t.selection.classOf.get(id)).toBe("kind");
      const row = t.promptEvents.find((e) => e.id === id)!;
      expect(t.renderEvent(row).startsWith(`[${id}]`)).toBe(true);
    }
    expect(t.selection.counts.kind).toBeGreaterThanOrEqual(SINGLE_IDS.length);
  });

  it("is in the built prompt after the token budget trims the timeline", async () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    vi.stubEnv("DFIR_AI_CONTEXT_TOKENS", "40000");
    const prompt = await promptFor([...flood(), singles()[0]]);
    expect(prompt.match(/^~?\[(?:inject|run|probe)-\d+\]/gm)!.length).toBeLessThan(599);
    expect(prompt).toMatch(/^\[scan\] /m);
  });

  it("many technique combinations of one event type do not use up the seats", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "60");
    const techniques = ["T1003", "T1005", "T1007", "T1012", "T1016"];
    const combos = Array.from({ length: 31 }, (_, i) =>
      ev(`combo-${i}`, 30 * MINUTE + i * 1_000, "Medium", {
        type: "process-start",
        mitreTechniques: techniques.filter((_t, bit) => (i + 1) & (1 << bit)),
      }),
    );
    // Three scan rows: more underlying events than any one combination.
    const scans = [0, 1, 2].map((i) =>
      ev(`scan-${i}`, (2 + i) * HOUR, "Medium", { type: "port-scan-summary" }),
    );
    const t = timeline([...flood(), ...combos, ...scans]);
    expect(31).toBeGreaterThan(Math.floor(60 * KIND_SEAT_SHARE));
    expect(t.promptEvents.filter((e) => e.id.startsWith("scan"))).toHaveLength(1);
    const shown = new Set(t.promptEvents.flatMap((e) => e.mitreTechniques));
    expect([...shown]).toEqual(expect.arrayContaining(techniques));
    expect(t.selection.counts.kind).toBeLessThanOrEqual(6);
  });

  it("takes no more than its share of the rows", () => {
    const many = Array.from({ length: 80 }, (_, i) =>
      ev(`odd-${i}`, 40 * MINUTE + i * 1_000, "Medium", { type: `odd-${word(i)}` }),
    );
    const pool = [...flood(), ...many];
    const out = selectSynthesisEventsAnnotated(pool, 100, undefined, [], { kinds: kindSeats() });
    expect(out.counts.kind).toBe(Math.floor(100 * KIND_SEAT_SHARE));
    expect(out.events).toHaveLength(100);
  });

  it("a pinned row already shows its kind", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const scan = (id: string, ms: number) => ev(id, ms, "Medium", { type: "port-scan-summary" });
    const t = timeline([...flood(), scan("scan-a", HOUR), scan("scan-b", 3 * HOUR)], new Set(["scan-a"]));
    expect(t.selection.classOf.get("scan-b")).not.toBe("kind");
  });

  it("a grouped row shows its kind", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const same = Array.from({ length: 5 }, (_, i) =>
      ev(`sweep-${i}`, 40 * MINUTE + i * 1_000, "Medium", {
        type: "port-scan-summary",
        description: "Port sweep seen",
      }),
    );
    const t = timeline([...flood(), ...same]);
    const sent = t.promptEvents.filter((e) => e.id.startsWith("sweep"));
    expect(sent).toHaveLength(1);
    expect(t.grouping.memberIdsByRepresentative.get(sent[0].id)).toHaveLength(5);
  });
});

describe("what makes a row's kind and evidence units (#4294)", () => {
  const { kindOf, unitsOf } = kindReader();

  it("web rows with different payloads are one kind, a served file is another", () => {
    const [a, b] = flood();
    const served = singles()[1];
    expect(kindOf(a)).toBe(kindOf(b));
    expect(unitsOf(a)).toEqual(["web-request|t1190"]);
    expect(kindOf(served)).not.toBe(kindOf({ ...a, severity: "Medium" }));
    expect(unitsOf(served)).toContain("web-request|t1552.001");
  });

  it("a named rule is the unit", () => {
    const row = ev("r", 0, "High", { description: "YARA: OddRule in a file" });
    expect(unitsOf(row)).toEqual(["rule:oddrule"]);
  });

  it("a row with no rule, technique or importer type has none", () => {
    expect(unitsOf(ev("plain", 0, "High"))).toEqual([]);
    const legacy = ev("old", 0, "High", { type: "observation", importer: LEGACY_UPGRADE_IMPORTER });
    expect(unitsOf(legacy)).toEqual([]);
    expect(unitsOf({ ...legacy, id: "old-tagged", mitreTechniques: ["T1059"] })).toEqual(["|t1059"]);
  });
});

describe("the other seats keep their places (#4294)", () => {
  const cloud = (id: string, ms: number, severity: Severity, op: string) =>
    ev(id, ms, severity, { type: "directory-change", op, source: "m365-ual" });
  const rows = [
    ...flood(),
    ...singles(),
    ...Array.from({ length: 20 }, (_, i) => ev(`crit-${i}`, i * 15 * MINUTE + 5_000, "Critical")),
    ...Array.from({ length: 8 }, (_, i) => cloud(`op-${i}`, 3 * HOUR + i * MINUTE, "Low", `Op ${word(i)}`)),
    ...Array.from({ length: 6 }, (_, i) =>
      ev(`late-${i}`, (6 + i) * HOUR, "High", { asset: HOSTS[i % 3], type: "logon-event" }),
    ),
    ...Array.from({ length: 5 }, (_, i) => ev(`quiet-${i}`, 5 * HOUR + i * MINUTE, "Low")),
  ];
  const commands = rows.filter((e) => e.id.startsWith("quiet")).map((event) => ({ event, shadowedBy: [] }));
  const run = (cap: number, kinds?: KindSeats, pool: ForensicEvent[] = rows) =>
    selectSynthesisEventsAnnotated(pool, cap, undefined, commands, {
      busyPeriod: findBusyPeriod(pool),
      spread: spreadOf(pool),
      kinds,
    });

  it.each([1_000, 600, 200])("protected seats and hour lines are unchanged at %i rows", (cap) => {
    const before = run(cap);
    const after = run(cap, kindSeats());
    expect(after.events).toHaveLength(before.events.length);
    expect(after.counts.kind).toBeGreaterThan(0);
    for (const cls of ["earliest", "command", "operation", "signin"] as const) {
      const of = (s: typeof before) => ids(s.events.filter((e) => s.classOf.get(e.id) === cls));
      expect(of(after)).toEqual(of(before));
    }
    const critical = (s: typeof before) => ids(s.events.filter((e) => e.severity === "Critical"));
    expect(critical(after)).toEqual(critical(before));
    const hours = (s: typeof before) =>
      new Set(
        s.events
          .filter((e) => e.severity === "High" || e.severity === "Critical")
          .map((e) => `${Math.floor(Date.parse(e.timestamp) / HOUR)}|${e.asset ?? ""}`),
      );
    for (const h of hours(before)) expect(hours(after)).toContain(h);
  });

  it("keeps the earliest rows above Info (#4052), also when they are the most repeated", () => {
    const probe = (id: string, ms: number) =>
      ev(id, ms, "Medium", { type: "web-request", mitreTechniques: ["T1190"] });
    // 30 Info rows take the "earliest" seats, so the first Medium rows are seated by the fills.
    const pool = [
      ...Array.from({ length: 30 }, (_, i) => ev(`older-${i}`, i * 100 - HOUR, "Info")),
      ...Array.from({ length: 3000 }, (_, i) => probe(`first-${i}`, i * 10_000)),
      ...Array.from({ length: 30 }, (_, i) =>
        ev(`lone-${i}`, 20_000_005 + i, "Medium", { type: `lone-${word(i)}` }),
      ),
      ...Array.from({ length: 2000 }, (_, i) => probe(`tail-${i}`, (3000 + i) * 20_000)),
    ];
    const window = findBusyPeriod(flood())!;
    const rarityOf = (e: ForensicEvent): number =>
      /^first-\d$/.test(e.id) ? 0.001 : /^(first|lone)/.test(e.id) ? 0.01 : 1;
    const options = { priorityWindow: { window } };
    const before = selectSynthesisEventsAnnotated(pool, 200, rarityOf, [], options);
    const after = selectSynthesisEventsAnnotated(pool, 200, rarityOf, [], {
      ...options,
      kinds: kindSeats(),
    });
    const early = Array.from({ length: 10 }, (_, i) => `first-${i}`);
    expect(ids(before.events)).toEqual(expect.arrayContaining(early));
    expect(after.counts.kind).toBeGreaterThan(0);
    expect(ids(after.events)).toEqual(expect.arrayContaining(early));
  });

  it("never gives up the last row that shows a unit", () => {
    const { unitsOf } = kindReader();
    const units = (events: ForensicEvent[]) =>
      new Set(events.filter((e) => e.severity !== "Low").flatMap((e) => unitsOf(e)));
    const before = run(200);
    const after = run(200, kindSeats());
    for (const u of units(before.events)) expect(units(after.events)).toContain(u);
  });

  it("changes nothing when no evidence is missing", () => {
    const pool = flood();
    const without = selectSynthesisEventsAnnotated(pool, 600, undefined, [], {});
    const withKinds = selectSynthesisEventsAnnotated(pool, 600, undefined, [], { kinds: kindSeats() });
    expect(ids(withKinds.events)).toEqual(ids(without.events));
    expect(withKinds.counts).toEqual(without.counts);
  });

  it("does not depend on the order of the input", () => {
    const a = run(400, kindSeats());
    const b = run(400, kindSeats(), [...rows].reverse());
    expect(ids(b.events).sort()).toEqual(ids(a.events).sort());
    expect(b.counts).toEqual(a.counts);
  });
});

describe("a row with no free seat does not stop the others (#4313)", () => {
  const audit = (id: string, ms: number, op: string, extra: Extra = {}) =>
    ev(id, ms, "Medium", { type: "directory-change", op, source: "m365-ual", ...extra });
  // Two rows of one rule kind, each the only row showing its cloud operation.
  const rule = { description: "YARA: OddRule in a file" };
  const seated = [audit("first", 0, "Op a", rule), audit("second", MINUTE, "Op b", rule)];
  const stuck = ev("scan", 2 * MINUTE, "Medium", { type: "port-scan-summary" });
  // Shows "Op a" itself, so the first row may give its seat to it.
  const fits = audit("again", 3 * MINUTE, "Op a", { mitreTechniques: ["T1098"] });

  it("seats the later row", () => {
    const classOf = new Map<string, SelectionClass>(seated.map((e) => [e.id, "spread" as const]));
    seatKinds([...seated, stuck, fits], classOf, 10, { kinds: kindSeats() });
    expect([...classOf]).toEqual([
      ["second", "spread"],
      ["again", "kind"],
    ]);
  });
});

describe("a row with no free seat does not claim its evidence or a seat of the share (#4321)", () => {
  const audit = (id: string, ms: number, op: string) =>
    ev(id, ms, "Medium", { type: "directory-change", op, source: "m365-ual" });
  // Two rows of one rule kind, each the only row showing its cloud operation.
  const rule = { description: "YARA: OddRule in a file" };
  const seated = [
    { ...audit("first", 0, "Op a"), ...rule },
    { ...audit("second", MINUTE, "Op b"), ...rule },
  ];
  // `op` decides whether a row can take the seat of "first"; `technique` is the evidence.
  const row = (id: string, ms: number, op: string, technique: string) =>
    ev(id, ms, "Medium", { type: "directory-change", op, source: "m365-ual", mitreTechniques: [technique] });
  const seatedBy = (incoming: ForensicEvent[], max = 10) => {
    const classOf = new Map<string, SelectionClass>(seated.map((e) => [e.id, "spread" as const]));
    seatKinds([...seated, ...incoming], classOf, max, { kinds: kindSeats() });
    return [...classOf].filter(([, c]) => c === "kind").map(([id]) => id);
  };

  it("seats another kind with the same evidence", () => {
    const stuck = row("stuck", 2 * MINUTE, "Op z", "T1098");
    const fits = row("fits", 3 * MINUTE, "Op a", "T1098");
    expect(seatedBy([stuck, fits])).toEqual(["fits"]);
  });

  it("tries the next row of the same kind", () => {
    const named = (id: string, ms: number, account: string): ForensicEvent => {
      const e = ev(id, ms, "Medium", { type: "signin", source: "entra-signin", mitreTechniques: ["T1078"] });
      const canonical = {
        ...e.canonical,
        event: { category: "authentication", type: "signin" },
        account: { name: account },
      };
      return { ...e, canonical: canonical as ForensicEvent["canonical"] };
    };
    // Each seated row is the only one showing its account's sign-in.
    const givers = ["alice", "bob"].map((a, i) => ({
      ...named(a, i * MINUTE, a),
      ...rule,
      mitreTechniques: [],
    }));
    const classOf = new Map<string, SelectionClass>(givers.map((e) => [e.id, "spread" as const]));
    const stuck = named("stuck", 2 * MINUTE, "carol");
    const fits = named("fits", 3 * MINUTE, "alice");
    seatKinds([...givers, stuck, fits], classOf, 10, { kinds: kindSeats() });
    expect([...classOf.keys()]).toEqual(["bob", "fits"]);
  });

  it("does not count it against the share", () => {
    // A share of one seat: the rarer, earlier row has no seat.
    const stuck = row("stuck", 2 * MINUTE, "Op z", "T1001");
    const fits = row("fits", 3 * MINUTE, "Op a", "T1098");
    expect(seatedBy([stuck, fits], 5)).toEqual(["fits"]);
  });
});

describe("a row that shows a different deed, actor or flagged file gets a line", () => {
  type Canon = NonNullable<ForensicEvent["canonical"]>;
  const withCanonical = (e: ForensicEvent, extra: Record<string, unknown>): ForensicEvent => ({
    ...e,
    canonical: { ...e.canonical, ...extra } as unknown as Canon,
  });
  const vault = (id: string, ms: number, action: string, outcome: string, actor: string): ForensicEvent =>
    withCanonical(ev(id, ms, "Medium", { type: "activity-operation", mitreTechniques: ["T1555.006"] }), {
      event: { category: "cloud", type: "activity-operation", action, outcome },
      actor: { kind: "account", name: actor },
    });
  const served = (id: string, ms: number, target: string, statusCode = 200): ForensicEvent =>
    withCanonical(
      ev(id, ms, "Medium", {
        type: "web-request",
        mitreTechniques: ["T1190", "T1552.001"],
        taggerRaisedFrom: "Info",
      }),
      { web: { target, statusCode } },
    );
  const sent = (extra: ForensicEvent[]): string[] => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    return ids(timeline([...flood(), ...extra]).promptEvents);
  };

  it("a refused listing does not stand for a successful secret read", () => {
    const rows = [
      vault("refused", 41 * MINUTE, "SecretList", "failure", "app-1"),
      vault("read", 42 * MINUTE, "SecretGet", "success", "app-1"),
    ];
    expect(sent(rows)).toEqual(expect.arrayContaining(["refused", "read"]));
  });

  it("one account's action does not stand for another account's", () => {
    const rows = [
      vault("by-admin", 41 * MINUTE, "ListKeys", "success", "admin"),
      vault("by-app", 42 * MINUTE, "ListKeys", "success", "app-1"),
    ];
    expect(sent(rows)).toEqual(expect.arrayContaining(["by-admin", "by-app"]));
  });

  it("each flagged file the server handed out has a line; a refused one asks for none", () => {
    const { deedsOf } = kindReader();
    const rows = [
      served("dump", 41 * MINUTE, "/backups/db.sql?x=1"),
      served("settings", 42 * MINUTE, "/appsettings.json"),
    ];
    expect(sent(rows)).toEqual(expect.arrayContaining(["dump", "settings"]));
    expect(deedsOf(served("a", 0, "/backups/db.sql?x=1"))).toEqual(
      deedsOf(served("b", 0, "/backups/DB.sql")),
    );
    expect(deedsOf(served("c", 0, "/one", 404))).toEqual(deedsOf(served("d", 0, "/two", 404)));
  });

  it("the row from the busiest period stands for its kind, not an earlier look-alike", () => {
    const early = served("rehearsal", 1 * MINUTE, "/backups/db.sql");
    const attack = served("attack", 200 * MINUTE, "/backups/db.sql");
    const filler = Array.from({ length: 40 }, (_, i) =>
      ev(`run-${i}`, (150 + i) * MINUTE, "High", { type: "process-start", mitreTechniques: ["T1059"] }),
    );
    const classOf = new Map<string, SelectionClass>(filler.map((e) => [e.id, "anchor"]));
    seatKinds([early, ...filler, attack], classOf, 40, {
      kinds: kindSeats(),
      priorityWindow: {
        window: findBusyPeriod(flood())!,
        inWindow: (e) => e.id === "attack" || e.id.startsWith("run-"),
        seatedAs: () => undefined,
      },
    });
    expect(classOf.get("attack")).toBe("kind");
    expect(classOf.has("rehearsal")).toBe(false);
    expect(classOf.size).toBe(40);
  });

  it("one action by many accounts still gives its seats to an action nothing shows", () => {
    const spray = Array.from({ length: 40 }, (_, i) =>
      vault(`grant-${i}`, i * MINUTE, "Consent", "success", `user-${word(i)}`),
    );
    const other = vault("other", 50 * MINUTE, "SecretGet", "success", "user-a");
    const classOf = new Map<string, SelectionClass>(spray.map((e) => [e.id, "anchor"]));
    seatKinds([...spray, other], classOf, 40, { kinds: kindSeats() });
    expect(classOf.get("other")).toBe("kind");
  });

  it("the finer walk stays inside the share of seats", () => {
    const actors = Array.from({ length: 300 }, (_, i) =>
      vault(`call-${i}`, 30 * MINUTE + i * 1000, "ListKeys", "success", `app-${word(i)}`),
    );
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const t = timeline([...flood(), ...actors]);
    expect(t.promptEvents).toHaveLength(600);
    expect(t.selection.counts.kind).toBeLessThanOrEqual(600 * KIND_SEAT_SHARE);
  });
});

describe("a Kubernetes account has its own line (#4418)", () => {
  const listing = (id: string, user: string, ms: number, namespace?: string) => ({
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    auditID: id,
    stage: "ResponseComplete",
    verb: "list",
    user: { username: user },
    sourceIPs: ["192.0.2.10"],
    objectRef: { resource: "secrets", ...(namespace ? { namespace } : {}) },
    responseStatus: { code: 200 },
    requestReceivedTimestamp: new Date(BASE + ms).toISOString(),
  });
  // One namespace each, so no two rows are the same request; bob lists all namespaces once.
  const records = [
    ...Array.from({ length: 120 }, (_, i) =>
      listing(`alice-${i}`, "alice", i * 5 * MINUTE, `demo-${word(i)}`),
    ),
    listing("bob", "bob", 70 * 5 * MINUTE + MINUTE),
  ];
  const imported = (): ForensicEvent[] =>
    parseK8sAudit(records.map((r) => JSON.stringify(r)).join("\n")).events.map((e, i) => ({
      ...stampLabelAddresses(e),
      id: `k-${i}`,
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));

  it.each([10, 20, 50])("sends both accounts' listings at %i rows", (cap) => {
    vi.stubEnv("DFIR_SYNTH_GROUP", "0");
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", String(cap));
    const sent = timeline(imported()).promptEvents;
    expect(sent).toHaveLength(cap);
    const who = new Set(sent.map((e) => e.canonical?.actor?.name));
    expect([...who].sort()).toEqual(["alice", "bob"]);
  });

  it("does not make a Kubernetes-only case cloud-only", () => {
    expect(isCloudOnlyCase({ events: imported() })).toBe(false);
  });
});
