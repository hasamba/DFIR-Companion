import { describe, it, expect, afterEach, vi } from "vitest";
import { selectSynthesisEventsAnnotated } from "../../src/analysis/synthSelect.js";
import { findBusyPeriod, type BusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import {
  SIGNIN_SEAT_MAX,
  isCloudSignIn,
  outOfBurstSignIns,
  signInPairKey,
  signInSeatCap,
} from "../../src/analysis/synthSignInSeats.js";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { auditCoverage } from "../../src/analysis/ai/synthesisPrompt.js";
import { busyPeriodSplit, coverageLabel } from "../../src/analysis/synthMeta.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #3733: suspicious cloud sign-ins OUTSIDE the busiest period (a spray hours before the burst) keep a
// small, capped share of the prompt — one seat per account + source address pair, earliest first.
// Synthetic accounts (example.test), RFC 5737 addresses only.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const HOUR = 3_600_000;
const at = (ms: number): string => new Date(BASE + ms).toISOString();

// Letters, not digits: burst grouping folds numbers, so "row 1" and "row 2" would be one burst.
const word = (i: number): string =>
  String.fromCharCode(97 + (i % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 26) % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 676) % 26));

function ev(
  id: string,
  ms: number,
  severity: Severity,
  description = `row ${word(Number(id.replace(/\D/g, "")) || 0)} ${id}`,
): ForensicEvent {
  return {
    id,
    timestamp: at(ms),
    description,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

function signIn(
  id: string,
  ms: number,
  severity: Severity,
  account: string,
  ip: string,
  source = "entra-signin",
): ForensicEvent {
  return {
    ...ev(id, ms, severity, `Entra sign-in failure for ${account} from ${ip}`),
    canonical: {
      schemaVersion: 1,
      event: { category: "authentication", type: "signin", outcome: "failure" },
      account: { name: account },
      actor: { kind: "account", name: account },
      network: { source: { address: ip, provenance: "edge-observed" } },
      evidence: { rawRecords: [{ source, locator: "record:1" }] },
      producer: { importer: "m365-audit", parserVersion: "1", mappingVersion: "test" },
    } as unknown as ForensicEvent["canonical"],
  };
}

const user = (i: number): string => `user${String(i + 1).padStart(2, "0")}@example.test`;
const SPRAY_IP = "203.0.113.7";

/**
 * Two days of quiet: 300 Low rows and 100 one-off High build rows. Then, three hours before the burst,
 * a spray: 40 failed sign-ins for 20 accounts from one address. Then a burst of 3,000 High rows.
 */
function caseRows(spraySeverity: Severity = "Medium"): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 300; i++) out.push(ev(`low-${i}`, Math.floor(i * 0.15 * HOUR), "Low"));
  for (let i = 0; i < 100; i++) out.push(ev(`build-${i}`, Math.floor(i * 0.45 * HOUR) + 1_000, "High"));
  for (let i = 0; i < 40; i++)
    out.push(
      signIn(
        `spray-${String(i).padStart(2, "0")}`,
        57 * HOUR + i * 60_000,
        spraySeverity,
        user(i % 20),
        SPRAY_IP,
      ),
    );
  for (let i = 0; i < 3000; i++) out.push(ev(`atk-${i}`, 60 * HOUR + i * 5_000, "High"));
  return out;
}

const rarityOf = (e: ForensicEvent): number => (e.id.startsWith("build") ? 1 : 0.05);

const signInIds = (sel: ReturnType<typeof selectSynthesisEventsAnnotated>): string[] =>
  sel.events.filter((e) => sel.classOf.get(e.id) === "signin").map((e) => e.id);

describe("signInSeatCap", () => {
  it("is 3% of the cap, at least 1, at most 20", () => {
    expect(signInSeatCap(0)).toBe(0);
    expect(signInSeatCap(10)).toBe(1);
    expect(signInSeatCap(300)).toBe(9);
    expect(signInSeatCap(600)).toBe(18);
    expect(signInSeatCap(5000)).toBe(SIGNIN_SEAT_MAX);
  });
});

describe("which rows are cloud sign-ins", () => {
  it("reads the row's own source: Entra / M365 sign-in logs, UAL logons and AWS ConsoleLogin", () => {
    expect(isCloudSignIn(signIn("a", 0, "Medium", user(0), SPRAY_IP))).toBe(true);
    expect(isCloudSignIn(signIn("b", 0, "Medium", user(0), SPRAY_IP, "m365-signin"))).toBe(true);
    const ual = signIn("c", 0, "Medium", user(0), SPRAY_IP, "m365-ual");
    expect(isCloudSignIn(ual)).toBe(false); // a UAL row needs a logon operation
    ual.canonical!.event.action = "UserLoginFailed";
    expect(isCloudSignIn(ual)).toBe(true);
    const aws = signIn("d", 0, "Medium", "deploy-user", SPRAY_IP, "aws-cloudtrail");
    aws.canonical!.event.action = "ConsoleLogin";
    expect(isCloudSignIn(aws)).toBe(true);
  });

  it("leaves endpoint logons out", () => {
    const winLogon = signIn("w", 0, "Medium", "CORP\\user01", "192.0.2.5", "evtx");
    expect(isCloudSignIn(winLogon)).toBe(false);
    expect(isCloudSignIn(ev("plain", 0, "Medium"))).toBe(false);
  });

  it("keys on account and address, case-insensitively; no account means no key", () => {
    expect(signInPairKey(signIn("a", 0, "Medium", "User01@Example.test", SPRAY_IP))).toBe(
      `user01@example.test|${SPRAY_IP}`,
    );
    const noAccount = signIn("n", 0, "Medium", "", SPRAY_IP);
    expect(signInPairKey(noAccount)).toBeNull();
  });
});

describe("out-of-burst sign-in seats in the overflow branch (#3733)", () => {
  const rows = caseRows();
  const period = findBusyPeriod(rows) as BusyPeriod;

  it("the fixture has a busy period that leaves the spray outside", () => {
    expect(period).not.toBeNull();
    expect(period.start).toBe(at(60 * HOUR));
  });

  it("seats the first rows of the spray, one per account + address pair, earliest first", () => {
    const sel = selectSynthesisEventsAnnotated(rows, 600, rarityOf, [], { busyPeriod: period });
    expect(sel.events).toHaveLength(600);
    const seated = signInIds(sel);
    expect(seated).toHaveLength(signInSeatCap(600));
    // The 20 accounts first fail at spray-00..spray-19; the earliest 18 pairs get the seats.
    expect(seated).toEqual(Array.from({ length: 18 }, (_, i) => `spray-${String(i).padStart(2, "0")}`));
    // A pair's second failure takes no second seat.
    expect(sel.events.some((e) => e.id === "spray-20")).toBe(false);
    expect(sel.counts.signin).toBe(18);
  });

  it("without a busy period the spray is cut (the reported gap)", () => {
    const sel = selectSynthesisEventsAnnotated(rows, 600, rarityOf, [], {});
    expect(sel.events.some((e) => e.id.startsWith("spray"))).toBe(false);
  });

  it("routine Low sign-ins outside the burst take no seat", () => {
    const low = caseRows("Low");
    const p = findBusyPeriod(low) as BusyPeriod;
    const sel = selectSynthesisEventsAnnotated(low, 600, rarityOf, [], { busyPeriod: p });
    expect(sel.counts.signin).toBe(0);
  });

  it("the ceiling holds on thousands of Medium out-of-burst sign-ins", () => {
    const many = [
      ...caseRows(),
      ...Array.from({ length: 4000 }, (_, i) =>
        signIn(`mass-${i}`, 50 * HOUR + i * 500, "Medium", `svc${word(i)}@example.test`, "198.51.100.9"),
      ),
    ];
    const p = findBusyPeriod(many) as BusyPeriod;
    expect(p).not.toBeNull();
    const sel = selectSynthesisEventsAnnotated(many, 5000, rarityOf, [], { busyPeriod: p });
    expect(sel.counts.signin).toBeGreaterThan(0);
    expect(sel.counts.signin).toBe(SIGNIN_SEAT_MAX);
  });

  it("never gives a Critical row's seat away", () => {
    const crit = Array.from({ length: 40 }, (_, i) => ev(`crit-${i}`, 70 * HOUR + i * HOUR, "Critical"));
    const all = [...rows, ...crit];
    const sel = selectSynthesisEventsAnnotated(all, 600, rarityOf, [], { busyPeriod: findBusyPeriod(all) });
    const kept = new Set(sel.events.map((e) => e.id));
    expect(crit.every((e) => kept.has(e.id))).toBe(true);
  });

  it("a pair a kept anchor or a pinned row already shows takes no seat", () => {
    const withHigh = [...rows, signIn("anchor-signin", 56 * HOUR, "Critical", user(0), SPRAY_IP)];
    const sel = selectSynthesisEventsAnnotated(withHigh, 600, rarityOf, [], {
      busyPeriod: findBusyPeriod(withHigh),
      shownSignIns: new Set([`${user(1)}|${SPRAY_IP}`]),
    });
    const seated = signInIds(sel);
    expect(seated).not.toContain("spray-00"); // user01's pair: the Critical row shows it
    expect(seated).not.toContain("spray-01"); // user02's pair: a pinned row shows it
    expect(seated[0]).toBe("spray-02");
    expect(sel.events).toHaveLength(600);
  });

  it("only the sign-in seats it uses come out of the anchors", () => {
    const base = selectSynthesisEventsAnnotated(
      rows.filter((e) => !e.id.startsWith("spray")),
      600,
      rarityOf,
      [],
      {
        busyPeriod: period,
      },
    );
    const sel = selectSynthesisEventsAnnotated(rows, 600, rarityOf, [], { busyPeriod: period });
    expect(base.counts.anchor - sel.counts.anchor).toBe(sel.counts.signin);
  });
});

describe("out-of-burst sign-in seats in the normal branch (#3733)", () => {
  it("seats suspicious sign-ins before the fractional fills", () => {
    const rows: ForensicEvent[] = [];
    for (let i = 0; i < 400; i++) rows.push(ev(`low-${i}`, Math.floor(i * 0.12 * HOUR), "Low"));
    for (let i = 0; i < 30; i++) rows.push(ev(`atk-${i}`, 60 * HOUR + i * 60_000, "High"));
    for (let i = 0; i < 5; i++) rows.push(ev(`early-${i}`, 10 * HOUR + i * HOUR, "High"));
    for (let i = 0; i < 6; i++)
      rows.push(signIn(`spray-${i}`, 57 * HOUR + i * 60_000, "Medium", user(i), SPRAY_IP));
    const p = findBusyPeriod(rows) as BusyPeriod;
    expect(p).not.toBeNull();
    const sel = selectSynthesisEventsAnnotated(rows, 100, rarityOf, [], { busyPeriod: p });
    expect(signInIds(sel)).toEqual(["spray-0", "spray-1", "spray-2"]); // signInSeatCap(100) = 3
  });

  it("changes nothing when no suspicious sign-in sits outside the period", () => {
    const rows: ForensicEvent[] = [];
    for (let i = 0; i < 400; i++) rows.push(ev(`low-${i}`, Math.floor(i * 0.12 * HOUR), "Low"));
    for (let i = 0; i < 30; i++) rows.push(ev(`atk-${i}`, 60 * HOUR + i * 60_000, "High"));
    for (let i = 0; i < 5; i++) rows.push(ev(`early-${i}`, 10 * HOUR + i * HOUR, "High"));
    for (let i = 0; i < 6; i++)
      rows.push(signIn(`in-${i}`, 60 * HOUR + i * 60_000 + 500, "Medium", user(i), SPRAY_IP));
    const p = findBusyPeriod(rows) as BusyPeriod;
    const a = selectSynthesisEventsAnnotated(rows, 100, rarityOf);
    const b = selectSynthesisEventsAnnotated(rows, 100, rarityOf, [], { busyPeriod: p });
    expect(b.events.map((e) => e.id)).toEqual(a.events.map((e) => e.id));
    expect(outOfBurstSignIns(rows, p)).toHaveLength(0);
  });
});

describe("the analyst sees the count beside the busiest-period split (#3733)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("coverage, the coverage label and the run-record clause carry it", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const events = caseRows().map((e) =>
      // Distinct words so burst grouping keeps the attack rows apart.
      e.id.startsWith("atk-") ? { ...e, description: `Run command ${word(Number(e.id.slice(4)))} on vm` } : e,
    );
    const state = { ...emptyState("c3733"), forensicTimeline: events };
    const t = createTimelineSelection(state, events);
    expect(t.busyPeriod).not.toBeNull();
    const seated = t.selection.counts.signin;
    expect(seated).toBeGreaterThan(0);
    const audit = auditCoverage({
      state,
      inWindowEvents: events,
      scopedEvents: events,
      promptEvents: t.promptEvents,
      grouping: t.grouping,
      omittedInfo: 0,
      foldedCopies: t.foldedCopies,
      busyPeriod: t.busyPeriod,
      signInSeats: seated,
      promptTokensEstimate: 0,
    });
    expect(audit.coverage.signInSeatsOutsideBusyPeriod).toBe(seated);
    const clause = busyPeriodSplit(audit.coverage);
    expect(clause).toContain(`outside (${seated} kept for suspicious sign-ins)`);
    expect(coverageLabel(audit.coverage)).toContain(clause);
  });

  it("says nothing about sign-ins when none were seated", () => {
    expect(
      busyPeriodSplit({
        omittedBudget: 5,
        busyPeriodStart: "2026-03-10T12:00:00.000Z",
        busyPeriodEnd: "2026-03-10T17:00:00.000Z",
        sentInBusyPeriod: 3,
        sentOutsideBusyPeriod: 2,
        signInSeatsOutsideBusyPeriod: 0,
      }),
    ).toBe("busiest period 2026-03-10 12:00 UTC–2026-03-10 17:00 UTC: 3 of 5 sent rows inside, 2 outside");
  });
});
