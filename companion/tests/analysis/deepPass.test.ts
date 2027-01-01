import { describe, it, expect } from "vitest";
import {
  previewFloors,
  planBatches,
  DEFAULT_MAX_BATCHES,
  sanitizeObservations,
  renderObservationDigest,
  OBSERVATION_CAP_PER_BATCH,
  digestFitsBudget,
  planCondenseRounds,
  MAX_CONDENSE_ROUNDS,
  judgeDeepPassWorth,
} from "../../src/analysis/deepPass.js";
import { renderDeepPassLine } from "../../src/analysis/ai/eventLine.js";
import { shownTokens } from "../../src/analysis/promptBudget.js";
import { applySeverityFloor } from "../../src/analysis/severityFloor.js";
import { collapseForPrompt, groupEnvOptions } from "../../src/analysis/synthGroup.js";
import { buildSynthesisCoverage } from "../../src/analysis/synthMeta.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

function ev(id: string, t: string, sev: Severity, desc = id, asset?: string): ForensicEvent {
  return {
    id,
    timestamp: t,
    description: desc,
    severity: sev,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(asset ? { asset } : {}),
  };
}

// 40 Critical, 60 High, 100 Medium, 200 Low, 50 Info — all distinct descriptions so nothing groups.
function mixedCase(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  const add = (n: number, sev: Severity, prefix: string) => {
    for (let i = 0; i < n; i++) {
      out.push(
        ev(
          `${prefix}${i}`,
          `2026-05-20T${String(i % 24).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}:00Z`,
          sev,
          `${prefix} distinct ${prefix}${i}`,
        ),
      );
    }
  };
  add(40, "Critical", "crit");
  add(60, "High", "high");
  add(100, "Medium", "med");
  add(200, "Low", "low");
  add(50, "Info", "info");
  return out;
}

describe("previewFloors", () => {
  it("reports cumulative volume per floor, never counting Info", () => {
    const rows = previewFloors(mixedCase(), { cap: 100 });
    const byFloor = Object.fromEntries(rows.map((r) => [r.floor, r]));

    expect(byFloor.Critical.events).toBe(40);
    expect(byFloor.High.events).toBe(100); // Critical + High
    expect(byFloor.Medium.events).toBe(200);
    expect(byFloor.Low.events).toBe(400); // everything except the 50 Info
    expect(rows.every((r) => r.events <= 400)).toBe(true);
  });

  it("computes batch counts from the rows that survive grouping", () => {
    const rows = previewFloors(mixedCase(), { cap: 100 });
    const low = rows.find((r) => r.floor === "Low")!;
    expect(low.rows).toBe(400); // nothing groups: all descriptions distinct
    expect(low.batches).toBe(4); // ceil(400 / 100)
    const crit = rows.find((r) => r.floor === "Critical")!;
    expect(crit.batches).toBe(1);
  });

  it("estimates tokens from the rendered rows, not from a fixed guess", () => {
    // Select the High floor explicitly — index 0 is Critical, which holds none of these events.
    const at = (rows: ReturnType<typeof previewFloors>) => rows.find((r) => r.floor === "High")!;
    const short = at(previewFloors([ev("a", "2026-05-20T09:00:00Z", "High", "x")], { cap: 100 }));
    const long = at(previewFloors([ev("a", "2026-05-20T09:00:00Z", "High", "x".repeat(400))], { cap: 100 }));
    expect(short.estimatedInputTokens).toBeGreaterThan(0);
    expect(long.estimatedInputTokens).toBeGreaterThan(short.estimatedInputTokens);
  });

  it("returns a zero row for a floor with no events rather than omitting it", () => {
    const rows = previewFloors([ev("m", "2026-05-20T09:00:00Z", "Medium")], { cap: 100 });
    const crit = rows.find((r) => r.floor === "Critical")!;
    expect(crit.events).toBe(0);
    expect(crit.batches).toBe(0);
  });

  it("orders floors most-severe first", () => {
    expect(previewFloors(mixedCase(), { cap: 100 }).map((r) => r.floor)).toEqual([
      "Critical",
      "High",
      "Medium",
      "Low",
    ]);
  });
});

// #4422: the estimate is measured on the text the deep pass sends.
describe("previewFloors token estimate", () => {
  const word = (i: number) =>
    String(i)
      .padStart(4, "0")
      .split("")
      .map((d) => "abcdefghij"[Number(d)])
      .join("");
  const at = (i: number) => new Date(Date.UTC(2026, 4, 20) + i * 1000).toISOString();

  const short = (i: number): ForensicEvent => ev(`s${i}`, at(i), "High", `logon ${word(i)}`);
  const commandLine = (i: number): ForensicEvent => {
    const cmd = `cmd.exe /c copy C:\\Users\\alice\\${word(i)}.docx \\\\ACME-FS01\\${"staging".repeat(25)}.docx`;
    return {
      ...ev(`c${i}`, at(i), "High", `Demo copy ${word(i)} Cmdline: ${cmd}`, "ACME-WS01"),
      commandLine: cmd,
      processName: "cmd.exe",
      srcIp: "192.0.2.10",
      dstIp: "192.0.2.20",
      port: 445,
    };
  };
  // Seeded, not `i % 3`: a regular mix could line up with the sample's stride.
  function mixed(n: number): ForensicEvent[] {
    let seed = 7;
    return Array.from({ length: n }, (_, i) => {
      seed = (seed * 48271) % 2147483647;
      return seed % 2 ? short(i) : commandLine(i);
    });
  }
  const high = (events: readonly ForensicEvent[], overhead = 0, cap = 100) =>
    previewFloors(events, { cap, batchOverheadTokens: overhead }).find((r) => r.floor === "High")!;
  const renderedTokens = (rows: readonly ForensicEvent[]) =>
    rows.reduce((sum, e) => sum + shownTokens(renderDeepPassLine(e)), 0);

  it("counts a long command line with its network peer as the row is sent", () => {
    const row = commandLine(1);
    expect(renderDeepPassLine(row)).toContain("<net:");
    expect(high([row]).estimatedInputTokens).toBe(renderedTokens([row]));
  });

  it("does not pad a short row", () => {
    expect(high([short(1)]).estimatedInputTokens).toBe(renderedTokens([short(1)]));
  });

  it("is exact on a floor of fewer than 200 rows", () => {
    const events = mixed(150);
    expect(high(events).estimatedInputTokens).toBe(renderedTokens(events));
  });

  it("is zero on a floor with no rows, overhead included", () => {
    expect(high([], 1000).estimatedInputTokens).toBe(0);
  });

  it("stays within 5% of rendering every row of a large mixed floor, the same on every call", () => {
    const events = mixed(1700);
    const first = high(events).estimatedInputTokens;
    const full = renderedTokens(events);
    expect(Math.abs(first - full) / full).toBeLessThan(0.05);
    expect(high(events).estimatedInputTokens).toBe(first);
  });

  it("reads the row again after its text changes under the same id", () => {
    const before = high([short(1)]).estimatedInputTokens;
    const changed = { ...short(1), description: "logon ".repeat(30) };
    expect(high([changed]).estimatedInputTokens).toBeGreaterThan(before);
  });

  it("adds the per-batch overhead once for each batch", () => {
    const events = mixed(250);
    const without = high(events).estimatedInputTokens;
    expect(high(events, 1000).estimatedInputTokens).toBe(without + 3 * 1000);
  });

  it("counts a grouped row with its group details on every floor", () => {
    const repeat = (i: number, sev: Severity) => ev(`g${i}`, at(i), sev, "repeated demo detection");
    const events = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => repeat(i, i < 4 ? "High" : "Medium"));
    for (const option of previewFloors(events, { cap: 100 })) {
      const kept = applySeverityFloor(events, option.floor);
      const { events: rows, groupById } = collapseForPrompt(kept, groupEnvOptions());
      if (kept.length) {
        expect(rows.length).toBeLessThan(kept.length); // the rows do collapse
        expect(renderDeepPassLine(rows[0], groupById.get(rows[0].id))).toContain("⟨grouped: 4×");
      }
      expect(option.estimatedInputTokens).toBe(
        rows.reduce((sum, e) => sum + shownTokens(renderDeepPassLine(e, groupById.get(e.id))), 0),
      );
    }
  });
});

// #1457: the preview tells the analyst whether a deep pass can read anything the last synthesis did
// not. On a small case synthesis already read every graded event; a deep pass then re-reads the same
// rows (or fewer, at a Critical+/High+ floor) and spends AI calls for nothing.
describe("judgeDeepPassWorth", () => {
  const AT = "2026-09-20T10:00:00Z";
  const cov = (o: Partial<Parameters<typeof buildSynthesisCoverage>[0]> = {}) =>
    buildSynthesisCoverage({
      totalEvents: 300,
      inWindow: 300,
      scoped: 290,
      considered: 290,
      omittedHighSeverity: 0,
      promptTokensEstimate: 1000,
      ...o,
    });

  it("is unknown when no synthesis has recorded a coverage audit", () => {
    expect(judgeDeepPassWorth(undefined, "", 300)).toEqual({ verdict: "unknown" });
    expect(judgeDeepPassWorth(null, AT, 300)).toEqual({ verdict: "unknown" });
  });

  it("reports nothing-new when synthesis dropped no event for the size limit", () => {
    expect(judgeDeepPassWorth(cov(), AT, 300)).toEqual({ verdict: "nothing-new", at: AT, considered: 290 });
  });

  it("reports how many events a deep pass would recover when the size limit cut the prompt", () => {
    expect(judgeDeepPassWorth(cov({ considered: 200 }), AT, 300)).toEqual({
      verdict: "gains",
      at: AT,
      unread: 90,
    });
  });

  it("does not count Info exclusions as unread — Info never reaches a deep pass either", () => {
    // 290 scoped, 40 of them Info: the model read the other 250 and dropped nothing for size.
    expect(judgeDeepPassWorth(cov({ considered: 250, omittedInfo: 40 }), AT, 300)).toMatchObject({
      verdict: "nothing-new",
    });
  });

  it("reports stale when the timeline changed since that synthesis, whatever it read", () => {
    // 300 events then (inWindow 300 + 0 outside scope), 420 now: an import landed after the run.
    expect(judgeDeepPassWorth(cov(), AT, 420)).toEqual({
      verdict: "stale",
      at: AT,
      eventsThen: 300,
      eventsNow: 420,
    });
    // Out-of-window events still count toward "then": scope narrows the prompt, not the timeline.
    expect(judgeDeepPassWorth(cov({ totalEvents: 420, inWindow: 300 }), AT, 420)).toMatchObject({
      verdict: "nothing-new",
    });
  });
});

describe("planBatches", () => {
  const rows = Array.from({ length: 250 }, (_, i) =>
    ev(`e${i}`, `2026-05-20T${String(i % 24).padStart(2, "0")}:00:00Z`, "High"),
  );

  it("splits into chronological chunks of at most the cap", () => {
    const batches = planBatches(rows, 100);
    expect(batches).toHaveLength(3);
    expect(batches[0]).toHaveLength(100);
    expect(batches[2]).toHaveLength(50);
    // chronological across the whole plan
    const flat = batches.flat().map((e) => e.timestamp);
    expect(flat).toEqual([...flat].sort());
  });

  it("returns one batch when everything fits", () => {
    expect(planBatches(rows, 1000)).toHaveLength(1);
  });

  it("returns nothing for an empty input", () => {
    expect(planBatches([], 100)).toEqual([]);
  });

  it("never returns a zero-size batch even for a nonsense cap", () => {
    expect(planBatches(rows, 0).every((b) => b.length > 0)).toBe(true);
  });

  it("exposes a batch ceiling default", () => {
    expect(DEFAULT_MAX_BATCHES).toBeGreaterThan(0);
  });
});

describe("sanitizeObservations", () => {
  const valid = new Set(["e1", "e2", "e3"]);

  it("keeps a well-formed observation and its known event ids", () => {
    const out = sanitizeObservations(
      {
        observations: [
          {
            summary: "archive staged",
            hosts: ["ws-01"],
            firstSeen: "2026-05-20T09:00:00Z",
            lastSeen: "2026-05-20T09:30:00Z",
            eventIds: ["e1", "e2"],
            whyItMatters: "precedes an upload",
          },
        ],
      },
      valid,
    );
    expect(out).toHaveLength(1);
    expect(out[0].eventIds).toEqual(["e1", "e2"]);
  });

  it("drops event ids the case does not contain, so findings can never cite a ghost", () => {
    const out = sanitizeObservations(
      { observations: [{ summary: "x", eventIds: ["e1", "nope", "e9"], whyItMatters: "y" }] },
      valid,
    );
    expect(out[0].eventIds).toEqual(["e1"]);
  });

  it("drops an observation left with no real evidence", () => {
    expect(
      sanitizeObservations(
        { observations: [{ summary: "x", eventIds: ["ghost"], whyItMatters: "y" }] },
        valid,
      ),
    ).toEqual([]);
  });

  it("ignores a severity or finding field a batch tried to smuggle in", () => {
    const out = sanitizeObservations(
      {
        observations: [
          { summary: "x", eventIds: ["e1"], whyItMatters: "y", severity: "Critical", title: "Ransomware" },
        ],
      },
      valid,
    );
    expect(out).toHaveLength(1);
    expect(JSON.stringify(out[0])).not.toContain("Critical");
    expect(JSON.stringify(out[0])).not.toContain("Ransomware");
  });

  it("caps how many observations one batch can contribute", () => {
    const many = Array.from({ length: OBSERVATION_CAP_PER_BATCH + 10 }, (_, i) => ({
      summary: `s${i}`,
      eventIds: ["e1"],
      whyItMatters: "w",
    }));
    expect(sanitizeObservations({ observations: many }, valid)).toHaveLength(OBSERVATION_CAP_PER_BATCH);
  });

  it("survives junk without throwing", () => {
    expect(sanitizeObservations(null, valid)).toEqual([]);
    expect(sanitizeObservations({}, valid)).toEqual([]);
    expect(sanitizeObservations({ observations: "nope" }, valid)).toEqual([]);
    expect(sanitizeObservations({ observations: [null, 5, "x"] }, valid)).toEqual([]);
  });
});

describe("renderObservationDigest", () => {
  it("renders each observation with its hosts, window and event ids", () => {
    const block = renderObservationDigest([
      {
        summary: "archive staged",
        hosts: ["ws-01"],
        firstSeen: "2026-05-20T09:00:00Z",
        lastSeen: "2026-05-20T09:30:00Z",
        eventIds: ["e1"],
        whyItMatters: "precedes an upload",
      },
    ]);
    expect(block).toContain("archive staged");
    expect(block).toContain("ws-01");
    expect(block).toContain("e1");
    expect(block).toContain("precedes an upload");
  });

  it("returns an empty string for no observations, so it costs no tokens", () => {
    expect(renderObservationDigest([])).toBe("");
  });

  it("labels the block as evidence from parts of the timeline not shown directly", () => {
    const block = renderObservationDigest([{ summary: "s", eventIds: ["e1"], whyItMatters: "w" }]);
    expect(block).toMatch(/not shown|not included|elsewhere in the timeline/i);
  });
});

describe("condensing", () => {
  const obs = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      summary: `observation number ${i} with a reasonably long factual summary line`,
      whyItMatters: "it precedes an outbound transfer",
      eventIds: [`e${i}`],
    }));

  it("fits when the digest is under budget", () => {
    expect(digestFitsBudget(obs(5), 100_000)).toBe(true);
  });

  it("does not fit when the digest exceeds budget", () => {
    expect(digestFitsBudget(obs(5000), 500)).toBe(false);
  });

  it("plans condense batches only when needed", () => {
    expect(planCondenseRounds(obs(5), 100_000, 50)).toEqual([]);
    const rounds = planCondenseRounds(obs(500), 500, 50);
    expect(rounds.length).toBeGreaterThan(0);
    expect(rounds.every((b) => b.length <= 50)).toBe(true);
    expect(rounds.flat()).toHaveLength(500);
  });

  it("caps the number of rounds so a pathological case terminates", () => {
    expect(MAX_CONDENSE_ROUNDS).toBeGreaterThan(0);
    expect(MAX_CONDENSE_ROUNDS).toBeLessThanOrEqual(5);
  });
});

describe("observation digest is citable as evidence", () => {
  // The halcyon benchmark exposed this: the deep pass produced the RIGHT Critical finding but cited
  // ZERO events (1 of 14 findings had links, vs 7 of 7 for normal synthesis), so findingGrounding
  // capped it at the ungrounded confidence ceiling and an analyst could not verify it from the UI.
  // Cause: the synthesis prompt scoped relatedEventIds to "the forensic-timeline events", and the
  // observations are a SEPARATE block — so the model correctly declined to cite them.
  it("tells the model the observation event ids belong in relatedEventIds", () => {
    const block = renderObservationDigest([
      { summary: "archive staged", eventIds: ["e1", "e2"], whyItMatters: "precedes an upload" },
    ]);
    expect(block).toMatch(/relatedEventIds/i);
  });

  it("still renders the ids themselves so they can be copied verbatim", () => {
    const block = renderObservationDigest([{ summary: "s", eventIds: ["e42"], whyItMatters: "w" }]);
    expect(block).toContain("e42");
  });
});
