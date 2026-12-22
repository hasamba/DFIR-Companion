// #4029: the question before a large grade change, the message after it, and the row badge.
import { describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const BAD = "203.0.113.66";
interface Api {
  activeCaseId: string;
  loadIocAttribution(caseId: string): Promise<void>;
  setIocAttribution(value: string, label: string): Promise<void>;
  iocAttributionOf(ioc: { value: string }): string | null;
  attackerRaiseBadge(e: unknown): string;
}
interface Reply {
  ok: boolean;
  status?: number;
  body: unknown;
  rows?: object;
}
const labelled = (label: string) => ({ [BAD]: { value: BAD, label, setAt: "t", setBy: "a" } });
const impact = (over: object = {}) => ({
  raise: 0,
  lower: 0,
  refusedInbound: 0,
  belowMinimum: 0,
  belowMinimumIsFloor: false,
  confirmAbove: 200,
  ...over,
});

function load(opts: { stored?: object | "fails"; count?: Reply | "fails"; saved?: Reply; answer?: boolean }) {
  const puts: unknown[] = [];
  const counted: string[] = [];
  const confirm = vi.fn((_text: string) => opts.answer ?? true);
  const showToast = vi.fn();
  const api = loadDashboardModule<Api>("dashboard-ioc-attribution.js", ["dashboard-escape.js"], {
    activeCaseId: "c1",
    confirm,
    showToast,
    fetch: (url: string, init?: { method?: string; body?: string }) => {
      const reply = (r: Reply) =>
        Promise.resolve({
          ok: r.ok,
          status: r.status ?? 200,
          headers: { get: () => (r.rows ? JSON.stringify(r.rows) : null) },
          json: () => Promise.resolve(r.body),
        });
      if (init?.method === "PUT") {
        puts.push(JSON.parse(init.body!));
        return reply(opts.saved ?? { ok: true, body: {} });
      }
      if (url.includes("/impact")) {
        counted.push(url);
        return opts.count === "fails" ? Promise.reject(new Error("down")) : reply(opts.count!);
      }
      if (opts.stored === "fails") return reply({ ok: false, status: 500, body: {} });
      return reply({ ok: true, body: opts.stored ?? {} });
    },
  });
  return { api, puts, counted, confirm, showToast };
}

describe("attacker label: question, message, badge (#4029)", () => {
  // protects=200 changed events pass, 201 ask, and Cancel saves nothing; fails_when=the limit is off by
  // one or a cancelled label is sent; no_claim=the count is stubbed (attackerImpactRoute.test.ts)
  it("asks above the limit only, and Cancel changes nothing", async () => {
    const at = load({ count: { ok: true, body: impact({ raise: 200 }) } });
    await at.api.setIocAttribution(BAD, "attacker");
    expect(at.confirm).not.toHaveBeenCalled();
    expect(at.puts).toHaveLength(1);
    const above = load({ count: { ok: true, body: impact({ raise: 201 }) }, answer: false });
    await above.api.setIocAttribution(BAD, "attacker");
    expect(above.confirm).toHaveBeenCalledWith(
      `Label ${BAD} as attacker? This raises 201 events to High. You can undo it by removing the label.`,
    );
    expect(above.puts).toEqual([]);
  });

  // protects=0 asks about every attacker label, one that raises nothing included; fails_when=0 reads as
  // "no limit", or another label asks; no_claim=none beyond protects
  it("a limit of 0 always asks about an attacker label", async () => {
    for (const raise of [1, 0]) {
      const t = load({ count: { ok: true, body: impact({ raise, confirmAbove: 0 }) } });
      await t.api.setIocAttribution(BAD, "attacker");
      expect(t.confirm.mock.calls[0]?.[0]).toContain(
        `raises ${raise} event${raise === 1 ? "" : "s"} to High`,
      );
    }
    const ours = load({ count: { ok: true, body: impact({ confirmAbove: 0 }) } });
    await ours.api.setIocAttribution(BAD, "ours");
    expect(ours.confirm).not.toHaveBeenCalled();
    expect(ours.showToast).not.toHaveBeenCalled();
  });

  // protects=unread labels are not "no labels", and the server's count wins over a stale label map;
  // fails_when=a removal that lowers many events goes through unasked; no_claim=none beyond protects
  it("asks when the labels could not be read, or another analyst set the label", async () => {
    const unread = load({ stored: "fails", count: "fails", answer: false });
    await unread.api.loadIocAttribution("c1");
    await unread.api.setIocAttribution(BAD, "");
    expect(unread.confirm).toHaveBeenCalledTimes(1);
    expect(unread.puts).toEqual([]);
    const stale = load({ stored: {}, count: { ok: true, body: impact({ lower: 300 }) }, answer: false });
    await stale.api.setIocAttribution(BAD, "");
    expect(stale.confirm.mock.calls[0][0]).toContain("returns 300 events");
    expect(stale.puts).toEqual([]);
  });

  // protects=the newest choice wins; fails_when=an older choice still being counted is saved after it;
  // no_claim=none beyond protects
  it("drops an older choice for the same address that is still being counted", async () => {
    const t = load({ count: { ok: true, body: impact({ raise: 1 }) } });
    await Promise.all([t.api.setIocAttribution(BAD, "attacker"), t.api.setIocAttribution(BAD, "ours")]);
    expect(t.puts.map((p) => (p as { label: string }).label)).toEqual(["ours"]);
  });

  // protects=removing or changing the label asks the other way round; fails_when=it is silent or worded
  // as a raise; no_claim=none beyond protects
  it("asks before many events go back to their earlier grade", async () => {
    const t = load({ stored: labelled("attacker"), count: { ok: true, body: impact({ lower: 300 }) } });
    await t.api.loadIocAttribution("c1");
    await t.api.setIocAttribution(BAD, "");
    await t.api.setIocAttribution(BAD, "attacker"); // the PUT stub answered "no labels"
    expect(t.confirm.mock.calls[0][0]).toBe(
      `Remove the attacker label from ${BAD}? This returns 300 events to their earlier grade.`,
    );
    expect(t.counted[0]).toContain("label=none");
  });

  // protects=an unreadable count still asks; fails_when=the label is saved unasked, or a number is made
  // up; no_claim=none beyond protects
  it("asks without a number when the count cannot be read", async () => {
    for (const count of ["fails", { ok: false, status: 500, body: { error: "x" } }] as const) {
      const t = load({ count, answer: false });
      await t.api.setIocAttribution(BAD, "attacker");
      expect(t.confirm.mock.calls[0][0]).toContain("could not be counted");
      expect(t.confirm.mock.calls[0][0]).not.toMatch(/raises \d/);
      expect(t.puts).toEqual([]);
    }
  });

  // protects=a value that is not an address costs no question and no count; fails_when=a domain is counted;
  // no_claim=none beyond protects
  it("counts nothing for a value that is not an address", async () => {
    const t = load({});
    await t.api.setIocAttribution("evil.example", "attacker");
    expect(t.counted).toEqual([]);
    expect(t.puts).toHaveLength(1);
  });

  // protects=the message says what happened and what was left; fails_when=a part is missing or a cut
  // count reads as exact; no_claim=none beyond protects
  it("reports raised, refused and below-minimum events after saving", async () => {
    const body = impact({ raise: 3, refusedInbound: 1, belowMinimum: 40, belowMinimumIsFloor: true });
    const t = load({ count: { ok: true, body } });
    await t.api.setIocAttribution(BAD, "attacker");
    expect(t.showToast).toHaveBeenCalledWith(
      `${BAD}: 3 events raised to High; 1 refused inbound connection left as they were; ` +
        "40+ in the super-timeline only, below the case minimum, not raised.",
      "success",
    );
  });

  // protects=the message gives what the save did, not what was counted before it; fails_when=events that
  // arrived in between are left out; no_claim=none beyond protects
  it("reports the server's own numbers when the save returns them", async () => {
    const t = load({
      count: { ok: true, body: impact({ raise: 3 }) },
      saved: { ok: true, body: {}, rows: { raised: 5, lowered: 0 } },
    });
    await t.api.setIocAttribution(BAD, "attacker");
    expect(t.showToast.mock.calls[0][0]).toContain("5 events raised to High");
  });

  // protects=a label saved without its grades shows as saved, with the server's reason; fails_when=the
  // chip is missing or the reason is replaced by a status code; no_claim=none beyond protects
  it("shows the saved label and the server's reason when the grades failed", async () => {
    const error = "The label was saved, but the event grades could not be updated.";
    const t = load({
      count: { ok: true, body: impact({ raise: 1 }) },
      saved: { ok: false, status: 500, body: { error, map: labelled("attacker") } },
    });
    await t.api.setIocAttribution(BAD, "attacker");
    expect(t.api.iocAttributionOf({ value: BAD })).toBe("attacker");
    expect(t.showToast).toHaveBeenCalledWith(expect.stringContaining(error), "error");
  });

  // protects=a raised row says so with its reason and earlier grade, escaped; fails_when=another row shows
  // it or markup gets through; no_claim=its place in the row (attackerLabel.spec.ts)
  it("draws the badge on a raised row only, and escapes it", () => {
    const { api } = load({});
    expect(api.attackerRaiseBadge({ severity: "High" })).toBe("");
    const html = api.attackerRaiseBadge({
      attackerRaise: { from: "Low", address: '"><script>', basis: "unconfirmed" },
    });
    expect(html).toContain(">attacker address</span>");
    expect(html).toContain("Raised from Low");
    expect(html).toContain("does not confirm who sent");
    expect(html).not.toContain("<script>");
    const page = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(page).toContain("attackerRaiseBadge(e)");
    expect(page).toContain('id="env-DFIR_ATTACKER_RAISE_CONFIRM"');
  });
});
