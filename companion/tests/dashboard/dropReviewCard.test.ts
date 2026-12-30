// #4334: the review card of a large drop — what it sends, and to which case.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Api = Record<string, (...args: unknown[]) => unknown>;
const ESC = ["dashboard-escape.js"];
const type = (id: string, choice: string) => ({
  ...{ id, label: `<b>${id}</b>`, reason: "r", advice: "import", files: 2, bytes: 10, choice, picked: [] },
});
const REVIEW = {
  review: {
    id: "r1",
    files: 4,
    bytes: 20,
    lacksAudit: true,
    types: [type("dns", "import"), type("pcap", "later")],
  },
  later: [],
  late: 3,
};

async function card(body: unknown = REVIEW, ok = true, status = 200) {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-drop-review.js", ESC, p.globals);
  p.open("CASE-A");
  api.loadDropReview("CASE-A");
  p.requests.at(-1)!.answer(body, ok, status);
  await drainAll();
  const el = p.el("dropReview");
  const click = async (dataset: Record<string, string>): Promise<void> => {
    const button = { dataset };
    el.fire("click", { target: { closest: () => button } });
    await drainAll();
  };
  return { p, api, el, click };
}

describe("the review card (#4334)", () => {
  it("shows the types escaped, the gap in audit logs and the later files", async () => {
    const { el } = await card();
    expect(el.innerHTML).toContain("&lt;b&gt;dns");
    expect(el.innerHTML).toContain("No audit or endpoint logs");
    expect(el.innerHTML).toContain("3 files came after this list");
  });

  it.each([
    [{ superRows: 50_000, superCap: 100_000 }, "(50% full)", "no row limit"],
    [{ superRows: 50_000, superCap: null }, "no row limit", "% full"], // #4384
  ])("says how full the super-timeline is, or that it has no limit", async (room, shown, absent) => {
    const { el } = await card({ ...REVIEW, review: { ...REVIEW.review, ...room } });
    expect(el.innerHTML).toContain(shown);
    expect(el.innerHTML).not.toContain(absent);
  });

  // Found by /qa on 2026-12-29: "Later: 1 file … Import them when you need them."
  it.each([
    [1, "Import it when you need it."],
    [2, "Import them when you need them."],
  ])("the Later list speaks of %i file(s) in the right number", async (files, text) => {
    const { el } = await card({ review: null, later: [{ ...type("eve", "later"), files }], late: 0 });
    expect(el.innerHTML).toContain(text);
  });

  it("sends every type as the card shows it", async () => {
    const { p, click } = await card();
    await click({ dr: "choice", type: "pcap", choice: "import" });
    p.requests.at(-1)!.answer({ saved: true });
    await drainAll();
    await click({ dr: "start" });
    const sent = p.requests.at(-1)!;
    expect(sent.url).toBe("/cases/CASE-A/drop/review/start");
    expect(JSON.parse(sent.init!.body!)).toEqual({
      ...{ id: "r1", actor: "" },
      choices: { dns: { choice: "import", picked: [] }, pcap: { choice: "import", picked: [] } },
    });
  });

  it("sends a waiting action to the case it was pressed in, not to the one opened since", async () => {
    const { p, api, click } = await card();
    await click({ dr: "choice", type: "pcap", choice: "import" });
    const save = p.requests.at(-1)!;
    await click({ dr: "start" });
    expect(p.requests.at(-1)).toBe(save); // it waits for the save
    p.open("CASE-B");
    api.resetDropReview("CASE-B");
    save.answer({ saved: true });
    await drainAll();
    expect(p.requests.at(-1)!.url).toBe("/cases/CASE-A/drop/review/start");
  });

  it("says that the drop folder is paused when the record cannot be read", async () => {
    const { el } = await card({ error: "could not be read" }, false, 500);
    expect(el.innerHTML).toContain("The drop folder is paused");
  });
});
