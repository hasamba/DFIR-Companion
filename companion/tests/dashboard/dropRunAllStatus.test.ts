// #4350: after "Run tools on these files", the status line must not say "no tool" for a file the drop
// review holds back. It counts those apart from the files that have no tool.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Api = Record<string, (...args: unknown[]) => unknown>;
const ESC = [
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-text.js",
  "dashboard-glyphs.js",
  "dashboard-values.js",
];
const HELD = "not run (waiting for your choice in the drop review, set to Later, or changed on disk)";

async function statusAfterRun(answer: Record<string, number>) {
  const p = fakePage();
  const api = loadDashboardModule<Api>("dashboard-import-changes.js", [...ESC, "dashboard-drop-held.js"], {
    ...p.globals,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    openSettingsTab: () => {},
    renderTimelineEvents: () => {},
    renderIocs: () => {},
    confirm: () => true,
  });
  p.open("CASE-A");
  api.loadDropStatus("CASE-A");
  const pending = [{ relpath: "web.pcap", configured: true, suggestedTool: "suricata" }];
  p.requests.find((r) => r.url.endsWith("/drop-status"))!.answer({ status: { pendingRawInputs: pending } });
  await drainAll();
  (p.el("dropRunAll") as unknown as { onclick: () => void }).onclick();
  p.requests.find((r) => r.url.endsWith("/drop/run-pending"))!.answer(answer);
  await drainAll();
  return p.el("status").textContent;
}

describe("drop banner: the status line after Run (#4350)", () => {
  it("names held files apart, with no 'no tool' part", async () => {
    expect(await statusAfterRun({ ran: 0, failed: 0, skipped: 1, withheld: 1 })).toBe(
      `Ran 0 tool run(s), 1 ${HELD}`,
    );
  });

  it("counts held files and files with no tool separately", async () => {
    expect(await statusAfterRun({ ran: 2, failed: 0, skipped: 5, withheld: 3 })).toBe(
      `Ran 2 tool run(s), 2 skipped (no tool), 3 ${HELD}`,
    );
  });

  it("reads as before when no file is held", async () => {
    expect(await statusAfterRun({ ran: 1, failed: 0, skipped: 2, withheld: 0 })).toBe(
      "Ran 1 tool run(s), 2 skipped (no tool)",
    );
  });

  it("still shows the failed files", async () => {
    expect(await statusAfterRun({ ran: 1, failed: 2, skipped: 3, withheld: 1 })).toBe(
      `Ran 1 tool run(s), 2 failed, 2 skipped (no tool), 1 ${HELD}`,
    );
  });
});
