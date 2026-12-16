import { describe, expect, it } from "vitest";
import {
  buildCollectionInventory,
  renderCollectionInventory,
} from "../../src/analysis/collectionInventory.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3709 — the exfiltration answer is judged against what the case holds: storage data-plane rows
// present, or not collected. A case with no cloud rows says nothing about cloud storage.

function ev(id: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-11-02T10:00:00Z",
    description: `event ${id}`,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

const render = (events: ForensicEvent[]) => renderCollectionInventory(buildCollectionInventory({ events }));

describe("storage data-plane line (#3709)", () => {
  it("lists the storage rows and the not-checked rule when the case holds them", () => {
    const out = render([
      ev("a", { sources: ["Azure Activity"] }),
      ev("s1", { sources: ["Azure Storage Logs"] }),
      ev("s2", { sources: ["Azure Storage Logs"] }),
    ]);
    expect(out).toContain("Cloud storage data-plane requests (Azure Storage Logs): 2 row(s)");
    expect(out).toContain('say "not checked"');
  });

  it("says not collected for a cloud case with no storage data-plane rows", () => {
    const out = render([ev("a", { sources: ["Azure Activity"] })]);
    expect(out).toContain("none in the case — not collected");
    expect(out).toContain('"not collected"');
  });

  it("storage rows outside the investigation window are collected, not checked (Codex review)", () => {
    const inWindow = [ev("a", { sources: ["Azure Activity"] })];
    const all = [
      ...inWindow,
      ev("s1", { sources: ["Azure Storage Logs"], timestamp: "2026-10-01T00:00:00Z" }),
    ];
    const out = renderCollectionInventory(buildCollectionInventory({ events: inWindow, caseEvents: all }));
    expect(out).toContain("none in the investigation window; 1 row(s) outside the investigation window");
    expect(out).not.toContain("not collected\n");
  });

  it("adds nothing to a host-only case", () => {
    const out = render([ev("p", { sources: ["Velociraptor"], asset: "WS01" })]);
    expect(out).not.toMatch(/data-plane/);
  });
});
