import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// #3486 — a disabled button inside a dialog must LOOK disabled. The false-positive preview's Apply is
// disabled while "Working out what this changes…" is on screen, but the page's base button rule gave
// it the same solid accent look as an enabled one, so an analyst clicked it for minutes with nothing
// happening. The rule covers every .comment-modal dialog (the mark modal's Confirm is disabled while
// its save runs, too).

const css = readFileSync(new URL("../../../public/css/dashboard-panels.css", import.meta.url), "utf8");
const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

function ruleFor(selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = css.match(new RegExp(`(?:^|[},\\s])${escaped}\\s*(?:,[^{]*)?\\{([^}]*)\\}`, "m"));
  return m ? m[1] : "";
}

describe("disabled buttons in dialogs (#3486)", () => {
  it("dims a disabled dialog button and shows it cannot be clicked", () => {
    const body = ruleFor(".comment-modal button:disabled");
    expect(body).toMatch(/opacity:\s*0?\.\d+/);
    expect(body).toMatch(/cursor:\s*not-allowed/);
  });

  it("the preview's Apply is a dialog button that starts disabled", () => {
    // The overlay's own markup: from its opening tag to the next overlay, so Apply must sit INSIDE it.
    const start = html.indexOf('<div id="fpPreviewOverlay"');
    expect(start).toBeGreaterThanOrEqual(0);
    const end = html.indexOf('class="comment-overlay"', html.indexOf(">", start));
    const overlay = html.slice(start, end > start ? end : undefined);
    const modalAt = overlay.indexOf('<div class="comment-modal">');
    const applyAt = overlay.indexOf('id="fpPreviewApplyBtn"');
    expect(modalAt).toBeGreaterThanOrEqual(0);
    expect(applyAt).toBeGreaterThan(modalAt);
    // Every div opened inside the modal before Apply is closed after it: Apply is a descendant.
    const before = overlay.slice(modalAt, applyAt);
    expect((before.match(/<div\b/g) ?? []).length).toBeGreaterThan((before.match(/<\/div>/g) ?? []).length);
    expect(overlay.slice(applyAt, overlay.indexOf(">", applyAt))).toMatch(/\bdisabled\b/);
  });
});
