// #3217: a screenshot is kept only when the window still shows the tab (and URL) read before the
// capture, so a stored screenshot never carries another tab's URL and title.
import { describe, it, expect } from "vitest";
import { capturedTabStillMatches } from "../src/captureTabCheck.js";

const before = { id: 7, url: "https://console.example.test/app/index.html#/hunts" };

describe("capturedTabStillMatches", () => {
  it("is true when the same tab still shows the same URL", () => {
    expect(capturedTabStillMatches(before, { id: 7, url: before.url })).toBe(true);
  });

  it("is false when the active tab could not be read after the capture", () => {
    expect(capturedTabStillMatches(before, undefined)).toBe(false);
  });

  it("is false when the analyst switched to another tab", () => {
    expect(capturedTabStillMatches(before, { id: 8, url: before.url })).toBe(false);
  });

  it("is false when the page navigated during the capture", () => {
    expect(capturedTabStillMatches(before, { id: 7, url: "https://console.example.test/app/index.html#/flows" })).toBe(false);
  });

  it("is false when the new URL is not readable (host without access)", () => {
    expect(capturedTabStillMatches(before, { id: 7 })).toBe(false);
  });

  it("is false when the URL before the capture is unknown", () => {
    expect(capturedTabStillMatches({ id: 7 }, { id: 7, url: before.url })).toBe(false);
  });

  it("is false when either tab id is missing", () => {
    expect(capturedTabStillMatches({ url: before.url }, { url: before.url })).toBe(false);
  });
});
