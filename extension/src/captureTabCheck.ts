// Screenshot provenance check (#3217). captureVisibleTab takes a WINDOW id, so it captures whatever
// tab that window shows at that moment, while the URL and title stored with the image were read
// before an await. If the analyst switched tab or the page navigated in between, the image and its
// URL would describe different pages. This pure check compares the tab read before the capture with
// the window's active tab read after it; the caller discards the screenshot on a mismatch.

export interface TabIdentity {
  id?: number;
  url?: string;
}

/**
 * True only when the window still shows the same tab at the same URL. A missing tab, id or URL
 * counts as a mismatch: without the `tabs` permission, a tab on a host the analyst has not granted
 * comes back with no URL, and an unverified pairing must never be stored.
 */
export function capturedTabStillMatches(before: TabIdentity, after: TabIdentity | undefined): boolean {
  if (!after || before.id === undefined || after.id === undefined) return false;
  if (!before.url || !after.url) return false;
  return before.id === after.id && before.url === after.url;
}
