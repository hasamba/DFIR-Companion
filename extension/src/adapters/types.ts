// Tool-specific "site adapters" (issue #102). The extension does NOT try to understand every
// website — it carries a small registry of adapters for known DFIR consoles (Splunk, Velociraptor,
// Elastic/Kibana, CrowdStrike Falcon). An adapter answers three questions, all PURE so they can be
// unit-tested without a browser:
//   1. is THIS tab one of my tools?            → matchUrl
//   2. which of the page's API responses carry result rows?  → apiPatterns
//   3. given one of those response bodies, what are the clean rows?  → extractRows
// The browser-only glue (hooking fetch/XHR, injecting the push button) lives in pageHook.ts /
// artifactCapture.ts and consumes these pure adapters.

export interface Adapter {
  /** Stable id — used in the pushed evidence filename + log lines. */
  readonly id: string;
  /** Human label shown in the injected page button. */
  readonly label: string;
  /** True when this adapter recognizes the page (host / path / port signature). */
  matchUrl(url: URL): boolean;
  /**
   * Optional DOM signature (title pattern, known root element ids, meta tags), tried only as a
   * FALLBACK when no adapter's matchUrl wins — see adapterForPage() in registry.ts. Covers tools
   * deployed behind a reverse proxy, a vanity hostname, or a custom path (e.g. Kibana at `/soc/`,
   * a self-hosted Velociraptor on an arbitrary host) that matchUrl can't recognize (issue #76).
   * Pure — accepts an injected Document — so it's unit-testable without a browser.
   */
  matchDom?(doc: Document): boolean;
  /**
   * Regex sources (matched case-insensitively against a response URL) for the tool's data API.
   * The MAIN-world hook only forwards bodies whose URL matches one of these — so we never copy
   * unrelated traffic. Strings (not RegExp) so they survive the postMessage bridge to the page.
   */
  readonly apiPatterns: readonly string[];
  /**
   * Pull the clean result rows out of one captured API response body. Returns `null` when the
   * body isn't a recognized result envelope (the hook may forward several API shapes — only the
   * results-bearing one yields rows). Tolerant by design: tool API shapes drift across versions.
   */
  extractRows(url: string, body: unknown): unknown[] | null;
  /**
   * Optional: true only when the body is this tool's results envelope carrying ZERO rows (never for
   * UI-internal tables or unrelated traffic). `extractRows` returns `null` for both "not a result"
   * and "an empty result", so without this the capture cannot tell that the analyst's query came
   * back empty and would keep offering the previous query's rows (#3218).
   */
  isEmptyResult?(url: string, body: unknown): boolean;
  /**
   * Optional: the part of the page address that names the view. A change means the rows on screen
   * belong to another view, so the capture is cleared (#3249). Return "" to opt out.
   */
  routeKey?(pageUrl: string): string;
  /**
   * Optional CSS selector narrowing the DOM-scrape fallback to the results table. When absent the
   * scraper picks the largest visible <table> on the page.
   */
  readonly tableSelector?: string;
  /**
   * Optional: derive a human "source label" (the artifact / notebook the rows came from) so each
   * pushed row can record where to navigate back to. Given the intercepted API URL, the page URL,
   * the page's <input> values (for combo-box selectors), and the rows. Pure. Returns "" when unknown.
   */
  sourceLabel?(opts: { apiUrl: string; pageUrl: string; domInputs: readonly string[]; domHeadings: readonly string[]; rows: readonly unknown[] }): string;
  /**
   * Optional: post-process rows that came from a DOM table scrape (the hook-miss fallback). Allows
   * adapters to improve list-view scrape quality — e.g. extracting Splunk selected-field key=value
   * pairs from the raw event text column into proper field objects. Returns the processed rows.
   */
  processScrapedRows?(rows: unknown[]): unknown[];
}

/** A captured set of rows ready to push to the companion. */
export interface CapturedArtifact {
  adapterId: string;
  rows: unknown[];
  sourceUrl: string;
  /** "intercept" (clean API JSON) or "scrape" (parsed from the visible table). */
  via: "intercept" | "scrape";
  /** The artifact / notebook the rows came from (also stamped onto each row's `_Source`). */
  label?: string;
}
