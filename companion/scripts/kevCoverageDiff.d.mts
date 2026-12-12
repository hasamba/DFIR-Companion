// Types for kevCoverageDiff.mjs. It is .mjs so the kev-coverage-check workflow runs it under plain
// `node` with no install step, and tsconfig has no allowJs, so the test that imports it needs this
// bridge (the same arrangement as upstreamRulesDiff.d.mts). Nothing generates this file.

export interface FeedEntry {
  cveID: string;
  vendor: string;
  product: string;
  dateAdded: string;
  name: string;
  ransomware: boolean;
}
export interface Feed {
  catalogVersion: string;
  entries: FeedEntry[];
}
export interface CoverageFile {
  watch: { vendor: string; product: string; note: string }[];
  exclude: { vendor: string; product?: string; reason: string }[];
  reviewed?: { catalogVersion?: string; cves?: string[]; ransomwareKnown?: string[] };
  [key: string]: unknown;
}
export interface CompiledCoverage {
  reviewedCves: Set<string>;
  reviewedRansomware: Set<string>;
  reviewedVersion: string;
}
export type IsCovered = (vendor: string, product: string) => boolean;
export interface ReportGroup {
  vendor: string;
  product: string;
  note?: string;
  ransomware: number;
  cves: (FeedEntry & { flipped: boolean })[];
}
export interface Report {
  catalogVersion: string;
  reviewedVersion: string;
  watch: ReportGroup[];
  unclassified: ReportGroup[];
  conflicts: { vendor: string; product: string; by: { bucket: string; label: string }[] }[];
}

export const ISSUE_MARKER: string;
export const ISSUE_TITLE: string;
export function validateFeed(json: unknown): Feed;
export function compileCoverage(cov: unknown): CompiledCoverage;
export function claims(
  entry: FeedEntry,
  compiled: CompiledCoverage,
  isCovered: IsCovered,
): { bucket: string }[];
export function buildReport(feed: Feed, compiled: CompiledCoverage, isCovered: IsCovered): Report;
export function hasChanges(report: Report): boolean;
export function renderReport(report: Report): string;
export function acceptSnapshot<T extends CoverageFile>(cov: T, feed: Feed): T;
export function serializeCoverage(cov: CoverageFile): string;
export function reviewId(report: Report): string;
