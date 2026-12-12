/**
 * Weekly KEV product-coverage check (#3606) — the I/O half. The logic is in kevCoverageDiff.mjs.
 *
 * Runs under `node --experimental-strip-types` so it can load the panel's own product fingerprints
 * (src/analysis/kevProductFingerprints.ts, kept dependency-free for this) and use the exact matcher
 * the panel uses.
 *
 *   node --experimental-strip-types companion/scripts/kev-coverage-check.mjs --dry-run
 *       print what is left to review; write nothing
 *   node --experimental-strip-types companion/scripts/kev-coverage-check.mjs --body-file <path>
 *       also write the issue body to <path>, and `changed` / `title` to $GITHUB_OUTPUT
 *   node --experimental-strip-types companion/scripts/kev-coverage-check.mjs --accept
 *       after a person has acted on the issue: record the current feed as reviewed in
 *       data/kev-product-coverage.json (watch and exclude are never touched)
 *
 * Any failure to fetch or trust the feed exits non-zero: it never reports "nothing new" for a feed
 * it could not read.
 */
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import {
  ISSUE_TITLE,
  acceptSnapshot,
  buildReport,
  compileCoverage,
  hasChanges,
  renderReport,
  serializeCoverage,
  validateFeed,
} from "./kevCoverageDiff.mjs";

const FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const COVERAGE = new URL("../data/kev-product-coverage.json", import.meta.url);
const FINGERPRINTS = new URL("../src/analysis/kevProductFingerprints.ts", import.meta.url);

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

async function loadMatcher() {
  let mod;
  try {
    mod = await import(FINGERPRINTS.href);
  } catch (err) {
    throw new Error(
      `cannot load the panel's fingerprints (${err.message}). Run with: node --experimental-strip-types`,
    );
  }
  const fps = mod.KEV_PRODUCT_FINGERPRINTS;
  if (!Array.isArray(fps) || fps.length === 0 || typeof mod.kevFingerprintMatches !== "function") {
    throw new Error("the panel's fingerprint module has no fingerprints or no matcher");
  }
  return (vendor, product) => fps.some((fp) => mod.kevFingerprintMatches(fp, vendor, product));
}

async function fetchFeed() {
  const res = await fetch(FEED_URL, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`KEV feed: HTTP ${res.status} from ${FEED_URL}`);
  return validateFeed(await res.json());
}

async function main() {
  const coverage = JSON.parse(readFileSync(COVERAGE, "utf8"));
  const compiled = compileCoverage(coverage);
  const [feed, isCovered] = await Promise.all([fetchFeed(), loadMatcher()]);

  if (process.argv.includes("--accept")) {
    writeFileSync(COVERAGE, serializeCoverage(acceptSnapshot(coverage, feed)));
    console.log(`Recorded ${feed.entries.length} KEV entries (catalog ${feed.catalogVersion}) as reviewed.`);
    return;
  }

  const report = buildReport(feed, compiled, isCovered);
  const changed = hasChanges(report);
  const body = renderReport(report);
  console.log(changed ? body : `Nothing to review (catalog ${feed.catalogVersion}).`);

  const bodyFile = arg("--body-file");
  if (bodyFile && !process.argv.includes("--dry-run")) {
    writeFileSync(bodyFile, body);
    if (process.env.GITHUB_OUTPUT) {
      appendFileSync(process.env.GITHUB_OUTPUT, `changed=${changed}\ntitle=${ISSUE_TITLE}\n`);
    }
  }
}

main().catch((err) => {
  console.error(`kev-coverage-check: ${err.message}`);
  process.exit(1);
});
