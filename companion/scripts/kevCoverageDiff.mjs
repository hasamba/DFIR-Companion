import { createHash } from "node:crypto";

/**
 * Weekly KEV product-coverage check (#3606) — the pure half. The I/O is in kev-coverage-check.mjs.
 *
 * The Possible Entry Points (KEV) panel (#3598) recognises a hand-written list of products. The
 * CVEs under a covered product refresh with the catalog by themselves; the product LIST does not.
 * This compares the CISA KEV feed against that list and data/kev-product-coverage.json and reports
 * what a person has not reviewed yet:
 *
 *   • watch        — server products a fingerprint could cover, not covered yet (the actionable list);
 *   • unclassified — products in no bucket at all: a person files each under watch or exclude;
 *   • conflicts    — a product two buckets both claim (a broad exclude catching a watched product).
 *
 * "New" is by CVE id against the reviewed snapshot in the coverage file, never by date: CISA can add
 * an entry whose dateAdded is older than the last review. A CVE already reviewed that has since turned
 * ransomware-linked is reported again. Covered and excluded products are never reported. Nothing here
 * edits fingerprints; `accept` only records that a person reviewed the current feed.
 */

/** Marker the workflow dedupes on: one open issue, whatever the snapshot. */
export const ISSUE_MARKER = "[kev-coverage]";
export const ISSUE_TITLE = `KEV product coverage: entries to review ${ISSUE_MARKER}`;
const MAX_BODY = 60_000;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

function realDay(s) {
  const m = DAY.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCFullYear() === +m[1] && d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3];
}

const text = (v) => (typeof v === "string" ? v.trim() : "");

/**
 * The parsed CISA feed, or a thrown error naming what is wrong. A feed that cannot be trusted must
 * fail the run: reporting "nothing new" for a feed that was not read would hide the very gap.
 */
export function validateFeed(json) {
  if (!json || typeof json !== "object" || !Array.isArray(json.vulnerabilities)) {
    throw new Error("KEV feed: no vulnerabilities array");
  }
  const rows = json.vulnerabilities;
  if (rows.length === 0) throw new Error("KEV feed: the vulnerabilities array is empty");
  // A truncated or reshaped feed must not pass as "nothing new" (#3606 review): count is required.
  if (!Number.isInteger(json.count) || json.count !== rows.length) {
    throw new Error(`KEV feed: count is ${JSON.stringify(json.count)}, the array holds ${rows.length}`);
  }
  const seen = new Set();
  const entries = rows.map((r, i) => {
    const cveID = text(r?.cveID);
    const vendor = text(r?.vendorProject);
    const product = text(r?.product);
    const dateAdded = text(r?.dateAdded);
    if (!CVE_ID.test(cveID)) throw new Error(`KEV feed: row ${i} has no valid cveID`);
    if (seen.has(cveID)) throw new Error(`KEV feed: ${cveID} appears twice`);
    seen.add(cveID);
    if (!vendor || !product) throw new Error(`KEV feed: ${cveID} has no vendor or product`);
    if (!realDay(dateAdded)) throw new Error(`KEV feed: ${cveID} has an invalid dateAdded "${dateAdded}"`);
    return {
      cveID,
      vendor,
      product,
      dateAdded,
      name: text(r?.vulnerabilityName),
      // Only "Known" is confirmed; "Unknown" or an absent field is not.
      ransomware: text(r?.knownRansomwareCampaignUse).toLowerCase() === "known",
    };
  });
  return { catalogVersion: text(json.catalogVersion) || "unknown", entries };
}

function compileRule(rule, bucket, i, needsProduct) {
  const where = `${bucket}[${i}]`;
  const vendor = text(rule?.vendor);
  if (!vendor) throw new Error(`coverage file: ${where} has no vendor`);
  const source = text(rule?.product);
  if (needsProduct && !source) throw new Error(`coverage file: ${where} has no product pattern`);
  let product = null;
  if (source) {
    try {
      product = new RegExp(source, "i");
    } catch (err) {
      throw new Error(`coverage file: ${where} product pattern is not a valid regex: ${err.message}`);
    }
  }
  const why = text(bucket === "watch" ? rule?.note : rule?.reason);
  if (!why) throw new Error(`coverage file: ${where} needs a ${bucket === "watch" ? "note" : "reason"}`);
  return { vendor: vendor.toLowerCase(), product, label: `${vendor} / ${source || "*"}`, why };
}

function idList(v, where) {
  if (!Array.isArray(v) || v.some((s) => !CVE_ID.test(s))) {
    throw new Error(`coverage file: ${where} must be a list of CVE ids`);
  }
  return new Set(v);
}

/** The coverage file, checked and compiled; throws on anything malformed. */
export function compileCoverage(cov) {
  if (!cov || typeof cov !== "object") throw new Error("coverage file: not an object");
  if (!Array.isArray(cov.watch) || !Array.isArray(cov.exclude)) {
    throw new Error("coverage file: watch and exclude must be lists");
  }
  const reviewed = cov.reviewed ?? {};
  return {
    watch: cov.watch.map((r, i) => compileRule(r, "watch", i, true)),
    // An exclude with no product pattern covers the whole vendor; keep those to vendors with no
    // server products (the conflicts section catches one that grows a watched product).
    exclude: cov.exclude.map((r, i) => compileRule(r, "exclude", i, false)),
    reviewedCves: idList(reviewed.cves ?? [], "reviewed.cves"),
    reviewedRansomware: idList(reviewed.ransomwareKnown ?? [], "reviewed.ransomwareKnown"),
    reviewedVersion: text(reviewed.catalogVersion) || "none",
  };
}

const ruleMatches = (rule, e) =>
  e.vendor.toLowerCase() === rule.vendor && (!rule.product || rule.product.test(e.product));

/**
 * Every bucket that claims the entry. `isCovered(vendor, product)` is the panel's own matcher, so
 * "covered" here means exactly what the panel lists.
 */
export function claims(entry, compiled, isCovered) {
  const out = [];
  if (isCovered(entry.vendor, entry.product)) out.push({ bucket: "covered", label: "a panel fingerprint" });
  for (const r of compiled.watch)
    if (ruleMatches(r, entry)) out.push({ bucket: "watch", label: r.label, why: r.why });
  for (const r of compiled.exclude)
    if (ruleMatches(r, entry)) out.push({ bucket: "exclude", label: r.label, why: r.why });
  return out;
}

const pairKey = (e) => `${e.vendor}\u0000${e.product}`;

function groupEntries(list) {
  const groups = new Map();
  for (const { entry, note, flipped } of list) {
    const key = pairKey(entry);
    const g = groups.get(key) ?? { vendor: entry.vendor, product: entry.product, note, cves: [] };
    g.cves.push({ ...entry, flipped });
    groups.set(key, g);
  }
  return [...groups.values()]
    .map((g) => ({
      ...g,
      cves: [...g.cves].sort((a, b) => a.cveID.localeCompare(b.cveID, "en")),
      ransomware: g.cves.filter((c) => c.ransomware).length,
    }))
    .sort(
      (a, b) =>
        b.ransomware - a.ransomware ||
        b.cves.length - a.cves.length ||
        a.vendor.localeCompare(b.vendor, "en") ||
        a.product.localeCompare(b.product, "en"),
    );
}

/** What a person has not reviewed yet, grouped per product, deterministically ordered. */
export function buildReport(feed, compiled, isCovered) {
  const watch = [];
  const unclassified = [];
  const conflicts = new Map();
  for (const entry of feed.entries) {
    const isNew = !compiled.reviewedCves.has(entry.cveID);
    const flipped = !isNew && entry.ransomware && !compiled.reviewedRansomware.has(entry.cveID);
    const by = claims(entry, compiled, isCovered);
    if (by.length > 1) {
      // Reported whether new or not: a rule change can create a conflict over old entries.
      const key = pairKey(entry);
      if (!conflicts.has(key)) conflicts.set(key, { vendor: entry.vendor, product: entry.product, by });
      continue;
    }
    if (!isNew && !flipped) continue;
    const bucket = by[0]?.bucket ?? "unclassified";
    if (bucket === "watch") watch.push({ entry, note: by[0].why, flipped });
    else if (bucket === "unclassified") unclassified.push({ entry, flipped });
  }
  return {
    catalogVersion: feed.catalogVersion,
    reviewedVersion: compiled.reviewedVersion,
    watch: groupEntries(watch),
    unclassified: groupEntries(unclassified),
    conflicts: [...conflicts.values()].sort(
      (a, b) => a.vendor.localeCompare(b.vendor, "en") || a.product.localeCompare(b.product, "en"),
    ),
  };
}

/**
 * Identity of what the issue asks a person to review: only the actionable content, never the live
 * catalog version, so a feed change that adds nothing to review neither edits the issue nor
 * invalidates an --accept (#3606 review).
 */
export function reviewId(r) {
  const pick = (groups) =>
    groups.map((g) => [g.vendor, g.product, g.cves.map((c) => [c.cveID, c.ransomware, c.flipped])]);
  const canonical = JSON.stringify([
    pick(r.watch),
    pick(r.unclassified),
    r.conflicts.map((c) => [c.vendor, c.product, c.by.map((b) => [b.bucket, b.label])]),
  ]);
  return createHash("sha256").update(canonical).digest("hex").slice(0, 16);
}

export const hasChanges = (r) => r.watch.length > 0 || r.unclassified.length > 0 || r.conflicts.length > 0;

// KEV text goes inside fenced blocks, so Markdown and @mentions in it stay inert. Backticks and
// line breaks are the only characters that could break out of a fence or a line.
const literal = (s) =>
  String(s)
    .replace(/`/g, "'")
    .replace(/[\r\n]+/g, " ");

function groupLines(groups) {
  const lines = [];
  for (const g of groups) {
    const tail = g.ransomware ? `, ${g.ransomware} ransomware-linked` : "";
    lines.push(
      `${literal(g.vendor)} / ${literal(g.product)}  (${g.cves.length} entr${g.cves.length === 1 ? "y" : "ies"}${tail})`,
    );
    if (g.note) lines.push(`    note: ${literal(g.note)}`);
    for (const c of g.cves) {
      const marks = [c.ransomware ? "ransomware" : "", c.flipped ? "NOW ransomware-linked" : ""].filter(
        Boolean,
      );
      lines.push(
        `    ${c.cveID}  ${c.dateAdded}${marks.length ? `  [${marks.join(", ")}]` : ""}  ${literal(c.name)}`,
      );
    }
  }
  return lines;
}

const fence = (lines) => ["```text", ...lines, "```"].join("\n");

/** The issue body. Deterministic for a given feed + coverage file. */
export function renderReport(r) {
  const parts = [
    "The weekly KEV product-coverage check (#3606) found KEV entries nobody has reviewed against the " +
      "Possible Entry Points (KEV) panel's product list.",
    "",
    `Review id **${reviewId(r)}**; last reviewed snapshot **${literal(r.reviewedVersion)}**.`,
    "Covered products need nothing (their CVEs reach the panel by themselves) and excluded products are " +
      "left out on purpose, so neither appears here.",
  ];
  if (r.watch.length) {
    parts.push(
      "",
      "## Server products with no fingerprint",
      "",
      "Each could be added to the panel if two things hold: the evidence identifies the product (its install " +
        "folder, its own process, or files it writes), and its exploitation is graded above Info. See #3603 " +
        "for a product that fails the second.",
      "",
      fence(groupLines(r.watch)),
    );
  }
  if (r.unclassified.length) {
    parts.push(
      "",
      "## Not yet classified",
      "",
      "File each product under `watch` (server software a fingerprint could cover) or `exclude` (operating " +
        "system, client, mobile, or an edge appliance — #3607) in `companion/data/kev-product-coverage.json`.",
      "",
      fence(groupLines(r.unclassified)),
    );
  }
  if (r.conflicts.length) {
    const lines = r.conflicts.flatMap((c) => [
      `${literal(c.vendor)} / ${literal(c.product)}`,
      ...c.by.map((b) => `    ${b.bucket}: ${literal(b.label)}`),
    ]);
    parts.push(
      "",
      "## Products two rules both claim",
      "",
      "Narrow one rule so each product is in exactly one place.",
      "",
      fence(lines),
    );
  }
  parts.push(
    "",
    "## When done",
    "",
    "First record the review: the command refuses if the live feed now holds anything this issue did not " +
      "show, or if `watch`/`exclude` were edited first. Then add any fingerprint and file the unclassified " +
      "products under `watch` or `exclude`, and commit everything together:",
    "",
    "```sh",
    `node --experimental-strip-types companion/scripts/kev-coverage-check.mjs --accept ${reviewId(r)}`,
    "```",
    "",
    "The next weekly run closes this issue once nothing is left to review.",
  );
  const body = parts.join("\n") + "\n";
  if (body.length <= MAX_BODY) return body;
  const cut = body.slice(0, MAX_BODY);
  const openFence = (cut.match(/^```/gm) ?? []).length % 2 === 1 ? "\n```" : "";
  return `${cut}${openFence}\n\n…truncated — run the check with --dry-run for the full list.\n`;
}

/** The coverage file with the current feed recorded as reviewed. Never touches watch or exclude. */
export function acceptSnapshot(cov, feed) {
  const ids = feed.entries.map((e) => e.cveID).sort();
  return {
    ...cov,
    reviewed: {
      catalogVersion: feed.catalogVersion,
      cves: ids,
      ransomwareKnown: feed.entries
        .filter((e) => e.ransomware)
        .map((e) => e.cveID)
        .sort(),
    },
  };
}

export const serializeCoverage = (cov) => `${JSON.stringify(cov, null, 2)}\n`;
