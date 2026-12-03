// Report lines for service fingerprints (#3168): the Athar rule matches behind each IOC's
// "Athar (via Shodan)" row, placed under the IOC table (section 4.4). The HTML report renders this
// same Markdown. Every value except the rule fields came from what the service returned to Shodan,
// so each goes through oneLineMd; a link is drawn only to the pinned Athar repository. Each line
// names the rule author — the Detection Rule License 1.1 asks for that on every match.

import type { InvestigationState } from "../analysis/stateTypes.js";
import type { ServiceFingerprint } from "../analysis/serviceFingerprintTypes.js";
import { lastKnownAssertions } from "../analysis/intelViews.js";
import { oneLineMd } from "./mdText.js";

const ATHAR_LINK_PREFIX = "https://github.com/Athar-HQ/Athar/blob/";
const LINES_PER_IOC = 20;

function athar(href: string | undefined): string | undefined {
  return href && href.startsWith(ATHAR_LINK_PREFIX) && !/[\s()<>"'\\]/.test(href) ? href : undefined;
}

function link(text: string, href: string | undefined): string {
  const safe = athar(href);
  return safe ? `[${oneLineMd(text)}](${safe})` : oneLineMd(text);
}

function line(f: ServiceFingerprint): string {
  const label = f.product ?? f.extracted?.brand ?? f.family ?? f.ruleTitle;
  const extra = Object.entries(f.extracted ?? {})
    .filter(([k]) => !(k === "brand" && !f.product && label === f.extracted?.brand))
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  const parts = [`${f.category}, ${f.confidence}`];
  if (f.port !== undefined) parts.push(`port ${f.port}`);
  if (f.seenAt) parts.push(`seen by Shodan ${f.seenAt.slice(0, 10)}`);
  const licence = f.licence ? ` — ${link(f.licence, f.licenceUrl)}` : "";
  return (
    `**${oneLineMd(label)}**${extra ? ` (${oneLineMd(extra)})` : ""} — ${oneLineMd(parts.join(", "))}` +
    ` — rule ${link(f.ruleTitle, f.ruleUrl)} (${oneLineMd(f.rulePath)}) by ${oneLineMd(f.author ?? "author not stated")}${licence}`
  );
}

/** Append the fingerprint lines, when any IOC carries them. */
export function serviceFingerprintSection(state: InvestigationState, lines: string[]): void {
  const blocks: string[] = [];
  for (const ioc of state.iocs) {
    for (const e of lastKnownAssertions(ioc)) {
      const fps = e.fingerprints ?? [];
      if (!fps.length) continue;
      const status = e.status && e.status !== "live" ? ` _(${oneLineMd(e.status)} at the last check)_` : "";
      blocks.push(`- ${oneLineMd(ioc.id)} ${oneLineMd(ioc.value)} — ${oneLineMd(e.verdict)}${status}`);
      for (const f of fps.slice(0, LINES_PER_IOC)) blocks.push(`  - ${line(f)}`);
      const rec = e.verdict === "suspicious" ? ioc.atharEvents : undefined;
      if (rec)
        blocks.push(
          `  - Linked events: ${rec.raised} raised to High; ${rec.promoted} of ${rec.total}${rec.totalIsLowerBound ? "+" : ""} raw events promoted at Medium`,
        );
      if (fps.length > LINES_PER_IOC) blocks.push(`  - _+${fps.length - LINES_PER_IOC} more_`);
    }
  }
  if (!blocks.length) return;
  lines.push(
    "#### Service fingerprints (Athar rules)",
    "",
    "_Matched against Shodan's stored record of each IP, not a live check — nothing was sent to the host. " +
      "Bundled rules come from the Athar rule set (github.com/Athar-HQ/Athar) under the Detection Rule License 1.1; " +
      "each line names the rule's author and its file in that rule set._",
    "",
    ...blocks,
    "",
  );
}
