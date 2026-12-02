import { AI_ASSISTANCE_SENTENCE } from "./findingOrigin.js";

/**
 * Section 1.3. The AI-assistance sentence (#3227, wording approved by the user) closes the opening
 * paragraph when AI analysis ran on the case — see findingOrigin.ts aiAnalysisRan.
 */
export function disclaimer(lines: string[], aiAssisted = false): void {
  lines.push("## 1.3 Disclaimer and reading guide", "");
  lines.push(
    "This report has been written based on the facts found during an investigation into a cyber " +
      "security incident. All findings are based on the materials delivered for inspection and " +
      "discovered during the investigation, and are subject to change if new evidence is found.",
    "",
  );
  if (aiAssisted) lines.push(AI_ASSISTANCE_SENTENCE, "");
  lines.push("### 1.3.1 Timestamps", "");
  lines.push(
    "Unless otherwise stated, all timestamps are in Coordinated Universal Time (UTC) following the " +
      "ISO 8601 format (`YYYY-MM-DDTHH:MM:SSZ`). A trailing `Z` denotes UTC; deviations are shown " +
      "explicitly (e.g. `UTC+2`).",
    "",
  );
  lines.push("### 1.3.2 Statements of probability", "");
  lines.push("| Chance | Wording |", "| --- | --- |");
  lines.push("| 1–10% | Very Unlikely / Almost certainly not |");
  lines.push("| 11–40% | Unlikely / Improbable |");
  lines.push("| 41–60% | Even Chance |");
  lines.push("| 61–90% | Probably / Likely |");
  lines.push("| 90–99% | Very Likely / Almost Certainly |", "");
  lines.push("### 1.3.3 Statements of confidence", "");
  lines.push("| Confidence | Meaning |", "| --- | --- |");
  lines.push("| High | Strong, plentiful evidence; nothing contradicts the conclusion. |");
  lines.push("| Medium | Sufficient evidence, but other evidence could question it. |");
  lines.push("| Low | Missing evidence and open questions; logical but easily disproven. |", "");
  lines.push(
    "Conclusions, theories and interpretations of fact are presented separately from material " +
      "findings as the investigator's educated opinion, not as material fact.",
    "",
  );
}
