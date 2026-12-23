import { describe, expect, it } from "vitest";
import {
  AI_READING_MARKER,
  aiReadingNames,
  changedNotes,
  withAiReadingNotes,
} from "../../src/analysis/aiPartnerNote.js";
import { runTimelineChain } from "../../src/analysis/timelineChain.js";
import { runTimelineChainYielding } from "../../src/analysis/mergeYielding.js";
import { mergeTrigger } from "../../src/analysis/mergeIndex.js";
import { AI_EXTRACTIONS } from "../../src/analysis/aiRowTypes.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4077: a rule that raises an imported row because of an AI-created row says so. Synthetic data only.

const AT = "2026-06-02T09:00:00.000Z";

const row = (
  id: string,
  minute: number,
  description: string,
  technique: string,
  extra: Partial<ForensicEvent> = {},
): ForensicEvent => ({
  id,
  timestamp: `2026-06-02T03:${String(minute).padStart(2, "0")}:00.000Z`,
  description,
  severity: "Low",
  mitreTechniques: [technique],
  relatedFindingIds: [],
  sourceScreenshots: ["export.csv"],
  asset: "ws-lab-07",
  ...extra,
});

const upload = row("up", 30, "curl upload to https://files.invalid/", "T1041");
const aiStaging = row("ai", 10, "zip of C:\\share", "T1560.001", { aiExtraction: "screenshot" });
const importedStaging = row("zip", 12, "7z a C:\\temp\\share.7z C:\\share", "T1560.001");

const chain = (rows: ForensicEvent[]) => runTimelineChain(rows, [], AT);
const get = (rows: ForensicEvent[], id: string) => rows.find((e) => e.id === id)!;

describe("an imported row raised by an AI-created row (#4077)", () => {
  it.each(AI_EXTRACTIONS)("keeps the raise and says the other half is an AI reading (%s)", (kind) => {
    const raised = get(chain([{ ...aiStaging, aiExtraction: kind }, upload]), "up");
    expect(raised.severity).toBe("High");
    expect(raised.description).toContain("[confirmed exfiltration:");
    expect(raised.description).toContain(AI_READING_MARKER);
    expect(aiReadingNames(raised.description)).toEqual(["confirmed exfiltration"]);
    expect(raised.description).not.toContain("zip of");
  });

  it("notes a stored upload when the AI row arrives later, once", () => {
    const first = chain([upload]);
    const second = chain([...first, aiStaging]);
    const third = chain(second);
    expect(get(third, "up").description.split(AI_READING_MARKER)).toHaveLength(2);
    expect(third).toEqual(second);
  });

  it("says nothing when imported staging pairs on its own, even behind an earlier AI row", () => {
    expect(get(chain([aiStaging, importedStaging, upload]), "up").description).not.toContain(
      AI_READING_MARKER,
    );
  });

  it("says nothing on a row imported evidence already raised", () => {
    const raised = chain([importedStaging, upload]);
    expect(get(chain([...raised, aiStaging]), "up").description).not.toContain(AI_READING_MARKER);
  });

  it("never notes the AI row itself", () => {
    const aiUpload = { ...upload, aiExtraction: "log" as const };
    expect(get(chain([importedStaging, aiUpload]), "up").description).not.toContain(AI_READING_MARKER);
  });

  it("keeps the note when a later pass rewrites the description around it", () => {
    const noted = get(chain([aiStaging, upload]), "up");
    const stripped = { ...noted, description: noted.description.split(` ${AI_READING_MARKER}`)[0] };
    const changed = changedNotes([noted], [stripped]);
    const [row] = withAiReadingNotes([stripped], changed, null);
    expect(row.description).toBe(noted.description);
  });

  it("the yielding merge gives the same rows", async () => {
    expect(await runTimelineChainYielding([aiStaging, upload], [], AT)).toEqual(chain([aiStaging, upload]));
  });

  it("the note alone does not send later imports down the full merge", () => {
    const note = `plain row [AI reading: confirmed exfiltration — x]`;
    expect(mergeTrigger({ ...upload, mitreTechniques: [], description: note, asset: undefined })).toBeNull();
  });
});
