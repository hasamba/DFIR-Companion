import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { exportEncryptedCase, importEncryptedCase } from "../../src/analysis/caseExportArchive.js";
import { editAnalystText, mergeAnalystText } from "../../src/analysis/analystEdits.js";
import { editAnalystAnswer } from "../../src/analysis/timeline/analystQuestions.js";
import { mergeKeyQuestions } from "../../src/analysis/timeline/watsonQuestions.js";

// #3215: analyst edits and the AI versions waiting beside them travel in a .dfircase export and
// keep working after import under a new case id. Synthetic data only.

const PASSWORD = "correct horse battery staple";
const AT = "2026-12-01T10:00:00.000Z";

describe(".dfircase round trip keeps analyst edits", () => {
  it("exports and imports the marks, the AI versions and the analyst text", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-ae-case-")));
    await store.createCase({ caseId: "AE-1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(store);
    let s = await stateStore.load("AE-1");
    s = {
      ...s,
      keyQuestions: [{ id: "q1", question: "Initial access?", status: "unknown", answer: "", pointer: "" }],
    };
    s = editAnalystText(s, "attackerPath", "Analyst path", "alice", AT);
    s = editAnalystText(s, "narrativeTimeline", "Analyst story", "alice", AT);
    s = {
      ...s,
      keyQuestions: editAnalystAnswer(
        s.keyQuestions,
        "q1",
        { answer: "VPN", status: "answered" },
        "alice",
        AT,
      ),
    };
    // A synthesis ran after the edits: the AI versions wait beside them.
    s = {
      ...s,
      ...mergeAnalystText(s, { attackerPath: "AI path" }),
      keyQuestions: mergeKeyQuestions(
        s.keyQuestions,
        [{ id: "q1", question: "Initial access?", status: "answered", answer: "Phishing", pointer: "" }],
        (c) => c,
      ),
    };
    await stateStore.save(s);

    const archive = await exportEncryptedCase(store, "AE-1", PASSWORD);
    await importEncryptedCase(store, archive, PASSWORD, { targetCaseId: "AE-2" });
    const back = await new StateStore(store).load("AE-2");

    expect(back.attackerPath).toBe("Analyst path");
    expect(back.narrativeTimeline).toBe("Analyst story");
    expect(back.analystEdits).toEqual({
      attackerPath: { editedAt: AT, editedBy: "alice", aiVersion: "AI path" },
      narrativeTimeline: { editedAt: AT, editedBy: "alice" },
    });
    expect(back.keyQuestions[0]).toMatchObject({
      answer: "VPN",
      analystEdit: { editedBy: "alice", aiVersion: { status: "answered", answer: "Phishing" } },
    });
  });
});
