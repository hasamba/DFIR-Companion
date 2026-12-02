import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readPasteText } from "../../../src/analysis/ai/watson/roundContext.js";
import type { WatsonPaste } from "../../../src/analysis/ai/watson/types.js";
import { CaseStore } from "../../../src/storage/caseStore.js";
import { ENCODED_ORIGINALS, HAYABUSA_CSV } from "../../helpers/encodedTextFixtures.js";

// #3243 — an attached file is stored as its original bytes, so every later round, paste search and
// paste-line promotion reads it back through readPasteText, which must decode a BOM or UTF-16.

let root: string | undefined;
afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
  root = undefined;
});

const pasteOf = (storedName: string, bytes: number): WatsonPaste => ({
  id: "wf-1",
  storedName,
  filename: "hayabusa.csv",
  bytes,
  lines: 3,
  at: "2026-05-02T10:00:00.000Z",
});

describe("readPasteText decodes a stored attachment (#3243)", () => {
  for (const [i, { label, bytes }] of ENCODED_ORIGINALS.entries()) {
    it(`reads a stored ${label} file back as clean text`, async () => {
      root = await mkdtemp(join(tmpdir(), "dfir-read-paste-"));
      const store = new CaseStore(root);
      await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
      const name = `000${i + 1}_hayabusa.csv`;
      await store.saveRawImport("c1", name, bytes);
      expect(await readPasteText(store, "c1", pasteOf(name, bytes.length))).toBe(HAYABUSA_CSV);
    });
  }
});
