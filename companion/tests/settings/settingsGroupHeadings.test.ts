import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * SERVER / STORAGE FIELDS DO NOT SIT UNDER THE DROP-FOLDER HEADING.
 *
 * The disk-space threshold, log, bind and undo fields followed the "Evidence drop folder" group
 * with no heading of their own, so the disk warning looked like a drop-folder setting.
 */
const html = readFileSync(resolve(__dirname, "../../../public/dashboard.html"), "utf8");

function headingAbove(fieldId: string): string {
  const at = html.indexOf(`id="${fieldId}"`);
  expect(at).toBeGreaterThan(-1);
  const heads = [...html.slice(0, at).matchAll(/<div class="settings-group-head"[^>]*>([^<]*)</g)];
  return heads.at(-1)?.[1] ?? "";
}

describe("settings group headings", () => {
  it.each([
    "env-DFIR_DISK_WARN_PCT",
    "env-DFIR_LOG_DIR",
    "env-DFIR_HOST",
    "env-DFIR_IMPORTERS_DIR",
    "env-DFIR_UNDO_MAX_MB",
  ])("%s sits under the server/storage heading", (id) => {
    expect(headingAbove(id)).toBe("Server, storage &amp; logs");
  });

  it("drop-folder fields keep their heading", () => {
    expect(headingAbove("env-DFIR_DROP_POLL_S")).toBe("Evidence drop folder (auto-import inbox)");
    expect(headingAbove("env-DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB")).toBe(
      "Evidence drop folder (auto-import inbox)",
    );
  });
});
