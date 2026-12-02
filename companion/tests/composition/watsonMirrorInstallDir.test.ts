import { describe, it, expect } from "vitest";
import { dirname, join } from "node:path";
import { installDir } from "../../src/composition/watsonMirrorWiring.js";

// #3197: in the portable (SEA) build `import.meta.url` is empty, so the install folder came back
// "" and the EXE's folder was never masked to <companion> in Telegram mirror messages.
describe("Watson mirror install folder", () => {
  it("is the EXE's folder in the portable build", () => {
    const exe = join("/opt", "portable", "dfir-companion");
    expect(installDir(true, exe)).toBe(dirname(exe));
  });

  it("is a real folder (the repository root) outside the portable build", () => {
    const dir = installDir(false, "/usr/bin/node");
    expect(dir).not.toBe("");
    expect(dir).not.toBe("/usr/bin");
  });
});
