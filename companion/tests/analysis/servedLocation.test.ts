import { describe, expect, it } from "vitest";
import {
  validateServedLocation,
  servedLocationSchema,
  SENSITIVE_PER_LOCATION_MAX,
  INDEX_FILES_MAX,
} from "../../src/analysis/servedLocation.js";

// #1080: validateServedLocation must reject everything servedLocationSchema rejects — a gap here
// lets a bad declaration reach disk, and every later read of the case's served-location store
// throws a ZodError with no API recovery path (the DELETE route loads before it filters).

const NOW = "2026-06-01T00:00:00.000Z";
const base = { host: "h", urlPrefix: "/", localRoot: "/var/www" };

function accepted(over: Record<string, unknown>) {
  const v = validateServedLocation({ ...base, ...over }, NOW);
  expect(v.ok).toBe(true);
  if (!v.ok) throw new Error("unreachable");
  return v.location;
}

describe("validateServedLocation / servedLocationSchema parity", () => {
  it("every accepted output parses under the schema (fuzz over representative inputs)", () => {
    const samples: Record<string, unknown>[] = [
      {},
      { vhost: "example.com" },
      { indexFiles: ["index.html", "default.htm"] },
      { sensitive: ["a/b.txt", "c.txt"] },
      { sensitiveDigests: ["a".repeat(64)] },
      { note: "n" },
      { caseInsensitive: true },
      { caseInsensitive: false },
      { public: true },
    ];
    for (const over of samples) {
      const location = accepted(over);
      expect(servedLocationSchema.safeParse(location).success).toBe(true);
    }
  });

  it("rejects a urlPrefix longer than the schema's 1024-char bound", () => {
    const v = validateServedLocation({ ...base, urlPrefix: "/" + "a".repeat(2000) }, NOW);
    expect(v.ok).toBe(false);
  });

  it("rejects a vhost longer than the schema's 253-char bound", () => {
    const v = validateServedLocation({ ...base, vhost: "v".repeat(300) }, NOW);
    expect(v.ok).toBe(false);
  });

  it("rejects an index file name longer than the schema's 255-char bound", () => {
    const v = validateServedLocation({ ...base, indexFiles: ["i".repeat(300)] }, NOW);
    expect(v.ok).toBe(false);
  });

  it("rejects a sensitive path longer than the schema's 1024-char bound", () => {
    const v = validateServedLocation({ ...base, sensitive: ["s".repeat(2000)] }, NOW);
    expect(v.ok).toBe(false);
  });

  it("rejects a non-boolean caseInsensitive instead of passing it through", () => {
    const v = validateServedLocation({ ...base, caseInsensitive: "true" as never }, NOW);
    expect(v.ok).toBe(false);
  });

  it("accepts exactly-at-bound values", () => {
    const location = accepted({
      vhost: "v".repeat(253),
      urlPrefix: "/" + "a".repeat(1023),
      indexFiles: ["i".repeat(255)],
      sensitive: ["s".repeat(1024)],
    });
    expect(servedLocationSchema.safeParse(location).success).toBe(true);
  });

  it("still enforces the pre-existing count caps", () => {
    const tooManySensitive = Array.from({ length: SENSITIVE_PER_LOCATION_MAX + 1 }, (_, i) => `p${i}`);
    expect(validateServedLocation({ ...base, sensitive: tooManySensitive }, NOW).ok).toBe(false);
    const tooManyIndex = Array.from({ length: INDEX_FILES_MAX + 1 }, (_, i) => `i${i}`);
    expect(validateServedLocation({ ...base, indexFiles: tooManyIndex }, NOW).ok).toBe(false);
  });
});

// #3952: a wrong-typed field answered 500 (`.map` on a string) or was stored as "[object Object]".
describe("validateServedLocation rejects wrong-typed fields by name", () => {
  const rejected = (over: Record<string, unknown>) => {
    const v = validateServedLocation({ ...base, ...over }, NOW);
    expect(v.ok).toBe(false);
    return v.ok ? "" : v.error;
  };

  it.each([
    ["host", { a: 1 }],
    ["host", 123],
    ["vhost", { a: 1 }],
    ["urlPrefix", ["/files"]],
    ["localRoot", { a: 1 }],
    ["note", { a: 1 }],
  ])("%s of the wrong type is a named error", (field, value) => {
    expect(rejected({ [field]: value })).toBe(`${field} must be a string`);
  });

  it.each([
    ["indexFiles", "index.html"],
    ["indexFiles", { a: 1 }],
    ["indexFiles", [{ a: 1 }]],
    ["sensitive", "a.txt"],
    ["sensitive", [1]],
    ["sensitiveDigests", "ab"],
    ["sensitiveDigests", { a: 1 }],
  ])("%s that is not a list of strings is a named error", (field, value) => {
    expect(rejected({ [field]: value })).toBe(`${field} must be a list of strings`);
  });

  it("an absent or null optional field is still accepted", () => {
    const location = accepted({ vhost: null, note: null, indexFiles: null, sensitive: undefined });
    expect(location.vhost).toBeUndefined();
    expect(location.note).toBeUndefined();
    expect(location.indexFiles).toEqual([]);
  });

  it("a missing host is still reported as required", () => {
    expect(rejected({ host: undefined })).toBe("host is required");
  });

  // An empty or "/" root passed the check, was saved, and then failed the stored schema on every read.
  it.each(["", "   ", "/", "//", "\\"])(
    "refuses the local root %j, which is nothing once trimmed",
    (localRoot) => {
      const result = validateServedLocation({ ...base, localRoot }, "2026-05-14T12:00:00.000Z");
      expect(result).toEqual({ ok: false, error: "localRoot must be an absolute path below the root" });
    },
  );
});
