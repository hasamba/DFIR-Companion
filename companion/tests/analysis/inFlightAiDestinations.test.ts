import { describe, expect, it } from "vitest";
import { InFlightAiDestinations, jevInFlightDestination } from "../../src/analysis/inFlightAiDestinations.js";
import type { AiRoleDestination } from "../../src/analysis/localAiProvider.js";

// #3142: AI work already queued or running keeps the provider it started with, so Diagnostics counts
// it until it ends.
const hosted: AiRoleDestination = {
  role: "watson",
  provider: "openai",
  baseUrl: "https://api.example.com/v1",
  model: "test-model",
};

describe("InFlightAiDestinations", () => {
  it("lists a held destination until it is released", () => {
    const held = new InFlightAiDestinations();
    expect(held.list()).toEqual([]);
    const release = held.hold(hosted);
    expect(held.list()).toEqual([hosted]);
    release();
    expect(held.list()).toEqual([]);
  });

  it("a release is idempotent: a second call does not drop another hold", () => {
    const held = new InFlightAiDestinations();
    const first = held.hold(hosted);
    held.hold(hosted);
    first();
    first();
    expect(held.list()).toEqual([hosted]);
  });

  it("two holds of the same role are released independently", () => {
    const held = new InFlightAiDestinations();
    const a = held.hold(hosted);
    const b = held.hold({ ...hosted, model: "other-model" });
    expect(held.list()).toHaveLength(2);
    a();
    expect(held.list()).toEqual([{ ...hosted, model: "other-model" }]);
    b();
    expect(held.list()).toEqual([]);
  });

  it("list() is a copy: changing it does not change what is held", () => {
    const held = new InFlightAiDestinations();
    held.hold(hosted);
    const listed = held.list();
    listed.pop();
    expect(held.list()).toHaveLength(1);
  });
});

describe("jevInFlightDestination", () => {
  it("names the Jev endpoint and never carries the key", () => {
    // Settings as the route holds them: the key is there, and must not be copied.
    const settings = {
      provider: "openai",
      baseUrl: "https://jev.example.com/v1",
      model: "test-model",
      apiKey: "test-key",
    };
    const d = jevInFlightDestination(settings);
    expect(d).toEqual({
      role: "jev",
      provider: "openai",
      baseUrl: "https://jev.example.com/v1",
      model: "test-model",
    });
    expect(JSON.stringify(d)).not.toContain("test-key");
  });
});
