import { describe, expect, it } from "vitest";
import { formatParameters, parseParameters } from "../../../public/js/hunt-parameters.js";

describe("the Parameters box (#4388)", () => {
  it.each([
    ["a comma", "net use, then copy"],
    ["a leading zero", "007"],
    ["a boolean word", "true"],
    ["the word null", "null"],
    ["an exponent", "1e3"],
    ["the word NaN", "NaN"],
    ["the word Infinity", "Infinity"],
    ["an empty value", ""],
    ["outer spaces", " x "],
    ["quotes", 'say "hi"'],
    ["a leading quote", '"a'],
    ["a Windows path", "C:\\Users\\alice\\"],
    ["an equals sign", "a=b"],
  ])("keeps a text value through the box: %s", (_name, value) => {
    const text = formatParameters({ key: value, other: "z" });
    expect(parseParameters(text)).toStrictEqual({ key: value, other: "z" });
  });

  it("keeps numbers, booleans and null as what they are", () => {
    const values = { n: 5, d: 1.5, t: true, f: false, z: null };
    expect(parseParameters(formatParameters(values))).toStrictEqual(values);
  });

  it("reads unquoted input as before, except a number it would have changed", () => {
    expect(parseParameters("account=jdoe, threshold=5, flag=true, empty=")).toStrictEqual({
      account: "jdoe",
      threshold: 5,
      flag: true,
      empty: "",
    });
    expect(parseParameters("id=007")).toStrictEqual({ id: "007" });
    expect(parseParameters("a=NaN, b=Infinity, c=-Infinity")).toStrictEqual({
      a: "NaN",
      b: "Infinity",
      c: "-Infinity",
    });
    expect(parseParameters('p="C:\\Users\\alice", q = "a,b" , r=1')).toStrictEqual({
      p: "C:\\Users\\alice",
      q: "a,b",
      r: 1,
    });
    expect(parseParameters("  ")).toStrictEqual({});
  });

  it.each(['a="open', 'a="x" y'])("refuses a broken quoted value: %s", (text) => {
    expect(() => parseParameters(text)).toThrow(/quote/i);
  });
});
