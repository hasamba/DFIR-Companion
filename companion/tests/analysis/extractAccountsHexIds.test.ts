import { describe, it, expect } from "vitest";
import { extractAccounts, learnableAccounts } from "../../src/analysis/assetGraph.js";

// The Story-so-far "accounts" line listed pieces of GUID-style IDs as accounts: the last 12-hex
// group of one ID read as the "domain", the start of the next ID as the "user"
// ("…-BD52E6F0A9C7\8E2B4D6F-1A3C-…"). Every value below is synthetic.
const ID_A = "3F1A9C2E-7D4B-4E8A-A1C3-BD52E6F0A9C7";
const ID_B = "8E2B4D6F-1A3C-4B5D-9E7F-C0A2B4D6E8F0";

describe("extractAccounts — joined hex IDs are not accounts", () => {
  const SAMPLES: readonly string[] = [
    `Value: ${ID_A}\\${ID_B}`,
    `Value: ${ID_A}\\${ID_B.slice(0, 23)}`,
    `Value: ${ID_A}\\${ID_B.slice(0, 10)}…`,
    `Data "${ID_A}\\${ID_B}" written`,
    `Value: {${ID_A}\\${ID_B}}`,
  ];

  for (const description of SAMPLES) {
    it(`reads no account out of "${description}"`, () => {
      expect(extractAccounts(description)).toEqual([]);
    });
  }

  it("keeps the real account beside a joined ID", () => {
    expect(extractAccounts(`Logon (EID 4624) - CORP\\jdoe; value ${ID_A}\\${ID_B}`)).toEqual(["CORP\\jdoe"]);
  });
});

describe("extractAccounts — real accounts that look partly hex stay", () => {
  it("keeps a hex-looking domain with an ordinary user", () => {
    expect(extractAccounts("logon by DC01\\admin")).toEqual(["DC01\\admin"]);
    expect(extractAccounts("logon by CAFE01\\svc_backup")).toEqual(["CAFE01\\svc_backup"]);
  });

  it("keeps a hex-looking user under an ordinary domain", () => {
    expect(extractAccounts("logon by CORP\\ADDED01")).toEqual(["CORP\\ADDED01"]);
  });

  it("keeps a virtual account named by a GUID under a word domain", () => {
    expect(extractAccounts(`process token MACHINE\\${ID_B}`)).toEqual([`MACHINE\\${ID_B}`]);
  });

  it("keeps a hex-only domain with a short hex user that is not ID-shaped", () => {
    expect(extractAccounts("logon by FACE\\BEEF")).toEqual(["FACE\\BEEF"]);
  });
});

describe("learnableAccounts — anonymizer learning is unchanged", () => {
  it("still learns the joined-ID reading, so redaction keeps its evidence", () => {
    expect(learnableAccounts(`Value: ${ID_A}\\${ID_B}`)).toContain(`BD52E6F0A9C7\\${ID_B}`);
  });
});
