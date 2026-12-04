import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

// #3268: in team mode the wrong-case banner reaches every reader of the case the capture went to,
// including colleagues whose own extension is fine. The server cannot tell whose extension sent
// it, so the team-mode text must not claim "your capture extension is pointed at a different case".
// Single-user mode keeps the direct wording: there the only extension is the analyst's own.
const CONNECT = readFileSync(
  new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
  "utf8",
).replace(/\r\n/g, "\n");

/** The banner block of dashboard-case-connect.js: state, showCaseMismatch and hideCaseMismatch. */
const BANNER = CONNECT.slice(
  CONNECT.indexOf("let foreignCaptureCase"),
  CONNECT.indexOf("// The in-flight case-load"),
);

const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function harness(authState: unknown) {
  const els: Record<string, { innerHTML: string; textContent: string; hidden: boolean }> = {
    caseMismatchText: { innerHTML: "", textContent: "", hidden: true },
    caseMismatchSwitch: { innerHTML: "", textContent: "", hidden: true },
    caseMismatchBanner: { innerHTML: "", textContent: "", hidden: true },
  };
  const sandbox: Record<string, unknown> = {
    window: { dfirAuthState: authState },
    document: { getElementById: (id: string) => els[id] ?? null },
    esc,
    setTimeout: () => 0,
    clearTimeout: () => undefined,
  };
  runInNewContext(`${BANNER}\nthis.showCaseMismatch = showCaseMismatch;`, sandbox);
  const show = sandbox.showCaseMismatch as (other: string, mine: string, what?: string) => void;
  return { els, show };
}

const TEAM = { enabled: true, authenticated: true, identity: { id: "u1" } };
const OWN_CLAIM = "your capture extension is pointed at a different case";

describe("wrong-case capture banner wording (#3268)", () => {
  it("BANNER slice finds the banner functions", () => {
    expect(BANNER).toContain("function showCaseMismatch(");
    expect(BANNER).toContain("function hideCaseMismatch(");
  });

  for (const what of ["Screenshots", "Artifacts"]) {
    it(`team mode: ${what} banner does not claim the extension is the analyst's`, () => {
      const h = harness(TEAM);
      h.show("INC-2", "INC-1", what);
      const text = h.els.caseMismatchText.innerHTML;
      expect(h.els.caseMismatchBanner.hidden).toBe(false);
      expect(text).not.toContain(OWN_CLAIM);
      expect(text).toContain(`${what} are arriving for case <strong>INC-2</strong>`);
      expect(text).toContain("you are viewing <strong>INC-1</strong>");
      expect(text).toContain("If they come from your extension, it is pointed at a different case.");
      expect(h.els.caseMismatchSwitch.textContent).toBe("Switch to INC-2");
    });

    it(`single-user mode: ${what} banner keeps today's wording`, () => {
      const h = harness({ enabled: false, authenticated: false });
      h.show("INC-2", "INC-1", what);
      expect(h.els.caseMismatchText.innerHTML).toBe(
        `⚠ ${what} are arriving for case <strong>INC-2</strong>, but you're viewing <strong>INC-1</strong> — ${OWN_CLAIM}.`,
      );
    });
  }

  it("auth state not yet known keeps the single-user wording", () => {
    const h = harness(null);
    h.show("INC-2", "INC-1", "Screenshots");
    expect(h.els.caseMismatchText.innerHTML).toContain(OWN_CLAIM);
  });

  it("team mode escapes adversary-controlled case ids", () => {
    const h = harness(TEAM);
    h.show("<img src=x>", "INC-1", "Screenshots");
    expect(h.els.caseMismatchText.innerHTML).not.toContain("<img");
  });

  it("the on-connect check and both live pings all route through showCaseMismatch", () => {
    expect(CONNECT).toContain('showCaseMismatch(d.caseId, caseId, "Screenshots")');
    expect(CONNECT).toContain('showCaseMismatch(msg.caseId, caseId, "Screenshots")');
    expect(CONNECT).toContain('showCaseMismatch(msg.caseId, caseId, "Artifacts")');
  });
});
