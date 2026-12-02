import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3211: a fleet/technique hunt card whose VQL calls an artifact the server lacks says so, and its
// Deploy stays disabled until the analyst edits the VQL. A deploy after the edit sends the edited VQL.

interface Btn {
  dataset: Record<string, string>;
  disabled: boolean;
  title: string;
  onclick?: () => void;
}
interface Api {
  renderVeloHuntSuggest: (s: unknown[]) => void;
}

function setup(sug: Record<string, unknown>, veloEnabled = true) {
  const box = {
    checked: false,
    dataset: {} as Record<string, string>,
    onchange: undefined as undefined | (() => void),
    addEventListener: (_e: string, fn: () => void) => (box.onchange = fn),
  };
  const el: {
    innerHTML: string;
    querySelectorAll: (sel: string) => Btn[];
    querySelector: (sel: string) => unknown;
  } = {
    innerHTML: "",
    querySelectorAll: () => [],
    querySelector: (sel: string) => (sel.startsWith(".vhs-snapshot") ? box : null),
  };
  const q: { value: string; oninput?: () => void } = { value: String(sug.vql) };
  const flag = { textContent: "" };
  const btn: Btn = { dataset: { idx: "0" }, disabled: false, title: "" };
  const launches: string[] = [];
  el.querySelectorAll = (sel: string) => {
    const blocked = el.innerHTML.includes("data-artifact-blocked");
    if (blocked) {
      btn.dataset.artifactBlocked = "1";
      btn.disabled = true;
    }
    if (sel === ".vhs-deploy[data-artifact-blocked]") return blocked ? [btn] : [];
    if (sel.startsWith(".vhs-deploy:not([disabled])")) return veloEnabled ? [btn] : [];
    return [];
  };
  const byId: Record<string, unknown> = {
    veloHuntSuggest: el,
    vhsQ0: q,
    vhsArt0: flag,
    caseId: { value: "c1" },
  };
  const api = loadDashboardModule<Api>("dashboard-hunts-jumps.js", ["dashboard-escape.js"], {
    document: { getElementById: (id: string) => byId[id] ?? null, querySelectorAll: () => [] },
    vhsFlat: [],
    vhsSource: "fleet",
    veloEnabled,
    VHS_SEV_RANK: { High: 1 },
    VHS_SEV_COLOR: {},
    attackUrl: () => "",
    citeFindings: () => "",
    huntSnapshotToggleHtml: () => "",
    huntSnapshotCtx: () => ({}),
    launchHuntInto: (vql: string) => launches.push(vql),
    vqlReadsLiveState: (vql: string) => /pslist\(/.test(vql),
  });
  api.renderVeloHuntSuggest([{ title: "T", severity: "High", ...sug }]);
  return { el, q, flag, btn, launches, box };
}

describe("hunt card: artifact not on this server (#3211)", () => {
  it("shows the flag naming the missing artifact and renders Deploy disabled", () => {
    const { el, btn } = setup({ vql: "SELECT * FROM Artifact.Made.Up()", unknownArtifacts: ["Made.Up"] });
    expect(el.innerHTML).toContain("Artifact not on this server: Made.Up");
    expect(el.innerHTML).toMatch(/class="vhs-deploy"[^>]*data-artifact-blocked="1" disabled/);
    expect(btn.disabled).toBe(true);
  });

  it("keeps Deploy blocked while the VQL is unchanged, unblocks it on an edit, and deploys the edited VQL", () => {
    const { q, btn, flag, launches } = setup({
      vql: "SELECT * FROM Artifact.Made.Up()",
      unknownArtifacts: ["Made.Up"],
    });
    q.value = "SELECT * FROM Artifact.Made.Up()  ";
    q.oninput!();
    expect(btn.disabled).toBe(true);
    q.value = "SELECT * FROM pslist()";
    q.oninput!();
    expect(btn.disabled).toBe(false);
    expect(flag.textContent).toContain("VQL edited");
    btn.onclick!();
    expect(launches).toEqual(["SELECT * FROM pslist()"]);
  });

  it("leaves an unflagged card unchanged", () => {
    const { el, btn } = setup({ vql: "SELECT * FROM pslist()" });
    expect(el.innerHTML).not.toContain("Artifact not on this server");
    expect(el.innerHTML).not.toContain("data-artifact-blocked");
    expect(btn.disabled).toBe(false);
  });

  it("with Velociraptor off, Deploy stays the plain disabled button", () => {
    const { el } = setup({ vql: "SELECT * FROM Artifact.Made.Up()", unknownArtifacts: ["Made.Up"] }, false);
    expect(el.innerHTML).toContain("Artifact not on this server");
    expect(el.innerHTML).not.toContain("data-artifact-blocked");
  });

  it("escapes an adversary-shaped artifact name", () => {
    const { el } = setup({ vql: "x", unknownArtifacts: ["<img src=x>"] });
    expect(el.innerHTML).not.toContain("<img src=x>");
  });

  it("the live-snapshot box follows the edited VQL until the analyst sets it", () => {
    const { q, box } = setup({ vql: "SELECT * FROM Artifact.Made.Up()", unknownArtifacts: ["Made.Up"] });
    q.value = "SELECT * FROM pslist()";
    q.oninput!();
    expect(box.checked).toBe(true);
    box.checked = false;
    box.onchange!();
    q.value = "SELECT * FROM pslist() WHERE Name = 'x'";
    q.oninput!();
    expect(box.checked).toBe(false);
  });
});
