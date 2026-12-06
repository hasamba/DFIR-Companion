import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-velo-collector.js — a bundle card's "Create collector" (#3336).

interface VeloCollectorApi {
  veloCollectorStatusText(b: Record<string, unknown> | null): string;
  veloCollectorNotesText(o: Record<string, unknown>): string[];
  veloCollectorFormHtml(o: Record<string, unknown>): string;
  veloCollectorBuildHtml(buildId: string, hasPassword: boolean, encryption: string): string;
  veloCollectorHistoryFor(builds: unknown, bundleId: string): Array<{ buildId: string }>;
  veloCollectorCopiedText(ok: boolean): string;
  veloCollectorWhenText(b: Record<string, unknown>, now?: Date): string;
  veloShowCollectorBuild(box: unknown, b: Record<string, unknown>, url: string): void;
}

const col = loadDashboardModule<VeloCollectorApi>(
  "dashboard-velo-collector.js",
  ["dashboard-escape.js", "dashboard-values.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
  { document: { querySelector: () => null } },
);

describe("dashboard-velo-collector.js", () => {
  it("says each build state in the analyst's words", () => {
    expect(col.veloCollectorStatusText({ state: "building" })).toBe("Building on the Velociraptor server…");
    expect(
      col.veloCollectorStatusText({ state: "ready", fileName: "C.exe", size: 2 * 1048576, sha256: "ab" }),
    ).toBe("Ready: C.exe (2.0 MB) · SHA-256 ab");
    expect(col.veloCollectorStatusText({ state: "failed", error: "Case closed" })).toBe(
      "Failed: Case closed",
    );
    expect(col.veloCollectorStatusText({ state: "cancelled" })).toBe("Cancelled");
  });

  it("warns that hunt filters do not apply offline, and counts other-OS artifacts", () => {
    const notes = col.veloCollectorNotesText({ filtersNotApplied: ["Windows.A"], osExcludedCount: 2 });
    expect(notes[0]).toMatch(/Hunt filters are not applied by an offline collector .*Windows\.A/);
    expect(notes[1]).toBe("2 artifact(s) for another OS are left out of this collector.");
    expect(col.veloCollectorNotesText({ filtersNotApplied: [], osExcludedCount: 0 })).toEqual([]);
  });

  it("a bundle with no OS is blocked with the reason, no Build button", () => {
    const html = col.veloCollectorFormHtml({
      blocked: "Set this bundle's OS in Settings → Velociraptor",
      arches: [],
    });
    expect(html).toContain("Set this bundle");
    expect(html).not.toContain("velo-col-go");
  });

  it("offers the server's CPU types (first = default), and a typed-twice password in analyst mode", () => {
    const html = col.veloCollectorFormHtml({
      os: "windows",
      osLabel: "Windows",
      encryption: "analyst",
      arches: [
        { arch: "amd64", label: "64-bit (x64)" },
        { arch: "arm64", label: "ARM64" },
      ],
      filtersNotApplied: [],
      osExcludedCount: 0,
    });
    expect(html).toContain(`<option value="amd64" selected>Windows 64-bit (x64)</option>`);
    expect(html).toContain("Windows ARM64");
    expect(html).toContain("velo-col-pw2");
    expect(html).toContain("velo-col-go");
    const auto = col.veloCollectorFormHtml({
      osLabel: "Linux",
      encryption: "auto",
      arches: [{ arch: "amd64", label: "64-bit" }],
    });
    // #3378: the typed-twice fields are always there, hidden unless "My own password" is chosen
    expect(auto).toMatch(/class="velo-col-pwbox" data-safe-style="display:none/);
  });

  it("the auto password slot is shown once, never put in the markup itself", () => {
    const html = col.veloCollectorBuildHtml("b1", true, "auto");
    expect(html).toContain("Password (shown once)");
    expect(html).toContain(
      "Saved in this case: DFIR Companion uses it automatically when you import the collection zip",
    );
    expect(html).toContain("Copy it only if you will open the zip outside DFIR Companion");
    expect(html).not.toMatch(/value="[^"]+"/);
    expect(col.veloCollectorBuildHtml("b1", false, "none")).not.toMatch(/saved|password/i);
  });

  it("says after a reload that a random password is saved, and that an own password is not", () => {
    const later = col.veloCollectorBuildHtml("b1", false, "auto");
    expect(later).toContain("Password saved in this case: DFIR Companion uses it automatically");
    expect(later).not.toContain("velo-col-secret");
    const own = col.veloCollectorBuildHtml("b1", false, "analyst");
    expect(own).toContain("Your own password is not saved");
    expect(own).toContain("you'll be asked for it when you import");
  });

  it("Copy says the password can stay in clipboard history and how to clear it (#3359)", () => {
    expect(col.veloCollectorBuildHtml("b1", true, "auto")).toContain(`class="velo-col-copied"`);
    expect(col.veloCollectorBuildHtml("b1", false, "auto")).not.toContain("velo-col-copied");
    const ok = col.veloCollectorCopiedText(true);
    expect(ok).toMatch(/^Copied\./);
    expect(ok).toMatch(/clipboard history \(Win\+V\)/);
    expect(ok).toMatch(/cloud sync/);
    expect(ok).toMatch(/Clear all/);
    expect(col.veloCollectorCopiedText(false)).toMatch(/Could not copy/);
  });

  // After a reload the form lists this bundle's earlier builds, so a ready build keeps its Download
  // and a running one its Cancel.
  it("lists only this bundle's recent builds, newest first, at most three", () => {
    const all = [
      { buildId: "1", bundleId: "bp" },
      { buildId: "2", bundleId: "other" },
      { buildId: "3", bundleId: "bp" },
      { buildId: "4", bundleId: "bp" },
      { buildId: "5", bundleId: "bp" },
    ];
    expect(col.veloCollectorHistoryFor(all, "bp").map((b) => b.buildId)).toEqual(["1", "3", "4"]);
    expect(col.veloCollectorHistoryFor(null, "bp")).toEqual([]);
  });

  // #3384: an old failure next to a newer ready build looked like the new build had failed.
  it("hides a failed or cancelled build once a NEWER build of the bundle is ready", () => {
    const all = [
      { buildId: "new", bundleId: "bp", state: "ready" },
      { buildId: "old-fail", bundleId: "bp", state: "failed" },
      { buildId: "old-cancel", bundleId: "bp", state: "cancelled" },
      { buildId: "old-ready", bundleId: "bp", state: "ready" },
    ];
    expect(col.veloCollectorHistoryFor(all, "bp").map((b) => b.buildId)).toEqual(["new", "old-ready"]);
    // a failure NEWER than the ready build stays: it is the latest attempt
    const later = [
      { buildId: "fail", bundleId: "bp", state: "failed" },
      { buildId: "ok", bundleId: "bp", state: "ready" },
    ];
    expect(col.veloCollectorHistoryFor(later, "bp").map((b) => b.buildId)).toEqual(["fail", "ok"]);
  });

  it("says when a listed build was made: today, yesterday, or the date (local time)", () => {
    const now = new Date(2026, 11, 6, 19, 5);
    const at = (d: Date) => ({ createdAt: d.toISOString() });
    expect(col.veloCollectorWhenText(at(new Date(2026, 11, 6, 11, 36)), now)).toBe("Built today 11:36");
    expect(col.veloCollectorWhenText(at(new Date(2026, 11, 5, 9, 5)), now)).toBe("Built yesterday 09:05");
    expect(col.veloCollectorWhenText(at(new Date(2026, 10, 30, 23, 1)), now)).toBe("Built 2026-11-30 23:01");
    expect(col.veloCollectorWhenText({ createdAt: "not a date" }, now)).toBe("");
    expect(col.veloCollectorWhenText({}, now)).toBe("");
  });

  it("a listed ready build gets its Download, a running one its Cancel", () => {
    const el = (): FakeEl => ({ textContent: "", href: "", style: { display: "none" } });
    const parts: Record<string, FakeEl> = {
      ".velo-col-status": el(),
      ".velo-col-cancel": el(),
      ".velo-col-dl": el(),
    };
    const box = { querySelector: (s: string) => parts[s] };
    col.veloShowCollectorBuild(box, { state: "ready", fileName: "C.exe", sha256: "ab" }, "/u");
    expect(parts[".velo-col-dl"]).toMatchObject({ href: "/u/download", textContent: "Download C.exe" });
    expect(parts[".velo-col-dl"].style.display).toBe("");
    expect(parts[".velo-col-cancel"].style.display).toBe("none");
    col.veloShowCollectorBuild(box, { state: "building" }, "/u");
    expect(parts[".velo-col-cancel"].style.display).toBe("");
  });

  // #3357: once the server has the program, the companion checks it; Cancel can no longer stop it.
  it("a build being checked says so and hides Cancel", () => {
    expect(col.veloCollectorStatusText({ state: "building", finalizing: true })).toBe(
      "Checking the collector…",
    );
    const el = (): FakeEl => ({ textContent: "", href: "", style: { display: "" } });
    const parts: Record<string, FakeEl> = {
      ".velo-col-status": el(),
      ".velo-col-cancel": el(),
      ".velo-col-dl": el(),
    };
    const box = { querySelector: (s: string) => parts[s] };
    col.veloShowCollectorBuild(box, { state: "building", finalizing: true }, "/u");
    expect(parts[".velo-col-status"].textContent).toBe("Checking the collector…");
    expect(parts[".velo-col-cancel"].style.display).toBe("none");
  });
});

interface FakeEl {
  textContent: string;
  href: string;
  style: { display: string };
}

// #3376: opening the form with the Velociraptor server down, or the companion failing, always ends in
// a visible warning with no Build button — never a silent "Loading…" or a normal form.
interface FormEl {
  style: { display: string };
  textContent: string;
  innerHTML: string;
  querySelector: (s: string) => null;
}

function openHarness(fetchImpl: (url: string) => Promise<unknown>) {
  const form: FormEl = {
    style: { display: "none" },
    textContent: "",
    innerHTML: "",
    querySelector: () => null,
  };
  const mod = loadDashboardModule<{ toggleVeloCollectorForm(id: string): Promise<void> }>(
    "dashboard-velo-collector.js",
    ["dashboard-escape.js", "dashboard-values.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
    {
      document: { querySelector: () => form },
      CSS: { escape: (s: string) => s },
      activeCaseId: "c1",
      fetch: fetchImpl,
    },
  );
  return { form, open: () => mod.toggleVeloCollectorForm("b1") };
}

const reply = (status: number, body: unknown) => ({
  ok: status >= 200 && status < 300,
  status,
  json: () =>
    body === undefined ? Promise.reject(new SyntaxError("Unexpected token <")) : Promise.resolve(body),
});

describe("opening Create collector when something is down (#3376)", () => {
  it("says it is contacting the server while it waits", () => {
    const h = openHarness(() => new Promise(() => {}));
    void h.open();
    expect(h.form.textContent).toBe("Contacting the Velociraptor server…");
  });

  it("an unreachable server is a visible warning with no Build button", async () => {
    const h = openHarness(() =>
      Promise.resolve(
        reply(200, {
          arches: [],
          serverUnreachable: true,
          blocked: "The Velociraptor server could not be reached (connection refused)",
        }),
      ),
    );
    await h.open();
    expect(h.form.innerHTML).toContain("could not be reached (connection refused)");
    expect(h.form.innerHTML).toContain("velo-col-warn");
    expect(h.form.innerHTML).not.toContain("velo-col-go");
  });

  it("a rejected fetch is a visible warning with no Build button", async () => {
    const h = openHarness(() => Promise.reject(new TypeError("Failed to fetch")));
    await h.open();
    expect(h.form.innerHTML).toContain("velo-col-warn");
    expect(h.form.innerHTML).toContain("Failed to fetch");
    expect(h.form.innerHTML).not.toContain("velo-col-go");
  });

  it("a non-2xx answer, with or without a JSON body, is a visible warning", async () => {
    const json = openHarness(() => Promise.resolve(reply(502, { error: "server set unavailable" })));
    await json.open();
    expect(json.form.innerHTML).toContain("server set unavailable");
    expect(json.form.innerHTML).not.toContain("velo-col-go");
    const html = openHarness(() => Promise.resolve(reply(502, undefined)));
    await html.open();
    expect(html.form.innerHTML).toContain("HTTP 502");
    expect(html.form.innerHTML).not.toContain("velo-col-go");
  });

  it("a stale answer never overwrites a newer open of the same form", async () => {
    const pending: Array<(v: unknown) => void> = [];
    const h = openHarness(() => new Promise((res) => pending.push(res)));
    const first = h.open(); // open (slow)
    await h.open(); // close
    const second = h.open(); // open again
    pending[1](reply(200, { arches: [], blocked: "newer answer" }));
    await second;
    pending[0](reply(200, { arches: [], blocked: "stale answer" }));
    await first;
    expect(h.form.innerHTML).toContain("newer answer");
    expect(h.form.innerHTML).not.toContain("stale answer");
  });

  it("an old-style serverError never renders a Build button, even with CPU types listed", () => {
    const html = col.veloCollectorFormHtml({
      osLabel: "Windows",
      arches: [{ arch: "amd64", label: "64-bit (x64)" }],
      serverError: "boom",
    });
    expect(html).toContain("boom");
    expect(html).not.toContain("velo-col-go");
  });
});

// #3378: the form's Password choice — preselected from the bundle, sent per build.
interface InputEl {
  value: string;
}
function buildForm(values: Record<string, string>) {
  return {
    querySelector: (s: string): InputEl | null => (s in values ? { value: values[s] } : null),
  };
}
const pwApi = loadDashboardModule<{
  veloCollectorFormHtml(o: Record<string, unknown>): string;
  veloCollectorBuildBody(form: unknown): { body?: Record<string, unknown>; error?: string };
}>(
  "dashboard-velo-collector.js",
  ["dashboard-escape.js", "dashboard-values.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
  { document: { querySelector: () => null } },
);

describe("Create collector password choice (#3378)", () => {
  const form = (encryption: string) =>
    pwApi.veloCollectorFormHtml({
      osLabel: "Windows",
      encryption,
      arches: [{ arch: "amd64", label: "64-bit" }],
    });

  it("offers random / own / none, preselected from the bundle's mode", () => {
    const auto = form("auto");
    expect(auto).toContain(`<option value="auto" selected>Random password (shown once)</option>`);
    expect(auto).toContain(`<option value="analyst">My own password (typed twice)</option>`);
    expect(auto).toContain(`<option value="none">No password</option>`);
    expect(form("none")).toContain(`<option value="none" selected>No password</option>`);
    expect(form("analyst")).toContain(`<option value="analyst" selected>`);
  });

  it("shows the typed-twice fields only for My own password", () => {
    expect(form("analyst")).toMatch(/class="velo-col-pwbox" data-safe-style="display:inline-flex/);
    expect(form("auto")).toMatch(/class="velo-col-pwbox" data-safe-style="display:none/);
    expect(form("auto")).toContain("velo-col-pw2"); // present, so switching to it needs no re-render
  });

  it("sends the chosen mode, and the password only for My own password", () => {
    const base = { ".velo-col-arch": "amd64", ".velo-timescope": "" };
    expect(pwApi.veloCollectorBuildBody(buildForm({ ...base, ".velo-col-pwmode": "none" })).body).toEqual({
      arch: "amd64",
      timeScope: undefined,
      encryption: "none",
    });
    const own = { ...base, ".velo-col-pwmode": "analyst", ".velo-col-pw": "pw-x", ".velo-col-pw2": "pw-x" };
    expect(pwApi.veloCollectorBuildBody(buildForm(own)).body).toMatchObject({
      encryption: "analyst",
      password: "pw-x",
    });
    expect(pwApi.veloCollectorBuildBody(buildForm({ ...own, ".velo-col-pw2": "pw-y" })).error).toBe(
      "the passwords do not match",
    );
    expect(pwApi.veloCollectorBuildBody(buildForm({ ...own, ".velo-col-pw": "" })).error).toBe(
      "enter the collector's password",
    );
  });
});

// #3377: a Generic package build's card — two downloads and the exact run command.
interface CardEl {
  textContent: string;
  innerHTML: string;
  href: string;
  style: { display: string };
}
const pkgApi = loadDashboardModule<{
  veloShowCollectorBuild(box: unknown, b: Record<string, unknown>, url: string): void;
  veloCollectorRunHtml(b: Record<string, unknown>): string;
  veloCollectorBuildHtml(buildId: string, hasPassword: boolean, encryption: string): string;
  veloCollectorStatusText(b: Record<string, unknown>): string;
}>(
  "dashboard-velo-collector.js",
  ["dashboard-escape.js", "dashboard-values.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
  { document: { querySelector: () => null } },
);

function card() {
  const el = (): CardEl => ({ textContent: "", innerHTML: "", href: "", style: { display: "none" } });
  const parts: Record<string, CardEl> = {
    ".velo-col-status": el(),
    ".velo-col-cancel": el(),
    ".velo-col-dl": el(),
    ".velo-col-dl2": el(),
    ".velo-col-run": el(),
  };
  return { parts, box: { querySelector: (s: string) => parts[s] ?? null } };
}

const PKG = {
  state: "ready",
  kind: "package",
  fileName: "Collector_velociraptor-collector",
  size: 45 * 1048576,
  sha256: "ab",
  fallbackReason: "client_repack: config file is too large to embed.",
  program: { fileName: "velociraptor-v0.77.3-windows-amd64.exe", size: 1, sha256: "cd" },
  run: {
    command:
      ".\\velociraptor-v0.77.3-windows-amd64.exe -- --embedded_config Collector_velociraptor-collector",
    note: "Put both files in one folder and run this from an administrator Command Prompt or PowerShell in that folder.",
  },
};

describe("Generic package card (#3377)", () => {
  it("the card markup has slots for the second download and the run command", () => {
    const html = pkgApi.veloCollectorBuildHtml("b1", false, "none");
    expect(html).toContain(`class="velo-col-dl2"`);
    expect(html).toContain(`class="velo-col-run"`);
  });

  it("a ready package shows both downloads and the run command", () => {
    const { parts, box } = card();
    pkgApi.veloShowCollectorBuild(box, PKG, "/u");
    expect(parts[".velo-col-dl"]).toMatchObject({
      href: "/u/download",
      textContent: "Download Collector_velociraptor-collector",
    });
    expect(parts[".velo-col-dl2"]).toMatchObject({
      href: "/u/program",
      textContent: "Download velociraptor-v0.77.3-windows-amd64.exe",
    });
    expect(parts[".velo-col-dl2"].style.display).toBe("");
    expect(parts[".velo-col-run"].style.display).toBe("");
    expect(parts[".velo-col-run"].innerHTML).toContain(
      ".\\velociraptor-v0.77.3-windows-amd64.exe -- --embedded_config Collector_velociraptor-collector",
    );
    expect(parts[".velo-col-run"].innerHTML).toContain("administrator");
  });

  it("the run block says why it is a package, and shows the command in the code font", () => {
    const html = pkgApi.veloCollectorRunHtml(PKG);
    expect(html).toMatch(/too large for a one-file collector/);
    expect(html).toContain("var(--font-code)");
    expect(html).not.toMatch(/monospace/);
    const mac = pkgApi.veloCollectorRunHtml({ ...PKG, fallbackReason: undefined, program: undefined });
    expect(mac).not.toMatch(/too large/);
    expect(pkgApi.veloCollectorRunHtml({ state: "ready", fileName: "C.exe" })).toBe("");
  });

  it("escapes server-supplied text in the run block", () => {
    const html = pkgApi.veloCollectorRunHtml({ ...PKG, run: { command: "<b>x</b>", note: "<i>" } });
    expect(html).not.toContain("<b>x</b>");
    expect(html).toContain("&lt;b&gt;x&lt;/b&gt;");
  });

  it("an embedded build or a macOS package without a program shows one download", () => {
    const embedded = card();
    pkgApi.veloShowCollectorBuild(embedded.box, { state: "ready", fileName: "C.exe", sha256: "ab" }, "/u");
    expect(embedded.parts[".velo-col-dl2"].style.display).toBe("none");
    expect(embedded.parts[".velo-col-run"].style.display).toBe("none");
    const mac = card();
    pkgApi.veloShowCollectorBuild(mac.box, { ...PKG, program: undefined }, "/u");
    expect(mac.parts[".velo-col-dl"].style.display).toBe("");
    expect(mac.parts[".velo-col-dl2"].style.display).toBe("none");
    expect(mac.parts[".velo-col-run"].style.display).toBe("");
  });

  it("the status line says it is a package", () => {
    expect(pkgApi.veloCollectorStatusText(PKG)).toBe(
      "Ready: Collector_velociraptor-collector (45.0 MB) · SHA-256 ab · Generic collector: run it with the Velociraptor program",
    );
  });
});
