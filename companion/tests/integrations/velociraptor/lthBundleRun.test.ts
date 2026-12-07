import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fetchLthSnapshot } from "../../../src/integrations/velociraptor/lth/lthRepo.js";
import { buildLthNotebooks, prepareLthRun } from "../../../src/integrations/velociraptor/lth/lthBundleRun.js";
import { LTH_SERVER_DEFS_VQL } from "../../../src/integrations/velociraptor/lth/lthSync.js";

const blobSha = (text: string) => {
  const bytes = Buffer.from(text, "utf8");
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
};

// A fake GitHub: one commit, a tree listing, and raw files served at that commit. Each test gets
// distinct file text, so the module's blob cache (keyed by hash) never answers for another test.
function fakeGithub(files: Record<string, string>, opts: { tamper?: string } = {}) {
  const commit = createHash("sha1").update(JSON.stringify(files)).digest("hex");
  const urls: string[] = [];
  const fetchFn = (async (input: string | URL) => {
    const url = String(input);
    urls.push(url);
    const json = (v: unknown) => new Response(JSON.stringify(v), { status: 200 });
    if (url.endsWith("/commits/main")) return json({ sha: commit });
    if (url.includes(`/git/trees/${commit}`))
      return json({
        tree: Object.entries(files).map(([path, text]) => ({ path, type: "blob", sha: blobSha(text) })),
      });
    const prefix = `/${commit}/`;
    const at = url.indexOf(prefix);
    if (at >= 0) {
      const path = decodeURIComponent(url.slice(at + prefix.length));
      const text = path === opts.tamper ? `${files[path]}# changed in transit\n` : files[path];
      return text === undefined ? new Response("", { status: 404 }) : new Response(text, { status: 200 });
    }
    return new Response("", { status: 404 });
  }) as typeof fetch;
  return { fetchFn, commit, urls };
}

const tag = Math.random().toString(36).slice(2);
const def = (name: string) => `name: ${name}\ntype: CLIENT\n# ${tag}\n`;
const NOTEBOOK = `# LTH - 03 - Auth ${tag}\n\n## Cell 1 (markdown)\n\nhi\n\n## Cell 2 (vql)\n\n\`\`\`vql\nLET HuntId <= "HUNT_ID"\n\`\`\`\n`;
const REPO = {
  "artifacts/03-auth-ssh/LTH.AuthSSH.yaml": def("LTH.AuthSSH"),
  "artifacts/03-auth-ssh/LTH.AuthSSH.SSHLogin.yaml": def("LTH.AuthSSH.SSHLogin"),
  "notebooks/03-authentication-ssh-dashboard.md": NOTEBOOK,
  "README.md": "not read",
};

describe("fetchLthSnapshot", () => {
  it("reads every artifact and notebook at one pinned commit", async () => {
    const gh = fakeGithub(REPO);
    const snap = await fetchLthSnapshot(gh.fetchFn);
    expect(snap.commit).toBe(gh.commit);
    expect(snap.artifacts.map((a) => a.name)).toEqual(["LTH.AuthSSH.SSHLogin", "LTH.AuthSSH"]);
    expect(snap.notebooks.map((n) => n.file)).toEqual(["03-authentication-ssh-dashboard"]);
    expect(
      gh.urls.filter((u) => u.includes("raw.githubusercontent.com")).every((u) => u.includes(gh.commit)),
    ).toBe(true);
    expect(gh.urls.some((u) => u.endsWith("README.md"))).toBe(false);
  });

  it("lists a file outside the expected layout without downloading it", async () => {
    const nested = "artifacts/03-auth-ssh/extra/LTH.AuthSSH.Nested.yaml";
    const gh = fakeGithub({ ...REPO, [nested]: def("LTH.AuthSSH.Nested") });
    const snap = await fetchLthSnapshot(gh.fetchFn);
    expect(snap.skipped).toEqual([nested]);
    expect(snap.artifacts.map((a) => a.name)).not.toContain("LTH.AuthSSH.Nested");
    expect(gh.urls.some((u) => u.includes("LTH.AuthSSH.Nested"))).toBe(false);
  });

  it("refuses a file that does not match the hash GitHub lists for it", async () => {
    const files = { ...REPO, "artifacts/03-auth-ssh/LTH.AuthSSH.yaml": def("LTH.AuthSSH") + "# t\n" };
    const gh = fakeGithub(files, { tamper: "artifacts/03-auth-ssh/LTH.AuthSSH.yaml" });
    await expect(fetchLthSnapshot(gh.fetchFn)).rejects.toThrow(/does not match the hash/);
  });

  it("refuses an artifact named outside LTH.*, so it can never replace a server built-in", async () => {
    const gh = fakeGithub({
      "artifacts/01-x/Generic.Client.Info.yaml": `name: Generic.Client.Info\n# ${tag}\n`,
    });
    await expect(fetchLthSnapshot(gh.fetchFn)).rejects.toThrow(/outside LTH\.\*/);
  });
});

describe("fetchLthSnapshot blob cache", () => {
  // Each test builds its own text, so no other test's run can have cached (or pruned) these blobs.
  const X = "artifacts/20-cache/LTH.Cache.X.yaml";
  const Y = "artifacts/20-cache/LTH.Cache.Y.yaml";
  const trees = () => {
    const t = Math.random().toString(36).slice(2);
    const y = `name: LTH.Cache.Y\n# same ${t}\n`;
    return {
      a: { [X]: `name: LTH.Cache.X\n# v1 ${t}\n`, [Y]: y },
      b: { [X]: `name: LTH.Cache.X\n# v2 ${t}\n`, [Y]: y },
    };
  };
  const downloads = (urls: string[], path: string) =>
    urls.filter((u) => u.includes("raw.githubusercontent.com") && u.endsWith(path)).length;

  it("downloads an old blob again once a newer file list has dropped it", async () => {
    const { a, b } = trees();
    await fetchLthSnapshot(fakeGithub(a).fetchFn);
    await fetchLthSnapshot(fakeGithub(b).fetchFn);
    const again = fakeGithub(a);
    await fetchLthSnapshot(again.fetchFn);
    expect(downloads(again.urls, X)).toBe(1);
  });

  it("downloads a file that did not change only once across runs", async () => {
    const { a, b } = trees();
    const first = fakeGithub(a);
    const second = fakeGithub(b);
    await fetchLthSnapshot(first.fetchFn);
    await fetchLthSnapshot(second.fetchFn);
    expect(downloads(first.urls, Y) + downloads(second.urls, Y)).toBe(1);
    expect(downloads(second.urls, X)).toBe(1);
  });

  it("prunes before downloading, so a run that fails partway still drops blobs it no longer lists", async () => {
    const { a, b } = trees();
    await fetchLthSnapshot(fakeGithub(a).fetchFn);
    await expect(fetchLthSnapshot(fakeGithub({ [X]: b[X] }, { tamper: X }).fetchFn)).rejects.toThrow(
      /does not match the hash/,
    );
    const again = fakeGithub(a);
    await fetchLthSnapshot(again.fetchFn);
    expect(downloads(again.urls, X)).toBe(1);
    expect(downloads(again.urls, Y)).toBe(1);
  });
});

function fakeVelo(notebookRow: (program: string) => unknown) {
  const programs: string[] = [];
  return {
    programs,
    async runProgram(program: string) {
      programs.push(program);
      if (program === LTH_SERVER_DEFS_VQL) return { rows: [], reason: "" };
      if (program.startsWith("SELECT * FROM chain("))
        return {
          rows: [...program.matchAll(/SELECT '([^']+)' AS Name/g)].map((m) => ({ Name: m[1], Ok: true })),
          reason: "",
        };
      return { rows: [notebookRow(program)], reason: "" };
    },
  };
}

describe("prepareLthRun", () => {
  it("syncs, then hunts every main artifact upstream has when the bundle is unedited", async () => {
    const gh = fakeGithub({ ...REPO, "artifacts/14-x/LTH.New.yaml": def("LTH.New") });
    const got = await prepareLthRun(
      fakeVelo(() => ({})),
      { artifacts: ["LTH.AuthSSH"], customized: false },
      gh.fetchFn,
    );
    expect(got.artifacts).toEqual(["LTH.AuthSSH", "LTH.New"]);
    expect(got.sync.added).toHaveLength(3);
    expect(got.notes[0]).toMatch(/3 added, 0 updated, 0 unchanged/);
  });

  it("hunts the analyst's own list once they have edited the bundle", async () => {
    const gh = fakeGithub({ ...REPO, "artifacts/15-y/LTH.Other.yaml": def("LTH.Other") });
    const got = await prepareLthRun(
      fakeVelo(() => ({})),
      { artifacts: ["LTH.AuthSSH"], customized: true },
      gh.fetchFn,
    );
    expect(got.artifacts).toEqual(["LTH.AuthSSH"]);
  });

  it("notes the files it did not import because they sit outside the expected layout", async () => {
    const nested = "artifacts/03-auth-ssh/extra/LTH.AuthSSH.Deep.yaml";
    const gh = fakeGithub({ ...REPO, [nested]: def("LTH.AuthSSH.Deep") });
    const got = await prepareLthRun(
      fakeVelo(() => ({})),
      { artifacts: ["LTH.AuthSSH"], customized: false },
      gh.fetchFn,
    );
    const layout = got.notes.filter((n) => /not in the expected layout/.test(n));
    expect(layout).toHaveLength(1);
    expect(layout[0]).toMatch(/^1 file\(s\) not in the expected layout/);
    expect(layout[0]).toContain(nested);
  });

  it("names at most 10 such files in the note", async () => {
    const extra = Object.fromEntries(
      Array.from({ length: 12 }, (_, i) => [`artifacts/LTH.Loose${i + 10}.yaml`, def(`LTH.Loose${i + 10}`)]),
    );
    const gh = fakeGithub({ ...REPO, ...extra });
    const got = await prepareLthRun(
      fakeVelo(() => ({})),
      { artifacts: ["LTH.AuthSSH"], customized: false },
      gh.fetchFn,
    );
    const layout = got.notes.find((n) => /not in the expected layout/.test(n)) ?? "";
    expect(layout).toMatch(/^12 file\(s\)/);
    expect(layout.match(/artifacts\/LTH\.Loose\d+\.yaml/g)).toHaveLength(10);
    expect(layout).toMatch(/, …$/);
  });

  it("adds no layout note for a repo in the expected layout", async () => {
    const gh = fakeGithub({ ...REPO, "artifacts/16-z/LTH.Plain.yaml": def("LTH.Plain") });
    const got = await prepareLthRun(
      fakeVelo(() => ({})),
      { artifacts: ["LTH.AuthSSH"], customized: false },
      gh.fetchFn,
    );
    expect(got.notes.some((n) => /not in the expected layout/.test(n))).toBe(false);
  });
});

describe("buildLthNotebooks", () => {
  const snapshot = {
    commit: "d".repeat(40),
    artifacts: [],
    skipped: [],
    notebooks: [
      { path: "notebooks/01-a.md", file: "01-a", md: NOTEBOOK },
      { path: "notebooks/02-b.md", file: "02-b", md: "# LTH - 02 - Broken\n\n## Cell 1 (vql)\n\nno fence\n" },
    ],
  };

  it("builds each notebook for the hunt and names the one it could not build", async () => {
    const velo = fakeVelo(() => ({ NotebookId: "N.1", Cells: 2 }));
    const got = await buildLthNotebooks(velo, snapshot, "H.ABC");
    expect(got).toEqual({
      status: "built",
      total: 2,
      created: 1,
      failed: ["02-b: LTH - 02 - Broken: cell 1 is not a ```vql block"],
    });
    expect(velo.programs).toHaveLength(1);
  });

  it("fails a notebook whose cells were not all written, and the run when none were built", async () => {
    const velo = fakeVelo(() => ({ NotebookId: "N.1", Cells: 1 }));
    const got = await buildLthNotebooks(
      velo,
      { ...snapshot, notebooks: snapshot.notebooks.slice(0, 1) },
      "H.ABC",
    );
    expect(got).toEqual({
      status: "failed",
      total: 1,
      created: 0,
      failed: ["01-a: only 1 of 2 cells were written"],
    });
  });
});
