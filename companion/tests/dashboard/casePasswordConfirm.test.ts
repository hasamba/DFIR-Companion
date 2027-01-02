// A mistyped case password locks the analyst out of their own case: there is no reset flow, only
// a hand edit of case.json. So the Case password dialog asks for the password twice, like the
// encrypted-export and delete-case dialogs do, and sends nothing to the server unless both match.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { FakeDocument, type FakeEl, flush, routedFetch } from "./serverSetsFakeDom.js";

function setup() {
  const doc = new FakeDocument();
  doc.add("div", "casePasswordOverlay", "lifecycleMenu");
  doc.add("input", "cpNewPassword", "cpConfirmPassword");
  doc.add("button", "casePasswordBtn", "cpSave", "cpRemove", "cpCancel");
  doc.add("span", "cpMsg");
  doc.add("input", "caseId").caseId.value = "c1";
  const net = routedFetch({
    "GET /cases/c1/lock-status": { body: { hasPassword: false, unlocked: true } },
    "POST /cases/c1/password": { body: { ok: true } },
  });
  const api = loadDashboardModule<{ initCasePassword(): void }>(
    "dashboard-case-password.js",
    ["dashboard-busy-button.js"],
    {
      document: doc,
      fetch: net.fetch,
      loadCaseList: () => {},
      promptCaseUnlock: () => {},
      alert: () => {},
    },
  );
  api.initCasePassword();
  const el = (id: string) => doc.getElementById(id) as FakeEl;
  return { el, calls: net.calls };
}

async function open(el: (id: string) => FakeEl) {
  el("casePasswordBtn").click();
  await flush();
}

const posts = (calls: { method: string }[]) => calls.filter((c) => c.method === "POST");

describe("Case password dialog — retype to confirm", () => {
  it("refuses to save when the two passwords differ, and sends nothing", async () => {
    const { el, calls } = setup();
    await open(el);
    el("cpNewPassword").value = "correct-horse";
    el("cpConfirmPassword").value = "correct-hrose";
    el("cpSave").click();
    await flush();
    expect(el("cpMsg").textContent).toBe("passwords do not match");
    expect(posts(calls)).toHaveLength(0);
  });

  it("refuses to save when the confirm field is left empty", async () => {
    const { el, calls } = setup();
    await open(el);
    el("cpNewPassword").value = "correct-horse";
    el("cpSave").click();
    await flush();
    expect(el("cpMsg").textContent).toBe("passwords do not match");
    expect(posts(calls)).toHaveLength(0);
  });

  it("saves when both fields match", async () => {
    const { el, calls } = setup();
    await open(el);
    el("cpNewPassword").value = "correct-horse";
    el("cpConfirmPassword").value = "correct-horse";
    el("cpSave").click();
    await flush();
    expect(posts(calls)).toEqual([
      { method: "POST", url: "/cases/c1/password", body: { newPassword: "correct-horse" } },
    ]);
  });

  it("clears both fields each time the dialog opens", async () => {
    const { el } = setup();
    el("cpNewPassword").value = "left-over";
    el("cpConfirmPassword").value = "left-over";
    await open(el);
    expect(el("cpNewPassword").value).toBe("");
    expect(el("cpConfirmPassword").value).toBe("");
  });
});
