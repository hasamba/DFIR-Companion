// GUARDRAIL: a closed or archived case is not changed by any writing request.
//
// The real server, and the case folder hashed around every request: a route that answers 423 but
// wrote first fails here. frozenCaseDenyByDefault.test.ts judges the /cases/:id/ writes of a
// skeleton app by status only. Reads are in routeContractReads.test.ts.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { call, changes, idle, isCaseRoute, isRead } from "./routeContractHarness.js";
import { ALLOWED_WRITES, frozenCases } from "./routeContractStates.js";

const READ = "a read sent as POST: answers, saves nothing on the case";
const STOP = "stops or finishes work that was running when the case froze";
const EXPORT = "an export: sends the case out without changing its record";
const CREDENTIAL = "a password, unlock or credential of a case that is frozen";

/**
 * Write routes a closed or archived case still answers (#2437), with anything but 423. Each one is a
 * product decision: it is not read from composition/caseWriteAllowlist.ts, so widening that list
 * fails here.
 */
const STILL_ANSWERS: Readonly<Record<string, string>> = {
  "DELETE /cases/:id/cloud-accounts/:accountId": CREDENTIAL,
  "DELETE /cases/:id/push-token": CREDENTIAL,
  "POST /cases/:id/cloud-accounts/:accountId/attach": CREDENTIAL,
  "POST /cases/:id/cloud-accounts/:accountId/check": CREDENTIAL,
  "POST /cases/:id/cloud-accounts/:accountId/detach": CREDENTIAL,
  "POST /cases/:id/lock": CREDENTIAL,
  "POST /cases/:id/unlock": CREDENTIAL,
  "PUT /cases/:id/cloud-accounts/:accountId": CREDENTIAL,
  "POST /cases/:id/adversary-hints/hunt-technique": READ,
  "POST /cases/:id/cloud-collect/precheck": READ,
  "POST /cases/:id/cloud-collect/regions": READ,
  "POST /cases/:id/custody/verify": READ,
  "POST /cases/:id/executive-summary": READ,
  "POST /cases/:id/false-positive/suggest": READ,
  "POST /cases/:id/hunt-query/execute": READ,
  "POST /cases/:id/hunt-query/validate": READ,
  "POST /cases/:id/hypothesis-review": READ,
  "POST /cases/:id/indicator-check": READ,
  "POST /cases/:id/indicator-check/parse": READ,
  "POST /cases/:id/memory/next-steps": READ,
  "POST /cases/:id/remediation-plan": READ,
  "POST /cases/:id/sessions/:sid/summary": READ,
  "POST /cases/:id/sigma/compile": READ,
  "POST /cases/:id/sigma/dry-run": READ,
  "POST /cases/:id/tagger/preview": READ,
  "POST /cases/:id/tagger/suggest-rule": READ,
  "POST /cases/:id/tags/tagger-for": READ,
  "POST /cases/:id/timeline-gaps/hypothesize": READ,
  "POST /cases/:id/tools/:toolId/update-rules": READ,
  "POST /cases/:id/translate-query": READ,
  "POST /cases/:id/velociraptor/hunt-rows": READ,
  "POST /cases/:id/velociraptor/suggest-hunts": READ,
  "POST /cases/:id/view-summary": READ,
  "POST /cases/:id/export/encrypted": EXPORT,
  "POST /cases/:id/push/clickup": EXPORT,
  "POST /cases/:id/push/iris": EXPORT,
  "POST /cases/:id/push/jira": EXPORT,
  "POST /cases/:id/push/jira/bulk": EXPORT,
  "POST /cases/:id/push/misp": EXPORT,
  "POST /cases/:id/push/notion": EXPORT,
  "POST /cases/:id/push/servicenow": EXPORT,
  "POST /cases/:id/push/servicenow/bulk": EXPORT,
  "POST /cases/:id/push/timesketch": EXPORT,
  "POST /cases/:id/push/timesketch-super": EXPORT,
  "POST /cases/:id/report": EXPORT,
  "POST /cases/:id/push": "checks its push key before it says anything about the case",
  "DELETE /cases/:id/mcp/preview/:jobId": STOP,
  "DELETE /cases/:id/velociraptor/collector-builds/:buildId": STOP,
  "DELETE /cases/:id/velociraptor/monitors/:mid": STOP,
  "POST /cases/:id/hunt-query/executions/:executionId/cancel": STOP,
  "POST /cases/:id/indicator-check/cancel": STOP,
  "POST /cases/:id/velociraptor/hunt-jobs/:huntId/cancel": STOP,
  "POST /cases/:id/velociraptor/hunt-jobs/:huntId/poll-status": STOP,
  "POST /cases/:id/velociraptor/monitors/:mid/stop": STOP,
};

/** Routes that change a frozen case because that is their job. They are not pressed. */
const CHANGES_ON_PURPOSE: Readonly<Record<string, string>> = {
  "PATCH /cases/:id/status": "reopens or closes the case",
  "POST /cases/:id/archive": "archives a closed case",
  "POST /cases/:id/restore": "restores an archived case",
  "POST /cases/:id/delete": "deletes the case",
  "POST /cases/:id/password": "sets the case password",
  "DELETE /cases/:id/password": "removes the case password",
  "POST /cases/seed-demo": "force reseeds the demo over a case that is not open, by its own rule",
};

describe("writes to closed and archived cases", () => {
  const frozen = frozenCases();
  const used = new Set<string>();
  beforeAll(() => frozen.start(["closed", "archived"]), frozen.timeout);
  afterAll(() => frozen.stop());

  for (const caseId of ["closed", "archived"]) {
    it(
      `no writing request changes a ${caseId} case`,
      async () => {
        const bad: string[] = [];
        const answered = new Set<string>();
        let judged = 0;
        let before = await frozen.settled(caseId);
        expect([...before.keys()].length).toBeGreaterThan(8);
        for (const route of frozen.routes.filter(
          (r) => !isRead(r) && frozen.aboutACase(r) && !CHANGES_ON_PURPOSE[r.key],
        )) {
          judged++;
          let open = false;
          for (const c of frozen.asking(route, caseId)) {
            const res = await call(frozen.server().base, c);
            if (isCaseRoute(route) && res.status !== 423) open = true;
          }
          if (open) answered.add(route.key);
          if (ALLOWED_WRITES[route.key] && changes(before, frozen.folder(caseId)).length) used.add(route.key);
          const after = open ? await frozen.settled(caseId) : frozen.folder(caseId);
          const made = frozen.unexplained(route.key, changes(before, after));
          if (made.length) bad.push(`${route.key} changed ${made.join(", ")}`);
          before = after;
        }
        await idle(frozen.server(), caseId);
        expect(bad).toEqual([]);
        expect([...answered].sort()).toEqual(Object.keys(STILL_ANSWERS).sort());
        expect(judged).toBeGreaterThan(300);
      },
      frozen.timeout,
    );
  }

  // The routes above that change a frozen case on purpose: none of them but these two may take an
  // archived case out of the archive by relabelling it, which strands it where restore will not look.
  it(
    "leaves an archived case archived, whatever is asked of it",
    async () => {
      const bad: string[] = [];
      /** Restore and delete are the ways out; a forced reseed replaces the case with a new one. */
      const leaves = /\/(restore|delete|seed-demo)$/;
      const status = () => {
        const root = frozen.server().casesRoot;
        const file = [join(root, "archived"), join(root, "_archived", "archived")]
          .map((dir) => join(dir, "case.json"))
          .find((path) => existsSync(path));
        return file && (JSON.parse(readFileSync(file, "utf8")) as { status?: string }).status;
      };
      // The walks above archive without moving the case, so its status is still "closed".
      await call(frozen.server().base, {
        method: "POST",
        path: "/cases/archived/archive",
        body: { removeFromList: true },
      });
      expect(status()).toBe("archived");
      for (const route of frozen.routes.filter(
        (r) => !isRead(r) && CHANGES_ON_PURPOSE[r.key] && !leaves.test(r.path),
      )) {
        const sent = route.path.endsWith("/status")
          ? ["open", "closed"].map((to) => ({
              method: "PATCH",
              path: "/cases/archived/status",
              body: { status: to },
            }))
          : frozen.asking(route, "archived");
        for (const c of sent) {
          await call(frozen.server().base, c);
          if (status() === "archived") continue;
          bad.push(`${route.key} ${JSON.stringify(c.body).slice(0, 80)} left the case ${status()}`);
          break;
        }
      }
      expect(bad).toEqual([]);
    },
    frozen.timeout,
  );

  it("uses every write allowance", () => {
    expect([...used].sort()).toEqual(
      Object.keys(ALLOWED_WRITES)
        .filter((k) => !k.startsWith("GET "))
        .sort(),
    );
  });
});
