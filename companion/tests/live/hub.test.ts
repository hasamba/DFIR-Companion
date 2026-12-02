import { describe, it, expect } from "vitest";
import { LiveHub, type SocketLike } from "../../src/live/hub.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";

function fakeSocket(): SocketLike & { sent: string[] } {
  const sent: string[] = [];
  return { sent, readyState: 1, OPEN: 1, send: (d: string) => sent.push(d) };
}

describe("LiveHub", () => {
  it("announces a state change only to subscribers of that case", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    const b = fakeSocket();
    hub.subscribe("c1", a);
    hub.subscribe("c2", b);

    hub.broadcast(emptyState("c1"));
    expect(a.sent).toHaveLength(1);
    expect(b.sent).toHaveLength(0);
    expect(JSON.parse(a.sent[0])).toMatchObject({ type: "state_changed", caseId: "c1" });
  });

  // #2615: a push used to carry the whole case. With 20,000 events and a few dashboards open that
  // was hundreds of MB per broadcast; now it is a notice and the dashboard reads the paged state.
  it("sends a small notice, not the case, however many events it holds (#2615)", () => {
    const hub = new LiveHub();
    const sockets = [fakeSocket(), fakeSocket(), fakeSocket()];
    for (const s of sockets) hub.subscribe("c1", s);
    const state = emptyState("c1");
    state.forensicTimeline = Array.from({ length: 20_000 }, (_, i) => ({
      id: `e${i}`,
      timestamp: "2026-05-18T02:10:00Z",
      description: `event ${i} with a reasonably long description to give the row some weight`,
      severity: "High" as const,
      mitreTechniques: ["T1490"],
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
    hub.broadcast(state);
    for (const s of sockets) {
      expect(s.sent).toHaveLength(1);
      expect(s.sent[0].length).toBeLessThan(1024);
      const msg = JSON.parse(s.sent[0]);
      expect(msg.type).toBe("state_changed");
      expect(msg.caseId).toBe("c1");
      expect(s.sent[0]).not.toContain("forensicTimeline");
    }
  });

  it("numbers notices per case so a dashboard can drop an older one", () => {
    const hub = new LiveHub();
    const s = fakeSocket();
    hub.subscribe("c1", s);
    hub.notifyStateChanged("c1");
    hub.notifyStateChanged("c1");
    hub.broadcast({ caseId: "c1" } as InvestigationState);
    const versions = s.sent.map((d) => JSON.parse(d).version as number);
    expect(versions[1]).toBeGreaterThan(versions[0]);
    expect(versions[2]).toBeGreaterThan(versions[1]);
  });

  // #2631: a case's notice counter is only read by notifyStateChanged, so once its last socket is
  // gone the entry is dead weight. A later subscriber gets a fresh socket whose dashboard resets its
  // own counter, so the counter restarting at 1 is safe. Covers every path that drops a case's subs.
  describe("forgets a case's notice counter when its last subscriber leaves (#2631)", () => {
    const counterOf = (hub: LiveHub) =>
      (hub as unknown as { stateVersions: Map<string, number> }).stateVersions;

    it("unsubscribe", () => {
      const hub = new LiveHub();
      const a = fakeSocket();
      hub.subscribe("c1", a);
      hub.notifyStateChanged("c1");
      expect(counterOf(hub).has("c1")).toBe(true);
      hub.unsubscribe("c1", a);
      expect(counterOf(hub).has("c1")).toBe(false);
    });

    it("dropCase", () => {
      const hub = new LiveHub();
      const a = fakeSocket();
      hub.subscribe("c1", a);
      hub.notifyStateChanged("c1");
      hub.dropCase("c1");
      expect(counterOf(hub).has("c1")).toBe(false);
    });

    it("sweepReaper", () => {
      const hub = new LiveHub();
      const a = fakeSocket();
      hub.subscribe("c1", a);
      hub.notifyStateChanged("c1");
      // First sweep marks the socket as awaiting a pong; the second reaps it (no pong arrived).
      hub.sweepReaper();
      hub.sweepReaper();
      expect(hub.hasSubscribers("c1")).toBe(false);
      expect(counterOf(hub).has("c1")).toBe(false);
    });

    it("a later subscriber still gets numbered from 1, and the counter keeps working", () => {
      const hub = new LiveHub();
      const a = fakeSocket();
      hub.subscribe("c1", a);
      hub.notifyStateChanged("c1");
      hub.unsubscribe("c1", a);

      const b = fakeSocket();
      hub.subscribe("c1", b);
      hub.notifyStateChanged("c1");
      hub.notifyStateChanged("c1");
      expect(b.sent.map((d) => JSON.parse(d).version)).toEqual([1, 2]);
      expect(counterOf(hub).get("c1")).toBe(2);
    });
  });

  // The hub is transport, and its callers include tests that hand it a partial state. A throw
  // here would surface inside a route that has already saved — the worst place for one.
  it("tolerates a partial state rather than throwing inside the caller", () => {
    const hub = new LiveHub();
    const s = fakeSocket();
    hub.subscribe("c1", s);
    expect(() => hub.broadcast({ caseId: "c1" } as InvestigationState)).not.toThrow();
    expect(JSON.parse(s.sent[0]).type).toBe("state_changed");
  });

  it("drops closed sockets", () => {
    const hub = new LiveHub();
    const s = fakeSocket();
    hub.subscribe("c1", s);
    s.readyState = 3; // CLOSED
    hub.broadcast(emptyState("c1"));
    expect(s.sent).toHaveLength(0);
  });

  it("broadcastTo sends an arbitrary message only to that case's subscribers", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    const b = fakeSocket();
    hub.subscribe("c1", a);
    hub.subscribe("c2", b);

    hub.broadcastTo("c1", { type: "ai_status", status: "analyzing" });
    expect(a.sent).toHaveLength(1);
    expect(b.sent).toHaveLength(0);
    const msg = JSON.parse(a.sent[0]);
    expect(msg.type).toBe("ai_status");
    expect(msg.status).toBe("analyzing");
  });

  it("broadcastAll reaches every subscriber regardless of case (skips closed sockets)", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    const b = fakeSocket();
    const closed = fakeSocket();
    hub.subscribe("c1", a);
    hub.subscribe("c2", b);
    hub.subscribe("c3", closed);
    closed.readyState = 3;

    hub.broadcastAll({ type: "capture_ingest", caseId: "c1" });
    expect(JSON.parse(a.sent[0]).type).toBe("capture_ingest");
    expect(JSON.parse(b.sent[0]).caseId).toBe("c1");
    expect(closed.sent).toHaveLength(0);
  });

  it("broadcastTo contains a send() that throws (half-open peer) instead of crashing", () => {
    const hub = new LiveHub();
    const dead = fakeSocket();
    dead.send = () => {
      throw new Error("not open");
    };
    const alive = fakeSocket();
    let terminated = false;
    dead.terminate = () => {
      terminated = true;
    };
    hub.subscribe("c1", dead);
    hub.subscribe("c1", alive);
    expect(() => hub.broadcastTo("c1", { type: "state" })).not.toThrow();
    expect(alive.sent).toHaveLength(1);
    expect(terminated).toBe(true);
  });

  it("sweepReaper terminates sockets that never ponged since the last sweep", () => {
    const hub = new LiveHub();
    let terminated = false;
    let pinged = false;
    const s = fakeSocket();
    s.isAlive = true;
    s.ping = () => {
      pinged = true;
    };
    s.terminate = () => {
      terminated = true;
    };
    hub.subscribe("c1", s);
    // First sweep: flip isAlive=false and ping.
    hub.sweepReaper();
    expect(pinged).toBe(true);
    expect(terminated).toBe(false);
    // Second sweep (no pong happened in between): isAlive still false → terminate + drop.
    const reaped = hub.sweepReaper();
    expect(terminated).toBe(true);
    expect(reaped).toBe(1);
    // The dead socket is dropped from the hub; a subsequent broadcast is a no-op.
    expect(() => hub.broadcastTo("c1", { type: "state" })).not.toThrow();
    expect(s.sent).toHaveLength(0);
  });

  it("sweepReaper keeps a socket that ponged between sweeps", () => {
    const hub = new LiveHub();
    let terminated = false;
    const s = fakeSocket();
    s.isAlive = true;
    s.ping = () => {};
    s.terminate = () => {
      terminated = true;
    };
    hub.subscribe("c1", s);
    hub.sweepReaper(); // isAlive=false, ping sent
    s.isAlive = true; // pong handler fired
    hub.sweepReaper(); // still alive → ping again, no terminate
    expect(terminated).toBe(false);
    expect(hub.connectionCount()).toBe(1);
  });
});

// #1453: the jobs chip used to learn about jobs over HTTP after a bare `job_changed` nudge. During
// a big import every HTTP lane is held by a panel read waiting on the case worker, so that fetch
// never left the browser and the chip stayed hidden while the header pill said "importing". The
// socket is its own connection: the push carries the case's job list, so the chip needs no lane.
describe("LiveHub.broadcastJobs (#1453)", () => {
  it("sends a job_changed message that carries the job list, to that case only", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    const b = fakeSocket();
    hub.subscribe("c1", a);
    hub.subscribe("c2", b);
    hub.broadcastJobs("c1", [{ id: "job_1", status: "running", kind: "import" }]);
    expect(b.sent).toHaveLength(0);
    expect(a.sent).toHaveLength(1);
    expect(JSON.parse(a.sent[0])).toEqual({
      type: "job_changed",
      jobs: [{ id: "job_1", status: "running", kind: "import" }],
    });
  });
});

// #2449: team mode authorizes a live socket only at upgrade. A socket subscribed with a re-check
// guard is closed by revalidate() once that guard says no (or throws — fail closed). A socket with
// no guard (single-user mode) is never touched.
describe("LiveHub.revalidate (#2449)", () => {
  function closableSocket(): SocketLike & { sent: string[]; terminated: number } {
    const socket = {
      sent: [] as string[],
      terminated: 0,
      readyState: 1,
      OPEN: 1,
      send(d: string) {
        socket.sent.push(d);
      },
      terminate() {
        socket.terminated++;
      },
    };
    return socket;
  }

  it("closes sockets whose guard refuses or throws and keeps allowed and guardless ones", () => {
    const hub = new LiveHub();
    const refused = closableSocket();
    const throwing = closableSocket();
    const allowed = closableSocket();
    const guardless = closableSocket();
    // Access is revoked AFTER subscribe; revalidate() is what has to notice.
    let revoked = false;
    hub.subscribe("c1", refused, () => !revoked);
    hub.subscribe("c1", throwing, () => {
      if (revoked) throw new Error("auth store gone");
      return true;
    });
    hub.subscribe("c1", allowed, () => true);
    hub.subscribe("c2", guardless);
    revoked = true;

    expect(hub.revalidate()).toBe(2);
    expect(refused.terminated).toBe(1);
    expect(throwing.terminated).toBe(1);
    expect(allowed.terminated).toBe(0);
    expect(guardless.terminated).toBe(0);
    expect(hub.connectionCount()).toBe(2);

    hub.broadcastTo("c1", { type: "ping" });
    expect(refused.sent).toHaveLength(0);
    expect(throwing.sent).toHaveLength(0);
    expect(allowed.sent).toHaveLength(1);
  });

  it("forgets a case whose last socket is revoked", () => {
    const hub = new LiveHub();
    let revoked = false;
    hub.subscribe("c1", closableSocket(), () => !revoked);
    revoked = true;
    expect(hub.revalidate()).toBe(1);
    expect(hub.hasSubscribers("c1")).toBe(false);
    expect(hub.connectionCount()).toBe(0);
  });

  it("survives a terminate that unsubscribes the socket re-entrantly, as ws's close handler does", () => {
    const hub = new LiveHub();
    const sockets = [closableSocket(), closableSocket(), closableSocket()];
    let revoked = false;
    for (const socket of sockets) {
      socket.terminate = () => {
        socket.terminated++;
        hub.unsubscribe("c1", socket);
      };
      hub.subscribe("c1", socket, () => !revoked);
    }
    revoked = true;
    expect(hub.revalidate()).toBe(3);
    expect(sockets.map((s) => s.terminated)).toEqual([1, 1, 1]);
    expect(hub.connectionCount()).toBe(0);
  });

  it("refuses and closes a socket whose guard already fails at subscribe (revoked mid-upgrade)", () => {
    const hub = new LiveHub();
    const refused = closableSocket();
    const throwing = closableSocket();
    expect(hub.subscribe("c1", refused, () => false)).toBe(false);
    expect(
      hub.subscribe("c1", throwing, () => {
        throw new Error("auth store gone");
      }),
    ).toBe(false);
    expect(refused.terminated).toBe(1);
    expect(throwing.terminated).toBe(1);
    expect(hub.hasSubscribers("c1")).toBe(false);
    expect(hub.subscribe("c1", closableSocket(), () => true)).toBe(true);
    expect(hub.subscribe("c1", closableSocket())).toBe(true);
  });

  it("returns 0 and closes nothing when no socket carries a guard (single-user mode)", () => {
    const hub = new LiveHub();
    const socket = closableSocket();
    hub.subscribe("c1", socket);
    expect(hub.revalidate()).toBe(0);
    expect(socket.terminated).toBe(0);
    expect(hub.hasSubscribers("c1")).toBe(true);
  });
});

describe("LiveHub.authEpoch (#2441)", () => {
  it("starts at 0 and moves on every dropCase of that case only", () => {
    const hub = new LiveHub();
    expect(hub.authEpoch("c1")).toBe(0);
    hub.dropCase("c1");
    expect(hub.authEpoch("c1")).toBe(1);
    hub.dropCase("c1");
    expect(hub.authEpoch("c1")).toBe(2);
    expect(hub.authEpoch("c2")).toBe(0);
  });
});

// #3193: in team mode the capture/import pings named a case to every open dashboard, including
// analysts with no role on it. The manual promises such a user never learns the case exists.
describe("LiveHub.broadcastCaseSignal (#3193)", () => {
  it("reaches only sockets whose reader allows the case; single-user sockets always get it", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    const b = fakeSocket();
    const c = fakeSocket();
    hub.subscribe(
      "c1",
      a,
      () => true,
      (id) => id === "c1",
    );
    hub.subscribe(
      "c2",
      b,
      () => true,
      () => true,
    );
    hub.subscribe("c3", c);

    hub.broadcastCaseSignal("c2", { type: "capture_ingest", caseId: "c2" });
    expect(a.sent).toHaveLength(0);
    expect(JSON.parse(b.sent[0])).toEqual({ type: "capture_ingest", caseId: "c2" });
    expect(c.sent).toHaveLength(1);
  });

  it("a reader that throws counts as no access (fails closed)", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    hub.subscribe(
      "c1",
      a,
      () => true,
      () => {
        throw new Error("session store gone");
      },
    );
    hub.broadcastCaseSignal("c2", { type: "import_ingest", caseId: "c2" });
    expect(a.sent).toHaveLength(0);
  });

  it("asks the reader on every signal, so a revoked role takes effect at once", () => {
    const hub = new LiveHub();
    const a = fakeSocket();
    let allowed = true;
    hub.subscribe(
      "c1",
      a,
      () => true,
      () => allowed,
    );
    hub.broadcastCaseSignal("c2", { type: "capture_ingest", caseId: "c2" });
    allowed = false;
    hub.broadcastCaseSignal("c2", { type: "capture_ingest", caseId: "c2" });
    expect(a.sent).toHaveLength(1);
  });

  it("drops closed sockets and contains a send() that throws, like broadcastAll", () => {
    const hub = new LiveHub();
    const closed = fakeSocket();
    closed.readyState = 3;
    const dead = fakeSocket();
    let terminated = false;
    dead.send = () => {
      throw new Error("not open");
    };
    dead.terminate = () => {
      terminated = true;
    };
    hub.subscribe("c1", closed);
    hub.subscribe("c1", dead);
    expect(() => hub.broadcastCaseSignal("c1", { type: "capture_ingest", caseId: "c1" })).not.toThrow();
    expect(closed.sent).toHaveLength(0);
    expect(terminated).toBe(true);
    expect(hub.connectionCount()).toBe(0);
  });
});
