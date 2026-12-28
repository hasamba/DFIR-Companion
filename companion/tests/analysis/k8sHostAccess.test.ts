import { describe, expect, it } from "vitest";
import { hostAccessFacts } from "../../src/analysis/k8sHostAccess.js";

// #4314: allowPrivilegeEscalation alone does not reach the host, so it is not host access. Every record is synthetic.

const podCreate = (spec: Record<string, unknown>) => ({
  verb: "create",
  resource: "pods",
  subresource: "",
  group: "",
  request: { apiVersion: "v1", kind: "Pod", spec },
});

describe("hostAccessFacts — allowPrivilegeEscalation", () => {
  it("does not grade allowPrivilegeEscalation alone as host access", () => {
    const facts = hostAccessFacts(
      podCreate({
        containers: [{ name: "app", securityContext: { allowPrivilegeEscalation: true } }],
      }),
    );
    expect(facts).toEqual([]);
  });

  it("still grades a privileged container as host access", () => {
    const facts = hostAccessFacts(
      podCreate({
        containers: [{ name: "app", securityContext: { allowPrivilegeEscalation: true, privileged: true } }],
      }),
    );
    expect(facts).toEqual(["privileged container"]);
  });
});
