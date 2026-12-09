/**
 * #3336 — the dashboard side of a Velociraptor offline collection zip: which zips skip the "run a
 * tool" banner, and how the upload answers the server's password / host questions. The password
 * travels in a header only, never in the URL.
 */
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { encryptedCollection, plainCollection } from "../helpers/offlineCollectionZip.js";
import { buildZip, huntTree } from "../helpers/huntExportFixture.js";

interface Api {
  isOfflineCollectionZip(f: File): Promise<boolean>;
  importOfflineCollectionFile(caseId: string, f: File, minSeverity: string): Promise<string>;
}

const file = (name: string, bytes: Buffer): File => new File([Uint8Array.from(bytes)], name);

describe("isOfflineCollectionZip", () => {
  const api = loadDashboardModule<Api>("dashboard-offline-collection.js", [], { TextDecoder });

  it("claims plain and encrypted collections, not other zips or other files", async () => {
    expect(await api.isOfflineCollectionZip(file("c.zip", plainCollection()))).toBe(true);
    expect(
      await api.isOfflineCollectionZip(file("e.zip", encryptedCollection(plainCollection(), "pw"))),
    ).toBe(true);
    expect(await api.isOfflineCollectionZip(file("m.zip", Buffer.from("PK\u0003\u0004 sample.exe")))).toBe(
      false,
    );
    expect(await api.isOfflineCollectionZip(file("c.json", plainCollection()))).toBe(false);
  });

  it("#3424: claims a Velociraptor hunt export, so it never reaches the tool banner", async () => {
    expect(await api.isOfflineCollectionZip(file("h.zip", await buildZip(huntTree("huntWide", "H.X"))))).toBe(
      true,
    );
  });
});

describe("importOfflineCollectionFile", () => {
  it("asks for the password once, sends it as a header, and never in the URL", async () => {
    const sent: { url: string; headers: Record<string, string> }[] = [];
    const replies = [
      { status: 422, body: { needsPassword: true, offlineCollection: true, error: "enter it" } },
      { status: 202, body: { accepted: true } },
    ];
    const api = loadDashboardModule<Api>("dashboard-offline-collection.js", [], {
      fetch: async (url: string, init: { headers: Record<string, string> }) => {
        sent.push({ url, headers: init.headers });
        const r = replies.shift()!;
        return { status: r.status, ok: r.status < 300, json: async () => r.body };
      },
      document: {
        createElement: () => {
          const el: Record<string, unknown> = {
            setAttribute: () => {},
            appendChild: () => {},
            append: () => {},
            remove: () => {},
            focus: () => {
              (el as { value: string }).value = "s3cret";
              queueMicrotask(() =>
                (el as { onkeydown: (e: { key: string }) => void }).onkeydown({ key: "Enter" }),
              );
            },
          };
          return el;
        },
        body: { appendChild: () => {} },
      },
    });
    expect(await api.importOfflineCollectionFile("c1", file("e.zip", Buffer.from("x")), "")).toBe("imported");
    expect(sent).toHaveLength(2);
    expect(sent[1].headers["x-collection-password"]).toBe("s3cret");
    expect(sent.every((s) => !s.url.includes("s3cret"))).toBe(true);
  });

  it("hands a zip the server says is not a collection back to the tool routing", async () => {
    const api = loadDashboardModule<Api>("dashboard-offline-collection.js", [], {
      fetch: async () => ({
        status: 400,
        ok: false,
        json: async () => ({ error: "unrecognized", refused: true }),
      }),
    });
    expect(await api.importOfflineCollectionFile("c1", file("m.zip", Buffer.from("x")), "")).toBe(
      "not-collection",
    );
  });

  it("#3424: a hunt export queued in the drop folder returns the server's note, not 'imported'", async () => {
    const note = "Velociraptor hunt export: queued in the case drop folder";
    const api = loadDashboardModule<Api>("dashboard-offline-collection.js", [], {
      fetch: async () => ({
        status: 202,
        ok: true,
        json: async () => ({ accepted: true, kind: "velociraptor-hunt-export", note }),
      }),
    });
    expect(await api.importOfflineCollectionFile("c1", file("h.zip", Buffer.from("x")), "")).toBe(
      `h.zip: ${note}`,
    );
  });
});
