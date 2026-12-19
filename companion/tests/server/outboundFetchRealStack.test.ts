import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Response as UndiciResponse } from "undici";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fetchOutbound } from "../../src/routes/outboundFetchGuard.js";

// Every other fetchOutbound test injects `fetchImpl`, so none of them ever ran the real default
// fetch against the real pinned undici Agent. That pairing broke in production: the Agent came from
// the npm `undici` package (v8) while the default fetch was Node's built-in one (bundled undici v6),
// and the older fetch refused the newer Agent with "invalid onRequestStart method". Every guarded
// download — the Velociraptor binary, Sigma rules, KEV import, webhooks, audit export — failed.
//
// This test injects nothing but the resolver, so the default fetch and the default Agent meet for
// real. `policy: "lan"` permits loopback while keeping the pin, so the Agent is still in play.
describe("fetchOutbound — real fetch + real pinned Agent", () => {
  let server: Server;
  let port: number;

  beforeAll(async () => {
    server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("pinned-ok");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("sends through the pinned Agent without a dispatcher/fetch version mismatch", async () => {
    const { response, dispose } = await fetchOutbound(`http://pinned.example:${port}/`, {
      policy: "lan",
      resolveHost: async () => [{ address: "127.0.0.1", family: 4 }],
      timeoutMs: 5000,
    });
    try {
      expect(response.status).toBe(200);
      // #2268: the result is typed as the global Response, but the real stack hands back undici's
      // own class. Consumers must read status/headers/body only, never instanceof-check it.
      expect(response).toBeInstanceOf(UndiciResponse);
      expect(response instanceof globalThis.Response).toBe(false);
      expect(await response.text()).toBe("pinned-ok");
    } finally {
      await dispose();
    }
  });

  // #3877: on Linux, 255.255.255.255:443 fails synchronously inside connect() with ENETUNREACH,
  // the same shape as an offline or firewalled workstation. With a synchronous pinned lookup that
  // error escaped as an uncaughtException and the server exited; it must reject the fetch instead.
  it.skipIf(process.platform !== "linux")(
    "rejects, without an uncaught exception, when the pinned connect fails synchronously",
    async () => {
      let uncaught = 0;
      const onUncaught = (): void => {
        uncaught += 1;
      };
      process.on("uncaughtException", onUncaught);
      try {
        await expect(
          fetchOutbound("https://offline.example/feed.json", {
            policy: "lan",
            resolveHost: async () => [{ address: "255.255.255.255", family: 4 }],
            timeoutMs: 5000,
          }),
        ).rejects.toThrow();
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(uncaught).toBe(0);
      } finally {
        process.off("uncaughtException", onUncaught);
      }
    },
  );
});
