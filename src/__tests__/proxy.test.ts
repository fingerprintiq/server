import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, describe, expect, it, vi } from "vitest";
import { proxy } from "../express";
import { createProxy } from "../proxy";

// The whole way from browser to answer is in test/own-domain.test.ts of the monorepo.

const realFetch = globalThis.fetch;
afterEach(() => vi.unstubAllGlobals());

async function listen(site: express.Express) {
  const server = site.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  return { server, port: (server.address() as AddressInfo).port };
}

async function visit(site: express.Express, headers: Record<string, string> = {}) {
  const sent: Array<{ url: string; init: RequestInit }> = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    sent.push({ url, init });
    return Response.json({ visitorId: "iq_1" }, { headers: { "x-fiq-visitor-token": "fiq1.iq_1.mac", "x-internal": "1" } });
  });
  const { server, port } = await listen(site);
  const response = await realFetch(`http://127.0.0.1:${port}/visit/v1/identify`, {
    method: "POST", body: '{"signals":{}}',
    headers: { "content-type": "application/json", "x-api-key": "fiq_live_0123456789abcdef", cookie: "session=1", "x-forwarded-for": "203.0.113.11", ...headers },
  });
  server.close();
  const [call] = sent;
  const visitor = JSON.parse(atob((call!.init.headers as Record<string, string>)["X-FIQ-Visitor"]!.replace(/-/g, "+").replace(/_/g, "/"))) as { ip: string | null; url: string };
  return { response, call: call!, visitor, body: new TextDecoder().decode(call!.init.body as ArrayBuffer) };
}

function createSite(...parsers: express.RequestHandler[]) {
  const site = express();
  site.use("/visit", ...parsers, proxy({ secretKey: "fiq_secret_1" }));
  return site;
}

describe("proxy for Express", () => {
  it("passes a visit on, with and without a body parser", async () => {
    for (const site of [createSite(), createSite(express.json()), createSite(express.raw({ type: "*/*" }))]) {
      site.set("trust proxy", "loopback");
      const { response, call, visitor, body } = await visit(site);
      expect(call.url).toBe("https://fingerprintiq.com/v1/identify");
      expect(body).toBe('{"signals":{}}');
      expect(visitor.ip).toBe("203.0.113.11");
      expect(await response.json()).toEqual({ visitorId: "iq_1" });
      expect(response.headers.get("set-cookie")).toMatch(/^fiq_vid_89abcdef=fiq1\.iq_1\.mac; Max-Age=34560000; Path=\/; SameSite=Lax$/);
      expect(response.headers.has("x-internal")).toBe(false);
    }
  });

  it("does not believe an address that any visitor can write", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    expect((await visit(createSite())).visitor.ip).toBeNull();
  });

  it("refuses to start with a public key", () => {
    expect(() => proxy({ secretKey: "fiq_live_1" })).toThrow("fiq_secret_");
  });

  it("starts without a key, because builds have no secrets, and says so to the first visitor", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const answer = await createProxy({ secretKey: process.env.NOT_SET! })(new Request("https://shop.test/visit/v1/identify", { method: "POST", body: "{}" }));
    expect(answer.status).toBe(500);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("secretKey"));
  });

  it("refuses a body that no browser SDK sends", async () => {
    const site = createSite();
    const { server, port } = await listen(site);
    const answer = await realFetch(`http://127.0.0.1:${port}/visit/v1/identify`, { method: "POST", body: "x".repeat(300_000) });
    expect(answer.status).toBe(413);
    server.close();
  });
});
