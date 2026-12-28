import { afterEach, describe, expect, it, vi } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import { createSentinel } from "../sentinel";
import { sentinel as expressSentinel } from "../express";
import type { SentinelConfig } from "../types";

const realFetch = globalThis.fetch;
afterEach(() => vi.unstubAllGlobals());

function captureBodies() {
  const bodies: Record<string, any>[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (!String(url).includes("/v1/sentinel/inspect")) return realFetch(url, init);
    bodies.push(JSON.parse(String(init.body)));
    return Response.json({ callerType: "UNKNOWN" });
  });
  return bodies;
}

async function inspect(request: Request, config: Partial<SentinelConfig> = {}) {
  const bodies = captureBodies();
  await createSentinel({ apiKey: "k", ...config }).inspect(request);
  return bodies[0]!;
}

describe("what the SDK sends", () => {
  it("masks secrets and IDs in the path, except for a signature that covers it", async () => {
    const url = "https://api.example.com/api/auth/reset-password/9f8a7b6c5d4e3f2a1b0c";
    expect((await inspect(new Request(url))).path).toBe("/api/auth/reset-password/[redacted]");

    const signed = (components: string) => inspect(new Request(url, { headers: { "signature-input": `s=(${components})` } }));
    expect((await signed('"@authority"')).path).toBe("/api/auth/reset-password/[redacted]");
    expect((await signed('"@authority" "@path"')).path).toBe("/api/auth/reset-password/9f8a7b6c5d4e3f2a1b0c");
  });

  it("matches ignorePaths against the real path", async () => {
    const bodies = captureBodies();
    const client = createSentinel({ apiKey: "k", ignorePaths: [/^\/hooks\/a1b2c3d4e5f6a7b8c9d0/] });
    await client.inspect(new Request("https://api.example.com/hooks/a1b2c3d4e5f6a7b8c9d0"));
    expect(bodies).toHaveLength(0);
  });

  it("never sends the values of secret or unknown headers", async () => {
    const body = await inspect(new Request("https://api.example.com/data?token=s3cret", {
      headers: {
        authorization: "Bearer s3cret",
        cookie: "session=s3cret",
        "x-api-key": "s3cret",
        "x-anything-else": "s3cret",
        "user-agent": "curl/8.0",
        "x-forwarded-for": "203.0.113.7",
      },
    }));

    expect(JSON.stringify(body)).not.toContain("s3cret");
    expect(body.headers).toEqual({
      authorization: "[redacted]",
      cookie: "[redacted]",
      "x-api-key": "[redacted]",
      "x-anything-else": "[redacted]",
      "user-agent": "curl/8.0",
      "x-forwarded-for": "203.0.113.7",
    });
    expect(body.userAgent).toBe("curl/8.0");
    expect(body).not.toHaveProperty("authority");
    expect(body).not.toHaveProperty("ip");
  });

  it("forwards what a signature covers, but not the query string", async () => {
    const request = new Request("https://api.example.com/data?token=s3cret", {
      headers: { signature: "s=:YQ==:", "signature-input": 's=("@authority")', "signature-agent": 's="https://a.dev"' },
    });
    const body = await inspect(request);
    expect(body).toMatchObject({ authority: "api.example.com", scheme: "https", hasQuery: true, path: "/data" });
    expect(body.headers).toMatchObject({ signature: "s=:YQ==:", "signature-agent": 's="https://a.dev"' });
    expect(JSON.stringify(body)).not.toContain("s3cret");

    expect((await inspect(request, { authority: "public.example.com" })).authority).toBe("public.example.com");
  });

  it("trusts cf-connecting-ip only on Workers", async () => {
    const init = { headers: { "cf-connecting-ip": "203.0.113.7" } };
    expect(await inspect(new Request("https://a.dev/", init))).not.toHaveProperty("ip");
    const onWorkers = Object.assign(new Request("https://a.dev/", init), { cf: { colo: "EWR" } });
    expect((await inspect(onWorkers)).ip).toBe("203.0.113.7");
  });

  it("uses clientIp from the config", async () => {
    const body = await inspect(new Request("https://a.dev/"), { clientIp: () => "203.0.113.9" });
    expect(body.ip).toBe("203.0.113.9");
  });

  it.each([
    ["unset", undefined, undefined],
    ["true", true, undefined],
    ["loopback", "loopback", "203.0.113.7"],
  ])("Express with trust proxy %s", async (_name, trust, ip) => {
    const bodies = captureBodies();
    const app = express();
    if (trust !== undefined) app.set("trust proxy", trust);
    app.use(expressSentinel({ apiKey: "k", mode: "blocking" }));
    app.get("/", (_req, res) => { res.end(); });
    const server = app.listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    try {
      await realFetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`, {
        headers: { "x-forwarded-for": "203.0.113.7" },
      });
      expect(bodies[0]!.ip).toBe(ip);
    } finally {
      server.close();
    }
  });
});

describe("when our API refuses the key", () => {
  const refusal = "This key is not switched on for Sentinel. Open API Keys in the dashboard, choose Edit and tick Sentinel.";
  const request = new Request("https://api.example.com/data");

  /** A process that has not warned yet. */
  async function start(answer: () => Response) {
    vi.resetModules();
    vi.stubGlobal("fetch", async () => answer());
    const warn = vi.spyOn(console, "warn").mockReturnValue();
    const [{ createSentinel }, { inspectInBackground }] = await Promise.all([import("../sentinel"), import("../middleware")]);
    const inspect = (config: Partial<SentinelConfig> = {}) => {
      const full = { apiKey: "fiq_live_s3cret", ...config };
      return inspectInBackground(createSentinel(full), full, request);
    };
    return { warn, inspect };
  }
  afterEach(() => vi.restoreAllMocks());

  it("says once what is wrong and what to do, without the key", async () => {
    const { warn, inspect } = await start(() => Response.json({ error: refusal }, { status: 403 }));
    await inspect();
    await inspect();
    expect(warn.mock.calls).toEqual([[`[fingerprintiq] Sentinel records nothing. ${refusal}`]]);
  });

  it("copes with an answer that is not ours", async () => {
    const { warn, inspect } = await start(() => new Response("<html>", { status: 401 }));
    await inspect();
    expect(warn).toHaveBeenCalledWith("[fingerprintiq] Sentinel records nothing. Our API answered 401.");
  });

  it("tells onError instead, and stays silent when we are down", async () => {
    const refused = await start(() => Response.json({ error: refusal }, { status: 403 }));
    const onError = vi.fn();
    await refused.inspect({ onError });
    expect(onError.mock.calls[0]![0]).toMatchObject({ message: `Sentinel API error: 403. ${refusal}` });
    expect(refused.warn).not.toHaveBeenCalled();

    const down = await start(() => new Response(null, { status: 503 }));
    await down.inspect();
    expect(down.warn).not.toHaveBeenCalled();
  });
});
