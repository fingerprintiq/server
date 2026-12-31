import { Hono } from "hono";
import { afterEach, expect, it, vi } from "vitest";
import { visitGuard } from "../hono";

const visit = (id: string, isBot = false) => ({ requestId: id, visitorId: `vis_${id}`, timestamp: Date.now(), decision: null, verdicts: { bot: { result: isBot } } });

const available = () => Response.json({ isAvailable: true, problem: null });

function request(answer: () => Response, options: { requireVisit?: boolean } = {}, id: string | null = "p1", status = available) {
  const api = vi.fn(async (url: string, _init: RequestInit) => url.endsWith("/v1/identify/status") ? status() : answer());
  vi.stubGlobal("fetch", api);
  const app = new Hono().post("/trial", visitGuard({ secretKey: "x", use: "trial", onError() {}, ...options }), (c) => {
    const { visit, needsProof } = c.get("visitCheck");
    return c.json({ visitorId: visit?.visitorId ?? null, needsProof });
  });
  return { api, response: app.request("/trial", { method: "POST", headers: id ? { "x-fingerprintiq-request-id": id } : {} }) };
}

afterEach(() => vi.unstubAllGlobals());

it("lets a person through and hands over the visit", async () => {
  const { api, response } = request(() => Response.json(visit("p1")));
  expect(await (await response).json()).toEqual({ visitorId: "vis_p1", needsProof: false });
  expect(JSON.parse(String(api.mock.calls[0]![1].body)).use).toBe("trial");
});

it("stops a bot, a used visit and a missing one", async () => {
  const bot = await request(() => Response.json(visit("b1", true))).response;
  expect([bot.status, (await bot.json() as { code: string }).code]).toEqual([403, "VISIT_BLOCKED"]);
  const again = await request(() => Response.json({ problem: "used", isBlocked: false }, { status: 409 })).response;
  expect([again.status, (await again.json() as { code: string }).code]).toEqual([403, "VISIT_MISSING"]);
  expect((await request(() => Response.json({}), {}, null).response).status).toBe(403);
});

it("goes on without a visit when told to, and when we are down", async () => {
  const none = await request(() => Response.json({}), { requireVisit: false }, null).response;
  expect(await none.json()).toEqual({ visitorId: null, needsProof: true });
  expect((await request(() => new Response("", { status: 401 })).response).status).toBe(200);
});

it("refuses nobody when no page can get a visit", async () => {
  const send = async (status: () => Response, id: string | null = null) => (await request(() => new Response("", { status: 404 }), {}, id, status).response);
  const usedUp = await send(() => Response.json({ isAvailable: false, problem: "month_used_up" }));
  expect(await usedUp.json()).toEqual({ visitorId: null, needsProof: true });
  expect((await send(() => new Response("", { status: 503 }))).status).toBe(200);
  expect((await send(() => Response.json({ isAvailable: false, problem: "outage" }), "never-saved")).status).toBe(200);
  // Many signups at once must not open the door.
  expect((await send(() => new Response("", { status: 429 }))).status).toBe(403);
});
