import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Hono } from "hono";
import {
  createAbuseGuard,
  createBetterAuthFingerprintPlugin,
  DEFAULT_REQUEST_ID_HEADER,
  evaluateAbuseGuard,
  honoAbuseGuard,
  type AbuseGuardResult,
} from "../abuse-guard";
import type { Visit, VisitVerdicts } from "../visits";
import { createBetterAuthFingerprintPlugin as pluginFromSubpath } from "../better-auth";
import { honoAbuseGuard as honoGuardFromSubpath } from "../hono";

const SECRET_KEY = "fiq_secret_test_key";

function makeVerdicts(overrides: Partial<VisitVerdicts> = {}): VisitVerdicts {
  return {
    bot: { result: false, probability: 0.02, kind: null, name: null },
    vpn: { result: false, confidence: 0 },
    tor: { result: false },
    proxy: { result: false },
    relay: { result: false },
    incognito: { result: false },
    tampering: { result: false, anomalyScore: 0 },
    headless: { result: false },
    virtualMachine: { result: false },
    devtools: { result: false },
    privacyBrowser: { result: false, name: null },
    highActivity: { result: false },
    ipBlocklist: { result: false },
    ...overrides,
  };
}

function makeVisit(overrides: Partial<Visit> = {}): Visit {
  return {
    requestId: "req_clean_1",
    visitorId: "vis_person_1",
    visitCount: 1,
    identity: { method: "exact", confidence: 0.96, lowEntropy: false },
    suspect: false,
    suspectScore: 4,
    confidence: 0.96,
    botProbability: 0.02,
    verdicts: makeVerdicts(),
    agent: null,
    decision: null,
    ip: "203.0.113.10",
    country: "US",
    device: { browser: "Chrome", os: "macOS", type: "desktop" },
    url: "https://app.example.com/signup",
    referrer: null,
    timestamp: Date.now() - 1000,
    ...overrides,
  };
}

function stubVisitResponse(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  vi.stubGlobal("fetch", vi.fn(handler));
}

function stubSingleVisit(visit: Visit) {
  stubVisitResponse(() => Response.json(visit));
}

beforeEach(() => {
  vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void) => {
    fn();
    return 0;
  }) as never);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("evaluateAbuseGuard & createAbuseGuard", () => {
  it("allows a clean browser visit and invokes onDecision", async () => {
    const visit = makeVisit();
    stubSingleVisit(visit);
    const onDecision = vi.fn();

    const result = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: visit.requestId,
      path: "/sign-up/email",
      email: "alex@acme.dev",
      onDecision,
    });

    expect(result).toMatchObject({
      allowed: true,
      blocked: false,
      action: "allow",
      needsProof: false,
      reasons: [],
      requestId: visit.requestId,
      visitorId: visit.visitorId,
      failedOpen: false,
    });
    expect(result.visit).toEqual(visit);
    expect(onDecision).toHaveBeenCalledTimes(1);
    expect(onDecision).toHaveBeenCalledWith(result, {
      path: "/sign-up/email",
      email: "alex@acme.dev",
      request: undefined,
    });
  });

  it("blocks bots and supports botProbabilityThreshold", async () => {
    stubSingleVisit(
      makeVisit({
        requestId: "req_bot",
        botProbability: 0.98,
        verdicts: makeVerdicts({
          bot: { result: true, probability: 0.98, kind: "crawler", name: "BadScraper" },
        }),
      }),
    );

    const botResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_bot",
    });

    expect(botResult.allowed).toBe(false);
    expect(botResult.blocked).toBe(true);
    expect(botResult.action).toBe("block");
    expect(botResult.reasons).toContain("bot");

    stubSingleVisit(
      makeVisit({
        requestId: "req_borderline",
        botProbability: 0.72,
        verdicts: makeVerdicts({
          bot: { result: false, probability: 0.72, kind: null, name: null },
        }),
      }),
    );

    const thresholdResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_borderline",
      botProbabilityThreshold: 0.7,
    });

    expect(thresholdResult.blocked).toBe(true);
    expect(thresholdResult.reasons).toContain("bot");
  });

  it("blocks headless browsers, automation kinds, and contradicted agents", async () => {
    stubSingleVisit(
      makeVisit({
        requestId: "req_headless",
        verdicts: makeVerdicts({ headless: { result: true } }),
      }),
    );

    const headless = await evaluateAbuseGuard({ secretKey: SECRET_KEY, requestId: "req_headless" });
    expect(headless.blocked).toBe(true);
    expect(headless.reasons).toContain("automation");

    stubSingleVisit(
      makeVisit({
        requestId: "req_contradicted",
        agent: { name: "Claude-User", identity: "contradicted", verified: false },
      }),
    );

    const contradicted = await evaluateAbuseGuard({ secretKey: SECRET_KEY, requestId: "req_contradicted" });
    expect(contradicted.blocked).toBe(true);
    expect(contradicted.reasons).toContain("automation");
  });

  it("blocks tampered browser fingerprints by default", async () => {
    stubSingleVisit(
      makeVisit({
        requestId: "req_tampered",
        verdicts: makeVerdicts({ tampering: { result: true, anomalyScore: 0.91 } }),
      }),
    );

    const result = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_tampered",
    });

    expect(result.allowed).toBe(false);
    expect(result.blocked).toBe(true);
    expect(result.reasons).toEqual(["tampering"]);
  });

  it("supports opt-in incognito, VPN, and disposable email or verdict checks", async () => {
    const flagged = makeVisit({
      requestId: "req_flags",
      verdicts: makeVerdicts({
        incognito: { result: true },
        vpn: { result: true, confidence: 0.9 },
      }),
    });

    // Allowed by default because incognito and VPN are opt-in.
    stubSingleVisit(flagged);
    const defaultResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_flags",
      email: "trial@inbox.mailinator.com",
    });
    expect(defaultResult.allowed).toBe(true);

    // Blocked when opted in.
    stubSingleVisit(flagged);
    const strictResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_flags",
      email: "trial@inbox.mailinator.com",
      blockIncognito: true,
      blockVpn: true,
      blockDisposable: true,
    });
    expect(strictResult.blocked).toBe(true);
    expect(strictResult.reasons).toEqual(expect.arrayContaining(["incognito", "vpn", "disposable"]));

    // Also honors a disposable verdict returned on the visit payload.
    const visitWithDisposable = makeVisit({ requestId: "req_disp_verdict" });
    (visitWithDisposable.verdicts as unknown as Record<string, unknown>).disposable = { result: true };
    stubSingleVisit(visitWithDisposable);

    const verdictResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_disp_verdict",
      blockDisposable: true,
    });
    expect(verdictResult.blocked).toBe(true);
    expect(verdictResult.reasons).toContain("disposable");
  });

  it("blocks repeat visitorId trial abuse via visitorStore callback and adapter", async () => {
    const counts = new Map<string, number>();
    const recordSpy = vi.fn(({ visitorId }: { visitorId: string }) => {
      counts.set(visitorId, (counts.get(visitorId) ?? 0) + 1);
    });

    const guard = createAbuseGuard({
      secretKey: SECRET_KEY,
      maxSignupsPerVisitor: 1,
      windowMs: 7 * 24 * 60 * 60 * 1000,
      visitorStore: {
        check: ({ visitorId }) => counts.get(visitorId) ?? 0,
        record: recordSpy,
      },
    });

    stubSingleVisit(makeVisit({ requestId: "req_trial_1", visitorId: "vis_repeat" }));
    const first = await guard.evaluate({ requestId: "req_trial_1", email: "one@example.com" });
    expect(first.allowed).toBe(true);
    expect(first.visitorSignupCount).toBe(0);
    expect(recordSpy).toHaveBeenCalledTimes(1);

    stubSingleVisit(makeVisit({ requestId: "req_trial_2", visitorId: "vis_repeat" }));
    const second = await guard.evaluate({ requestId: "req_trial_2", email: "two@example.com" });
    expect(second.allowed).toBe(false);
    expect(second.blocked).toBe(true);
    expect(second.action).toBe("block");
    expect(second.reasons).toContain("repeat_visitor");
    expect(second.visitorSignupCount).toBe(1);
    expect(recordSpy).toHaveBeenCalledTimes(1);

    // Function-style callback returning boolean or decision object also works.
    stubSingleVisit(makeVisit({ requestId: "req_trial_3", visitorId: "vis_repeat" }));
    const boolBlocked = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_trial_3",
      visitorStore: () => false,
    });
    expect(boolBlocked.blocked).toBe(true);
    expect(boolBlocked.reasons).toContain("repeat_visitor");

    // Blocked bots never invoke visitorStore.
    const storeSpy = vi.fn(() => 0);
    stubSingleVisit(
      makeVisit({
        requestId: "req_bot_skip_store",
        verdicts: makeVerdicts({ bot: { result: true, probability: 0.99, kind: "automation", name: null } }),
      }),
    );
    const botRes = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_bot_skip_store",
      visitorStore: storeSpy,
    });
    expect(botRes.blocked).toBe(true);
    expect(storeSpy).not.toHaveBeenCalled();
  });

  it("handles missing requestId according to requireRequestId", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);

    const optional = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      headers: new Headers(),
    });
    expect(optional.allowed).toBe(true);
    expect(optional.blocked).toBe(false);
    expect(optional.action).toBe("challenge");
    expect(optional.needsProof).toBe(true);
    expect(optional.reasons).toEqual(["missing_request_id"]);
    expect(fetchSpy).not.toHaveBeenCalled();

    const required = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      headers: new Headers(),
      requireRequestId: true,
    });
    expect(required.allowed).toBe(false);
    expect(required.blocked).toBe(true);
    expect(required.action).toBe("block");
    expect(required.reasons).toEqual(["missing_request_id"]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("handles unknown and reused requestIds, keeping blocked replays blocked", async () => {
    stubVisitResponse(() => new Response("not found", { status: 404 }));
    const unknownOptional = await evaluateAbuseGuard({ secretKey: SECRET_KEY, requestId: "req_unknown" });
    expect(unknownOptional.allowed).toBe(true);
    expect(unknownOptional.needsProof).toBe(true);
    expect(unknownOptional.reasons).toEqual(["unknown_request_id"]);

    const unknownRequired = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_unknown",
      requireRequestId: true,
    });
    expect(unknownRequired.blocked).toBe(true);
    expect(unknownRequired.reasons).toEqual(["unknown_request_id"]);

    stubVisitResponse(() => Response.json({ problem: "used", isBlocked: true }, { status: 409 }));
    const blockedReplay = await evaluateAbuseGuard({ secretKey: SECRET_KEY, requestId: "req_reused_bot" });
    expect(blockedReplay.blocked).toBe(true);
    expect(blockedReplay.reasons).toEqual(["used_request_id"]);
  });

  it("supports failOpen (default true) vs failOpen false on upstream network errors", async () => {
    const errors: Error[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network timeout");
      }),
    );

    const openResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_timeout",
      onError: (err) => errors.push(err),
    });
    expect(openResult.allowed).toBe(true);
    expect(openResult.blocked).toBe(false);
    expect(openResult.action).toBe("challenge");
    expect(openResult.needsProof).toBe(true);
    expect(openResult.failedOpen).toBe(true);
    expect(openResult.reasons).toEqual(["upstream_unavailable"]);
    expect(errors).toHaveLength(1);

    const closedResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_timeout",
      failOpen: false,
      onError: (err) => errors.push(err),
    });
    expect(closedResult.allowed).toBe(false);
    expect(closedResult.blocked).toBe(true);
    expect(closedResult.action).toBe("block");
    expect(closedResult.failedOpen).toBe(false);
    expect(closedResult.reasons).toEqual(["upstream_unavailable"]);
  });

  it("applies failOpen policy when visitorStore throws", async () => {
    const errors: Error[] = [];
    stubSingleVisit(makeVisit({ requestId: "req_store_fail" }));

    const openResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_store_fail",
      visitorStore: async () => {
        throw new Error("redis unavailable");
      },
      onError: (err) => errors.push(err),
    });
    expect(openResult.allowed).toBe(true);
    expect(openResult.failedOpen).toBe(true);
    expect(openResult.reasons).toContain("store_error");
    expect(errors).toHaveLength(1);

    stubSingleVisit(makeVisit({ requestId: "req_store_fail_closed" }));
    const closedResult = await evaluateAbuseGuard({
      secretKey: SECRET_KEY,
      requestId: "req_store_fail_closed",
      failOpen: false,
      visitorStore: async () => {
        throw new Error("redis unavailable");
      },
      onError: (err) => errors.push(err),
    });
    expect(closedResult.blocked).toBe(true);
    expect(closedResult.failedOpen).toBe(false);
    expect(closedResult.reasons).toContain("store_error");
  });
});

describe("createBetterAuthFingerprintPlugin", () => {
  it("matches default signup paths, attaches verified metadata on allow, and blocks with 403", async () => {
    expect(pluginFromSubpath).toBe(createBetterAuthFingerprintPlugin);

    const plugin = createBetterAuthFingerprintPlugin({
      secretKey: SECRET_KEY,
      blockMessage: "Signup blocked by device check.",
    });

    expect(plugin.id).toBe("fingerprintiq");
    expect(plugin.hooks.before).toHaveLength(1);

    const [hook] = plugin.hooks.before;
    expect(hook!.matcher({ path: "/sign-up/email" })).toBe(true);
    expect(hook!.matcher({ path: "/sign-up" })).toBe(true);
    expect(hook!.matcher({ path: "/sign-up/" })).toBe(true);
    expect(hook!.matcher({ path: "/sign-in/email" })).toBe(false);

    // Allow path reading requestId from header and attaching metadata to downstream context.
    const cleanVisit = makeVisit({ requestId: "req_ba_ok", visitorId: "vis_ba_ok" });
    stubSingleVisit(cleanVisit);
    const sharedContext: Record<string, unknown> = {};
    const allowOutcome = await hook!.handler({
      path: "/sign-up/email",
      headers: new Headers({ [DEFAULT_REQUEST_ID_HEADER]: "req_ba_ok" }),
      body: { email: "new@acme.dev" },
      context: sharedContext,
    });

    expect(allowOutcome).not.toBeInstanceOf(Response);
    const returnedContext = (allowOutcome as { context: { fingerprintiq: AbuseGuardResult } }).context;
    expect(returnedContext.fingerprintiq.allowed).toBe(true);
    expect(returnedContext.fingerprintiq.visitorId).toBe("vis_ba_ok");
    expect(returnedContext.fingerprintiq.visit).toEqual(cleanVisit);
    expect(sharedContext.fingerprintiq).toEqual(returnedContext.fingerprintiq);

    // Block path reading requestId from body and returning a 403 JSON Response.
    stubSingleVisit(
      makeVisit({
        requestId: "req_ba_bot",
        verdicts: makeVerdicts({ bot: { result: true, probability: 0.99, kind: "automation", name: "Playwright" } }),
      }),
    );
    const blockedOutcome = await hook!.handler({
      path: "/sign-up/email",
      headers: new Headers(),
      body: { email: "bot@acme.dev", requestId: "req_ba_bot" },
      context: {},
    });

    expect(blockedOutcome).toBeInstanceOf(Response);
    const response = blockedOutcome as Response;
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({
      code: "FINGERPRINTIQ_BLOCKED",
      message: "Signup blocked by device check.",
      reasons: ["bot", "automation"],
    });
  });

  it("supports custom target paths and reads JSON request body fallback", async () => {
    const plugin = createBetterAuthFingerprintPlugin({
      secretKey: SECRET_KEY,
      paths: ["/custom/register", /^\/trial\//],
      requireRequestId: true,
    });

    const [hook] = plugin.hooks.before;
    expect(hook!.matcher({ path: "/sign-up/email" })).toBe(false);
    expect(hook!.matcher({ path: "/custom/register" })).toBe(true);
    expect(hook!.matcher({ path: "/trial/start" })).toBe(true);

    stubSingleVisit(makeVisit({ requestId: "req_raw_body", visitorId: "vis_raw" }));
    const req = new Request("https://app.example.com/api/auth/custom/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "user@example.com", requestId: "req_raw_body" }),
    });

    const outcome = await hook!.handler({
      path: "/custom/register",
      request: req,
      context: {},
    });

    expect(outcome).not.toBeInstanceOf(Response);
    expect((outcome as { context: { fingerprintiq: AbuseGuardResult } }).context.fingerprintiq.visitorId).toBe(
      "vis_raw",
    );
  });
});

describe("honoAbuseGuard", () => {
  it("allows clean signups, sets abuseGuard context, and preserves JSON body for route handlers", async () => {
    expect(honoGuardFromSubpath).toBe(honoAbuseGuard);
    stubSingleVisit(makeVisit({ requestId: "req_hono_ok", visitorId: "vis_hono_ok" }));

    const app = new Hono();
    app.use("/api/signup", honoAbuseGuard({ secretKey: SECRET_KEY, requireRequestId: true }));
    app.post("/api/signup", async (c) => {
      const payload = (await c.req.json()) as { email: string; requestId: string };
      const guard = c.get("abuseGuard");
      return c.json({
        email: payload.email,
        visitorId: guard?.visitorId,
        allowed: guard?.allowed,
      });
    });

    const response = await app.request("/api/signup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "dev@example.com", requestId: "req_hono_ok" }),
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      email: "dev@example.com",
      visitorId: "vis_hono_ok",
      allowed: true,
    });
  });

  it("blocks bots and repeat trials with 403 before running the route handler", async () => {
    const handlerSpy = vi.fn();
    stubSingleVisit(
      makeVisit({
        requestId: "req_hono_repeat",
        visitorId: "vis_abuser",
      }),
    );

    const app = new Hono();
    app.use(
      "/api/*",
      honoAbuseGuard({
        secretKey: SECRET_KEY,
        paths: ["/api/trial"],
        visitorStore: () => 2,
        maxSignupsPerVisitor: 1,
      }),
    );
    app.post("/api/trial", (c) => {
      handlerSpy();
      return c.json({ ok: true });
    });
    app.get("/api/health", (c) => c.json({ ok: true }));

    const blocked = await app.request("/api/trial", {
      method: "POST",
      headers: { [DEFAULT_REQUEST_ID_HEADER]: "req_hono_repeat" },
    });

    expect(blocked.status).toBe(403);
    expect(await blocked.json()).toMatchObject({
      code: "FINGERPRINTIQ_BLOCKED",
      reasons: ["repeat_visitor"],
    });
    expect(handlerSpy).not.toHaveBeenCalled();

    // Unmatched paths pass straight through without touching FingerprintIQ.
    const health = await app.request("/api/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });
  });
});
