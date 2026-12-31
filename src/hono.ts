import type { Context, Next } from "hono";
import type { SentinelConfig, SentinelResult } from "./types";
import { createSentinel } from "./sentinel";
import { inspectBlocking, inspectInBackground } from "./middleware";
import { decide, REQUEST_ID_HEADER } from "./guard";
import { checkVisit, type CheckVisitOptions, type VisitCheck } from "./visits";

interface WaitUntilContext {
  executionCtx?: {
    waitUntil?: (promise: Promise<unknown>) => void;
  };
}

function runInBackground(c: Context, task: Promise<void>): void {
  try {
    const executionCtx = (c as unknown as WaitUntilContext).executionCtx;
    if (executionCtx?.waitUntil) {
      executionCtx.waitUntil(task);
      return;
    }
  } catch {
    // Hono throws when executionCtx is unavailable outside Workers.
  }

  void task;
}

declare module "hono" {
  interface ContextVariableMap {
    /** Set by `sentinel()`. Always null in background mode, where nobody waits for the answer. */
    sentinel: SentinelResult | null;
    /** Set by `visitGuard()`. */
    visitCheck: VisitCheck;
  }
}

export function sentinel(config: SentinelConfig) {
  const client = createSentinel(config);
  const mode = config.mode ?? "background";
  return async (c: Context, next: Next) => {
    if (mode === "background") {
      c.set("sentinel", null);
      runInBackground(c, inspectInBackground(client, config, c.req.raw));
      await next();
      return;
    }

    c.set("sentinel", await inspectBlocking(client, config, c.req.raw));
    await next();
  };
}

export interface VisitGuardOptions extends CheckVisitOptions {
  /**
   * Refuse a request without a visit, or with one that was used before.
   * Default true. With false, look at `c.get("visitCheck").needsProof`.
   */
  requireVisit?: boolean;
}

/**
 * Lets a request through only with a visit that is no bot and that no rule
 * blocks. The page sends its `requestId` in the header `x-fingerprintiq-request-id`.
 *
 * @example
 * ```typescript
 * app.post("/api/trial", visitGuard({ secretKey, use: "trial" }), (c) => {
 *   const { visit } = c.get("visitCheck");
 * });
 * ```
 */
export function visitGuard({ requireVisit = true, ...options }: VisitGuardOptions) {
  return async (c: Context, next: Next) => {
    const { check, refusal } = await decide(await checkVisit(c.req.header(REQUEST_ID_HEADER), options), requireVisit, options);
    if (refusal) return c.json(refusal, 403);
    c.set("visitCheck", check);
    await next();
  };
}

export type { Visit, VisitCheck } from "./visits";
export type { SentinelConfig, SentinelResult } from "./types";
