import { createHmac, timingSafeEqual } from "node:crypto";

export type WebhookEventName =
  | "rule.matched"
  | "threat.detected"
  | "visit.flagged"
  | "visit.new"
  | "visit.returning"
  | "sybil.detected"
  | "wallet.connected"
  | "anomaly.detected"
  | "traffic.stopped"
  | "test";

export interface WebhookDecision {
  action: "allow" | "flag" | "challenge" | "block";
  ruleId: string;
  ruleName: string;
  reasons: string[];
}

export interface WebhookEvent<Data = Record<string, unknown> & { visitorId?: string; requestId?: string; decision?: WebhookDecision | null }> {
  /** The same for every attempt and every manual resend of one event. */
  id: string;
  event: WebhookEventName | (string & {});
  /** When the event happened, Unix milliseconds. */
  timestamp: number;
  data: Data;
}

export interface VerifyWebhookOptions {
  /** The raw request body, exactly as received. Do not pass parsed JSON. */
  body: string | Uint8Array;
  /** A `Headers` object, or a plain object such as Express `req.headers`. */
  headers: { get(name: string): string | null } | Record<string, string | string[] | undefined>;
  /** The endpoint's signing secret, `whsec_...`. */
  secret: string;
  /** Oldest (or most future-dated) signature to accept. Default 300 seconds. */
  toleranceSeconds?: number;
}

export class WebhookVerificationError extends Error {
  override name = "WebhookVerificationError";
}

function readHeader(headers: VerifyWebhookOptions["headers"], name: string): string {
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(name: string): string | null }).get(name) ?? "";
  }
  const record = headers as Record<string, string | string[] | undefined>;
  const key = Object.keys(record).find((candidate) => candidate.toLowerCase() === name);
  const value = key === undefined ? undefined : record[key];
  return (Array.isArray(value) ? value[0] : value) ?? "";
}

/**
 * Check a FingerprintIQ webhook's signature and age, and return the event.
 *
 * @throws {WebhookVerificationError} when the request did not come from
 * FingerprintIQ, was changed on the way, or is older than the tolerance.
 *
 * @example
 * ```typescript
 * const event = verifyWebhook({
 *   body: await request.text(),
 *   headers: request.headers,
 *   secret: process.env.FIQ_WEBHOOK_SECRET!,
 * });
 * if (event.data.decision?.action === "block") await suspend(event.data.visitorId);
 * ```
 */
export function verifyWebhook(options: VerifyWebhookOptions): WebhookEvent {
  const { body, headers, secret, toleranceSeconds = 300 } = options;
  if (!secret) throw new WebhookVerificationError("Webhook secret is empty");
  const timestamp = readHeader(headers, "x-fiq-timestamp");
  const signature = readHeader(headers, "x-fiq-signature");
  if (!/^\d{1,12}$/.test(timestamp) || !signature) {
    throw new WebhookVerificationError("Missing X-FIQ-Timestamp or X-FIQ-Signature header");
  }

  const expected = createHmac("sha256", secret).update(`${timestamp}.`).update(body).digest();
  const matches = signature.split(",").some((part) => {
    const [version, hex = ""] = part.trim().split("=");
    if (version !== "v1" || !/^[0-9a-f]{64}$/i.test(hex)) return false;
    return timingSafeEqual(Buffer.from(hex, "hex"), expected);
  });
  if (!matches) throw new WebhookVerificationError("Signature does not match");

  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > toleranceSeconds) {
    throw new WebhookVerificationError("Timestamp is outside the allowed window");
  }
  try {
    return JSON.parse(typeof body === "string" ? body : Buffer.from(body).toString("utf-8")) as WebhookEvent;
  } catch {
    throw new WebhookVerificationError("Body is not JSON");
  }
}
