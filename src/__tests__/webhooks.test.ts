import { createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyWebhook, WebhookVerificationError } from "../webhooks";

const secret = "whsec_abc";
const body = JSON.stringify({ id: "evt_1", event: "rule.matched", timestamp: 1, data: { visitorId: "iq_1", name: "Zoë" } });
const now = () => Math.floor(Date.now() / 1000);
const sign = (timestamp: number, payload = body, key = secret) => `v1=${createHmac("sha256", key).update(`${timestamp}.${payload}`).digest("hex")}`;
const headers = (timestamp = now(), signature = sign(timestamp)) => ({ "X-FIQ-Timestamp": String(timestamp), "X-FIQ-Signature": signature });

afterEach(() => vi.useRealTimers());

describe("verifyWebhook", () => {
  it("accepts Headers, Express-style headers and raw bytes", () => {
    expect(verifyWebhook({ body, headers: new Headers(headers()), secret }).data.visitorId).toBe("iq_1");
    const lower = Object.fromEntries(Object.entries(headers()).map(([key, value]) => [key.toLowerCase(), value]));
    expect(verifyWebhook({ body: Buffer.from(body), headers: lower, secret }).event).toBe("rule.matched");
  });
  it("rejects a changed body, timestamp or secret", () => {
    const timestamp = now();
    expect(() => verifyWebhook({ body: `${body} `, headers: headers(), secret })).toThrow("Signature does not match");
    expect(() => verifyWebhook({ body, headers: headers(timestamp + 1, sign(timestamp)), secret })).toThrow("Signature does not match");
    expect(() => verifyWebhook({ body, headers: headers(), secret: "whsec_other" })).toThrow(WebhookVerificationError);
    expect(() => verifyWebhook({ body, headers: headers(), secret: "" })).toThrow("secret is empty");
  });
  it("rejects a replay outside the window, in both directions", () => {
    expect(() => verifyWebhook({ body, headers: headers(now() - 301), secret })).toThrow("outside the allowed window");
    expect(() => verifyWebhook({ body, headers: headers(now() + 400), secret })).toThrow("outside the allowed window");
    expect(verifyWebhook({ body, headers: headers(now() - 301), secret, toleranceSeconds: 600 }).id).toBe("evt_1");
  });
  it.each([{}, { "x-fiq-timestamp": "1" }, { "x-fiq-timestamp": "NaN", "x-fiq-signature": "v1=00" }])("rejects missing or malformed headers %#", (bad) => {
    expect(() => verifyWebhook({ body, headers: bad, secret })).toThrow(WebhookVerificationError);
  });
  it("rejects malformed signatures without throwing anything else", () => {
    for (const signature of ["v1=", "v1=zz", "v2=" + "0".repeat(64), "0".repeat(64)]) {
      expect(() => verifyWebhook({ body, headers: headers(now(), signature), secret })).toThrow(WebhookVerificationError);
    }
  });
});
