// Runs the real Better Auth with a database in memory. Only our own API is played.
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { anonymous, emailOTP } from "better-auth/plugins";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fingerprintiq, type FingerprintIQOptions } from "../better-auth";

const used = new Set<string>();
let links: Record<string, string> = {};
let isDown = false;

/** An ID that starts with "bot" is a bot, one that starts with "ask" matches a rule that asks for proof. */
const api = vi.fn(async (url: string, init: RequestInit) => {
  const id = url.split("/")[5]!;
  if (isDown) return new Response("", { status: 400 });
  if (url.endsWith("/v1/identify/status")) return Response.json({ isAvailable: true, problem: null });
  if (init.method === "PUT") {
    links[id] = JSON.parse(String(init.body)).linkedId;
    return Response.json({});
  }
  const isBlocked = id.startsWith("bot");
  if (used.has(id)) return Response.json({ problem: "used", isBlocked }, { status: 409 });
  used.add(id);
  return Response.json({
    requestId: id, visitorId: `vis_${id}`, timestamp: Date.now(),
    verdicts: { bot: { result: isBlocked } },
    decision: id.startsWith("ask") ? { action: "challenge" } : null,
  });
});

function start(options: Partial<FingerprintIQOptions> = {}, settings: BetterAuthOptions = {}) {
  used.clear();
  links = {};
  isDown = false;
  vi.stubGlobal("fetch", api);
  const db: Record<string, any[]> = { user: [], session: [], account: [], verification: [] };
  let code = "";
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "0123456789abcdef0123456789abcdef",
    database: memoryAdapter(db),
    logger: { disabled: true },
    user: { additionalFields: { needsProof: { type: "boolean", required: false, input: false } } },
    ...settings,
    emailAndPassword: { enabled: true, ...settings.emailAndPassword },
    plugins: [
      anonymous(),
      emailOTP({ sendVerificationOTP: async ({ otp }) => { code = otp; } }),
      fingerprintiq({ secretKey: "fiq_secret_x", onError() {}, ...options }),
    ],
  });
  const post = (path: string, body: object, requestId?: string) => auth.handler(new Request(`http://localhost:3000/api/auth${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "http://localhost:3000", ...(requestId && { "x-fingerprintiq-request-id": requestId }) },
    body: JSON.stringify(body),
  }));
  let count = 0;
  const signUp = async (requestId?: string, { password = "Password123!", email = `a${++count}@example.com` } = {}) =>
    (await post("/sign-up/email", { name: "A", email, password }, requestId)).status;
  return { auth, post, signUp, users: () => db.user!, code: () => code };
}

afterEach(() => vi.unstubAllGlobals());

describe("fingerprintiq() in Better Auth", () => {
  it("makes the account of a person and ties it to the device", async () => {
    const { signUp, users } = start();
    expect(await signUp("p1")).toBe(200);
    expect(links).toEqual({ p1: users()[0].id });
  });

  it("makes no account for a bot, and does not say what gave it away", async () => {
    const { post, users, auth } = start();
    const response = await post("/sign-up/email", { name: "A", email: "a@example.com", password: "Password123!" }, "bot1");
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ code: "VISIT_BLOCKED", message: "We could not complete this request." });
    const call = auth.api.signUpEmail({ body: { name: "A", email: "b@example.com", password: "Password123!" }, headers: new Headers({ "x-fingerprintiq-request-id": "bot2" }) });
    await expect(call).rejects.toMatchObject({ status: "FORBIDDEN" });
    expect(users()).toEqual([]);
  });

  it("lets one visit make one account", async () => {
    const { signUp, users } = start();
    expect([await signUp("p1"), await signUp("p1"), await signUp()]).toEqual([200, 403, 403]);
    expect(users()).toHaveLength(1);
  });

  it("uses no visit up for a short password or a taken email", async () => {
    const { signUp } = start();
    expect(await signUp("p1", { password: "x" })).toBe(400);
    expect(await signUp("p1", { email: "same@example.com" })).toBe(200);
    expect(await signUp("p2", { email: "same@example.com" })).toBe(422);
    expect(await signUp("p2")).toBe(200);
  });

  it("goes on without a visit when the email is the proof, or when told to", async () => {
    const mail = vi.fn(async () => {});
    const verified = start({}, { emailAndPassword: { enabled: true, requireEmailVerification: true }, emailVerification: { sendVerificationEmail: mail } });
    expect(await verified.signUp()).toBe(200);
    // Better Auth answers a refused signup like any other here, so that nobody learns which emails have an account.
    await verified.signUp("bot1");
    expect(verified.users()).toHaveLength(1);
    expect(mail).toHaveBeenCalledTimes(1);

    const relaxed = start({ requireVisit: false });
    expect(await relaxed.signUp()).toBe(200);
  });

  it("wants a visit for a guest account, also when emails must be confirmed", async () => {
    const guest = async ({ post }: ReturnType<typeof start>, id?: string) => (await post("/sign-in/anonymous", {}, id)).status;
    const shop = start({}, { emailAndPassword: { enabled: true, requireEmailVerification: true } });
    expect([await guest(shop), await guest(shop, "bot1"), await guest(shop, "p1")]).toEqual([403, 403, 200]);
    expect(shop.users()).toHaveLength(1);
    expect(await guest(start({ requireVisit: false }))).toBe(200);
  });

  it("never stops anybody because of us", async () => {
    const { signUp, users } = start();
    isDown = true;
    expect(await signUp("p1")).toBe(200);
    expect(await signUp()).toBe(200); // The page got no ID from us.
    expect(users()).toHaveLength(2);
  });

  it("saves what a rule asks for with the user", async () => {
    const { signUp, users } = start({ userFields: ({ needsProof }) => ({ needsProof }) });
    await signUp("ask1");
    await signUp("p1");
    expect(users().map((user) => user.needsProof)).toEqual([true, false]);
  });

  it("keeps signups at the same time apart", async () => {
    const { signUp, users } = start();
    await Promise.all(["p1", "p2", "p3", "p4"].map((id) => signUp(id, { email: `${id}@example.com` })));
    expect(links).toEqual(Object.fromEntries(users().map((user) => [user.email.split("@")[0], user.id])));
  });

  it("covers a one-time code, and leaves sign-ins and your own scripts alone", async () => {
    const { auth, post, users, code } = start();
    await post("/email-otp/send-verification-otp", { email: "o@example.com", type: "sign-in" });
    await post("/sign-in/email-otp", { email: "o@example.com", otp: code() }, "p1");
    expect(links).toEqual({ p1: users()[0].id });

    api.mockClear();
    await auth.api.signUpEmail({ body: { name: "A", email: "s@example.com", password: "Password123!" } });
    expect((await post("/sign-in/email", { email: "s@example.com", password: "Password123!" })).status).toBe(200);
    expect(api).not.toHaveBeenCalled();
  });
});
