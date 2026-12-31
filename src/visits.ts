const DEFAULT_ENDPOINT = "https://fingerprintiq.com";
const DEFAULT_MAX_AGE_MS = 5 * 60_000;
const DEFAULT_TIMEOUT_MS = 2000;
const TRIES = 3;
const PAUSE_MS = 400;

interface Found {
  result: boolean;
}

/** How many, in the last 5 minutes, hour and day. */
interface Counts {
  "5m": number;
  "1h": number;
  "24h": number;
}

/** https://docs.fingerprintiq.com/api/identify#verdicts */
export interface VisitVerdicts {
  bot: Found & { probability: number; kind: "crawler" | "automation" | "spoofed_device" | "unknown" | null; name: string | null };
  /** `origin` is where the clock says the visitor is, when `result` is true. */
  vpn: Found & { confidence: number; origin?: { timezone: string; country: string | null } };
  tor: Found;
  proxy: Found;
  relay: Found;
  incognito: Found;
  tampering: Found & { anomalyScore: number };
  headless: Found;
  virtualMachine: Found;
  devtools: Found;
  privacyBrowser: Found & { name: string | null };
  highActivity: Found;
  ipBlocklist: Found;
  /** Only for visits from an iOS or Android app. */
  app?: { emulator: boolean; rooted: boolean; hooked: boolean; debugger: boolean };
  velocity?: { distinctIp: Counts; distinctCountry: Counts; events: Counts; visitorsOnIp?: Counts | null };
}

/** What we know about a visit. Every field: https://docs.fingerprintiq.com/api/events */
export interface Visit {
  requestId: string;
  visitorId: string;
  visitCount: number | null;
  /** `lowEntropy`: many devices look like this one, so do not treat the ID as one person. */
  identity: { method: "token" | "exact" | "fuzzy" | "new"; confidence: number; lowEntropy: boolean } | null;
  linkedId?: string;
  tag?: unknown;
  suspect: boolean;
  /** 0 to 100. */
  suspectScore: number;
  suspectReasons?: Record<string, number>;
  confidence: number;
  botProbability: number;
  verdicts: VisitVerdicts;
  /** The AI agent or crawler that this visit is or says it is. `verified`: a signature or the operator's own address list proves it. */
  agent: { name: string; identity: "signed" | "ip_verified" | "declared" | "contradicted"; verified: boolean } | null;
  /** What your rules say. Null when none matched. */
  decision: { action: "allow" | "flag" | "challenge" | "block"; ruleId: string; ruleName: string; reasons: string[] } | null;
  ip: string | null;
  country: string | null;
  /** The browser is `App` in an app. A name we do not know is null, and so is all of it for visits before 30 December 2026. */
  device?: { browser: string | null; os: string | null; type: "desktop" | "mobile" | "tablet" } | null;
  url: string | null;
  referrer: string | null;
  /** Unix milliseconds. */
  timestamp: number;
}

export interface VisitOptions {
  /** `fiq_secret_...`, from the environment. Never in the page. */
  secretKey: string;
  /** Default https://fingerprintiq.com. */
  endpoint?: string;
  /** Longest wait for one try, in milliseconds. Default 2000. */
  timeout?: number;
  /** Told when we could not be asked, such as with a wrong key. Default `console.error`. */
  onError?: (error: Error) => void;
}

export interface CheckVisitOptions extends VisitOptions {
  /** What the visit is used for. One visit is good for one signup, and for one login. Default "". */
  use?: string;
  /** Oldest visit to accept, in milliseconds. Default 5 minutes. */
  maxAge?: number;
}

export interface VisitCheck {
  /** Null when there is a `problem`. */
  visit: Visit | null;
  /** One of your rules says block, or it is a bot. Also when the visit was used before or is too old. */
  isBlocked: boolean;
  /** A rule says challenge, or there is a `problem`. Ask for a confirmed email, a code or the like. */
  needsProof: boolean;
  /**
   * Why there is no visit: the page sent no ID, we do not know the ID, it was
   * used before, it is too old, or we could not be asked.
   */
  problem: "missing" | "unknown" | "used" | "too_old" | "unavailable" | null;
}

/** Whether we could have given out this ID. The rest is unknown without asking, so nobody can send one that looks like an outage of ours. */
const isRequestId = (id: string) => /^[\w-]{1,100}$/.test(id);

/** One answer from us, or an error after the last try. */
async function ask(method: string, path: string, body: object, { secretKey, endpoint = DEFAULT_ENDPOINT, timeout = DEFAULT_TIMEOUT_MS }: VisitOptions): Promise<Response> {
  for (let tries = 1; ; tries++) {
    const last = tries === TRIES;
    try {
      const response = await fetch(`${endpoint.replace(/\/$/, "")}/v1/events/${path}`, {
        method,
        headers: { Authorization: `Bearer ${secretKey}`, "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeout),
      });
      if (response.ok || response.status === 409) return response;
      // The visit is saved just after the page got its answer.
      const mayChange = response.status === 404 || response.status === 429 || response.status >= 500;
      if (last || !mayChange) {
        if (response.status === 404) return response;
        throw Object.assign(new Error(`FingerprintIQ answered ${response.status}: ${(await response.text()).slice(0, 200)}`), { final: true });
      }
    } catch (error) {
      if (last || (error as { final?: boolean }).final) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
  }
}

const report = (error: unknown, { onError = console.error }: VisitOptions) => onError(error instanceof Error ? error : new Error(String(error)));

/**
 * Check the `requestId` your page sent, before you act on it. Never throws, and
 * never blocks anybody because of us: without an answer it asks for proof.
 *
 * @example
 * ```typescript
 * const { visit, isBlocked, needsProof } = await checkVisit(body.requestId, {
 *   secretKey: process.env.FINGERPRINTIQ_SECRET_KEY!,
 *   use: "signup",
 * });
 * if (isBlocked) return new Response("We could not create this account.", { status: 403 });
 * ```
 */
export async function checkVisit(requestId: unknown, options: CheckVisitOptions): Promise<VisitCheck> {
  const without = (problem: VisitCheck["problem"], isBlocked = false): VisitCheck => ({ visit: null, isBlocked, needsProof: true, problem });
  if (typeof requestId !== "string" || !requestId) return without("missing");
  if (!isRequestId(requestId)) return without("unknown");
  try {
    // The same for every try, so that a try whose answer got lost does not count as the first use.
    const by = crypto.randomUUID();
    const response = await ask("POST", `${encodeURIComponent(requestId)}/use`, { use: options.use, by }, options);
    if (response.status === 404) return without("unknown");
    if (response.status === 409) {
      const { problem, isBlocked } = (await response.json().catch(() => ({}))) as { problem?: string; isBlocked?: boolean };
      return without(problem === "too_old" ? "too_old" : "used", isBlocked === true);
    }
    const visit = (await response.json()) as Visit;
    const action = visit.decision?.action;
    const isBlocked = action === "block" || visit.verdicts.bot.result;
    if (Date.now() - visit.timestamp > (options.maxAge ?? DEFAULT_MAX_AGE_MS)) return without("too_old", isBlocked);
    return {
      visit,
      isBlocked,
      needsProof: action === "challenge",
      problem: null,
    };
  } catch (error) {
    report(error, options);
    return without("unavailable");
  }
}

/**
 * False when no page gets a visit ID now, because of us: the month of your plan
 * is used up, or we are down. Then a missing ID says nothing about the visitor.
 */
export async function canIdentify(options: VisitOptions): Promise<boolean> {
  const { secretKey, endpoint = DEFAULT_ENDPOINT, timeout = DEFAULT_TIMEOUT_MS } = options;
  try {
    const response = await fetch(`${endpoint.replace(/\/$/, "")}/v1/identify/status`, {
      headers: { Authorization: `Bearer ${secretKey}` },
      signal: AbortSignal.timeout(timeout),
    });
    // We are up, only asked too often. Whoever sends many signups must not get in with that.
    if (response.status === 429) return true;
    if (!response.ok) throw new Error(`FingerprintIQ answered ${response.status}: ${(await response.text()).slice(0, 200)}`);
    const { isAvailable, problem } = (await response.json()) as { isAvailable: boolean; problem: string | null };
    if (isAvailable) return true;
    throw new Error(problem === "month_used_up"
      ? "FingerprintIQ: the visits of your plan are used up, so everybody gets in unchecked. See https://fingerprintiq.com/dashboard/plan"
      : "FingerprintIQ has an outage, so everybody gets in unchecked.");
  } catch (error) {
    report(error, options);
    return false;
  }
}

/** Tie a visit to an account, such as right after signup, so that rules can count accounts per device. True when it worked. */
export async function linkVisit(requestId: string, accountId: string, options: VisitOptions): Promise<boolean> {
  if (!isRequestId(requestId)) return false;
  try {
    return (await ask("PUT", encodeURIComponent(requestId), { linkedId: accountId }, options)).ok;
  } catch (error) {
    report(error, options);
    return false;
  }
}
