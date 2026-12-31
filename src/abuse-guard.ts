import type { Context, Next } from "hono";
import { checkVisit, type CheckVisitOptions, type Visit, type VisitCheck } from "./visits";

export const DEFAULT_REQUEST_ID_HEADER = "x-fingerprintiq-request-id";
export const DEFAULT_REQUEST_ID_FIELD = "requestId";
export const DEFAULT_BETTER_AUTH_PATHS = ["/sign-up/email", "/sign-up"] as const;
export const DEFAULT_WINDOW_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_MAX_SIGNUPS_PER_VISITOR = 1;
export const DEFAULT_BLOCK_MESSAGE = "We could not complete this request.";

const BUILTIN_DISPOSABLE_DOMAINS = new Set([
  "10minutemail.com",
  "10minutemail.net",
  "dispostable.com",
  "getairmail.com",
  "getnada.com",
  "guerrillamail.biz",
  "guerrillamail.com",
  "guerrillamail.de",
  "guerrillamail.info",
  "guerrillamail.net",
  "guerrillamail.org",
  "maildrop.cc",
  "mailinator.com",
  "mailnesia.com",
  "mintemail.com",
  "mohmal.com",
  "sharklasers.com",
  "temp-mail.io",
  "temp-mail.org",
  "tempmail.com",
  "tempmail.net",
  "throwaway.email",
  "trashmail.com",
  "trashmail.net",
  "yopmail.com",
  "yopmail.fr",
  "yopmail.net",
]);

export type AbuseGuardAction = "allow" | "challenge" | "block";

export type AbuseGuardReason =
  | "rule_block"
  | "rule_challenge"
  | "bot"
  | "automation"
  | "tampering"
  | "incognito"
  | "vpn"
  | "tor"
  | "proxy"
  | "ip_blocklist"
  | "high_activity"
  | "disposable"
  | "repeat_visitor"
  | "missing_request_id"
  | "unknown_request_id"
  | "used_request_id"
  | "expired_request_id"
  | "upstream_unavailable"
  | "store_error";

export type HeaderSource =
  | Headers
  | readonly (readonly [string, string])[]
  | Record<string, string | string[] | undefined>;

export type PathMatcher = string | RegExp;

export interface VisitorStoreInput {
  visitorId: string;
  requestId: string;
  visit: Visit;
  use?: string;
  email?: string;
  windowMs: number;
  maxSignups: number;
}

export interface VisitorStoreDecision {
  /** Prior signup count for this visitorId within `windowMs`. Blocked when `count >= maxSignups` unless `allowed` is set. */
  count?: number;
  /** Explicit allow or block override for this visitorId. */
  allowed?: boolean;
  /** Optional diagnostic detail. */
  reason?: string;
}

export type VisitorStoreCallback = (
  input: VisitorStoreInput,
) => number | boolean | VisitorStoreDecision | Promise<number | boolean | VisitorStoreDecision>;

export interface VisitorStoreAdapter {
  /** Return the prior signup count in `windowMs`, a boolean (`true` = allow), or a decision object. */
  check: VisitorStoreCallback;
  /** Called only after a request is allowed, so blocked attempts do not pollute counters. */
  record?: (input: VisitorStoreInput) => void | Promise<void>;
}

export type VisitorStore = VisitorStoreCallback | VisitorStoreAdapter;

export interface AbuseGuardDecisionContext {
  path?: string;
  email?: string;
  request?: Request;
}

export interface AbuseGuardResult {
  allowed: boolean;
  blocked: boolean;
  action: AbuseGuardAction;
  needsProof: boolean;
  reasons: AbuseGuardReason[];
  requestId: string | null;
  visitorId: string | null;
  visit: Visit | null;
  check: VisitCheck;
  /** Prior or current count returned by `visitorStore`, when available. */
  visitorSignupCount?: number;
  /** True when FingerprintIQ or `visitorStore` could not be reached and `failOpen` let the request proceed. */
  failedOpen: boolean;
}

export interface AbuseGuardConfig extends CheckVisitOptions {
  /** Header carrying the browser SDK's `requestId`. Default `"x-fingerprintiq-request-id"`. */
  requestIdHeader?: string;
  /** JSON body field carrying `requestId` when no header is sent. Default `"requestId"`. */
  requestIdField?: string;
  /** Block requests that arrive without a valid, fresh `requestId`. Default `false` (marks `needsProof` instead). */
  requireRequestId?: boolean;
  /**
   * When `true` (default), upstream network timeouts, 5xx errors, or `visitorStore`
   * failures do not lock out real users. Set `false` to block when checks fail.
   */
  failOpen?: boolean;
  /** Block when `visit.verdicts.bot.result` is true or a dashboard rule says block. Default `true`. */
  blockBots?: boolean;
  /** Optional bot probability threshold (0 to 1). Blocks when `visit.botProbability >= threshold`. */
  botProbabilityThreshold?: number;
  /** Block headless browsers, automation or spoofed-device bots, and contradicted agents. Default `true`. */
  blockAutomation?: boolean;
  /** Block when `visit.verdicts.tampering.result` is true. Default `true`. */
  blockTampering?: boolean;
  /** Block when `visit.verdicts.incognito.result` is true. Default `false`. */
  blockIncognito?: boolean;
  /** Block when `visit.verdicts.vpn.result` is true. Default `false`. */
  blockVpn?: boolean;
  /** Block when `visit.verdicts.tor.result` is true. Default `false`. */
  blockTor?: boolean;
  /** Block when `visit.verdicts.proxy.result` is true. Default `false`. */
  blockProxy?: boolean;
  /** Block when `visit.verdicts.ipBlocklist.result` is true. Default `false`. */
  blockIpBlocklist?: boolean;
  /** Block when `visit.verdicts.highActivity.result` is true. Default `false`. */
  blockHighActivity?: boolean;
  /** Block disposable email domains or visits flagged with a disposable verdict. Default `false`. */
  blockDisposable?: boolean;
  /** Custom disposable-email check used when `blockDisposable` is true. */
  isDisposableEmail?: (email: string) => boolean | Promise<boolean>;
  /** Pluggable store or callback for signup and free-trial velocity checks per `visitorId`. */
  visitorStore?: VisitorStore;
  /** Maximum allowed signups per `visitorId` in `windowMs`. Default `1`. */
  maxSignupsPerVisitor?: number;
  /** Rolling window passed to `visitorStore`, in milliseconds. Default 24 hours. */
  windowMs?: number;
  /** HTTP status code returned by framework integrations when blocked. Default `403`. */
  blockStatus?: number;
  /** Error message returned by framework integrations when blocked. */
  blockMessage?: string;
  /** Called on every guard decision (allow, challenge, or block). */
  onDecision?: (result: AbuseGuardResult, context: AbuseGuardDecisionContext) => void | Promise<void>;
}

export interface EvaluateAbuseGuardOptions extends AbuseGuardConfig {
  /** Explicit `requestId` from your handler. Checked before headers and body. */
  requestId?: unknown;
  /** Standard `Request` to read `requestIdHeader` from. */
  request?: Request;
  /** `Headers` instance or plain header map to read `requestIdHeader` from. */
  headers?: HeaderSource;
  /** Parsed request body object used to read `requestIdField` and `email`. */
  body?: Record<string, unknown> | null;
  /** Explicit email address for disposable checks and `visitorStore` context. */
  email?: string;
  /** Request path forwarded to `onDecision`. */
  path?: string;
}

export interface AbuseGuard {
  readonly config: AbuseGuardConfig;
  evaluate: (
    input?: Omit<EvaluateAbuseGuardOptions, keyof AbuseGuardConfig> & Partial<AbuseGuardConfig>,
  ) => Promise<AbuseGuardResult>;
}

export interface BetterAuthHookContext {
  path?: string;
  headers?: HeaderSource;
  request?: Request;
  body?: unknown;
  context?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface BetterAuthFingerprintPluginConfig extends AbuseGuardConfig {
  /** Auth paths to guard. Default `["/sign-up/email", "/sign-up"]`. */
  paths?: readonly PathMatcher[];
  /** Property name used to attach the verified decision on hook context. Default `"fingerprintiq"`. */
  contextKey?: string;
}

export interface BetterAuthFingerprintPlugin {
  id: "fingerprintiq";
  hooks: {
    before: Array<{
      matcher: (context: BetterAuthHookContext) => boolean;
      handler: (context: BetterAuthHookContext) => Promise<Response | { context: Record<string, unknown> } | void>;
    }>;
  };
}

export interface HonoAbuseGuardConfig extends AbuseGuardConfig {
  /** Optional path filter when mounted broadly (for example `app.use('/api/*', ...)`). */
  paths?: readonly PathMatcher[];
}

function getHeader(source: HeaderSource | undefined, name: string): string | undefined {
  if (!source) return undefined;
  if (typeof (source as Headers).get === "function") {
    const value = (source as Headers).get(name);
    return value && value.trim() ? value.trim() : undefined;
  }
  const target = name.toLowerCase();
  if (Array.isArray(source)) {
    for (const entry of source) {
      if (!Array.isArray(entry) || typeof entry[0] !== "string" || typeof entry[1] !== "string") continue;
      if (entry[0].toLowerCase() === target && entry[1].trim()) return entry[1].trim();
    }
    return undefined;
  }
  for (const [key, value] of Object.entries(source)) {
    if (key.toLowerCase() !== target || value === undefined) continue;
    const raw = Array.isArray(value) ? value[0] : value;
    if (typeof raw === "string" && raw.trim()) return raw.trim();
  }
  return undefined;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function extractRequestId(options: EvaluateAbuseGuardOptions): unknown {
  if (options.requestId !== undefined) return options.requestId;
  const headerName = options.requestIdHeader ?? DEFAULT_REQUEST_ID_HEADER;
  const fromHeader = getHeader(options.headers, headerName) ?? getHeader(options.request?.headers, headerName);
  if (fromHeader !== undefined) return fromHeader;
  const body = asRecord(options.body);
  if (!body) return undefined;
  const field = options.requestIdField ?? DEFAULT_REQUEST_ID_FIELD;
  if (body[field] !== undefined) return body[field];
  if (field === DEFAULT_REQUEST_ID_FIELD && body.fingerprintiqRequestId !== undefined) {
    return body.fingerprintiqRequestId;
  }
  return undefined;
}

function extractEmail(options: EvaluateAbuseGuardOptions): string | undefined {
  if (typeof options.email === "string" && options.email.trim()) return options.email.trim();
  const body = asRecord(options.body);
  if (body && typeof body.email === "string" && body.email.trim()) return body.email.trim();
  return undefined;
}

function isBuiltInDisposableEmail(email: string): boolean {
  const trimmed = email.trim().toLowerCase();
  const at = trimmed.lastIndexOf("@");
  if (at <= 0 || at === trimmed.length - 1) return false;
  const domain = trimmed.slice(at + 1);
  if (BUILTIN_DISPOSABLE_DOMAINS.has(domain)) return true;
  const labels = domain.split(".");
  for (let i = 1; i < labels.length - 1; i++) {
    if (BUILTIN_DISPOSABLE_DOMAINS.has(labels.slice(i).join("."))) return true;
  }
  return false;
}

function hasDisposableVerdict(visit: Visit): boolean {
  const verdicts = visit.verdicts as unknown as Record<string, { result?: boolean } | undefined>;
  return verdicts.disposable?.result === true || verdicts.disposableEmail?.result === true;
}

function normalizePath(path: string): string {
  if (path.length > 1 && path.endsWith("/")) return path.replace(/\/+$/, "");
  return path;
}

function matchesAnyPath(path: string | undefined, patterns: readonly PathMatcher[]): boolean {
  if (!path) return false;
  const normalized = normalizePath(path);
  return patterns.some((pattern) => {
    if (typeof pattern === "string") return normalized === normalizePath(pattern);
    return pattern.test(path);
  });
}

function addReason(reasons: AbuseGuardReason[], reason: AbuseGuardReason): void {
  if (!reasons.includes(reason)) reasons.push(reason);
}

function reportGuardError(error: unknown, onError?: (error: Error) => void): void {
  const err = error instanceof Error ? error : new Error(String(error));
  (onError ?? console.error)(err);
}

function buildBlockedResponse(result: AbuseGuardResult, status: number, message: string): Response {
  return new Response(
    JSON.stringify({
      code: "FINGERPRINTIQ_BLOCKED",
      message,
      reasons: result.reasons,
    }),
    {
      status,
      headers: { "content-type": "application/json" },
    },
  );
}

async function readJsonBodySafely(request: Request | undefined): Promise<Record<string, unknown> | null> {
  if (!request) return null;
  const contentType = request.headers.get("content-type") ?? "";
  if (!/\bapplication\/json\b/i.test(contentType)) return null;
  try {
    return asRecord(await request.clone().json());
  } catch {
    return null;
  }
}

/**
 * Verify a client visit `requestId` and decide whether a signup, free trial,
 * or sensitive action should be allowed, challenged, or blocked.
 */
export async function evaluateAbuseGuard(options: EvaluateAbuseGuardOptions): Promise<AbuseGuardResult> {
  const failOpen = options.failOpen ?? true;
  const requireRequestId = options.requireRequestId ?? false;
  const blockBots = options.blockBots ?? true;
  const blockAutomation = options.blockAutomation ?? true;
  const blockTampering = options.blockTampering ?? true;
  const blockIncognito = options.blockIncognito ?? false;
  const blockVpn = options.blockVpn ?? false;
  const blockTor = options.blockTor ?? false;
  const blockProxy = options.blockProxy ?? false;
  const blockIpBlocklist = options.blockIpBlocklist ?? false;
  const blockHighActivity = options.blockHighActivity ?? false;
  const blockDisposable = options.blockDisposable ?? false;
  const maxSignups = options.maxSignupsPerVisitor ?? DEFAULT_MAX_SIGNUPS_PER_VISITOR;
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const use = options.use ?? "signup";

  const rawRequestId = extractRequestId(options);
  const requestId = typeof rawRequestId === "string" && rawRequestId.trim() ? rawRequestId.trim() : null;
  const email = extractEmail(options);

  const check = await checkVisit(rawRequestId, {
    secretKey: options.secretKey,
    endpoint: options.endpoint,
    timeout: options.timeout,
    onError: options.onError,
    use,
    maxAge: options.maxAge,
  });

  const reasons: AbuseGuardReason[] = [];
  let blocked = false;
  let needsProof = check.needsProof;
  let failedOpen = false;
  let visitorSignupCount: number | undefined;

  if (blockDisposable && email) {
    try {
      const checkDisposable = options.isDisposableEmail ?? isBuiltInDisposableEmail;
      if (await checkDisposable(email)) {
        addReason(reasons, "disposable");
        blocked = true;
      }
    } catch (error) {
      reportGuardError(error, options.onError);
    }
  }

  const visit = check.visit;

  if (!visit) {
    if (check.problem === "unavailable") {
      addReason(reasons, "upstream_unavailable");
      needsProof = true;
      if (failOpen) {
        failedOpen = true;
      } else {
        blocked = true;
      }
    } else if (check.problem === "missing") {
      addReason(reasons, "missing_request_id");
      needsProof = true;
      if (requireRequestId) blocked = true;
    } else if (check.problem === "unknown") {
      addReason(reasons, "unknown_request_id");
      needsProof = true;
      if (requireRequestId || check.isBlocked) blocked = true;
    } else if (check.problem === "used") {
      addReason(reasons, "used_request_id");
      needsProof = true;
      if (requireRequestId || check.isBlocked) blocked = true;
    } else if (check.problem === "too_old") {
      addReason(reasons, "expired_request_id");
      needsProof = true;
      if (requireRequestId || check.isBlocked) blocked = true;
    }
  } else {
    if (visit.decision?.action === "block") {
      addReason(reasons, "rule_block");
      blocked = true;
    } else if (visit.decision?.action === "challenge") {
      addReason(reasons, "rule_challenge");
      needsProof = true;
    }

    const verdicts = visit.verdicts;
    if (blockBots) {
      const overBotThreshold =
        options.botProbabilityThreshold !== undefined && visit.botProbability >= options.botProbabilityThreshold;
      if (verdicts?.bot?.result || overBotThreshold) {
        addReason(reasons, "bot");
        blocked = true;
      }
    }

    if (blockAutomation) {
      const automatedKind = verdicts?.bot?.kind === "automation" || verdicts?.bot?.kind === "spoofed_device";
      const contradictedAgent = visit.agent?.identity === "contradicted";
      if (verdicts?.headless?.result || automatedKind || contradictedAgent) {
        addReason(reasons, "automation");
        blocked = true;
      }
    }

    if (blockTampering && verdicts?.tampering?.result) {
      addReason(reasons, "tampering");
      blocked = true;
    }

    if (blockIncognito && verdicts?.incognito?.result) {
      addReason(reasons, "incognito");
      blocked = true;
    }

    if (blockVpn && verdicts?.vpn?.result) {
      addReason(reasons, "vpn");
      blocked = true;
    }

    if (blockTor && verdicts?.tor?.result) {
      addReason(reasons, "tor");
      blocked = true;
    }

    if (blockProxy && verdicts?.proxy?.result) {
      addReason(reasons, "proxy");
      blocked = true;
    }

    if (blockIpBlocklist && verdicts?.ipBlocklist?.result) {
      addReason(reasons, "ip_blocklist");
      blocked = true;
    }

    if (blockHighActivity && verdicts?.highActivity?.result) {
      addReason(reasons, "high_activity");
      blocked = true;
    }

    if (blockDisposable && hasDisposableVerdict(visit)) {
      addReason(reasons, "disposable");
      blocked = true;
    }

    if (!blocked && options.visitorStore && visit.visitorId) {
      const storeInput: VisitorStoreInput = {
        visitorId: visit.visitorId,
        requestId: visit.requestId,
        visit,
        use,
        email,
        windowMs,
        maxSignups,
      };
      const checkFn = typeof options.visitorStore === "function" ? options.visitorStore : options.visitorStore.check;
      const recordFn = typeof options.visitorStore === "function" ? undefined : options.visitorStore.record;

      try {
        const outcome = await checkFn(storeInput);
        let storeAllowed = true;
        if (typeof outcome === "boolean") {
          storeAllowed = outcome;
        } else if (typeof outcome === "number") {
          visitorSignupCount = outcome;
          storeAllowed = outcome < maxSignups;
        } else if (outcome && typeof outcome === "object") {
          visitorSignupCount = outcome.count;
          if (outcome.allowed !== undefined) {
            storeAllowed = outcome.allowed;
          } else if (outcome.count !== undefined) {
            storeAllowed = outcome.count < maxSignups;
          }
        }

        if (!storeAllowed) {
          addReason(reasons, "repeat_visitor");
          blocked = true;
        } else if (recordFn) {
          try {
            await recordFn(storeInput);
          } catch (error) {
            reportGuardError(error, options.onError);
            addReason(reasons, "store_error");
            if (failOpen) {
              failedOpen = true;
              needsProof = true;
            } else {
              blocked = true;
            }
          }
        }
      } catch (error) {
        reportGuardError(error, options.onError);
        addReason(reasons, "store_error");
        needsProof = true;
        if (failOpen) {
          failedOpen = true;
        } else {
          blocked = true;
        }
      }
    }
  }

  const action: AbuseGuardAction = blocked ? "block" : needsProof ? "challenge" : "allow";
  const result: AbuseGuardResult = {
    allowed: !blocked,
    blocked,
    action,
    needsProof,
    reasons,
    requestId: visit?.requestId ?? requestId,
    visitorId: visit?.visitorId ?? null,
    visit,
    check,
    ...(visitorSignupCount !== undefined ? { visitorSignupCount } : {}),
    failedOpen,
  };

  if (options.onDecision) {
    await options.onDecision(result, {
      path: options.path,
      email,
      request: options.request,
    });
  }

  return result;
}

/**
 * Create a reusable abuse guard bound to one FingerprintIQ configuration.
 */
export function createAbuseGuard(config: AbuseGuardConfig): AbuseGuard {
  return {
    config,
    evaluate: (input = {}) => evaluateAbuseGuard({ ...config, ...input }),
  };
}

/**
 * Zero-peer-dependency Better Auth server plugin (`id: "fingerprintiq"`) that
 * verifies the FingerprintIQ `requestId` before signup and attaches the verified
 * visit metadata to downstream hooks.
 */
export function createBetterAuthFingerprintPlugin(
  config: BetterAuthFingerprintPluginConfig,
): BetterAuthFingerprintPlugin {
  const paths = config.paths ?? DEFAULT_BETTER_AUTH_PATHS;
  const contextKey = config.contextKey ?? "fingerprintiq";
  const blockStatus = config.blockStatus ?? 403;
  const blockMessage = config.blockMessage ?? DEFAULT_BLOCK_MESSAGE;

  return {
    id: "fingerprintiq",
    hooks: {
      before: [
        {
          matcher: (ctx) => matchesAnyPath(ctx.path, paths),
          handler: async (ctx) => {
            const headers = ctx.headers ?? ctx.request?.headers;
            let body = asRecord(ctx.body);
            if (!body) {
              body = await readJsonBodySafely(ctx.request);
            }

            const decision = await evaluateAbuseGuard({
              ...config,
              request: ctx.request,
              headers,
              body,
              path: ctx.path,
            });

            if (ctx.context && typeof ctx.context === "object") {
              ctx.context[contextKey] = decision;
            }

            if (decision.blocked) {
              return buildBlockedResponse(decision, blockStatus, blockMessage);
            }

            return {
              context: {
                [contextKey]: decision,
              },
            };
          },
        },
      ],
    },
  };
}

declare module "hono" {
  interface ContextVariableMap {
    /** Set by `honoAbuseGuard()`. */
    abuseGuard: AbuseGuardResult | null;
  }
}

/**
 * Hono middleware for stopping free-trial, signup, and LLM credit abuse in a few lines.
 * Attaches the full guard decision to `c.get("abuseGuard")`.
 */
export function honoAbuseGuard(config: HonoAbuseGuardConfig) {
  const headerName = config.requestIdHeader ?? DEFAULT_REQUEST_ID_HEADER;
  const blockStatus = config.blockStatus ?? 403;
  const blockMessage = config.blockMessage ?? DEFAULT_BLOCK_MESSAGE;

  return async (c: Context, next: Next) => {
    if (config.paths && !matchesAnyPath(c.req.path, config.paths)) {
      await next();
      return;
    }

    const hasHeader = Boolean(c.req.header(headerName));
    const shouldInspectBody = !hasHeader || config.blockDisposable === true || config.visitorStore !== undefined;
    const body = shouldInspectBody ? await readJsonBodySafely(c.req.raw) : null;

    const decision = await evaluateAbuseGuard({
      ...config,
      request: c.req.raw,
      headers: c.req.raw.headers,
      body,
      path: c.req.path,
    });

    c.set("abuseGuard", decision);

    if (decision.blocked) {
      return buildBlockedResponse(decision, blockStatus, blockMessage);
    }

    await next();
  };
}
