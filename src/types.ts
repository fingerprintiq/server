export type CallerType = "BROWSER_HUMAN" | "BROWSER_AUTOMATED" | "AI_AGENT" | "CLI_TOOL" | "SDK_CLIENT" | "BOT_SCRAPER" | "UNKNOWN";
export type SentinelMode = "blocking" | "background";
export type SentinelPathMatcher = string | RegExp | ((path: string, request: Request) => boolean);

export interface SentinelConfig {
  apiKey: string;
  endpoint?: string;
  /** @deprecated Has no effect and never did. Classification always runs. */
  classify?: boolean;
  /** @deprecated Has no effect and never did. Enforce limits in your handler from `callerType`. */
  rateLimit?: Partial<Record<CallerType, number>>;
  timeout?: number;
  mode?: SentinelMode;
  sampleRate?: number;
  rawSampleRate?: number;
  aggregateOnly?: boolean;
  aggregateOnlyPaths?: SentinelPathMatcher[];
  ignorePaths?: SentinelPathMatcher[];
  /**
   * The public host callers use, such as "api.example.com". Set it when a proxy
   * rewrites Host, or when your server accepts any Host: signed agents are
   * checked against this value.
   */
  authority?: string;
  /**
   * The caller's IP from a source callers cannot forge. IP-range verification
   * of agents only runs when it is known. Found automatically on Cloudflare
   * Workers, and in Express when `trust proxy` names your proxies.
   */
  clientIp?: (request: Request) => string | null | undefined;
  onResult?: (result: SentinelResult, request: Request) => void | Promise<void>;
  /** Called when we could not label a request. Without it, a refused API key is logged once and the rest is silent. */
  onError?: (error: unknown, request: Request) => void | Promise<void>;
}

export type AgentPurpose = "training" | "search" | "user_action" | "preview" | "seo" | "ads" | "framework" | "sdk" | "cli";

/**
 * - signed: a valid signature from the agent's operator.
 * - ip_verified: the operator publishes the caller's address for this agent.
 * - declared: only the request says so.
 * - contradicted: a signature or the operator's own address list disproves it.
 */
export type AgentIdentity = "signed" | "ip_verified" | "declared" | "contradicted";

export interface AgentEvidence {
  /** The known agent that the user agent names. */
  userAgent: string | null;
  signature: {
    result: "verified" | "invalid" | "unverified";
    /** Host that publishes the key. */
    signatureAgent: string | null;
    tag: string | null;
    nonce: "first_use" | "reused" | "not_checked" | "none";
  } | null;
  /** Null when the operator publishes no list, or the caller's address is not known. */
  ip: { result: "match" | "no_match" | "ruled_out" | "unavailable"; source: string } | null;
}

export interface SentinelAgent {
  name: string;
  operator: string;
  /** Null for a signed agent we have no record of. */
  purpose: AgentPurpose | null;
  /** True only with proof. A user agent alone is never proof. */
  verified: boolean;
  verification: "signature" | "ip_range" | null;
  /** A signature or the operator's own address list disproves the claim. */
  contradicted: boolean;
  /** Why the agent is not verified. Null when it is. */
  reason: string | null;
  /** The answer in one word. */
  identity?: AgentIdentity;
  /** `identity` and `reason` in one plain sentence. */
  summary?: string;
  /** What was checked, and what each check said. */
  evidence?: AgentEvidence;
}

export interface SentinelResult {
  requestId: string;
  callerId: string;
  callerType: CallerType;
  callerConfidence: number;
  classification: {
    category: CallerType;
    subcategory: string | null;
    framework: string | null;
    runtime: string | null;
    library: string | null;
  };
  fingerprint: {
    hash: string;
    ja4: string | null;
    uaMismatch: boolean;
    likelyBrowser: boolean;
    isDatacenter: boolean;
  };
  /** The agent, crawler or client this request says it is. Null when it names none. */
  agent?: SentinelAgent | null;
}
