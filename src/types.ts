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
  onError?: (error: unknown, request: Request) => void | Promise<void>;
}

export type AgentPurpose = "training" | "search" | "user_action" | "preview" | "seo" | "framework" | "sdk" | "cli";

export interface SentinelAgent {
  name: string;
  operator: string;
  /** Null for a signed agent we have no record of. */
  purpose: AgentPurpose | null;
  /** True only with proof. A user agent alone is never proof. */
  verified: boolean;
  verification: "signature" | "ip_range" | null;
  /** The request claims an identity that its own signature disproves. */
  contradicted: boolean;
  /** Why the agent is not verified. Null when it is. */
  reason: string | null;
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
