const DEFAULT_ENDPOINT = "https://fingerprintiq.com";
const DEFAULT_TIMEOUT_MS = 10_000;
/** A visit sends about 20 KB. */
export const MAX_BODY_BYTES = 256 * 1024;
/** The longest a browser keeps a cookie. */
const COOKIE_SECONDS = 400 * 24 * 60 * 60;
/** All that the browser SDK calls. Nothing else gets through. */
const ROUTES = /\/v1\/(identify|identify\/follow-up|identify\/wallet-link|analytics\/events)$/;

/** What the browser says about itself. Cookies and Authorization never leave your server. */
const SENT_HEADERS = /^(accept|accept-language|accept-encoding|content-type|user-agent|origin|referer|priority|dnt|sec-[\w-]+|signature|signature-input|signature-agent|content-digest)$/;
const RETURNED_HEADERS = ["content-type", "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"];

/** What a host can tell about the visitor's connection. Every field is optional. */
export interface VisitorConnection {
  /** Number of the visitor's network, such as 7922 for Comcast. */
  asn?: number;
  asOrganization?: string;
  /** Two letters, such as "US". */
  country?: string;
  region?: string;
  city?: string;
  latitude?: string;
  longitude?: string;
  ja4?: string;
  /** Such as "HTTP/2". */
  httpProtocol?: string;
}

export interface ProxyConfig {
  /** A secret API key (`fiq_secret_*`) of the same project as the public key in your page. */
  secretKey: string;
  /**
   * The visitor's IP address, from a source visitors cannot forge. Found
   * automatically on Cloudflare Workers and Vercel, and in Express when `trust
   * proxy` names your proxies. Set it anywhere else.
   */
  clientIp?: (request: Request) => string | null | undefined;
  /** What your host knows about the visitor's network. Automatic on Cloudflare Workers and Vercel. */
  connection?: (request: Request) => VisitorConnection | null | undefined;
  /**
   * The public host of your site, such as "example.com". Only needed when your
   * server accepts any Host: signed agents are checked against this value.
   */
  authority?: string;
  endpoint?: string;
  timeout?: number;
}

interface Visitor {
  ip?: string | null;
  connection?: Record<string, unknown> | null;
}

/** Set by Cloudflare on every request to a Worker, so visitors cannot forge it. */
const CLOUDFLARE_FIELDS = [
  "asn", "asOrganization", "country", "region", "city", "latitude", "longitude", "httpProtocol", "requestPriority",
  "clientAcceptEncoding", "clientTcpRtt", "clientQuicRtt", "tlsVersion", "tlsCipher",
  "tlsClientCiphersSha1", "tlsClientExtensionsSha1", "tlsClientExtensionsSha1Le",
] as const;

function fromPlatform(request: Request): Visitor {
  const header = (name: string) => request.headers.get(name) ?? undefined;
  const cf = (request as { cf?: Record<string, unknown> }).cf;
  if (cf) {
    const bots = cf.botManagement as { ja4?: string } | undefined;
    return {
      ip: header("cf-connecting-ip"),
      connection: {
        ...Object.fromEntries(CLOUDFLARE_FIELDS.map((field) => [field, cf[field]])),
        // Cloudflare has it as text.
        tlsClientHelloLength: Number(cf.tlsClientHelloLength) || undefined,
        ja4: bots?.ja4,
      },
    };
  }
  // Vercel overwrites these headers.
  if (globalThis.process?.env?.VERCEL) {
    return {
      ip: header("x-forwarded-for")?.split(",")[0]?.trim(),
      connection: {
        country: header("x-vercel-ip-country"),
        region: header("x-vercel-ip-country-region"),
        city: decode(header("x-vercel-ip-city")),
        latitude: header("x-vercel-ip-latitude"),
        longitude: header("x-vercel-ip-longitude"),
      },
    };
  }
  return {};
}

function decode(value: string | undefined): string | undefined {
  try {
    return value && decodeURIComponent(value);
  } catch {
    return value;
  }
}

function toBase64Url(value: object): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The cookie the browser SDK reads and clears, see sdk/src/visitor-token.ts. */
function visitorCookie(publicKey: string, token: string, isHttps: boolean): string {
  const name = `fiq_vid_${publicKey.slice(-8).replace(/[^\w-]/g, "")}`;
  return `${name}=${token}; Max-Age=${COOKIE_SECONDS}; Path=/; SameSite=Lax${isHttps ? "; Secure" : ""}`;
}

const problem = (error: string, status: number) => Response.json({ error }, { status, headers: { "cache-control": "no-store" } });

/**
 * A wrong key fails when the app starts, and not when the first visitor comes.
 * A missing one waits for the visitor: Next.js loads routes while it builds,
 * where secrets are often not set.
 */
export function checkConfig({ secretKey }: ProxyConfig): void {
  if (!secretKey || secretKey.startsWith("fiq_secret_")) return;
  throw new Error("The FingerprintIQ proxy needs a secret API key (fiq_secret_*). Create one in the dashboard, and keep it on your server.");
}

let hasWarned = false;

/** `known`: what a framework adapter found out about the visitor. */
export async function forwardVisit(config: ProxyConfig, request: Request, known: Visitor = {}): Promise<Response> {
  const url = new URL(request.url);
  const route = ROUTES.exec(url.pathname)?.[1];
  if (!route) return problem("Not found", 404);
  if (request.method !== "POST") return problem("Method not allowed", 405);
  if (!config.secretKey) {
    console.error("[fingerprintiq] The proxy has no secretKey. Is the environment variable set?");
    return problem("The FingerprintIQ proxy has no secret API key", 500);
  }

  const platform = fromPlatform(request);
  const ip = config.clientIp?.(request) ?? known.ip ?? platform.ip ?? null;
  if (!ip && !hasWarned) {
    hasWarned = true;
    console.warn("[fingerprintiq] The proxy does not know the visitor's IP address, so VPN and network checks are off. Set clientIp: https://docs.fingerprintiq.com/guides/own-domain");
  }
  const body = await request.arrayBuffer();
  if (body.byteLength > MAX_BODY_BYTES) return problem("Body too large", 413);

  if (config.authority) url.host = config.authority;
  const publicKey = request.headers.get("x-api-key") ?? "";
  let answer: Response;
  try {
    answer = await fetch(`${(config.endpoint ?? DEFAULT_ENDPOINT).replace(/\/$/, "")}/v1/${route}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": publicKey,
        "X-FIQ-Secret-Key": config.secretKey,
        "X-FIQ-Visitor": toBase64Url({
          ip,
          url: url.origin + url.pathname,
          headers: Object.fromEntries([...request.headers].filter(([name]) => SENT_HEADERS.test(name))),
          connection: { ...platform.connection, ...known.connection, ...config.connection?.(request) },
        }),
      },
      body,
      signal: AbortSignal.timeout(config.timeout ?? DEFAULT_TIMEOUT_MS),
    });
  } catch (error) {
    console.error("[fingerprintiq] The proxy got no answer.", error);
    return problem("FingerprintIQ did not answer", 502);
  }

  const headers = new Headers({ "cache-control": "no-store" });
  for (const name of RETURNED_HEADERS) {
    const value = answer.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  const token = answer.headers.get("x-fiq-visitor-token");
  if (token) {
    headers.append("set-cookie", visitorCookie(publicKey, token, url.protocol === "https:"));
    // Safari gives a cookie seven days when a script writes it, so the SDK must leave this one alone.
    headers.set("x-fiq-cookie", "set");
  }
  return new Response(answer.body, { status: answer.status, headers });
}

/**
 * Serves the FingerprintIQ API from a path on your own domain, for the browser
 * SDK's `endpoint` option. Ad blockers leave it alone, and Safari remembers
 * visitors for longer. Mount it on a path of its own, for POST requests:
 *
 *     // Next.js: app/visit/[...path]/route.ts
 *     export const POST = createProxy({ secretKey: process.env.FINGERPRINTIQ_SECRET_KEY! });
 */
export function createProxy(config: ProxyConfig): (request: Request) => Promise<Response> {
  checkConfig(config);
  return (request) => forwardVisit(config, request);
}
