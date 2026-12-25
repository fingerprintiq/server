import type { Request as ExpressRequest, Response, NextFunction, RequestHandler } from "express";
import type { SentinelConfig, SentinelResult } from "./types";
import { createSentinel } from "./sentinel";
import { inspectBlocking, inspectInBackground } from "./middleware";
import { checkConfig, forwardVisit, MAX_BODY_BYTES, type ProxyConfig } from "./proxy";

declare global {
  namespace Express {
    interface Request {
      sentinel?: SentinelResult | null;
    }
  }
}

/**
 * `req.ip`, when the app says which proxies to trust. With `trust proxy` unset
 * it may be your load balancer; with `true` callers can choose it.
 */
function trustedIp(req: ExpressRequest): string | undefined {
  const trust = req.app.get("trust proxy") as unknown;
  return trust && trust !== true ? req.ip : undefined;
}

function toWebRequest(req: ExpressRequest, body?: string): Request {
  const protocol = (req.headers["x-forwarded-proto"] as string | undefined) ?? "http";
  const host = req.headers.host ?? "localhost";
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    for (const one of value === undefined ? [] : [value].flat()) headers.append(key, one);
  }
  return new Request(`${protocol}://${host}${req.originalUrl || req.url}`, { method: req.method, headers, body });
}

export function sentinel(config: SentinelConfig): RequestHandler {
  const client = createSentinel(config);
  const mode = config.mode ?? "background";
  return async (req: ExpressRequest, _res: Response, next: NextFunction) => {
    let webRequest: Request;
    try {
      webRequest = toWebRequest(req);
    } catch {
      req.sentinel = null;
      next();
      return;
    }

    if (mode === "background") {
      req.sentinel = null;
      void inspectInBackground(client, config, webRequest, trustedIp(req));
      next();
      return;
    }

    req.sentinel = await inspectBlocking(client, config, webRequest, trustedIp(req));
    next();
  };
}

/** The body, also when `express.json()` has read it already. Stops soon after the size that `forwardVisit` refuses. */
async function readBody(req: ExpressRequest): Promise<string> {
  if (req.body !== undefined) return Buffer.isBuffer(req.body) ? req.body.toString() : typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    chunks.push(chunk as Buffer);
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) break;
  }
  return Buffer.concat(chunks).toString();
}

/**
 * `createProxy` for Express: `app.use("/visit", proxy({ secretKey }))`. Express
 * must know which proxies to trust, or set `clientIp`.
 */
export function proxy(config: ProxyConfig): RequestHandler {
  checkConfig(config);
  return async (req, res, next) => {
    try {
      const canRead = req.method === "POST";
      const answer = await forwardVisit(config, toWebRequest(req, canRead ? await readBody(req) : undefined), { ip: trustedIp(req) });
      res.status(answer.status);
      answer.headers.forEach((value, name) => res.append(name, value));
      res.end(Buffer.from(await answer.arrayBuffer()));
    } catch (error) {
      next(error);
    }
  };
}

export type { ProxyConfig, VisitorConnection } from "./proxy";
export type { SentinelConfig, SentinelResult } from "./types";
