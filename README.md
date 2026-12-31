# @fingerprintiq/server

[![npm](https://img.shields.io/npm/v/@fingerprintiq/server.svg)](https://www.npmjs.com/package/@fingerprintiq/server)
[![npm downloads](https://img.shields.io/npm/dm/@fingerprintiq/server.svg)](https://www.npmjs.com/package/@fingerprintiq/server)
[![license](https://img.shields.io/npm/l/@fingerprintiq/server.svg)](./LICENSE)

Server-side request fingerprinting middleware. Classify every API caller as a browser, AI agent, CLI tool, SDK client, or bot without requiring the caller to identify themselves.

- **Docs**: [docs.fingerprintiq.com/guides/server-side](https://docs.fingerprintiq.com/guides/server-side)
- **npm**: [npmjs.com/package/@fingerprintiq/server](https://www.npmjs.com/package/@fingerprintiq/server)
- **Issues**: [github.com/fingerprintiq/server/issues](https://github.com/fingerprintiq/server/issues)

## Install

```bash
npm install @fingerprintiq/server
```

## Start from a finished app

A Cloudflare Worker with a signup form that refuses bots and locks nobody out. It runs without an account at FingerprintIQ:

```bash
npx giget@latest gh:fingerprintiq/server/examples/cloudflare my-app --install
```

The same with accounts by Better Auth, and a trial that waits for a code when you are not sure:

```bash
npx giget@latest gh:fingerprintiq/server/examples/better-auth my-app --install
```

## Quick Start (Hono)

```typescript
import { Hono } from 'hono';
import { sentinel } from '@fingerprintiq/server/hono';

const app = new Hono();

app.use('/api/*', sentinel({
  apiKey: 'fiq_live_...',
  onResult: (caller, request) => {
    console.log(caller.callerType, new URL(request.url).pathname);
  },
}));

app.get('/api/data', (c) => {
  return c.json({ ok: true });
});
```

## Check a visit

The page sends the `requestId` that `identify()` gave it. Before you act on it, ask us what it was:

```typescript
import { checkVisit, linkVisit } from '@fingerprintiq/server';

const secretKey = process.env.FINGERPRINTIQ_SECRET_KEY!; // fiq_secret_...

const { visit, isBlocked, needsProof } = await checkVisit(body.requestId, { secretKey, use: 'signup' });
if (isBlocked) return new Response('We could not create this account.', { status: 403 });

const account = await createAccount({ email: body.email, mustConfirmEmail: needsProof });
if (visit) await linkVisit(visit.requestId, account.id, { secretKey }); // rules can now count accounts per device
```

- `isBlocked`: it is a bot, or one of your rules says block. It stays `true` when the same visit is sent again.
- `needsProof`: a rule says challenge, or there is no visit to look at. `problem` says why: `missing`, `unknown`, `used`, `too_old` or `unavailable`.

A `requestId` is good for one signup, for 5 minutes. `checkVisit` tries again when the visit is not saved yet, never throws, and never blocks anybody because we could not be reached.

## Better Auth

One plugin refuses bots at signup and ties each new account to its device:

```typescript
import { betterAuth } from 'better-auth';
import { fingerprintiq } from '@fingerprintiq/server/better-auth';

export const auth = betterAuth({
  emailAndPassword: { enabled: true },
  plugins: [fingerprintiq({ secretKey: process.env.FINGERPRINTIQ_SECRET_KEY! })],
});
```

In the page, look at the browser when somebody submits the form, and send the `requestId` along:

```typescript
// An ad blocker may stop this. Send the form anyway, and show what the server says.
const visitor = await fiq.identify({ complete: true }).catch(() => null);
const { error } = await authClient.signUp.email({ name, email, password }, {
  headers: { 'x-fingerprintiq-request-id': visitor?.requestId ?? '' },
});
if (error) show(error.message);
```

To stop many accounts from one person, add the rule "Accounts on this device" in the [dashboard](https://fingerprintiq.com/dashboard/rules).

| Option | |
|---|---|
| `requireVisit` | Refuse a signup by email and password, or a guest account, without a visit or with one that was used before. Default `true`. For emails that must be confirmed (`requireEmailVerification`) it is `false`, because then the email is the proof |
| `userFields` | What to save with the new user: `({ needsProof }) => ({ needsProof })`. Declare each field under `user.additionalFields` |
| `maxAge`, `timeout`, `onError` | As in `checkVisit` |

- A short password or a taken email uses no visit up.
- When we are down, or the visits of your plan are used up, the signup goes on.
- A refused signup gets a `403` with the code `VISIT_BLOCKED` or `VISIT_MISSING`. With `requireEmailVerification`, Better Auth 1.7 answers it like any other signup, so that nobody learns which emails have an account. It makes no account and sends no email.
- Signups with a one-time code are checked too when the page sends the header. Google and the like send people back by a link, without it. For those, call `identify({ linkedId: user.id })` on the first page after the sign-in.

Works with Better Auth 1.2 and later.

## Guard a route in Hono

For whatever costs you money: a free trial, an AI answer, a text message.

```typescript
import { visitGuard } from '@fingerprintiq/server/hono';

app.post('/api/trial', visitGuard({ secretKey, use: 'trial' }), (c) => {
  const { visit } = c.get('visitCheck');
  return c.json({ visitorId: visit?.visitorId });
});
```

It reads the `requestId` from the header `x-fingerprintiq-request-id`. Bots, rules that block, and requests without a fresh visit get a `403`. Pass `requireVisit: false` to let the last ones through and ask them for proof yourself.

## Identify through your own domain

Serves the browser SDK's calls from a path on your site, so ad blockers let them pass and Safari keeps the visitor token for up to 400 days.

```typescript
// Next.js: app/visit/[...path]/route.ts
import { createProxy } from '@fingerprintiq/server/proxy';

export const POST = createProxy({ secretKey: process.env.FINGERPRINTIQ_SECRET_KEY! });
```

In the page, set `endpoint: '/visit'`. Express, Hono, Cloudflare Workers and other hosts are in [the guide](https://docs.fingerprintiq.com/guides/own-domain).

## Verify webhooks

```typescript
import { verifyWebhook } from '@fingerprintiq/server';

const event = verifyWebhook({
  body: await request.text(), // the raw body
  headers: request.headers,
  secret: process.env.FIQ_WEBHOOK_SECRET!,
});
```

Throws `WebhookVerificationError` if the signature is wrong or the request is more than 5 minutes old. Needs Node.js, or `nodejs_compat` on Cloudflare Workers. See the [webhook docs](https://docs.fingerprintiq.com/api/webhooks).

## Quick Start (Express)

```typescript
import express from 'express';
import { sentinel } from '@fingerprintiq/server/express';

const app = express();
app.use(sentinel({
  apiKey: 'fiq_live_...',
  onResult: (caller, request) => {
    console.log(caller.callerType, new URL(request.url).pathname);
  },
}));

app.get('/api/data', (req, res) => {
  res.json({ ok: true });
});
```

By default, middleware runs in background mode so FingerprintIQ never adds network latency to the customer request path. Use blocking mode only when you need the result before returning a response.

The key must have **Sentinel** ticked under API Keys in the dashboard. When our API refuses the key, your requests go on and one warning in the log says why. Pass `onError: (error, request) => {}` to handle errors yourself.

## Performance Controls

Sentinel is optimized for background collection. Common noisy endpoints such as `/health`, `/api/health`, `/api/auth/ok`, and OpenAPI JSON are sent as aggregate-only events by default, so dashboards still show volume without storing a raw request row for every poll.

```typescript
app.use('/api/*', sentinel({
  apiKey: 'fiq_live_...',
  mode: 'background',        // default
  timeout: 750,              // aborts the background call quickly
  rawSampleRate: 0.25,       // store raw request rows for 25% of non-noisy traffic
  aggregateOnlyPaths: [
    '/api/widgets',
    /^\/api\/status\//,
  ],
  ignorePaths: [
    '/api/internal/heartbeat',
  ],
}));
```

- `sampleRate` controls how often the middleware calls FingerprintIQ at all.
- `rawSampleRate` keeps aggregate stats for every inspected request but samples raw request logs.
- `aggregateOnly` or `aggregateOnlyPaths` keeps dashboards live while minimizing D1 writes.
- `ignorePaths` skips FingerprintIQ entirely for routes you never want measured.

## Blocking Mode

```typescript
app.use('/protected/*', sentinel({
  apiKey: 'fiq_live_...',
  mode: 'blocking',
  timeout: 1000,
}));

app.get('/protected/data', (c) => {
  const caller = c.get('sentinel');
  // An agent that is not who it says, or a script that drives a browser
  if (caller?.agent?.contradicted || caller?.callerType === 'BROWSER_AUTOMATED') {
    return c.json({ error: 'blocked' }, 403);
  }
  return c.json({ ok: true });
});
```

Never refuse all of `BOT_SCRAPER`: Googlebot and the link previews of Slack are in it.

Both middlewares share the same classification engine. Background mode keeps API handlers fast; blocking mode sets `c.get('sentinel')` / `req.sentinel` for inline enforcement.

## Verified Agents

`agent` says which known agent, crawler, SDK or CLI the request claims to be, and whether that claim is proven.

```typescript
const { agent } = result;

if (agent?.contradicted) {
  // Says it is Claude-Agent, for example, but a signature or Anthropic's own IP list disproves it.
} else if (agent?.verified) {
  // Proven by signature or by the operator's published IP list.
  console.log(agent.operator, agent.name, agent.purpose); // "OpenAI" "GPTBot" "training"
} else if (agent) {
  // Only a claim. Anyone can send this user agent.
  console.log(agent.reason); // "ip_outside_published_ranges"
}
```

`agent.identity` has the same answer in one word: `signed`, `ip_verified`, `declared` or `contradicted`. `agent.summary` explains it in a sentence, and `agent.evidence` lists what was checked. All reasons are in the [Sentinel guide](https://docs.fingerprintiq.com/guides/verified-agents#reasons).

| `verification` | What was checked |
|------|-------------|
| `signature` | A [Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/) signature (Ed25519), against the key the agent publishes on its own domain |
| `ip_range` | The caller's IP is in the list the operator publishes for that agent |
| `null` | Nothing is proven. `reason` says why |

`purpose` is `training`, `search`, `user_action`, `preview`, `seo`, `ads`, `framework`, `sdk` or `cli`. It is `null` for a signed agent we have no record of. In that case `name` is the domain that signed: the signature proves who sent the request, not that they are friendly.

Two options affect verification:

- `authority`: the public host callers use, such as `api.example.com`. Set it if a proxy rewrites `Host`, or real signed agents will show up as `contradicted`. Also set it if your server accepts any `Host`, because otherwise a signature made for another site can be replayed to you.
- `clientIp`: a function that returns the caller's IP from a source callers cannot forge. IP lists are only checked when this is known. On Cloudflare Workers it is automatic. In Express it is automatic when `trust proxy` names your proxies (not `true`). It must be the caller's own address: if it returns your proxy's, real agents can show up as `contradicted`.

Limits: a signature that carries a nonce is accepted from one address only. One without a nonce can be reused until it expires. A signature that covers the query string is only checked when the URL has none, because the query string is never sent to us. Only Ed25519 signatures are supported.

## What Is Sent

Sentinel fingerprints which headers a request carries, so every header **name** is sent. Values are replaced with `[redacted]` before they leave your server, except these: `user-agent`, `host`, `cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`, `cf-ipcountry`, `cf-ja4`, `signature`, `signature-input`, `signature-agent` and `content-digest`. The method and path are sent; the query string and body are not. In the path, IDs are replaced with `:id`, and reset links, invites, sign-in tokens and email addresses with `[redacted]`, unless the caller's signature covers the path.

Versions before 0.5.0 sent every header value, including `Cookie` and `Authorization`. Versions before 0.5.1 sent the path as it was. Please upgrade.

## Programmatic Usage

```typescript
import { createSentinel } from '@fingerprintiq/server';

const sentinel = createSentinel({ apiKey: 'fiq_live_...' });

const result = await sentinel.inspect(request);
if (result) {
  console.log(result.callerType);       // "AI_AGENT"
  console.log(result.callerConfidence); // 0.85
}
```

## Caller Types

| Type | Description |
|------|-------------|
| `BROWSER_HUMAN` | Looks like an ordinary browser |
| `BROWSER_AUTOMATED` | Automated browser (Puppeteer, Playwright) |
| `AI_AGENT` | AI agent acting for a user (ChatGPT-User, Claude-User), an agent framework, or any request with a valid agent signature |
| `CLI_TOOL` | Command-line tool (curl, httpie, wget) |
| `SDK_CLIENT` | Server-side SDK (python-requests, node-fetch, Go net/http) |
| `BOT_SCRAPER` | Crawler, link-preview bot or scraper |
| `UNKNOWN` | Insufficient signals to classify |

## Classification Details

```typescript
interface SentinelResult {
  callerId: string;
  callerType: CallerType;
  callerConfidence: number;
  classification: {
    category: CallerType;
    subcategory: string | null;
    framework: string | null;   // "langchain", "crewai", etc.
    runtime: string | null;     // "python", "node", "go", etc.
    library: string | null;     // "requests", "httpx", "curl", etc.
  };
  fingerprint: {
    hash: string;
    ja4: string | null;
    uaMismatch: boolean;
    likelyBrowser: boolean;
    isDatacenter: boolean;
  };
  agent?: {
    name: string;                // "GPTBot"
    operator: string;            // "OpenAI"
    purpose: AgentPurpose | null;
    verified: boolean;
    verification: 'signature' | 'ip_range' | null;
    contradicted: boolean;
    reason: string | null;
    identity?: 'signed' | 'ip_verified' | 'declared' | 'contradicted';
    summary?: string;
    evidence?: AgentEvidence;
  } | null;
}
```

## Sibling Packages

| Package | Purpose |
|---------|---------|
| [`@fingerprintiq/js`](https://www.npmjs.com/package/@fingerprintiq/js) | Browser fingerprinting |
| [`@fingerprintiq/server`](https://www.npmjs.com/package/@fingerprintiq/server) | Server-side caller classification (this package) |
| [`@fingerprintiq/pulse`](https://www.npmjs.com/package/@fingerprintiq/pulse) | CLI usage analytics and machine fingerprinting |
| [`fingerprintiq`](https://pypi.org/project/fingerprintiq/) (PyPI) | Python SDK — Identify, Sentinel, Pulse |

## Contributing

This repo is a **read-only public mirror**. The master copy lives in the private FingerprintIQ monorepo and is synced here on every push to `main`. Please [file issues](https://github.com/fingerprintiq/server/issues) rather than PRs.

## License

MIT
