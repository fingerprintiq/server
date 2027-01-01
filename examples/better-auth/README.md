# Better Auth with a free trial that bots do not get

A signup on Cloudflare Workers, with accounts in D1. It refuses bots, asks for a code by email when you are not sure, and locks nobody out. It runs without an account at FingerprintIQ:

```bash
npx giget@latest gh:fingerprintiq/server/examples/better-auth my-app --install
cd my-app
npm run dev
```

Open [localhost:8787](http://localhost:8787), and sign up as a person, a bot, or somebody that your rule asks for proof. The codes are in your terminal. Ctrl+C there stops it.

| File | What it does |
|---|---|
| `src/auth.ts` | Better Auth with our plugin. Here you send the emails |
| `src/worker.ts` | The trial. It waits for the code when `needsProof` is set |
| `src/page.ts` | Identifies the visitor when they sign up |
| `migrations/` | The tables of Better Auth |

## Stop many accounts from one person

Each new account is tied to its device. Under [Rules](https://fingerprintiq.com/dashboard/rules), add: when **Accounts on this device** is more than `3`, **Challenge**. From then on, the trial of such an account waits for the code. This needs your own keys.

## Use your own keys

Both must be of the same project. Create them under [API keys](https://fingerprintiq.com/dashboard/api-keys).

1. Put the public key into `src/page.ts`.
2. Put the secret key into `.dev.vars`. `npm run dev` made that file.

## Put it online

```bash
npm run deploy
npx wrangler secret put BETTER_AUTH_SECRET
npx wrangler secret put FINGERPRINTIQ_SECRET_KEY
```

You need the paid plan of Cloudflare Workers. A signup takes about 0.1 seconds of processor time, because Better Auth hashes the password, and the free plan stops at 0.01.

The first command also makes the database and its tables. For `BETTER_AUTH_SECRET`, take a long random text, such as from `openssl rand -hex 32`. The [guide](https://docs.fingerprintiq.com/guides/better-auth) explains the plugin.
