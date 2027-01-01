# Stop fake signups with a Cloudflare Worker

A signup form that refuses bots, asks for proof when you are not sure, and locks nobody out. It runs without an account at FingerprintIQ.

```bash
npx giget@latest gh:fingerprintiq/server/examples/cloudflare my-app --install
cd my-app
npm run dev
```

Open [localhost:8787](http://localhost:8787), and send the form as a person, a bot, or somebody with an ad blocker. Ctrl+C in the terminal stops it.

| File | What it does |
|---|---|
| `src/page.ts` | Identifies the visitor when they send the form |
| `src/worker.ts` | Asks FingerprintIQ about that visit, and decides. Also passes visits on, so that ad blockers let them through |
| `public/index.html` | The form, and the list of test visitors |

## Use your own keys

Both must be of the same project. Create them under [API keys](https://fingerprintiq.com/dashboard/api-keys).

1. Put the public key into `src/page.ts`.
2. Copy `.dev.vars.example` to `.dev.vars`, and put the secret key there.
3. For the deployed Worker, run `npx wrangler secret put FINGERPRINTIQ_SECRET_KEY`.

Then make the account where `src/worker.ts` says so, and run `npm run deploy`. The [guide](https://docs.fingerprintiq.com/guides/server-side) explains the check.
