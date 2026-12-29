import { Hono } from 'hono';
import { checkVisit } from '@fingerprintiq/server';
import { createProxy } from '@fingerprintiq/server/proxy';

const app = new Hono<{ Bindings: { FINGERPRINTIQ_SECRET_KEY?: string } }>();

// Without a key of your own, the test key. It knows the test visitors only.
const secretKeyOf = (env: { FINGERPRINTIQ_SECRET_KEY?: string }) => env.FINGERPRINTIQ_SECRET_KEY ?? 'fiq_secret_test';

// Visits go through your own site, so ad blockers let them pass.
app.post('/visit/*', (c) => createProxy({ secretKey: secretKeyOf(c.env) })(c.req.raw));

app.post('/api/signup', async (c) => {
  const { email, requestId } = await c.req.json<{ email: string; requestId?: string }>();

  const { visit, isBlocked, needsProof } = await checkVisit(requestId, { secretKey: secretKeyOf(c.env), use: 'signup' });
  if (isBlocked) return c.json({ message: 'We could not create this account.' }, 403);

  // Create the account for `email` here. Then: if (visit) await linkVisit(visit.requestId, accountId, …)
  if (needsProof) {
    // Email them a link. The account stays closed until they open it.
    return c.json({ message: 'Check your email to finish.' });
  }
  return c.json({ message: 'Welcome!' });
});

export default app;
