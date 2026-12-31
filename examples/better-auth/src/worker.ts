import { Hono } from 'hono';
import { createProxy } from '@fingerprintiq/server/proxy';
import { createAuth, type Env } from './auth';

const app = new Hono<{ Bindings: Env }>();
const authOf = (c: { env: Env; req: { url: string } }) => createAuth(c.env, new URL(c.req.url).origin);

// Visits go through your own site, so ad blockers let them pass.
app.post('/visit/*', (c) => createProxy({ secretKey: c.env.FINGERPRINTIQ_SECRET_KEY })(c.req.raw));

app.on(['GET', 'POST'], '/api/auth/*', (c) => authOf(c).handler(c.req.raw));

app.post('/api/trial', async (c) => {
  const session = await authOf(c).api.getSession({ headers: c.req.raw.headers });
  if (!session) return c.json({ error: 'Sign up first.' }, 401);

  const { needsProof, emailVerified } = session.user;
  if (needsProof && !emailVerified) return c.json({ needsCode: true }, 403);

  // Start the trial of `session.user.id` here.
  return c.json({ message: 'Your trial is open.' });
});

export default app;
