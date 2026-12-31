// Writes .dev.vars once: the test key, and a secret of your own for the sessions.
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const lines = [
  '# This key works for everybody, without an account. Your own is on https://fingerprintiq.com/dashboard/api-keys',
  'FINGERPRINTIQ_SECRET_KEY=fiq_secret_test',
  `BETTER_AUTH_SECRET=${randomBytes(32).toString('hex')}`,
];
try {
  writeFileSync('.dev.vars', `${lines.join('\n')}\n`, { flag: 'wx' });
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
}
