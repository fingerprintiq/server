import { betterAuth } from 'better-auth';
import { emailOTP } from 'better-auth/plugins';
import { fingerprintiq } from '@fingerprintiq/server/better-auth';

export interface Env {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  FINGERPRINTIQ_SECRET_KEY: string;
}

export function createAuth(env: Env, baseURL: string) {
  if (!env.BETTER_AUTH_SECRET) throw new Error('Set BETTER_AUTH_SECRET first. The readme says how.');

  return betterAuth({
    baseURL,
    secret: env.BETTER_AUTH_SECRET,
    database: env.DB,
    emailAndPassword: { enabled: true },
    user: {
      additionalFields: {
        needsProof: { type: 'boolean', required: false, input: false },
      },
    },
    plugins: [
      emailOTP({
        async sendVerificationOTP({ email, otp }) {
          // Send an email here.
          console.log(`The code for ${email} is ${otp}`);
        },
      }),
      fingerprintiq({
        secretKey: env.FINGERPRINTIQ_SECRET_KEY,
        requireVisit: false, // without a visit, the email code is the proof
        userFields: ({ needsProof }) => ({ needsProof }),
      }),
    ],
  });
}
