import type { BetterAuthPlugin } from "better-auth";
import { APIError } from "better-auth/api";
import { decide, REQUEST_ID_HEADER } from "./guard";
import { checkVisit, linkVisit, type CheckVisitOptions, type Visit, type VisitCheck } from "./visits";

export type { Visit, VisitCheck } from "./visits";

export interface FingerprintIQOptions extends Omit<CheckVisitOptions, "use"> {
  /**
   * Refuse a signup by email and password, or a guest account, when the page
   * sent no visit, or one that was used before. Default: true, except for
   * emails that must be confirmed (`emailAndPassword.requireEmailVerification`),
   * because then the email is the proof.
   */
  requireVisit?: boolean;
  /**
   * Saved with the new user, such as `needsProof` or the visitor ID. Declare
   * each field under `user.additionalFields`.
   */
  userFields?: (check: VisitCheck) => Record<string, unknown>;
}

/** Accounts that you make yourself, or that a company's directory sends, come without a visitor. */
const NO_VISITOR = /^\/(admin|scim)\//;
/** Nobody proves anything here, neither an email nor a phone number. */
const GUEST = "/sign-in/anonymous";

/**
 * Better Auth plugin. Checks the visit when an account is about to be made, so
 * a typo or a taken email uses nothing up, and ties the account to the device
 * afterwards. Your rules can then count: "Accounts on this device".
 *
 * @example
 * ```typescript
 * export const auth = betterAuth({
 *   plugins: [fingerprintiq({ secretKey: process.env.FINGERPRINTIQ_SECRET_KEY! })],
 * });
 * ```
 */
export function fingerprintiq(options: FingerprintIQOptions): BetterAuthPlugin {
  const visits = new WeakMap<object, Visit>();

  return {
    id: "fingerprintiq",
    init: (auth) => ({
      options: {
        databaseHooks: {
          user: {
            create: {
              async before(_user, context) {
                const headers = context?.headers ?? context?.request?.headers;
                const path = context?.path ?? "";
                if (!context || !headers || NO_VISITOR.test(path)) return;

                const isProven = path !== GUEST && auth.options.emailAndPassword?.requireEmailVerification === true;
                // The other ways in have a proof of their own, such as a code. And Google and the like send people
                // back by a link, which carries no header.
                const canRequire = path.startsWith("/sign-up/") || path === GUEST;
                const requireVisit = canRequire && (options.requireVisit ?? !isProven);
                const sent = await checkVisit(new Headers(headers).get(REQUEST_ID_HEADER), { ...options, use: "signup" });
                const { check, refusal } = await decide(sent, requireVisit, options);
                if (refusal) throw new APIError("FORBIDDEN", { ...refusal });

                if (check.visit) visits.set(context, check.visit);
                if (options.userFields) return { data: options.userFields(check) };
              },
              async after(user, context) {
                const visit = context && visits.get(context);
                if (visit) await linkVisit(visit.requestId, user.id, options);
              },
            },
          },
        },
      },
    }),
  };
}
