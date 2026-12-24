import { REDACTED } from "./headers";

// Removes secrets and IDs from a path before it leaves your server. The API does
// the same to what it stores: keep in step with src/lib/mask-secrets.ts,
// src/lib/sentinel/store.ts and packages/python/.../sentinel/_paths.py. All four
// are tested against the same cases (paths.json).

const JWT = /^eyJ[\w-]{5,}\.[\w.-]*$/;
const EMAIL = /^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i;
const PUBLIC_ADDRESS = /^0x[0-9a-f]{40}$/i;
/** The segment after one of these is usually a one-time code. */
const SECRET_PARENT = /(?:^|[-_])(?:token|reset|invit(?:e|es|ation|ations)|verify|verification|confirm|confirmation|unsubscribe|magic|activate|activation|password)(?:[-_]|$)/i;
/** "step-2", "powerloom-v2": words, not a code. */
const SLUG = /^[a-z]+(?:[-_](?:[a-z]+|v?\d{1,4}))*$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const PREFIXED_ID = /^(?:prj_|org_|usr_|mon_|evt_|job_)[a-z0-9_-]{10,}$/i;

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function isRandom(value: string): boolean {
  if (SLUG.test(value) || PUBLIC_ADDRESS.test(value)) return false;
  return value.length >= 16 || (value.length >= 6 && /\d/.test(value));
}

function isId(segment: string): boolean {
  if (UUID.test(segment) || PREFIXED_ID.test(segment)) return true;
  if (segment.length >= 18 && /^[a-z0-9_-]+$/i.test(segment) && /\d/.test(segment)) return true;
  // Random letters without a digit.
  return segment.length >= 16 && /^[a-z]+$/i.test(segment) && (segment.match(/[a-z][A-Z]/g)?.length ?? 0) >= 3;
}

export function maskPath(path: string): string {
  const segments = path.split("/");
  return segments.map((segment, i) => {
    if (segment.length < 6) return segment;
    const value = decode(segment);
    if (JWT.test(value) || EMAIL.test(value)) return REDACTED;
    if (i > 0 && SECRET_PARENT.test(segments[i - 1]!) && isRandom(value)) return REDACTED;
    return isId(segment) ? ":id" : segment;
  }).join("/");
}

/** A signature over the path can only be checked against the real one. */
export function signsPath(signatureInput: string | null): boolean {
  return signatureInput !== null && /"@(?:path|target-uri|request-target)"/.test(signatureInput);
}
