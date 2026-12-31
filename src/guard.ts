import { canIdentify, type VisitCheck, type VisitOptions } from "./visits";

/** The page sends its `requestId` in this header. */
export const REQUEST_ID_HEADER = "x-fingerprintiq-request-id";

export interface Refusal {
  code: "VISIT_BLOCKED" | "VISIT_MISSING";
  message: string;
}

/** What to answer, or a `refusal` of null to go on. It never says what gave somebody away, and refuses nobody because of us. */
export async function decide(check: VisitCheck, requireVisit: boolean, options: VisitOptions): Promise<{ check: VisitCheck; refusal: Refusal | null }> {
  if (check.isBlocked) return { check, refusal: { code: "VISIT_BLOCKED", message: "We could not complete this request." } };
  if (!requireVisit || check.visit || check.problem === "unavailable") return { check, refusal: null };
  // Nobody has a visit when we gave out none, or could not save it.
  const mayBeUs = check.problem === "missing" || check.problem === "unknown";
  if (mayBeUs && !(await canIdentify(options))) return { check: { ...check, problem: "unavailable" }, refusal: null };
  return { check, refusal: { code: "VISIT_MISSING", message: "We could not check this browser. Turn off your ad blocker for this page, reload it and try again." } };
}
