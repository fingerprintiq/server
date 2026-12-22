export const REDACTED = "[redacted]";

// The only header values that leave your server. Sentinel fingerprints which
// header names are present, so the rest are sent by name with "[redacted]".
const SENT_VALUES = new Set([
  "user-agent",
  "host",
  // Caller network
  "cf-connecting-ip",
  "x-real-ip",
  "x-forwarded-for",
  "cf-ipcountry",
  "cf-ja4",
  // Web Bot Auth
  "signature",
  "signature-input",
  "signature-agent",
  "content-digest",
]);

export function redactHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, name) => {
    result[name] = SENT_VALUES.has(name.toLowerCase()) ? value : REDACTED;
  });
  return result;
}
