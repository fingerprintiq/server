import { describe, expect, it } from "vitest";
import { maskPath } from "../paths";
import cases from "./paths.json";

describe("maskPath", () => {
  it.each(Object.entries(cases))("%s", (path, masked) => {
    expect(maskPath(path)).toBe(masked);
    // The API masks again on arrival, which must change nothing.
    expect(maskPath(masked)).toBe(masked);
  });

  it("stays fast on hostile input", () => {
    const started = performance.now();
    maskPath(`/reset/${"a-".repeat(50_000)}!`);
    maskPath(`/${"aB".repeat(50_000)}!`);
    expect(performance.now() - started).toBeLessThan(500);
  });
});
