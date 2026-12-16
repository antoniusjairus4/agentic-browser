import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { validate } from "../index.js";

const INVALID_V03_URL = new URL("../../fixtures/invalid/V03.network.json", import.meta.url);

describe("V03 — top-level tools[] present and non-empty", () => {
  it("reports V03 on fixtures/invalid/V03.network.json", () => {
    const raw = readFileSync(INVALID_V03_URL, "utf8");
    const issues = validate(raw);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      ruleId: "V03",
      severity: "error",
      path: "$.tools",
    });
  });

  it("reports V03 when tools is missing or not an array", () => {
    for (const badTools of [undefined, null, {}, "agent"]) {
      const payload: Record<string, unknown> = {
        metadata: { description: "Valid description" },
      };
      if (badTools !== undefined) {
        payload["tools"] = badTools;
      }
      const issues = validate(payload);
      expect(issues).toHaveLength(1);
      expect(issues[0]?.ruleId).toBe("V03");
      expect(issues[0]?.path).toBe("$.tools");
    }
  });
});
