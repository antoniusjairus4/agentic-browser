import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { validate } from "../index.js";

const INVALID_V02_URL = new URL("../../fixtures/invalid/V02.network.json", import.meta.url);

describe("V02 — metadata.description present and non-empty", () => {
  it("reports V02 on fixtures/invalid/V02.network.json", () => {
    const raw = readFileSync(INVALID_V02_URL, "utf8");
    const issues = validate(raw);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      ruleId: "V02",
      severity: "error",
      path: "$.metadata.description",
    });
  });

  it("reports $.metadata when metadata is missing or not a plain object", () => {
    const baseTools = [{ name: "a", function: { description: "d" }, instructions: "i" }];
    for (const badMeta of [undefined, null, "text", []]) {
      const payload: Record<string, unknown> = { tools: baseTools };
      if (badMeta !== undefined) {
        payload["metadata"] = badMeta;
      }
      const issues = validate(payload);
      expect(issues).toHaveLength(1);
      expect(issues[0]?.ruleId).toBe("V02");
      expect(issues[0]?.path).toBe("$.metadata");
    }
  });

  it("ignores inherited prototype properties for metadata", () => {
    const proto = { metadata: { description: "Inherited from prototype" } };
    const instance = Object.assign(Object.create(proto) as Record<string, unknown>, {
      tools: [{ name: "a", function: { description: "d" }, instructions: "i" }],
    });
    // Non-plain prototype is rejected by V01; plain object with inherited description on metadata is rejected by V02:
    const metaInstance = Object.create({ description: "Inherited" }) as Record<string, unknown>;
    expect(validate(instance)[0]?.ruleId).toBe("V01");
    expect(
      validate({
        metadata: metaInstance,
        tools: [{ name: "a", function: { description: "d" }, instructions: "i" }],
      })[0]?.ruleId,
    ).toBe("V02");
  });
});
