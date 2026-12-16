import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { validate } from "../index.js";

const INVALID_V04_URL = new URL("../../fixtures/invalid/V04.network.json", import.meta.url);

describe("V04 — agent names present and unique", () => {
  it("reports V04 on fixtures/invalid/V04.network.json", () => {
    const raw = readFileSync(INVALID_V04_URL, "utf8");
    const issues = validate(raw);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      ruleId: "V04",
      severity: "error",
      path: "$.tools[1].name",
    });
  });

  it("treats whitespace-padded names as duplicates matching nsDeploy normalization", () => {
    const issues = validate({
      metadata: { description: "Admissions guide" },
      tools: [
        { name: "fee_agent", function: { description: "d1" }, instructions: "i1" },
        { name: "  fee_agent  ", function: { description: "d2" }, instructions: "i2" },
      ],
    });
    expect(issues).toHaveLength(1);
    expect(issues[0]?.ruleId).toBe("V04");
    expect(issues[0]?.path).toBe("$.tools[1].name");
  });

  it("flags non-object tool entries and missing or blank agent names", () => {
    const issues = validate({
      metadata: { description: "Admissions guide" },
      tools: ["not_an_object", { name: "   " }, {}],
    });
    expect(issues.map((i) => `${i.ruleId}@${i.path}`)).toEqual([
      "V04@$.tools[0]",
      "V04@$.tools[1].name",
      "V04@$.tools[2].name",
    ]);
  });

  it("handles Object.prototype property names (__proto__, constructor, toString) safely", () => {
    const distinctProtoNames = validate({
      metadata: { description: "Prototype key check" },
      tools: [
        { name: "__proto__", function: { description: "d" }, instructions: "i" },
        { name: "constructor", function: { description: "d" }, instructions: "i" },
        { name: "toString", function: { description: "d" }, instructions: "i" },
      ],
    });
    expect(distinctProtoNames).toEqual([]);

    const duplicateProtoName = validate({
      metadata: { description: "Duplicate __proto__ name" },
      tools: [
        { name: "__proto__", function: { description: "d1" }, instructions: "i1" },
        { name: "__proto__", function: { description: "d2" }, instructions: "i2" },
      ],
    });
    expect(duplicateProtoName).toHaveLength(1);
    expect(duplicateProtoName[0]?.ruleId).toBe("V04");
    expect(duplicateProtoName[0]?.path).toBe("$.tools[1].name");
  });
});
