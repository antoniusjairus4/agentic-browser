import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_MAX_BYTES, validate } from "../index.js";

const INVALID_V01_URL = new URL("../../fixtures/invalid/V01.txt", import.meta.url);

describe("V01 — valid JSON object under size limit", () => {
  it("reports V01 on the malformed JSON fixture (fixtures/invalid/V01.txt)", () => {
    const raw = readFileSync(INVALID_V01_URL, "utf8");
    const issues = validate(raw);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      ruleId: "V01",
      severity: "error",
      path: "$",
    });
  });

  it("exposes a documented 256 KiB default size cap", () => {
    expect(DEFAULT_MAX_BYTES).toBe(256 * 1024);
  });

  it("rejects raw strings and parsed objects exceeding maxBytes (including multi-byte UTF-8)", () => {
    const validSmall = JSON.stringify({
      metadata: { description: "ok" },
      tools: [{ name: "a", function: { description: "d" }, instructions: "i" }],
    });
    expect(validate(validSmall, { maxBytes: 500 })).toEqual([]);

    const overRaw = validate(validSmall, { maxBytes: 20 });
    expect(overRaw.map((i) => i.ruleId)).toEqual(["V01"]);

    // 10 multi-byte "₹" characters = 30 UTF-8 bytes in JSON
    const multiByte = JSON.stringify({
      metadata: { description: "₹₹₹₹₹₹₹₹₹₹" },
      tools: [{ name: "a", function: { description: "d" }, instructions: "i" }],
    });
    const charLength = multiByte.length;
    const utf8Bytes = new TextEncoder().encode(multiByte).byteLength;
    expect(utf8Bytes).toBeGreaterThan(charLength);

    const multiByteIssues = validate(multiByte, { maxBytes: charLength });
    expect(multiByteIssues[0]?.ruleId).toBe("V01");

    const parsedObj = JSON.parse(validSmall) as unknown;
    const overObj = validate(parsedObj, { maxBytes: 20 });
    expect(overObj[0]?.ruleId).toBe("V01");
  });

  it("rejects non-object JSON roots (null, arrays, numbers, strings)", () => {
    for (const invalidRoot of ["null", "[]", "123", '"hello"', null, [], 123]) {
      const issues = validate(invalidRoot);
      expect(issues).toHaveLength(1);
      expect(issues[0]?.ruleId).toBe("V01");
      expect(issues[0]?.path).toBe("$");
    }
  });
});
