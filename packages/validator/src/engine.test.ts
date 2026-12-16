import { readFileSync } from "node:fs";
import type { Network, ValidationIssue } from "@evloid/schema";
import { describe, expect, it } from "vitest";
import { createRuleRegistry, jsonPath, ROOT_PATH, type Rule, validate } from "./index.js";

const VALID_FIXTURE_URL = new URL(
  "../fixtures/valid/evloid_admissions.network.json",
  import.meta.url,
);

function deepFreeze<T>(obj: T): T {
  if (obj !== null && typeof obj === "object") {
    Object.freeze(obj);
    for (const key of Object.getOwnPropertyNames(obj)) {
      const child = (obj as Record<string, unknown>)[key];
      deepFreeze(child);
    }
  }
  return obj;
}

describe("jsonPath builder", () => {
  it("builds root, dot, array-index, and bracket-escaped paths", () => {
    expect(jsonPath()).toBe("$");
    expect(ROOT_PATH).toBe("$");
    expect(jsonPath("metadata", "description")).toBe("$.metadata.description");
    expect(jsonPath("tools", 0, "name")).toBe("$.tools[0].name");
    expect(jsonPath("link_labels", "https://peer.example/net")).toBe(
      '$.link_labels["https://peer.example/net"]',
    );
  });
});

describe("validator engine and valid admissions fixture", () => {
  it("produces zero issues on the verbatim evloid_admissions.network.json fixture (raw & parsed)", () => {
    const raw = readFileSync(VALID_FIXTURE_URL, "utf8");
    expect(validate(raw)).toEqual([]);

    const parsed = JSON.parse(raw) as Network;
    expect(validate(parsed)).toEqual([]);
  });

  it("never mutates the caller input and resists prototype pollution", () => {
    const raw = readFileSync(VALID_FIXTURE_URL, "utf8");
    const frozen = deepFreeze(JSON.parse(raw) as unknown);
    expect(validate(frozen)).toEqual([]);

    const payload =
      '{"__proto__":{"pollutedByValidator":true},"metadata":{"description":"ok"},"tools":[{"name":"a","function":{"description":"d"},"instructions":"i"}]}';
    expect(validate(payload)).toEqual([]);
    expect(({} as Record<string, unknown>)["pollutedByValidator"]).toBeUndefined();
  });

  it("orders issues deterministically: registry rule order first, then path", () => {
    const ruleA: Rule = {
      id: "R_FIRST",
      severity: "warning",
      description: "First registered rule",
      check: () => [
        {
          ruleId: "R_FIRST",
          severity: "warning",
          path: "$.tools[2].name",
          message: "second path",
          suggestion: "fix 2",
        },
        {
          ruleId: "R_FIRST",
          severity: "warning",
          path: "$.tools[0].name",
          message: "first path",
          suggestion: "fix 0",
        },
      ],
    };
    const ruleB: Rule = {
      id: "R_SECOND",
      severity: "error",
      description: "Second registered rule",
      check: () => [
        {
          ruleId: "R_SECOND",
          severity: "error",
          path: "$.a",
          message: "earlier path but later rule",
          suggestion: "fix a",
        },
      ],
    };

    const registry = createRuleRegistry([ruleA, ruleB]);
    const issues = validate({}, undefined, registry);
    expect(issues.map((i: ValidationIssue) => `${i.ruleId}@${i.path}`)).toEqual([
      "R_FIRST@$.tools[0].name",
      "R_FIRST@$.tools[2].name",
      "R_SECOND@$.a",
    ]);
  });

  it("rejects duplicate rule IDs when registering into RuleRegistry", () => {
    const dummy: Rule = {
      id: "DUP",
      severity: "error",
      description: "Duplicate test",
      check: () => [],
    };
    const registry = createRuleRegistry([dummy]);
    expect(() => registry.register(dummy)).toThrow(/already registered/);
  });

  it("never throws on null, primitives, arrays, circular, deeply nested, huge, or hostile inputs", () => {
    const circular: Record<string, unknown> = {};
    circular["self"] = circular;

    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 15_000; i += 1) {
      deep = { child: deep };
    }

    const huge = "x".repeat(2 * 1024 * 1024);

    const hostileGetter = {};
    Object.defineProperty(hostileGetter, "metadata", {
      enumerable: true,
      get() {
        throw new Error("getter trap");
      },
    });

    const hostileInputs: unknown[] = [
      null,
      undefined,
      0,
      42,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      true,
      false,
      "",
      "{not valid json",
      [],
      [1, "two", null],
      circular,
      deep,
      huge,
      hostileGetter,
    ];

    for (const sample of hostileInputs) {
      let result: ValidationIssue[] | undefined;
      expect(() => {
        result = validate(sample);
      }).not.toThrow();
      expect(Array.isArray(result)).toBe(true);
      expect((result ?? []).length).toBeGreaterThan(0);
    }

    const throwingRule: Rule = {
      id: "R_THROW",
      severity: "error",
      description: "Throws unexpectedly",
      check: () => {
        throw new Error("unexpected rule crash");
      },
    };
    const issues = validate({}, undefined, createRuleRegistry([throwingRule]));
    expect(issues).toHaveLength(1);
    expect(issues[0]?.ruleId).toBe("R_THROW");
  });
});
