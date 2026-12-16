import type { ValidationIssue } from "@evloid/schema";
import { checkUtf8ByteLimit, isPlainObject } from "../guards.js";
import { ROOT_PATH } from "../json-path.js";
import type { Rule, RuleContext } from "../types.js";

function sizeIssue(byteLength: number, maxBytes: number): ValidationIssue {
  return {
    ruleId: "V01",
    severity: "error",
    path: ROOT_PATH,
    message: `Network JSON size (${String(byteLength)} bytes) exceeds the ${String(maxBytes)}-byte limit.`,
    suggestion: `Reduce instruction length, unused fields, or embedded data so the network stays under ${String(maxBytes)} bytes.`,
  };
}

function nonObjectRootIssue(): ValidationIssue {
  return {
    ruleId: "V01",
    severity: "error",
    path: ROOT_PATH,
    message: "Network definition root must be a JSON object.",
    suggestion:
      'Wrap the network definition in a top-level JSON object with "metadata" and "tools".',
  };
}

export const v01JsonAndSizeRule: Rule = {
  id: "V01",
  severity: "error",
  description: "Input must be valid JSON representing a top-level object within the size limit.",
  check(ctx: RuleContext): ValidationIssue[] {
    const { raw, value, options } = ctx;

    if (raw !== undefined) {
      const size = checkUtf8ByteLimit(raw, options.maxBytes);
      if (size.exceeded) {
        return [sizeIssue(size.byteLength, options.maxBytes)];
      }

      let parsed: unknown = value;
      if (parsed === undefined) {
        try {
          parsed = JSON.parse(raw);
        } catch {
          return [
            {
              ruleId: "V01",
              severity: "error",
              path: ROOT_PATH,
              message: "Input is not valid JSON.",
              suggestion:
                "Fix JSON syntax errors (check quotes, commas, and matching brackets/braces) before validating.",
            },
          ];
        }
      }

      if (!isPlainObject(parsed)) {
        return [nonObjectRootIssue()];
      }
      return [];
    }

    if (!isPlainObject(value)) {
      return [nonObjectRootIssue()];
    }

    let serialized: string | undefined;
    try {
      serialized = JSON.stringify(value);
    } catch {
      return [
        {
          ruleId: "V01",
          severity: "error",
          path: ROOT_PATH,
          message:
            "Network input could not be serialized as valid JSON (circular reference, non-JSON value, or excessive nesting).",
          suggestion:
            "Pass a plain JSON-serializable object without circular references or extreme nesting.",
        },
      ];
    }

    if (typeof serialized !== "string") {
      return [nonObjectRootIssue()];
    }

    const size = checkUtf8ByteLimit(serialized, options.maxBytes);
    if (size.exceeded) {
      return [sizeIssue(size.byteLength, options.maxBytes)];
    }

    return [];
  },
};
