import type { ValidationIssue } from "@evloid/schema";
import { getOwn, isPlainObject } from "../guards.js";
import { jsonPath } from "../json-path.js";
import type { Rule, RuleContext } from "../types.js";

export const v04UniqueAgentNamesRule: Rule = {
  id: "V04",
  severity: "error",
  description: "Every agent in top-level tools[] must have a non-empty, unique name.",
  check(ctx: RuleContext): ValidationIssue[] {
    if (!isPlainObject(ctx.value)) {
      return [];
    }

    const tools = getOwn(ctx.value, "tools");
    if (!Array.isArray(tools) || tools.length === 0) {
      return [];
    }

    const issues: ValidationIssue[] = [];
    // Use Map rather than a plain object so names like "__proto__" or "constructor"
    // never collide with Object.prototype properties.
    const seenByName = new Map<string, number>();

    for (let i = 0; i < tools.length; i += 1) {
      const entry: unknown = tools[i];
      if (!isPlainObject(entry)) {
        issues.push({
          ruleId: "V04",
          severity: "error",
          path: jsonPath("tools", i),
          message: 'Each entry in "tools" must be an agent object.',
          suggestion:
            'Replace this entry with an agent object containing "name", "function", and "instructions".',
        });
        continue;
      }

      const rawName = getOwn(entry, "name");
      if (typeof rawName !== "string" || rawName.trim().length === 0) {
        issues.push({
          ruleId: "V04",
          severity: "error",
          path: jsonPath("tools", i, "name"),
          message: 'Every agent in "tools" must have a non-empty string "name".',
          suggestion: 'Set "name" to a unique identifier such as "admission_coordinator".',
        });
        continue;
      }

      // nsDeploy kernel.js trims agent names during normalization, so "foo" and " foo " collide.
      const normalizedName = rawName.trim();
      const firstIndex = seenByName.get(normalizedName);
      if (firstIndex !== undefined) {
        issues.push({
          ruleId: "V04",
          severity: "error",
          path: jsonPath("tools", i, "name"),
          message: `Duplicate agent name "${normalizedName}" (already defined at ${jsonPath("tools", firstIndex, "name")}).`,
          suggestion: `Rename or remove the duplicate "${normalizedName}" agent so every entry in "tools" has a unique name.`,
        });
      } else {
        seenByName.set(normalizedName, i);
      }
    }

    return issues;
  },
};
