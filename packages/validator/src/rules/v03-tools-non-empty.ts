import type { ValidationIssue } from "@evloid/schema";
import { getOwn, isPlainObject } from "../guards.js";
import { jsonPath } from "../json-path.js";
import type { Rule, RuleContext } from "../types.js";

export const v03ToolsNonEmptyRule: Rule = {
  id: "V03",
  severity: "error",
  description: "Top-level tools[] agent list must be present and non-empty.",
  check(ctx: RuleContext): ValidationIssue[] {
    if (!isPlainObject(ctx.value)) {
      return [];
    }

    const tools = getOwn(ctx.value, "tools");
    if (!Array.isArray(tools)) {
      return [
        {
          ruleId: "V03",
          severity: "error",
          path: jsonPath("tools"),
          message: 'Network must define a top-level "tools" array of agents.',
          suggestion: 'Add a top-level "tools" array containing at least one agent definition.',
        },
      ];
    }

    if (tools.length === 0) {
      return [
        {
          ruleId: "V03",
          severity: "error",
          path: jsonPath("tools"),
          message: 'Top-level "tools" array must contain at least one agent.',
          suggestion:
            'Add at least one agent object (with "name", "function", and "instructions") to "tools".',
        },
      ];
    }

    return [];
  },
};
