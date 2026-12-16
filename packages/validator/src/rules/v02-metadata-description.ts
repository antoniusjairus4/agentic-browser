import type { ValidationIssue } from "@evloid/schema";
import { getOwn, isPlainObject } from "../guards.js";
import { jsonPath } from "../json-path.js";
import type { Rule, RuleContext } from "../types.js";

export const v02MetadataDescriptionRule: Rule = {
  id: "V02",
  severity: "error",
  description: "Network metadata.description must be present and non-empty.",
  check(ctx: RuleContext): ValidationIssue[] {
    if (!isPlainObject(ctx.value)) {
      return [];
    }

    const metadata = getOwn(ctx.value, "metadata");
    if (!isPlainObject(metadata)) {
      return [
        {
          ruleId: "V02",
          severity: "error",
          path: jsonPath("metadata"),
          message: 'Network must include a "metadata" object with a non-empty "description".',
          suggestion:
            'Add a "metadata" object at the root, e.g. { "description": "Short summary of this agent network" }.',
        },
      ];
    }

    const description = getOwn(metadata, "description");
    if (typeof description !== "string" || description.trim().length === 0) {
      return [
        {
          ruleId: "V02",
          severity: "error",
          path: jsonPath("metadata", "description"),
          message: '"metadata.description" must be a non-empty string.',
          suggestion:
            'Set "metadata.description" to a concise summary explaining what visitors can do with this network.',
        },
      ];
    }

    return [];
  },
};
