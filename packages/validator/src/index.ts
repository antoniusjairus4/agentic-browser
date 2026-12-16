import type { ValidationIssue } from "@evloid/schema";
import { createRuleRegistry, RuleRegistry, runValidation } from "./engine.js";
import { BUILTIN_RULES } from "./rules/index.js";
import type { ValidateOptions } from "./types.js";

export const defaultRegistry: RuleRegistry = createRuleRegistry(BUILTIN_RULES);

export function validate(
  input: unknown,
  options?: ValidateOptions,
  registry: RuleRegistry = defaultRegistry,
): ValidationIssue[] {
  return runValidation(input, options, registry);
}

export { createRuleRegistry, RuleRegistry, runValidation };
export { jsonPath, ROOT_PATH } from "./json-path.js";
export {
  BUILTIN_RULES,
  v01JsonAndSizeRule,
  v02MetadataDescriptionRule,
  v03ToolsNonEmptyRule,
  v04UniqueAgentNamesRule,
} from "./rules/index.js";
export {
  DEFAULT_MAX_BYTES,
  type ResolvedValidateOptions,
  type Rule,
  type RuleContext,
  type ValidateOptions,
} from "./types.js";
