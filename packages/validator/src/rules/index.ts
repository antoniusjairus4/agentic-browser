import type { Rule } from "../types.js";
import { v01JsonAndSizeRule } from "./v01-json-and-size.js";
import { v02MetadataDescriptionRule } from "./v02-metadata-description.js";
import { v03ToolsNonEmptyRule } from "./v03-tools-non-empty.js";
import { v04UniqueAgentNamesRule } from "./v04-unique-agent-names.js";

export {
  v01JsonAndSizeRule,
  v02MetadataDescriptionRule,
  v03ToolsNonEmptyRule,
  v04UniqueAgentNamesRule,
};

/**
 * Ordered list of active built-in rules.
 * Later rules (V05-V08 and security rules V16-V19) plug in here without changing engine.ts.
 */
export const BUILTIN_RULES: readonly Rule[] = [
  v01JsonAndSizeRule,
  v02MetadataDescriptionRule,
  v03ToolsNonEmptyRule,
  v04UniqueAgentNamesRule,
];
