/**
 * Shared validator output contract for UI, AI Architect, exporter, and CLI checks.
 */

export type ValidationSeverity = "error" | "warning";

export interface ValidationIssue {
  ruleId: string;
  severity: ValidationSeverity;
  /** JSONPath-style location, e.g. "$" or "$.tools[0].name" */
  path: string;
  message: string;
  suggestion: string;
}
