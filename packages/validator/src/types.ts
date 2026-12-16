import type { ValidationIssue, ValidationSeverity } from "@evloid/schema";

/**
 * Default maximum serialized network JSON size: 256 KiB (262,144 bytes).
 * Large enough for multi-agent networks with full JSON Schemas while preventing
 * oversized or denial-of-service browser payloads.
 * TODO(verify): confirm final default byte cap with team (MVP spec sets no fixed byte limit).
 */
export const DEFAULT_MAX_BYTES = 256 * 1024;

export interface ValidateOptions {
  frontMan?: string;
  maxBytes?: number;
}

export interface ResolvedValidateOptions {
  frontMan?: string;
  maxBytes: number;
}

export interface RuleContext {
  raw?: string;
  value: unknown;
  options: ResolvedValidateOptions;
}

export interface Rule {
  id: string;
  severity: ValidationSeverity;
  description: string;
  check: (ctx: RuleContext) => ValidationIssue[];
}
