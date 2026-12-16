import type { ValidationIssue } from "@evloid/schema";
import { checkUtf8ByteLimit } from "./guards.js";
import { ROOT_PATH } from "./json-path.js";
import {
  DEFAULT_MAX_BYTES,
  type ResolvedValidateOptions,
  type Rule,
  type RuleContext,
  type ValidateOptions,
} from "./types.js";

export class RuleRegistry {
  private readonly rules: Rule[] = [];
  private readonly ids = new Set<string>();

  constructor(initialRules: readonly Rule[] = []) {
    for (const rule of initialRules) {
      this.register(rule);
    }
  }

  register(rule: Rule): this {
    if (this.ids.has(rule.id)) {
      throw new Error(`Rule "${rule.id}" is already registered.`);
    }
    this.ids.add(rule.id);
    this.rules.push(rule);
    return this;
  }

  list(): readonly Rule[] {
    return [...this.rules];
  }
}

export function createRuleRegistry(initialRules: readonly Rule[] = []): RuleRegistry {
  return new RuleRegistry(initialRules);
}

function resolveOptions(options: ValidateOptions | undefined): ResolvedValidateOptions {
  const resolved: ResolvedValidateOptions = {
    maxBytes: DEFAULT_MAX_BYTES,
  };

  if (options === null || options === undefined || typeof options !== "object") {
    return resolved;
  }

  try {
    if (
      typeof options.maxBytes === "number" &&
      Number.isFinite(options.maxBytes) &&
      options.maxBytes >= 0
    ) {
      resolved.maxBytes = Math.floor(options.maxBytes);
    }
    if (typeof options.frontMan === "string") {
      resolved.frontMan = options.frontMan;
    }
  } catch {
    // Ignore hostile option getters; fall back to safe defaults.
  }

  return resolved;
}

function buildContext(input: unknown, options: ResolvedValidateOptions): RuleContext {
  if (typeof input === "string") {
    const size = checkUtf8ByteLimit(input, options.maxBytes);
    if (size.exceeded) {
      return { raw: input, value: undefined, options };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(input);
    } catch {
      parsed = undefined;
    }
    return { raw: input, value: parsed, options };
  }

  return { value: input, options };
}

function comparePaths(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Validates a network definition (raw JSON string or already-parsed value) against all
 * rules in `registry` (defaults to `defaultRegistry`).
 *
 * Guarantees:
 * - Never throws on any input (null, primitives, arrays, circular/deep objects, huge strings).
 * - Never mutates `input` or copies untrusted keys into shared objects.
 * - Returns issues in a deterministic order: registry rule order first, then lexicographical `path`.
 */
export function runValidation(
  input: unknown,
  options: ValidateOptions | undefined,
  registry: RuleRegistry,
): ValidationIssue[] {
  try {
    const resolvedOptions = resolveOptions(options);
    const ctx = buildContext(input, resolvedOptions);
    const allIssues: ValidationIssue[] = [];

    for (const rule of registry.list()) {
      let ruleIssues: ValidationIssue[];
      try {
        ruleIssues = [...rule.check(ctx)];
      } catch {
        ruleIssues = [
          {
            ruleId: rule.id,
            severity: rule.severity,
            path: ROOT_PATH,
            message: `Rule ${rule.id} encountered an unexpected input structure and failed closed.`,
            suggestion: "Ensure the network input is a plain JSON-serializable object.",
          },
        ];
      }

      ruleIssues.sort((left, right) => comparePaths(left.path, right.path));
      allIssues.push(...ruleIssues);
    }

    return allIssues;
  } catch {
    return [
      {
        ruleId: "V01",
        severity: "error",
        path: ROOT_PATH,
        message: "Validator encountered an unexpected input failure and failed closed.",
        suggestion: "Pass a valid JSON string or plain JSON object.",
      },
    ];
  }
}
