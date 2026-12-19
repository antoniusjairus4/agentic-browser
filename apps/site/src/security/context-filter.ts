/**
 * Default-deny, destination-scoped private-context (`sly_data`) filter.
 *
 * Security boundaries and trust assumptions:
 * - Externally supplied `sly_data` MUST be parsed from JSON (plain data objects and
 *   arrays) before entering this module. Standard browser JavaScript cannot detect
 *   arbitrary `Proxy` instances without triggering traps (`getPrototypeOf`, `ownKeys`,
 *   `getOwnPropertyDescriptor`); accordingly, this module does not claim trap-free
 *   inspection of arbitrary `Proxy` objects.
 * - For plain objects and arrays, property descriptors are checked before reading
 *   values so accessor getters/setters and non-enumerable properties are rejected
 *   without being invoked, and supplied data is never executed or evaluated.
 * - Property enumeration is deferred until after an exact `(origin, purpose, direction)`
 *   allowlist rule matches.
 */

import { parseOrigin, type OriginValidationError, type OriginValidationOptions } from "./origin.js";

export type ContextDirection = "to_downstream" | "to_upstream";

export interface ContextFilterRequest {
  readonly destinationUrl: string;
  readonly purpose?: string;
  readonly direction?: ContextDirection;
}

export interface DestinationFieldAllowlist {
  readonly destinationUrl: string;
  readonly allowedFields: readonly string[];
  readonly purpose?: string;
  readonly direction?: ContextDirection;
}

export interface ContextFilterPolicy {
  readonly entries: readonly DestinationFieldAllowlist[];
}

export interface ContextFilterOptions {
  readonly originOptions?: OriginValidationOptions;
  /** Maximum nesting depth from root `sly_data` (1..64, default 16). */
  readonly maxDepth?: number;
  /** Maximum total cloned nodes/values per filter invocation (1..10000, default 1000). */
  readonly maxNodes?: number;
}

export type ContextFilterErrorCode =
  | "INVALID_POLICY"
  | "INVALID_DESTINATION"
  | "INVALID_CONTEXT_INPUT"
  | "WILDCARD_NOT_ALLOWED"
  | "FORBIDDEN_SECRET_FIELD"
  | "PROTOTYPE_POLLUTION_KEY"
  | "UNSAFE_DATA_VALUE"
  | "RESOURCE_LIMIT_EXCEEDED";

export interface ContextFilterError {
  readonly code: ContextFilterErrorCode;
  readonly message: string;
  readonly details?: OriginValidationError;
}

export interface NormalizedDestinationAllowlist {
  readonly origin: string;
  readonly allowedFields: readonly string[];
  readonly purpose?: string;
  readonly direction?: ContextDirection;
}

export interface NormalizedContextFilterPolicy {
  readonly entries: readonly NormalizedDestinationAllowlist[];
}

export type PolicyValidationResult =
  | { readonly ok: true; readonly policy: NormalizedContextFilterPolicy }
  | { readonly ok: false; readonly error: ContextFilterError };

export type ContextFilterResult =
  | {
      readonly ok: true;
      readonly matched: boolean;
      readonly origin: string;
      readonly data: Readonly<Record<string, unknown>>;
      readonly allowedFieldNames: readonly string[];
      readonly releasedFieldNames: readonly string[];
      readonly strippedFieldNames: readonly string[];
    }
  | {
      readonly ok: false;
      readonly matched: false;
      readonly data: Readonly<Record<string, unknown>>;
      readonly allowedFieldNames: readonly string[];
      readonly releasedFieldNames: readonly string[];
      readonly strippedFieldNames: readonly string[];
      readonly error: ContextFilterError;
    };

const DEFAULT_MAX_DEPTH = 16;
const MAX_ALLOWED_DEPTH = 64;
const DEFAULT_MAX_NODES = 1_000;
const MAX_ALLOWED_NODES = 10_000;

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_EXACT_FIELDS: ReadonlySet<string> = new Set([
  "http_headers",
  "httpheaders",
  "headers",
  "authorization",
  "proxy_authorization",
  "cookie",
  "cookies",
  "set_cookie",
  "x_api_key",
  "x_auth_token",
  "api_key",
  "api_keys",
  "apikey",
  "apikeys",
  "byok",
  "byok_key",
  "llm_key",
  "inference_key",
  "secret",
  "secrets",
  "client_secret",
  "password",
  "passwords",
  "passwd",
  "passphrase",
  "token",
  "tokens",
  "access_token",
  "refresh_token",
  "id_token",
  "session_token",
  "auth_token",
  "bearer",
  "jwt",
  "private_key",
  "private_keys",
  "signing_key",
  "encryption_key",
  "master_key",
  "credential",
  "credentials",
  "session_id",
  "sessionid",
]);

const FORBIDDEN_SUFFIXES: readonly string[] = [
  "_cookie",
  "_cookies",
  "_jwt",
  "_byok",
  "_secret",
  "_secrets",
  "_password",
  "_passwd",
  "_passphrase",
  "_token",
  "_api_key",
  "_apikey",
  "_private_key",
  "_signing_key",
  "_encryption_key",
  "_master_key",
  "_credential",
  "_credentials",
  "_auth",
  "_authorization",
];

const FORBIDDEN_PREFIXES: readonly string[] = [
  "secret_",
  "password_",
  "passwd_",
  "passphrase_",
  "credential_",
  "credentials_",
  "authorization_",
  "cookie_",
  "byok_",
  "jwt_",
  "bearer_",
  "api_key_",
  "apikey_",
  "private_key_",
];

const FORBIDDEN_INFIX_TOKENS: ReadonlySet<string> = new Set([
  "secret",
  "secrets",
  "password",
  "passwd",
  "passphrase",
  "apikey",
  "byok",
  "jwt",
  "bearer",
  "credential",
  "credentials",
  "authorization",
  "cookie",
  "cookies",
  "httpheaders",
]);

const FORBIDDEN_INFIX_BIGRAMS: ReadonlySet<string> = new Set([
  "api_key",
  "private_key",
  "signing_key",
  "encryption_key",
  "master_key",
  "llm_key",
  "inference_key",
  "auth_token",
  "access_token",
  "refresh_token",
  "session_token",
  "id_token",
  "csrf_token",
  "http_headers",
  "request_headers",
  "auth_header",
  "set_cookie",
  "session_id",
]);

const EMPTY_DATA: Readonly<Record<string, unknown>> = Object.freeze({});

interface ResourceLimits {
  readonly maxDepth: number;
  readonly maxNodes: number;
}

interface NodeBudget {
  readonly maxNodes: number;
  count: number;
}

function hasControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function normalizeFieldToken(segment: string): string {
  return segment
    .trim()
    .replace(/[-.\s_]+/g, "_")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([a-zA-Z])(\d)/g, (match, ch: string, digit: string, offset: number, full: string) => {
      const prev = offset > 0 ? full[offset - 1] : "";
      if ((ch === "v" || ch === "V") && (offset === 0 || prev === "_")) {
        return match;
      }
      return `${ch}_${digit}`;
    })
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

function stripTrailingNumericTokens(normalized: string): string {
  const parts = normalized.split("_");
  while (parts.length > 1) {
    const last = parts[parts.length - 1];
    if (last !== undefined && /^v?\d+$/.test(last)) {
      parts.pop();
    } else {
      break;
    }
  }
  return parts.join("_");
}

function resolveResourceLimits(
  options: ContextFilterOptions,
): { readonly ok: true; readonly limits: ResourceLimits } | { readonly ok: false; readonly error: ContextFilterError } {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  if (
    typeof maxDepth !== "number" ||
    !Number.isInteger(maxDepth) ||
    maxDepth < 1 ||
    maxDepth > MAX_ALLOWED_DEPTH
  ) {
    return {
      ok: false,
      error: {
        code: "INVALID_POLICY",
        message: `maxDepth must be an integer between 1 and ${MAX_ALLOWED_DEPTH}.`,
      },
    };
  }

  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;
  if (
    typeof maxNodes !== "number" ||
    !Number.isInteger(maxNodes) ||
    maxNodes < 1 ||
    maxNodes > MAX_ALLOWED_NODES
  ) {
    return {
      ok: false,
      error: {
        code: "INVALID_POLICY",
        message: `maxNodes must be an integer between 1 and ${MAX_ALLOWED_NODES}.`,
      },
    };
  }

  return { ok: true, limits: { maxDepth, maxNodes } };
}

/**
 * Returns `true` if the segment is a JavaScript prototype-pollution key.
 */
export function isPrototypePollutionKey(key: string): boolean {
  return PROTOTYPE_POLLUTION_KEYS.has(key);
}

/**
 * Returns `true` if a field segment names `http_headers`, credentials, tokens,
 * cookies, JWTs, BYOK keys, or other secret-bearing fields that must never be exposed.
 */
export function isForbiddenSecretField(fieldSegment: string): boolean {
  const normalized = normalizeFieldToken(fieldSegment);
  if (normalized.length === 0) {
    return false;
  }

  const base = stripTrailingNumericTokens(normalized);
  for (const candidate of new Set([normalized, base])) {
    if (FORBIDDEN_EXACT_FIELDS.has(candidate)) {
      return true;
    }
    for (const suffix of FORBIDDEN_SUFFIXES) {
      if (candidate.endsWith(suffix)) {
        return true;
      }
    }
    for (const prefix of FORBIDDEN_PREFIXES) {
      if (candidate.startsWith(prefix)) {
        return true;
      }
    }

    const tokens = candidate.split("_");
    for (let index = 0; index < tokens.length; index += 1) {
      const token = tokens[index];
      if (token !== undefined && FORBIDDEN_INFIX_TOKENS.has(token)) {
        return true;
      }
      const nextToken = tokens[index + 1];
      if (
        token !== undefined &&
        nextToken !== undefined &&
        FORBIDDEN_INFIX_BIGRAMS.has(`${token}_${nextToken}`)
      ) {
        return true;
      }
    }
  }

  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function failFilter(
  code: ContextFilterErrorCode,
  message: string,
  details?: OriginValidationError,
): ContextFilterResult {
  return {
    ok: false,
    matched: false,
    data: EMPTY_DATA,
    allowedFieldNames: Object.freeze([]),
    releasedFieldNames: Object.freeze([]),
    strippedFieldNames: Object.freeze([]),
    error: {
      code,
      message,
      ...(details !== undefined ? { details } : {}),
    },
  };
}

function validateFieldPath(rawPath: unknown): string | ContextFilterError {
  if (typeof rawPath !== "string") {
    return { code: "INVALID_POLICY", message: "Allowlist field entry must be a string." };
  }
  const trimmed = rawPath.trim();
  if (trimmed.length === 0 || hasControlCharacters(rawPath)) {
    return {
      code: "INVALID_POLICY",
      message: "Allowlist field entry must be non-empty without control characters.",
    };
  }
  if (trimmed.includes("*") || trimmed.includes("?")) {
    return {
      code: "WILDCARD_NOT_ALLOWED",
      message: `Wildcard permissions are not permitted in allowlist field '${trimmed}'.`,
    };
  }

  const segments = trimmed.split(".");
  for (const segment of segments) {
    if (segment.length === 0 || segment !== segment.trim()) {
      return {
        code: "INVALID_POLICY",
        message: `Malformed dotted field path '${trimmed}'.`,
      };
    }
    if (isPrototypePollutionKey(segment)) {
      return {
        code: "PROTOTYPE_POLLUTION_KEY",
        message: `Prototype-pollution key '${segment}' is not permitted in allowlist.`,
      };
    }
    if (isForbiddenSecretField(segment)) {
      return {
        code: "FORBIDDEN_SECRET_FIELD",
        message: `Secret-bearing field '${segment}' cannot be allowlisted.`,
      };
    }
  }

  return trimmed;
}

/**
 * Validates and normalizes a destination-scoped private-context allowlist policy.
 * Fails closed on wildcards, prototype-pollution keys, forbidden secret fields,
 * invalid origins, malformed directions/purposes, invalid resource limits,
 * or duplicate scope entries.
 */
export function validateContextPolicy(
  policy: ContextFilterPolicy,
  options: ContextFilterOptions = {},
): PolicyValidationResult {
  if (!isPlainObject(policy) || !Array.isArray(policy.entries)) {
    return {
      ok: false,
      error: {
        code: "INVALID_POLICY",
        message: "Context filter policy must be a plain object with an entries array.",
      },
    };
  }

  const limitsResult = resolveResourceLimits(options);
  if (!limitsResult.ok) {
    return limitsResult;
  }

  const seenScopeKeys = new Set<string>();
  const normalizedEntries: NormalizedDestinationAllowlist[] = [];

  for (const entry of policy.entries) {
    if (!isPlainObject(entry)) {
      return {
        ok: false,
        error: { code: "INVALID_POLICY", message: "Policy entry must be a plain object." },
      };
    }

    if (typeof entry.destinationUrl !== "string") {
      return {
        ok: false,
        error: {
          code: "INVALID_DESTINATION",
          message: "Policy entry destinationUrl must be a string.",
        },
      };
    }

    const originResult = parseOrigin(entry.destinationUrl, options.originOptions);
    if (!originResult.ok) {
      return {
        ok: false,
        error: {
          code:
            originResult.error.code === "WILDCARD_ORIGIN_NOT_ALLOWED"
              ? "WILDCARD_NOT_ALLOWED"
              : "INVALID_DESTINATION",
          message: originResult.error.message,
          details: originResult.error,
        },
      };
    }

    let normalizedPurpose: string | undefined;
    if (entry.purpose !== undefined) {
      if (
        typeof entry.purpose !== "string" ||
        entry.purpose.trim().length === 0 ||
        hasControlCharacters(entry.purpose)
      ) {
        return {
          ok: false,
          error: {
            code: "INVALID_POLICY",
            message: "Policy entry purpose must be non-empty without control characters.",
          },
        };
      }
      normalizedPurpose = entry.purpose.trim();
    }

    if (
      entry.direction !== undefined &&
      entry.direction !== "to_downstream" &&
      entry.direction !== "to_upstream"
    ) {
      return {
        ok: false,
        error: {
          code: "INVALID_POLICY",
          message: "Policy entry direction must be 'to_downstream' or 'to_upstream'.",
        },
      };
    }

    if (!Array.isArray(entry.allowedFields)) {
      return {
        ok: false,
        error: {
          code: "INVALID_POLICY",
          message: "Policy entry allowedFields must be an array.",
        },
      };
    }

    const dedupedFields = new Set<string>();
    for (const rawField of entry.allowedFields) {
      const validatedField = validateFieldPath(rawField);
      if (typeof validatedField !== "string") {
        return { ok: false, error: validatedField };
      }
      dedupedFields.add(validatedField);
    }

    const scopeKey = JSON.stringify([
      originResult.value.origin,
      normalizedPurpose ?? null,
      entry.direction ?? null,
    ]);
    if (seenScopeKeys.has(scopeKey)) {
      return {
        ok: false,
        error: {
          code: "INVALID_POLICY",
          message: "Duplicate allowlist entry for the same destination, purpose, and direction.",
        },
      };
    }
    seenScopeKeys.add(scopeKey);

    normalizedEntries.push(
      Object.freeze({
        origin: originResult.value.origin,
        allowedFields: Object.freeze(Array.from(dedupedFields).sort()),
        ...(normalizedPurpose !== undefined ? { purpose: normalizedPurpose } : {}),
        ...(entry.direction !== undefined ? { direction: entry.direction } : {}),
      }),
    );
  }

  return {
    ok: true,
    policy: Object.freeze({
      entries: Object.freeze(normalizedEntries),
    }),
  };
}

function consumeNodeBudget(budget: NodeBudget): ContextFilterError | null {
  budget.count += 1;
  if (budget.count > budget.maxNodes) {
    return {
      code: "RESOURCE_LIMIT_EXCEEDED",
      message: `Context value exceeds maximum allowed node count (${budget.maxNodes}).`,
    };
  }
  return null;
}

function safeCloneValue(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>,
  budget: NodeBudget,
  currentPath: string,
  strippedNestedKeys: string[],
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: ContextFilterError } {
  const budgetError = consumeNodeBudget(budget);
  if (budgetError !== null) {
    return { ok: false, error: budgetError };
  }

  if (depth > maxDepth) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_LIMIT_EXCEEDED",
        message: `Context value exceeds maximum allowed nesting depth (${maxDepth}).`,
      },
    };
  }

  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return { ok: true, value };
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_DATA_VALUE",
          message: "Non-finite numbers are not allowed in private context.",
        },
      };
    }
    return { ok: true, value };
  }

  if (typeof value !== "object") {
    return {
      ok: false,
      error: {
        code: "UNSAFE_DATA_VALUE",
        message: `Unsupported private context value type '${typeof value}'.`,
      },
    };
  }

  if (seen.has(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_DATA_VALUE",
        message: "Circular references are not allowed in private context.",
      },
    };
  }

  if (Array.isArray(value)) {
    if (value.length > budget.maxNodes) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          message: `Array length (${value.length}) exceeds maximum allowed node count (${budget.maxNodes}).`,
        },
      };
    }
    seen.add(value);
    const clonedItems: unknown[] = [];
    for (let index = 0; index < value.length; index += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
        seen.delete(value);
        return {
          ok: false,
          error: {
            code: "UNSAFE_DATA_VALUE",
            message: "Accessor properties or sparse holes in arrays are not allowed.",
          },
        };
      }
      const cloned = safeCloneValue(
        desc.value,
        depth + 1,
        maxDepth,
        seen,
        budget,
        `${currentPath}[${index}]`,
        strippedNestedKeys,
      );
      if (!cloned.ok) {
        seen.delete(value);
        return cloned;
      }
      clonedItems.push(cloned.value);
    }
    seen.delete(value);
    return { ok: true, value: clonedItems };
  }

  if (!isPlainObject(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_DATA_VALUE",
        message: "Non-plain object instances are not allowed in private context.",
      },
    };
  }

  seen.add(value);
  const clonedObj: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    const childPath = `${currentPath}.${key}`;
    if (isPrototypePollutionKey(key) || isForbiddenSecretField(key)) {
      strippedNestedKeys.push(childPath);
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "UNSAFE_DATA_VALUE",
          message: `Accessor getter/setter or non-enumerable property on key '${key}' is not permitted.`,
        },
      };
    }
    if (desc.value === undefined) {
      continue;
    }
    const clonedProp = safeCloneValue(
      desc.value,
      depth + 1,
      maxDepth,
      seen,
      budget,
      childPath,
      strippedNestedKeys,
    );
    if (!clonedProp.ok) {
      seen.delete(value);
      return clonedProp;
    }
    Object.defineProperty(clonedObj, key, {
      value: clonedProp.value,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  seen.delete(value);
  return { ok: true, value: clonedObj };
}

function deepFreezeValue(value: unknown): void {
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreezeValue(item);
    }
    if (!Object.isFrozen(value)) {
      Object.freeze(value);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      deepFreezeValue(value[key]);
    }
    if (!Object.isFrozen(value)) {
      Object.freeze(value);
    }
  }
}

function deepFreezePlainObject(obj: Record<string, unknown>): Readonly<Record<string, unknown>> {
  deepFreezeValue(obj);
  return obj;
}

function findMatchingAllowlist(
  entries: readonly NormalizedDestinationAllowlist[],
  origin: string,
  purpose: string | undefined,
  direction: ContextDirection | undefined,
): NormalizedDestinationAllowlist | null {
  for (const entry of entries) {
    if (
      entry.origin === origin &&
      entry.purpose === purpose &&
      entry.direction === direction
    ) {
      return entry;
    }
  }
  return null;
}

function readSafePath(
  root: Record<string, unknown>,
  segments: readonly string[],
  maxDepth: number,
  budget: NodeBudget,
  strippedNestedKeys: string[],
):
  | { readonly ok: true; readonly found: false }
  | { readonly ok: true; readonly found: true; readonly value: unknown }
  | { readonly ok: false; readonly error: ContextFilterError } {
  if (segments.length > maxDepth) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_LIMIT_EXCEEDED",
        message: `Context path exceeds maximum allowed nesting depth (${maxDepth}).`,
      },
    };
  }

  let current: unknown = root;

  for (let index = 0; index < segments.length; index += 1) {
    const budgetError = consumeNodeBudget(budget);
    if (budgetError !== null) {
      return { ok: false, error: budgetError };
    }
    const segment = segments[index];
    if (
      segment === undefined ||
      isPrototypePollutionKey(segment) ||
      isForbiddenSecretField(segment)
    ) {
      return { ok: true, found: false };
    }
    if (!isPlainObject(current)) {
      return { ok: true, found: false };
    }
    if (!Object.prototype.hasOwnProperty.call(current, segment)) {
      return { ok: true, found: false };
    }
    const desc = Object.getOwnPropertyDescriptor(current, segment);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_DATA_VALUE",
          message: `Accessor getter/setter or non-enumerable property on key '${segment}' is not permitted.`,
        },
      };
    }
    current = desc.value;
    if (current === undefined) {
      return { ok: true, found: false };
    }
  }

  const cloned = safeCloneValue(
    current,
    segments.length,
    maxDepth,
    new WeakSet<object>(),
    budget,
    segments.join("."),
    strippedNestedKeys,
  );
  if (!cloned.ok) {
    return cloned;
  }
  return { ok: true, found: true, value: cloned.value };
}

function setSafeNestedPath(
  target: Record<string, unknown>,
  segments: readonly string[],
  value: unknown,
): void {
  let cursor = target;
  for (let index = 0; index < segments.length - 1; index += 1) {
    const segment = segments[index];
    if (segment === undefined) {
      return;
    }
    const existingDesc = Object.getOwnPropertyDescriptor(cursor, segment);
    if (existingDesc && isPlainObject(existingDesc.value)) {
      cursor = existingDesc.value;
    } else {
      const nextObj: Record<string, unknown> = {};
      Object.defineProperty(cursor, segment, {
        value: nextObj,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      cursor = nextObj;
    }
  }

  const leaf = segments[segments.length - 1];
  if (leaf === undefined) {
    return;
  }
  Object.defineProperty(cursor, leaf, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

function collectStrippedFieldNames(
  source: Record<string, unknown>,
  releasedRoot: Record<string, unknown>,
  prefix: string,
  out: Set<string>,
): void {
  for (const key of Object.keys(source)) {
    const path = prefix.length > 0 ? `${prefix}.${key}` : key;
    if (!Object.prototype.hasOwnProperty.call(releasedRoot, key)) {
      out.add(path);
      continue;
    }
    const sourceDesc = Object.getOwnPropertyDescriptor(source, key);
    const releasedDesc = Object.getOwnPropertyDescriptor(releasedRoot, key);
    if (
      sourceDesc &&
      sourceDesc.enumerable &&
      sourceDesc.get === undefined &&
      isPlainObject(sourceDesc.value) &&
      releasedDesc &&
      isPlainObject(releasedDesc.value)
    ) {
      collectStrippedFieldNames(sourceDesc.value, releasedDesc.value, path, out);
    }
  }
}

/**
 * Filters private context (`sly_data`) using default-deny, destination-scoped
 * field allowlists with exact `(origin, purpose, direction)` matching.
 * Defers enumeration until after a matching rule is found, never mutates inputs,
 * rejects wildcards and prototype-pollution keys, strips `http_headers` and
 * secret-bearing fields, and fails closed on malformed policies, destinations,
 * resource limits, or unsafe data.
 */
export function filterPrivateContext(
  slyData: unknown,
  request: ContextFilterRequest,
  policy: ContextFilterPolicy,
  options: ContextFilterOptions = {},
): ContextFilterResult {
  const policyValidation = validateContextPolicy(policy, options);
  if (!policyValidation.ok) {
    return failFilter(
      policyValidation.error.code,
      policyValidation.error.message,
      policyValidation.error.details,
    );
  }

  const limitsResult = resolveResourceLimits(options);
  if (!limitsResult.ok) {
    return failFilter(limitsResult.error.code, limitsResult.error.message);
  }

  if (!isPlainObject(request) || typeof request.destinationUrl !== "string") {
    return failFilter("INVALID_DESTINATION", "Request destinationUrl must be a string.");
  }

  const originResult = parseOrigin(request.destinationUrl, options.originOptions);
  if (!originResult.ok) {
    return failFilter("INVALID_DESTINATION", originResult.error.message, originResult.error);
  }

  let normalizedPurpose: string | undefined;
  if (request.purpose !== undefined) {
    if (
      typeof request.purpose !== "string" ||
      request.purpose.trim().length === 0 ||
      hasControlCharacters(request.purpose)
    ) {
      return failFilter(
        "INVALID_DESTINATION",
        "Request purpose must be non-empty without control characters.",
      );
    }
    normalizedPurpose = request.purpose.trim();
  }

  if (
    request.direction !== undefined &&
    request.direction !== "to_downstream" &&
    request.direction !== "to_upstream"
  ) {
    return failFilter(
      "INVALID_DESTINATION",
      "Request direction must be 'to_downstream' or 'to_upstream'.",
    );
  }

  if (!isPlainObject(slyData)) {
    return failFilter(
      "INVALID_CONTEXT_INPUT",
      "Private context (sly_data) must be a plain object.",
    );
  }

  const matchedRule = findMatchingAllowlist(
    policyValidation.policy.entries,
    originResult.value.origin,
    normalizedPurpose,
    request.direction,
  );

  // Defer input property enumeration until a matching rule authorizes inspection.
  if (!matchedRule) {
    return {
      ok: true,
      matched: false,
      origin: originResult.value.origin,
      data: EMPTY_DATA,
      allowedFieldNames: Object.freeze([]),
      releasedFieldNames: Object.freeze([]),
      strippedFieldNames: Object.freeze([]),
    };
  }

  const filteredMutable: Record<string, unknown> = {};
  const releasedPaths: string[] = [];
  const strippedNestedKeys: string[] = [];
  const budget: NodeBudget = { maxNodes: limitsResult.limits.maxNodes, count: 0 };

  for (const fieldPath of matchedRule.allowedFields) {
    const segments = fieldPath.split(".");
    const readResult = readSafePath(
      slyData,
      segments,
      limitsResult.limits.maxDepth,
      budget,
      strippedNestedKeys,
    );
    if (!readResult.ok) {
      return failFilter(readResult.error.code, readResult.error.message);
    }
    if (readResult.found) {
      setSafeNestedPath(filteredMutable, segments, readResult.value);
      releasedPaths.push(fieldPath);
    }
  }

  const strippedSet = new Set<string>(strippedNestedKeys);
  collectStrippedFieldNames(slyData, filteredMutable, "", strippedSet);

  return {
    ok: true,
    matched: true,
    origin: originResult.value.origin,
    data: deepFreezePlainObject(filteredMutable),
    allowedFieldNames: matchedRule.allowedFields,
    releasedFieldNames: Object.freeze(releasedPaths),
    strippedFieldNames: Object.freeze(Array.from(strippedSet).sort()),
  };
}
