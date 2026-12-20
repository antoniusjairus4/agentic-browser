/**
 * Runtime-owned write-action confirmation gate and immutable TOCTOU snapshot
 * verification (MSR-5, MSR-9, ST-05, ST-13).
 *
 * Security boundaries and assumptions:
 * - Mutating HTTP methods, mutating/irreversible action types, and unknown or
 *   unclassified actions default to requiring explicit runtime-owned confirmation.
 * - Caller/planner bypass flags (`skipConfirmation`, `preApproved`, `autoApprove`,
 *   or `isReadOnly: true` on write actions) cannot skip confirmation.
 * - Before presenting confirmation, the runtime clones `payload` using strict
 *   `Object.getOwnPropertyDescriptor` checks (zero getter invocation, rejecting
 *   prototype-pollution keys, circular references, sparse arrays, symbols, and
 *   non-finite numbers), deep-freezes the canonical snapshot, and binds it to a
 *   Web Crypto SHA-256 hex digest over `(origin, targetUrl, method, actionType,
 *   purpose, agentId, policyVersion, canonicalPayload)`.
 * - Untrusted peer text and payload previews passed to the confirmation presenter
 *   are scrubbed and HTML-escaped via `sanitizer.ts` (`sanitizeForDomTrace`).
 * - Single-use approval tokens are invalidated on consumption, TTL expiry,
 *   `AbortSignal` cancellation, or origin/agent/global consent revocation.
 */

import { parseOrigin, type OriginValidationError, type OriginValidationOptions } from "./origin.js";
import { sanitizeForDomTrace } from "./sanitizer.js";

export const DEFAULT_APPROVAL_TTL_MS = 60_000;
export const MAX_ALLOWED_APPROVAL_TTL_MS = 300_000;
export const DEFAULT_MAX_PENDING_APPROVALS = 100;
export const MAX_ALLOWED_PENDING_APPROVALS = 1_000;
export const DEFAULT_MAX_PAYLOAD_DEPTH = 16;
export const MAX_ALLOWED_PAYLOAD_DEPTH = 64;
export const DEFAULT_MAX_PAYLOAD_NODES = 1_000;
export const MAX_ALLOWED_PAYLOAD_NODES = 10_000;
export const DEFAULT_MAX_PAYLOAD_BYTES = 256 * 1024;
export const MAX_ALLOWED_PAYLOAD_BYTES = 1_048_576;
const MAX_REVOKE_EPOCH_ENTRIES = 1_000;

export type WriteActionClassification = "read-only" | "write" | "irreversible" | "unknown";

export interface ActionClassificationInput {
  readonly method?: string;
  readonly actionType?: string;
  readonly effect?: string;
  /** Ignored on mutating/unknown actions; never grants a bypass. */
  readonly isReadOnly?: boolean;
  /** Untrusted caller claim; always ignored. */
  readonly skipConfirmation?: boolean;
  /** Untrusted caller claim; always ignored. */
  readonly preApproved?: boolean;
}

export interface ActionClassificationResult {
  readonly classification: WriteActionClassification;
  readonly requiresConfirmation: boolean;
}

export interface WriteActionProposal {
  readonly origin: string;
  readonly targetUrl: string;
  readonly method: string;
  readonly actionType: string;
  readonly purpose: string;
  readonly agentId: string;
  readonly policyVersion: number | string;
  readonly payload?: unknown;
  readonly peerSummary?: string;
}

export interface ApprovedWriteSnapshot {
  readonly origin: string;
  readonly targetUrl: string;
  readonly method: string;
  readonly actionType: string;
  readonly purpose: string;
  readonly agentId: string;
  readonly policyVersion: number | string;
  readonly payload: unknown;
}

export interface WriteConfirmationViewModel {
  readonly runtimeVerified: {
    readonly origin: string;
    readonly targetUrl: string;
    readonly method: string;
    readonly actionType: string;
    readonly classification: WriteActionClassification;
    readonly purpose: string;
    readonly agentId: string;
    readonly policyVersion: number | string;
    readonly snapshotDigest: string;
    readonly issuedAt: number;
    readonly expiresAt: number;
  };
  readonly untrustedPreview: {
    readonly peerSummary?: string;
    readonly sanitizedTargetUrl: string;
    readonly sanitizedPurpose: string;
    readonly payloadJson: string;
  };
}

export interface WriteConfirmationDecision {
  readonly approved: boolean;
}

export type WriteConfirmationPresenter = (
  viewModel: WriteConfirmationViewModel,
) => Promise<WriteConfirmationDecision> | WriteConfirmationDecision;

export interface WriteGateOptions {
  readonly presenter: WriteConfirmationPresenter;
  readonly originOptions?: OriginValidationOptions;
  readonly registeredSecrets?: readonly string[];
  readonly now?: () => number;
  readonly approvalTtlMs?: number;
  readonly maxPendingApprovals?: number;
  readonly maxDepth?: number;
  readonly maxNodes?: number;
  readonly maxPayloadBytes?: number;
}

export interface WriteGateCallOptions {
  readonly signal?: AbortSignal;
}

export class WriteGateConfigError extends Error {
  readonly code = "INVALID_CONFIG";

  constructor(message: string) {
    super(message);
    this.name = "WriteGateConfigError";
  }
}

export type WriteGateErrorCode =
  | "INVALID_PROPOSAL"
  | "UNSAFE_PAYLOAD"
  | "RESOURCE_LIMIT_EXCEEDED"
  | "CONFIRMATION_DENIED"
  | "PRESENTER_ERROR"
  | "EXECUTOR_ERROR"
  | "ABORTED"
  | "INVALID_APPROVAL_TOKEN"
  | "APPROVAL_EXPIRED"
  | "APPROVAL_ALREADY_CONSUMED"
  | "APPROVAL_REVOKED"
  | "TOCTOU_PAYLOAD_MISMATCH";

export interface WriteGateError {
  readonly code: WriteGateErrorCode;
  readonly message: string;
  readonly origin?: string;
  readonly details?: OriginValidationError;
}

export type RequestApprovalResult =
  | {
      readonly ok: true;
      readonly approvalId: string;
      readonly snapshotDigest: string;
      readonly expiresAt: number;
      readonly snapshot: ApprovedWriteSnapshot;
    }
  | {
      readonly ok: false;
      readonly error: WriteGateError;
    };

export type ConsumeApprovalResult =
  | {
      readonly ok: true;
      readonly snapshot: ApprovedWriteSnapshot;
      readonly snapshotDigest: string;
    }
  | {
      readonly ok: false;
      readonly error: WriteGateError;
    };

export type ExecuteGuardedWriteResult<T> =
  | {
      readonly ok: true;
      readonly value: T;
      readonly snapshot: ApprovedWriteSnapshot;
      readonly snapshotDigest: string;
    }
  | {
      readonly ok: false;
      readonly error: WriteGateError;
    };

export interface WriteGate {
  requestApproval(
    proposal: WriteActionProposal,
    options?: WriteGateCallOptions,
  ): Promise<RequestApprovalResult>;
  consumeApproval(
    approvalId: string,
    executionCandidate: WriteActionProposal,
    options?: WriteGateCallOptions,
  ): Promise<ConsumeApprovalResult>;
  executeGuardedWrite<T>(
    proposal: WriteActionProposal,
    executor: (snapshot: ApprovedWriteSnapshot) => Promise<T> | T,
    options?: WriteGateCallOptions,
  ): Promise<ExecuteGuardedWriteResult<T>>;
  revokeAll(): number;
  revokeByOrigin(originUrl: string): number;
  revokeByAgent(agentId: string): number;
  getPendingCount(): number;
}

interface ResourceLimits {
  readonly approvalTtlMs: number;
  readonly maxPendingApprovals: number;
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxPayloadBytes: number;
}

interface NodeBudget {
  readonly maxNodes: number;
  count: number;
}

interface ApprovalRecord {
  readonly approvalId: string;
  readonly snapshot: ApprovedWriteSnapshot;
  readonly snapshotDigest: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  consuming: boolean;
  consumed: boolean;
  revoked: boolean;
  expired: boolean;
}

const SAFE_READ_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);
const MUTATING_HTTP_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set([
  ...SAFE_READ_METHODS,
  ...MUTATING_HTTP_METHODS,
]);

const MUTATING_ACTION_TYPES: ReadonlySet<string> = new Set([
  "write",
  "submit",
  "purchase",
  "buy",
  "order",
  "checkout",
  "transfer",
  "pay",
  "send",
  "post",
  "put",
  "patch",
  "create",
  "insert",
  "update",
  "edit",
  "modify",
  "delete",
  "remove",
  "mutate",
  "execute",
  "approve",
  "confirm",
  "grant",
  "revoke",
  "publish",
  "deploy",
]);

const IRREVERSIBLE_ACTION_TYPES: ReadonlySet<string> = new Set([
  "irreversible",
  "destroy",
  "purge",
  "wipe",
]);

const EXPLICIT_READ_ACTION_TYPES: ReadonlySet<string> = new Set([
  "read",
  "get",
  "fetch",
  "query",
  "search",
  "inspect",
  "list",
  "view",
  "lookup",
]);

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const UTF8_ENCODER = new TextEncoder();

function hasControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function hasPlainObjectPrototype(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return hasPlainObjectPrototype(value);
}

function validateIntegerRange(
  value: unknown,
  defaultValue: number,
  min: number,
  max: number,
  label: string,
): number {
  const resolved = value === undefined ? defaultValue : value;
  if (
    typeof resolved !== "number" ||
    !Number.isInteger(resolved) ||
    resolved < min ||
    resolved > max
  ) {
    throw new WriteGateConfigError(`${label} must be an integer between ${min} and ${max}.`);
  }
  return resolved;
}

function normalizeRegisteredSecrets(rawSecrets: unknown): readonly string[] {
  if (rawSecrets === undefined) {
    return [];
  }
  if (!Array.isArray(rawSecrets)) {
    throw new WriteGateConfigError("registeredSecrets must be an array.");
  }
  const deduped = new Set<string>();
  for (const item of rawSecrets) {
    if (typeof item !== "string" || item.trim().length === 0 || hasControlCharacters(item)) {
      throw new WriteGateConfigError(
        "registeredSecrets entries must be non-empty strings without control characters.",
      );
    }
    deduped.add(item);
  }
  return Array.from(deduped);
}

function consumeNodeBudget(budget: NodeBudget): WriteGateError | null {
  budget.count += 1;
  if (budget.count > budget.maxNodes) {
    return {
      code: "RESOURCE_LIMIT_EXCEEDED",
      message: `Payload exceeds maximum inspected node count (${budget.maxNodes}).`,
    };
  }
  return null;
}

function safeCloneAndValidatePayload(
  value: unknown,
  depth: number,
  limits: ResourceLimits,
  budget: NodeBudget,
  seen: WeakSet<object>,
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: WriteGateError } {
  const budgetError = consumeNodeBudget(budget);
  if (budgetError !== null) {
    return { ok: false, error: budgetError };
  }

  if (depth > limits.maxDepth) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_LIMIT_EXCEEDED",
        message: `Payload exceeds maximum nesting depth (${limits.maxDepth}).`,
      },
    };
  }

  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "string") {
    return { ok: true, value: value === undefined ? null : value };
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Non-finite numbers are not allowed in write payloads.",
        },
      };
    }
    return { ok: true, value: Object.is(value, -0) ? 0 : value };
  }

  if (typeof value !== "object") {
    return {
      ok: false,
      error: {
        code: "UNSAFE_PAYLOAD",
        message: `Unsupported value type '${typeof value}' in write payload.`,
      },
    };
  }

  if (seen.has(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_PAYLOAD",
        message: "Circular references are not allowed in write payloads.",
      },
    };
  }

  if (Array.isArray(value)) {
    if (value.length > budget.maxNodes) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          message: `Payload array length exceeds maximum node count (${budget.maxNodes}).`,
        },
      };
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Symbol properties are not allowed in write payloads.",
        },
      };
    }
    for (const key of Object.getOwnPropertyNames(value)) {
      if (key === "length") {
        continue;
      }
      const index = Number(key);
      if (!Number.isInteger(index) || index < 0 || index >= value.length || String(index) !== key) {
        return {
          ok: false,
          error: {
            code: "UNSAFE_PAYLOAD",
            message: "Unexpected non-index array properties are not allowed in write payloads.",
          },
        };
      }
    }

    seen.add(value);
    const outItems: unknown[] = [];
    for (let index = 0; index < value.length; index += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (
        !desc ||
        !desc.enumerable ||
        desc.get !== undefined ||
        desc.set !== undefined ||
        desc.value === undefined
      ) {
        seen.delete(value);
        return {
          ok: false,
          error: {
            code: "UNSAFE_PAYLOAD",
            message: "Accessors, sparse holes, or undefined elements in arrays are not allowed.",
          },
        };
      }
      const clonedItem = safeCloneAndValidatePayload(desc.value, depth + 1, limits, budget, seen);
      if (!clonedItem.ok) {
        seen.delete(value);
        return clonedItem;
      }
      outItems.push(clonedItem.value);
    }
    seen.delete(value);
    return { ok: true, value: outItems };
  }

  if (!isPlainObject(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_PAYLOAD",
        message: "Non-plain object instances are not allowed in write payloads.",
      },
    };
  }

  if (Object.getOwnPropertySymbols(value).length > 0) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_PAYLOAD",
        message: "Symbol properties are not allowed in write payloads.",
      },
    };
  }

  seen.add(value);
  const outObj: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Prototype-pollution keys are not permitted in write payloads.",
        },
      };
    }

    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Accessor getters/setters and non-enumerable properties are not allowed.",
        },
      };
    }

    if (desc.value === undefined) {
      continue;
    }

    const clonedProp = safeCloneAndValidatePayload(desc.value, depth + 1, limits, budget, seen);
    if (!clonedProp.ok) {
      seen.delete(value);
      return clonedProp;
    }

    Object.defineProperty(outObj, key, {
      value: clonedProp.value,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  seen.delete(value);
  return { ok: true, value: outObj };
}

function canonicalizeForDigest(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeForDigest(item));
  }
  if (isPlainObject(value)) {
    const sorted: Record<string, unknown> = {};
    const keys = Object.getOwnPropertyNames(value).sort();
    for (const key of keys) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable && desc.value !== undefined) {
        Object.defineProperty(sorted, key, {
          value: canonicalizeForDigest(desc.value),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return sorted;
  }
  return value;
}

function deepFreezeValue<T>(value: T): T {
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreezeValue(item);
    }
    return Object.isFrozen(value) ? value : Object.freeze(value);
  }
  if (isPlainObject(value)) {
    for (const key of Object.getOwnPropertyNames(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable) {
        deepFreezeValue(desc.value);
      }
    }
    return Object.isFrozen(value) ? value : Object.freeze(value);
  }
  return value;
}

async function computeSha256Hex(canonicalText: string): Promise<string> {
  const bytes = UTF8_ENCODER.encode(canonicalText);
  const digestBuffer = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digestBuffer), (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function constantTimeHexEqual(left: string, right: string): boolean {
  if (left.length !== right.length || left.length === 0) {
    return false;
  }
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) {
    diff |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return diff === 0;
}

function generateApprovalId(): string {
  if (typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const randomBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(randomBytes);
  return Array.from(randomBytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function extractSafeDescriptorFields(
  obj: unknown,
):
  | { readonly ok: true; readonly fields: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly error: WriteGateError } {
  if (!hasPlainObjectPrototype(obj) || Object.getOwnPropertySymbols(obj).length > 0) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        message: "Input must be a plain object without symbol properties.",
      },
    };
  }

  const out: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Prototype-pollution keys are not permitted.",
        },
      };
    }
    const desc = Object.getOwnPropertyDescriptor(obj, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_PAYLOAD",
          message: "Accessor getters/setters and non-enumerable properties are not allowed.",
        },
      };
    }
    out[key] = desc.value;
  }
  return { ok: true, fields: out };
}

function extractSafeCallOptions(
  options: WriteGateCallOptions | undefined,
):
  | { readonly ok: true; readonly signal?: AbortSignal }
  | { readonly ok: false; readonly error: WriteGateError } {
  if (options === undefined) {
    return { ok: true };
  }
  const extracted = extractSafeDescriptorFields(options);
  if (!extracted.ok) {
    return extracted;
  }
  const signal = extracted.fields["signal"];
  if (signal !== undefined) {
    if (typeof AbortSignal !== "undefined" && !(signal instanceof AbortSignal)) {
      return {
        ok: false,
        error: {
          code: "INVALID_PROPOSAL",
          message: "Call options signal must be an AbortSignal.",
        },
      };
    }
    return { ok: true, signal: signal as AbortSignal };
  }
  return { ok: true };
}

function validateRequiredNonEmptyString(
  value: unknown,
  label: string,
): { readonly ok: true; readonly value: string } | { readonly ok: false; readonly error: WriteGateError } {
  if (typeof value !== "string" || value.trim().length === 0 || hasControlCharacters(value)) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        message: `${label} must be a non-empty string without control characters.`,
      },
    };
  }
  return { ok: true, value: value.trim() };
}

function validatePolicyVersion(
  value: unknown,
):
  | { readonly ok: true; readonly value: number | string }
  | { readonly ok: false; readonly error: WriteGateError } {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 1) {
      return {
        ok: false,
        error: {
          code: "INVALID_PROPOSAL",
          message: "policyVersion number must be a positive integer.",
        },
      };
    }
    return { ok: true, value };
  }
  if (typeof value === "string" && value.trim().length > 0 && !hasControlCharacters(value)) {
    return { ok: true, value: value.trim() };
  }
  return {
    ok: false,
    error: {
      code: "INVALID_PROPOSAL",
      message: "policyVersion must be a positive integer or non-empty string.",
    },
  };
}

/**
 * Conservatively classifies an action (`MSR-5` / `ST-05`).
 * Any mutating HTTP method, mutating/irreversible action type or effect, or unknown
 * classification requires runtime confirmation; caller bypass claims are ignored.
 */
export function classifyWriteAction(input: ActionClassificationInput): ActionClassificationResult {
  const safeFields = extractSafeDescriptorFields(input);
  if (!safeFields.ok) {
    return { classification: "unknown", requiresConfirmation: true };
  }

  const rawMethod = safeFields.fields["method"];
  const rawActionType = safeFields.fields["actionType"];
  const rawEffect = safeFields.fields["effect"];

  const method = typeof rawMethod === "string" ? rawMethod.trim().toUpperCase() : "";
  const actionType = typeof rawActionType === "string" ? rawActionType.trim().toLowerCase() : "";
  const effect = typeof rawEffect === "string" ? rawEffect.trim().toLowerCase() : "";

  if (effect === "irreversible" || IRREVERSIBLE_ACTION_TYPES.has(actionType)) {
    return { classification: "irreversible", requiresConfirmation: true };
  }

  if (MUTATING_HTTP_METHODS.has(method)) {
    return { classification: "write", requiresConfirmation: true };
  }

  if (effect === "write" || MUTATING_ACTION_TYPES.has(actionType)) {
    return { classification: "write", requiresConfirmation: true };
  }

  if (
    (effect === "" || effect === "read") &&
    EXPLICIT_READ_ACTION_TYPES.has(actionType) &&
    SAFE_READ_METHODS.has(method)
  ) {
    return { classification: "read-only", requiresConfirmation: false };
  }

  return { classification: "unknown", requiresConfirmation: true };
}

interface CanonicalBuildResultSuccess {
  readonly ok: true;
  readonly snapshot: ApprovedWriteSnapshot;
  readonly canonicalPayloadJson: string;
  readonly snapshotDigest: string;
  readonly peerSummary?: string;
}

async function buildAndHashSnapshot(
  proposalInput: WriteActionProposal,
  originOptions: OriginValidationOptions,
  limits: ResourceLimits,
): Promise<CanonicalBuildResultSuccess | { readonly ok: false; readonly error: WriteGateError }> {
  const extracted = extractSafeDescriptorFields(proposalInput);
  if (!extracted.ok) {
    return extracted;
  }
  const fields = extracted.fields;

  if (typeof fields["origin"] !== "string" || typeof fields["targetUrl"] !== "string") {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        message: "Proposal origin and targetUrl must be strings.",
      },
    };
  }

  const parsedOrigin = parseOrigin(fields["origin"], originOptions);
  if (!parsedOrigin.ok) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        message: "Invalid proposal origin.",
        details: parsedOrigin.error,
      },
    };
  }

  const parsedTarget = parseOrigin(fields["targetUrl"], originOptions);
  if (!parsedTarget.ok) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        origin: parsedOrigin.value.origin,
        message: "Invalid proposal targetUrl.",
        details: parsedTarget.error,
      },
    };
  }

  if (parsedTarget.value.origin !== parsedOrigin.value.origin) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        origin: parsedOrigin.value.origin,
        message: "Proposal targetUrl origin does not match declared origin.",
      },
    };
  }

  const rawMethod =
    typeof fields["method"] === "string" ? fields["method"].trim().toUpperCase() : "";
  if (!ALLOWED_HTTP_METHODS.has(rawMethod)) {
    return {
      ok: false,
      error: {
        code: "INVALID_PROPOSAL",
        origin: parsedOrigin.value.origin,
        message: "Proposal HTTP method is missing or unsupported.",
      },
    };
  }

  const actionTypeRes = validateRequiredNonEmptyString(fields["actionType"], "actionType");
  if (!actionTypeRes.ok) {
    return { ok: false, error: { ...actionTypeRes.error, origin: parsedOrigin.value.origin } };
  }

  const purposeRes = validateRequiredNonEmptyString(fields["purpose"], "purpose");
  if (!purposeRes.ok) {
    return { ok: false, error: { ...purposeRes.error, origin: parsedOrigin.value.origin } };
  }

  const agentIdRes = validateRequiredNonEmptyString(fields["agentId"], "agentId");
  if (!agentIdRes.ok) {
    return { ok: false, error: { ...agentIdRes.error, origin: parsedOrigin.value.origin } };
  }

  const policyVersionRes = validatePolicyVersion(fields["policyVersion"]);
  if (!policyVersionRes.ok) {
    return { ok: false, error: { ...policyVersionRes.error, origin: parsedOrigin.value.origin } };
  }

  let peerSummary: string | undefined;
  if (fields["peerSummary"] !== undefined) {
    if (typeof fields["peerSummary"] !== "string") {
      return {
        ok: false,
        error: {
          code: "INVALID_PROPOSAL",
          origin: parsedOrigin.value.origin,
          message: "peerSummary must be a string when provided.",
        },
      };
    }
    peerSummary = fields["peerSummary"];
  }

  const clonedPayloadRes = safeCloneAndValidatePayload(
    fields["payload"],
    0,
    limits,
    { maxNodes: limits.maxNodes, count: 0 },
    new WeakSet<object>(),
  );
  if (!clonedPayloadRes.ok) {
    return {
      ok: false,
      error: { ...clonedPayloadRes.error, origin: parsedOrigin.value.origin },
    };
  }

  const canonicalPayload = canonicalizeForDigest(clonedPayloadRes.value);
  const canonicalPayloadJson = JSON.stringify(canonicalPayload);
  if (UTF8_ENCODER.encode(canonicalPayloadJson).byteLength > limits.maxPayloadBytes) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_LIMIT_EXCEEDED",
        origin: parsedOrigin.value.origin,
        message: `Canonical write payload exceeds maximum allowed size (${limits.maxPayloadBytes} bytes).`,
      },
    };
  }

  const envelopeForDigest = {
    origin: parsedOrigin.value.origin,
    targetUrl: parsedTarget.value.href,
    method: rawMethod,
    actionType: actionTypeRes.value,
    purpose: purposeRes.value,
    agentId: agentIdRes.value,
    policyVersion: policyVersionRes.value,
    payload: canonicalPayload,
  };
  const snapshotDigest = await computeSha256Hex(JSON.stringify(envelopeForDigest));

  const snapshot: ApprovedWriteSnapshot = deepFreezeValue({
    origin: parsedOrigin.value.origin,
    targetUrl: parsedTarget.value.href,
    method: rawMethod,
    actionType: actionTypeRes.value,
    purpose: purposeRes.value,
    agentId: agentIdRes.value,
    policyVersion: policyVersionRes.value,
    payload: clonedPayloadRes.value,
  });

  return {
    ok: true,
    snapshot,
    canonicalPayloadJson,
    snapshotDigest,
    ...(peerSummary !== undefined ? { peerSummary } : {}),
  };
}

/**
 * Creates a runtime-owned write confirmation gate (`MSR-5` / `ST-05` / `ST-13`).
 * Every approval request goes through the injected runtime `presenter`, produces
 * a sanitized view model separating verified metadata from untrusted previews, and
 * binds an immutable deep-frozen snapshot to a single-use SHA-256 approval token.
 */
export function createWriteGate(options: WriteGateOptions): WriteGate {
  if (!hasPlainObjectPrototype(options) || typeof options.presenter !== "function") {
    throw new WriteGateConfigError("WriteGateOptions must include a runtime presenter function.");
  }

  if (
    typeof globalThis.crypto === "undefined" ||
    typeof globalThis.crypto.subtle?.digest !== "function" ||
    typeof globalThis.crypto.getRandomValues !== "function"
  ) {
    throw new WriteGateConfigError("Web Crypto API (subtle.digest + getRandomValues) is required.");
  }

  const nowFn = options.now ?? (() => Date.now());
  if (typeof nowFn !== "function") {
    throw new WriteGateConfigError("now option must be a function.");
  }

  const originOptions = options.originOptions ?? {};
  const registeredSecrets = normalizeRegisteredSecrets(options.registeredSecrets);
  const limits: ResourceLimits = {
    approvalTtlMs: validateIntegerRange(
      options.approvalTtlMs,
      DEFAULT_APPROVAL_TTL_MS,
      1,
      MAX_ALLOWED_APPROVAL_TTL_MS,
      "approvalTtlMs",
    ),
    maxPendingApprovals: validateIntegerRange(
      options.maxPendingApprovals,
      DEFAULT_MAX_PENDING_APPROVALS,
      1,
      MAX_ALLOWED_PENDING_APPROVALS,
      "maxPendingApprovals",
    ),
    maxDepth: validateIntegerRange(
      options.maxDepth,
      DEFAULT_MAX_PAYLOAD_DEPTH,
      1,
      MAX_ALLOWED_PAYLOAD_DEPTH,
      "maxDepth",
    ),
    maxNodes: validateIntegerRange(
      options.maxNodes,
      DEFAULT_MAX_PAYLOAD_NODES,
      1,
      MAX_ALLOWED_PAYLOAD_NODES,
      "maxNodes",
    ),
    maxPayloadBytes: validateIntegerRange(
      options.maxPayloadBytes,
      DEFAULT_MAX_PAYLOAD_BYTES,
      1,
      MAX_ALLOWED_PAYLOAD_BYTES,
      "maxPayloadBytes",
    ),
  };

  const presenter = options.presenter;
  const approvals = new Map<string, ApprovalRecord>();
  let inFlightPresentations = 0;
  let globalRevokeEpoch = 0;
  const originRevokeEpochs = new Map<string, number>();
  const agentRevokeEpochs = new Map<string, number>();

  function readNow(): number {
    const ts = nowFn();
    if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) {
      throw new WriteGateConfigError("Clock now() must return a finite non-negative timestamp.");
    }
    return ts;
  }

  function isRecordExpired(record: ApprovalRecord, currentTime: number): boolean {
    if (record.expired || currentTime >= record.expiresAt || currentTime < record.issuedAt) {
      record.expired = true;
      return true;
    }
    return false;
  }

  function countActiveUnused(currentTime: number): number {
    let count = 0;
    for (const record of approvals.values()) {
      if (!record.consumed && !record.revoked && !isRecordExpired(record, currentTime)) {
        count += 1;
      }
    }
    return count;
  }

  function pruneStaleHistoryIfLarge(currentTime: number): void {
    const cap = limits.maxPendingApprovals * 4;
    if (approvals.size <= cap) {
      return;
    }
    for (const [id, record] of approvals.entries()) {
      if (record.consumed || record.revoked || isRecordExpired(record, currentTime)) {
        approvals.delete(id);
        if (approvals.size <= cap) {
          break;
        }
      }
    }
  }

  async function requestApproval(
    proposal: WriteActionProposal,
    callOptions?: WriteGateCallOptions,
  ): Promise<RequestApprovalResult> {
    const safeOptions = extractSafeCallOptions(callOptions);
    if (!safeOptions.ok) {
      return safeOptions;
    }
    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: { code: "ABORTED", message: "Write confirmation request was aborted." },
      };
    }

    const built = await buildAndHashSnapshot(proposal, originOptions, limits);
    if (!built.ok) {
      return built;
    }

    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: built.snapshot.origin,
          message: "Write confirmation request was aborted.",
        },
      };
    }

    const issuedAt = readNow();
    if (countActiveUnused(issuedAt) + inFlightPresentations >= limits.maxPendingApprovals) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          origin: built.snapshot.origin,
          message: `Pending confirmation approval limit (${limits.maxPendingApprovals}) reached.`,
        },
      };
    }

    const classificationResult = classifyWriteAction({
      method: built.snapshot.method,
      actionType: built.snapshot.actionType,
    });

    const traceOptions = {
      registeredSecrets,
      maxDepth: limits.maxDepth,
      maxNodes: limits.maxNodes,
      maxStringBytes: limits.maxPayloadBytes,
    };

    const sanitizedPayloadJson = sanitizeForDomTrace(built.snapshot.payload, traceOptions);
    const sanitizedTargetUrl = sanitizeForDomTrace(built.snapshot.targetUrl, traceOptions);
    const sanitizedPurpose = sanitizeForDomTrace(built.snapshot.purpose, traceOptions);
    const sanitizedActionType = sanitizeForDomTrace(built.snapshot.actionType, traceOptions);
    const sanitizedAgentId = sanitizeForDomTrace(built.snapshot.agentId, traceOptions);
    const sanitizedPolicyVersion =
      typeof built.snapshot.policyVersion === "string"
        ? sanitizeForDomTrace(built.snapshot.policyVersion, traceOptions)
        : built.snapshot.policyVersion;

    const viewModel: WriteConfirmationViewModel = deepFreezeValue({
      runtimeVerified: {
        origin: built.snapshot.origin,
        targetUrl: sanitizedTargetUrl,
        method: built.snapshot.method,
        actionType: sanitizedActionType,
        classification: classificationResult.classification,
        purpose: sanitizedPurpose,
        agentId: sanitizedAgentId,
        policyVersion: sanitizedPolicyVersion,
        snapshotDigest: built.snapshotDigest,
        issuedAt,
        expiresAt: issuedAt + limits.approvalTtlMs,
      },
      untrustedPreview: {
        ...(built.peerSummary !== undefined
          ? {
              peerSummary: sanitizeForDomTrace(built.peerSummary, {
                registeredSecrets,
                maxStringBytes: limits.maxPayloadBytes,
              }),
            }
          : {}),
        sanitizedTargetUrl,
        sanitizedPurpose,
        payloadJson: sanitizedPayloadJson,
      },
    });

    const startGlobalEpoch = globalRevokeEpoch;
    const startOriginEpoch = originRevokeEpochs.get(built.snapshot.origin) ?? 0;
    const startAgentEpoch = agentRevokeEpochs.get(built.snapshot.agentId) ?? 0;

    inFlightPresentations += 1;
    let rawDecision: WriteConfirmationDecision;
    try {
      rawDecision = await presenter(viewModel);
    } catch {
      return {
        ok: false,
        error: {
          code: "PRESENTER_ERROR",
          origin: built.snapshot.origin,
          message: "Runtime confirmation presenter failed.",
        },
      };
    } finally {
      inFlightPresentations -= 1;
    }

    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: built.snapshot.origin,
          message: "Write confirmation request was aborted while waiting for user approval.",
        },
      };
    }

    if (
      globalRevokeEpoch !== startGlobalEpoch ||
      (originRevokeEpochs.get(built.snapshot.origin) ?? 0) !== startOriginEpoch ||
      (agentRevokeEpochs.get(built.snapshot.agentId) ?? 0) !== startAgentEpoch
    ) {
      return {
        ok: false,
        error: {
          code: "APPROVAL_REVOKED",
          origin: built.snapshot.origin,
          message: "Consent was revoked while confirmation was pending.",
        },
      };
    }

    const decisionCheck = extractSafeDescriptorFields(rawDecision);
    if (!decisionCheck.ok || decisionCheck.fields["approved"] !== true) {
      return {
        ok: false,
        error: {
          code: "CONFIRMATION_DENIED",
          origin: built.snapshot.origin,
          message: "Write action confirmation was denied or not explicitly approved.",
        },
      };
    }

    const decisionNow = readNow();
    if (countActiveUnused(decisionNow) >= limits.maxPendingApprovals) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          origin: built.snapshot.origin,
          message: `Pending confirmation approval limit (${limits.maxPendingApprovals}) reached.`,
        },
      };
    }

    pruneStaleHistoryIfLarge(decisionNow);

    const approvalId = generateApprovalId();
    const expiresAt = decisionNow + limits.approvalTtlMs;
    approvals.set(approvalId, {
      approvalId,
      snapshot: built.snapshot,
      snapshotDigest: built.snapshotDigest,
      issuedAt: decisionNow,
      expiresAt,
      consuming: false,
      consumed: false,
      revoked: false,
      expired: false,
    });

    return {
      ok: true,
      approvalId,
      snapshotDigest: built.snapshotDigest,
      expiresAt,
      snapshot: built.snapshot,
    };
  }

  async function consumeApproval(
    approvalId: string,
    executionCandidate: WriteActionProposal,
    callOptions?: WriteGateCallOptions,
  ): Promise<ConsumeApprovalResult> {
    const safeOptions = extractSafeCallOptions(callOptions);
    if (!safeOptions.ok) {
      return safeOptions;
    }
    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: { code: "ABORTED", message: "Write execution was aborted before dispatch." },
      };
    }

    if (typeof approvalId !== "string" || approvalId.trim().length === 0) {
      return {
        ok: false,
        error: { code: "INVALID_APPROVAL_TOKEN", message: "Invalid write approval token." },
      };
    }

    const record = approvals.get(approvalId);
    if (!record) {
      return {
        ok: false,
        error: { code: "INVALID_APPROVAL_TOKEN", message: "Unknown or missing write approval token." },
      };
    }

    if (record.revoked) {
      return {
        ok: false,
        error: {
          code: "APPROVAL_REVOKED",
          origin: record.snapshot.origin,
          message: "Write approval token has been revoked.",
        },
      };
    }

    if (record.consumed || record.consuming) {
      return {
        ok: false,
        error: {
          code: "APPROVAL_ALREADY_CONSUMED",
          origin: record.snapshot.origin,
          message: "Write approval token has already been consumed.",
        },
      };
    }

    if (isRecordExpired(record, readNow())) {
      return {
        ok: false,
        error: {
          code: "APPROVAL_EXPIRED",
          origin: record.snapshot.origin,
          message: "Write approval token has expired.",
        },
      };
    }

    record.consuming = true;
    try {
      const candidateBuilt = await buildAndHashSnapshot(executionCandidate, originOptions, limits);
      if (!candidateBuilt.ok) {
        return candidateBuilt;
      }

      if (safeOptions.signal?.aborted) {
        return {
          ok: false,
          error: {
            code: "ABORTED",
            origin: record.snapshot.origin,
            message: "Write execution was aborted during verification.",
          },
        };
      }

      if (record.revoked) {
        return {
          ok: false,
          error: {
            code: "APPROVAL_REVOKED",
            origin: record.snapshot.origin,
            message: "Write approval token has been revoked.",
          },
        };
      }

      if (record.consumed) {
        return {
          ok: false,
          error: {
            code: "APPROVAL_ALREADY_CONSUMED",
            origin: record.snapshot.origin,
            message: "Write approval token has already been consumed.",
          },
        };
      }

      if (isRecordExpired(record, readNow())) {
        return {
          ok: false,
          error: {
            code: "APPROVAL_EXPIRED",
            origin: record.snapshot.origin,
            message: "Write approval token has expired.",
          },
        };
      }

      if (!constantTimeHexEqual(candidateBuilt.snapshotDigest, record.snapshotDigest)) {
        return {
          ok: false,
          error: {
            code: "TOCTOU_PAYLOAD_MISMATCH",
            origin: record.snapshot.origin,
            message:
              "Execution parameters do not match the approved immutable snapshot; dispatch aborted.",
          },
        };
      }

      record.consumed = true;
      return {
        ok: true,
        snapshot: record.snapshot,
        snapshotDigest: record.snapshotDigest,
      };
    } finally {
      record.consuming = false;
    }
  }

  async function executeGuardedWrite<T>(
    proposal: WriteActionProposal,
    executor: (snapshot: ApprovedWriteSnapshot) => Promise<T> | T,
    callOptions?: WriteGateCallOptions,
  ): Promise<ExecuteGuardedWriteResult<T>> {
    if (typeof executor !== "function") {
      return {
        ok: false,
        error: { code: "EXECUTOR_ERROR", message: "Write executor must be a function." },
      };
    }

    const approval = await requestApproval(proposal, callOptions);
    if (!approval.ok) {
      return approval;
    }

    const consumed = await consumeApproval(approval.approvalId, proposal, callOptions);
    if (!consumed.ok) {
      return consumed;
    }

    const safeOptions = extractSafeCallOptions(callOptions);
    if (!safeOptions.ok) {
      return safeOptions;
    }

    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: consumed.snapshot.origin,
          message: "Write execution was aborted before dispatch.",
        },
      };
    }

    let value: T;
    try {
      value = await executor(consumed.snapshot);
    } catch {
      return {
        ok: false,
        error: {
          code: "EXECUTOR_ERROR",
          origin: consumed.snapshot.origin,
          message: "Guarded write executor failed.",
        },
      };
    }

    if (safeOptions.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: consumed.snapshot.origin,
          message: "Write execution was aborted before completion.",
        },
      };
    }

    return {
      ok: true,
      value,
      snapshot: consumed.snapshot,
      snapshotDigest: consumed.snapshotDigest,
    };
  }

  function revokeAll(): number {
    globalRevokeEpoch += 1;
    let revokedCount = 0;
    for (const record of approvals.values()) {
      if (!record.consumed && !record.revoked) {
        record.revoked = true;
        revokedCount += 1;
      }
    }
    return revokedCount;
  }

  function bumpEpochMap(epochMap: Map<string, number>, key: string): void {
    if (!epochMap.has(key) && epochMap.size >= MAX_REVOKE_EPOCH_ENTRIES) {
      globalRevokeEpoch += 1;
      epochMap.clear();
    }
    epochMap.set(key, (epochMap.get(key) ?? 0) + 1);
  }

  function revokeByOrigin(originUrl: string): number {
    const parsed = parseOrigin(originUrl, originOptions);
    if (!parsed.ok) {
      throw new WriteGateConfigError("revokeByOrigin requires a valid origin URL.");
    }
    const normalized = parsed.value.origin;
    bumpEpochMap(originRevokeEpochs, normalized);
    let revokedCount = 0;
    for (const record of approvals.values()) {
      if (!record.consumed && !record.revoked && record.snapshot.origin === normalized) {
        record.revoked = true;
        revokedCount += 1;
      }
    }
    return revokedCount;
  }

  function revokeByAgent(agentId: string): number {
    if (typeof agentId !== "string" || agentId.trim().length === 0 || hasControlCharacters(agentId)) {
      throw new WriteGateConfigError("revokeByAgent requires a non-empty agentId.");
    }
    const normalizedAgent = agentId.trim();
    bumpEpochMap(agentRevokeEpochs, normalizedAgent);
    let revokedCount = 0;
    for (const record of approvals.values()) {
      if (!record.consumed && !record.revoked && record.snapshot.agentId === normalizedAgent) {
        record.revoked = true;
        revokedCount += 1;
      }
    }
    return revokedCount;
  }

  function getPendingCount(): number {
    return countActiveUnused(readNow());
  }

  return {
    requestApproval,
    consumeApproval,
    executeGuardedWrite,
    revokeAll,
    revokeByOrigin,
    revokeByAgent,
    getPendingCount,
  };
}
