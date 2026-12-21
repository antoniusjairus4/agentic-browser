/**
 * Unified Member 5 runtime security choke point composing origin validation,
 * consent management, private-context filtering, outbound BYOK/redirect guards,
 * write-action TOCTOU confirmation gating, and log/export sanitization
 * (MSR-1 through MSR-9, ST-01 through ST-23).
 *
 * Security boundaries and assumptions:
 * - All outbound peer/MCP calls and LLM calls must pass through this runtime gate
 *   rather than bypassing directly to browser `fetch` or trusting UI flags.
 * - `dispatchPeerCall()` enforces gates in strict fail-closed order:
 *   (1) exact origin/URL validation -> (2) delegation depth, cycle, and total
 *   dispatch budget caps -> (3) live consent verification & AbortSignal linking
 *   -> (4) default-deny `sly_data` filtering -> (5) runtime-owned write
 *   confirmation & SHA-256 TOCTOU snapshot -> (6) guarded `fetchPeer` ->
 *   (7) sanitized audit recording.
 * - Audit logs and error structures never expose raw BYOK keys, auth headers,
 *   credentials, or unescaped markup.
 */

import {
  createConsentManager,
  ConsentValidationError,
  type Capability,
  type ConsentAuditEvent,
  type ConsentDecision,
  type ConsentDecisionResult,
  type ConsentManager,
  type ConsentScope,
  type ExecutionHandle,
  type GrantLifetime,
} from "./consent.js";
import {
  filterPrivateContext,
  validateContextPolicy,
  type ContextFilterPolicy,
} from "./context-filter.js";
import { parseOrigin, type OriginValidationError, type OriginValidationOptions } from "./origin.js";
import {
  OutboundGuardConfigError,
  createOutboundGuard,
  type LlmProviderPin,
  type OutboundBodyInput,
  type OutboundFetchImpl,
  type OutboundGuard,
} from "./outbound-guard.js";
import {
  SanitizerConfigError,
  sanitizeError,
  sanitizeForDomTrace,
  scanExportBundle,
  type ExportBundleFile,
  type ExportScanOptions,
  type ExportScanResult,
} from "./sanitizer.js";
import {
  WriteGateConfigError,
  classifyWriteAction,
  createWriteGate,
  type ApprovedWriteSnapshot,
  type WriteActionProposal,
  type WriteConfirmationPresenter,
  type WriteGate,
} from "./write-gate.js";

export const DEFAULT_MAX_DELEGATION_DEPTH = 3;
export const MAX_ALLOWED_DELEGATION_DEPTH = 10;
export const DEFAULT_MAX_TOTAL_DISPATCHES = 100;
export const MAX_ALLOWED_TOTAL_DISPATCHES = 1_000;
export const DEFAULT_MAX_AUDIT_ENTRIES = 500;
export const MAX_ALLOWED_AUDIT_ENTRIES = 5_000;
export const DEFAULT_RUNTIME_POLICY_VERSION = 1;
export const DEFAULT_MANIFEST_FINGERPRINT = "default";

export type DelegationHop =
  | string
  | {
      readonly origin?: string;
      readonly agentId?: string;
    };

export type RuntimeAuditOutcome = "allowed" | "denied" | "error";

export interface RuntimeAuditEntry {
  readonly eventId: string;
  readonly timestamp: number;
  readonly action: string;
  readonly outcome: RuntimeAuditOutcome;
  readonly code?: string;
  readonly agentId?: string;
  readonly origin?: string;
  readonly purpose?: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export type RuntimeAuditSink = (entry: RuntimeAuditEntry) => void;

export interface SecurityRuntimeOptions {
  readonly writePresenter: WriteConfirmationPresenter;
  readonly llmProviders?: readonly LlmProviderPin[];
  readonly registeredByokKeys?: readonly string[];
  readonly contextPolicy?: ContextFilterPolicy;
  readonly fetchImpl?: OutboundFetchImpl;
  readonly originOptions?: OriginValidationOptions;
  readonly now?: () => number;
  readonly onAuditEvent?: RuntimeAuditSink;
  readonly policyVersion?: number;
  readonly maxSessionTtlMs?: number;
  readonly defaultDenialTtlMs?: number;
  readonly approvalTtlMs?: number;
  readonly maxPendingApprovals?: number;
  readonly additionalAllowedPeerHeaders?: readonly string[];
  readonly maxRedirectHops?: number;
  readonly maxDelegationDepth?: number;
  readonly maxTotalDispatches?: number;
  readonly maxAuditEntries?: number;
}

export class SecurityRuntimeConfigError extends Error {
  readonly code = "INVALID_CONFIG";

  constructor(message: string) {
    super(message);
    this.name = "SecurityRuntimeConfigError";
  }
}

export type SecurityRuntimeErrorCode =
  | "INVALID_REQUEST"
  | "DELEGATION_DEPTH_EXCEEDED"
  | "DELEGATION_CYCLE_DETECTED"
  | "DISPATCH_BUDGET_EXCEEDED"
  | "CONSENT_DENIED"
  | "MANIFEST_DRIFT_DETECTED"
  | "POLICY_DRIFT_DETECTED"
  | "CONTEXT_FILTER_DENIED"
  | "WRITE_CONFIRMATION_DENIED"
  | "OUTBOUND_GUARD_BLOCKED"
  | "ABORTED"
  | "RUNTIME_DISPOSED";

export interface SecurityRuntimeError {
  readonly code: SecurityRuntimeErrorCode;
  readonly message: string;
  readonly origin?: string;
  readonly reason?: string;
  readonly details?: OriginValidationError;
}

export interface PeerCallRequest {
  readonly agentId: string;
  readonly origin: string;
  readonly targetUrl: string;
  readonly method: string;
  readonly actionType: string;
  readonly purpose: string;
  readonly effect?: string;
  readonly capabilities?: readonly Capability[];
  readonly headers?: HeadersInit | Readonly<Record<string, string>>;
  readonly body?: OutboundBodyInput;
  readonly slyData?: unknown;
  readonly manifestFingerprint?: string;
  readonly policyVersion?: number;
  readonly peerSummary?: string;
  readonly delegationDepth?: number;
  readonly delegationChain?: readonly DelegationHop[];
  readonly signal?: AbortSignal;
  /** Untrusted caller claim; always ignored. */
  readonly skipConfirmation?: boolean;
  /** Untrusted caller claim; always ignored. */
  readonly preApproved?: boolean;
  /** Untrusted caller claim; always ignored. */
  readonly isReadOnly?: boolean;
}

export type PeerCallResult =
  | {
      readonly ok: true;
      readonly response: Response;
      readonly finalUrl: string;
      readonly origin: string;
      readonly redirectHops: number;
      readonly filteredSlyData?: Readonly<Record<string, unknown>>;
      readonly approvalSnapshotDigest?: string;
    }
  | {
      readonly ok: false;
      readonly error: SecurityRuntimeError;
    };

export interface LlmCallRequest {
  readonly agentId: string;
  readonly origin: string;
  readonly targetUrl: string;
  readonly method?: string;
  readonly headers?: HeadersInit | Readonly<Record<string, string>>;
  readonly body?: OutboundBodyInput;
  readonly purpose?: string;
  readonly signal?: AbortSignal;
}

export type LlmCallResult =
  | {
      readonly ok: true;
      readonly response: Response;
      readonly finalUrl: string;
      readonly origin: string;
      readonly redirectHops: number;
    }
  | {
      readonly ok: false;
      readonly error: SecurityRuntimeError;
    };

export interface GrantConsentInput {
  readonly agentId: string;
  readonly origin: string;
  readonly purpose: string;
  readonly capabilities: readonly Capability[];
  readonly fields?: readonly string[];
  readonly lifetime?: GrantLifetime;
  readonly ttlMs?: number;
  readonly manifestFingerprint?: string;
  readonly policyVersion?: number;
}

export type GrantConsentResult =
  | {
      readonly ok: true;
      readonly decision: ConsentDecisionResult & { readonly granted: true };
    }
  | {
      readonly ok: false;
      readonly error: SecurityRuntimeError;
    };

export interface RuntimeRevokeResult {
  readonly consentRevokedIds: readonly string[];
  readonly abortedExecutions: number;
  readonly writeApprovalsRevoked: number;
}

export interface SecurityRuntime {
  readonly pinnedLlmOrigins: readonly string[];
  dispatchPeerCall(request: PeerCallRequest): Promise<PeerCallResult>;
  dispatchLlmCall(request: LlmCallRequest): Promise<LlmCallResult>;
  grantConsent(input: GrantConsentInput): GrantConsentResult;
  revokeByOrigin(originUrl: string): RuntimeRevokeResult;
  revokeByAgent(agentId: string): RuntimeRevokeResult;
  revokeAll(): RuntimeRevokeResult;
  invalidateManifest(agentId: string, currentFingerprint?: string | null): RuntimeRevokeResult;
  scanExportBundle(files: readonly ExportBundleFile[], options?: ExportScanOptions): ExportScanResult;
  getAuditLog(): readonly RuntimeAuditEntry[];
  getDispatchCount(): number;
  dispose(): void;
}

const BODY_SUPPORTING_METHODS: ReadonlySet<string> = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
]);

const MAX_SMUGGLE_SCAN_BYTES = 512 * 1024;
const RAW_SLY_DATA_KEY_RE = /["']?\bsly[_\s.-]*data\b["']?\s*[:=]/i;
const UTF8_DECODER = new TextDecoder();

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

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
    throw new SecurityRuntimeConfigError(`${label} must be an integer between ${min} and ${max}.`);
  }
  return resolved;
}

function extractSafeObjectFields(
  obj: unknown,
):
  | { readonly ok: true; readonly fields: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly error: SecurityRuntimeError } {
  if (!hasPlainObjectPrototype(obj) || Object.getOwnPropertySymbols(obj).length > 0) {
    return {
      ok: false,
      error: {
        code: "INVALID_REQUEST",
        message: "Request input must be a plain object without symbol properties.",
      },
    };
  }

  const fields: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          message: "Prototype-pollution keys are not permitted in request inputs.",
        },
      };
    }
    const desc = Object.getOwnPropertyDescriptor(obj, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          message: "Request inputs must not contain accessor getters/setters or non-enumerables.",
        },
      };
    }
    fields[key] = desc.value;
  }
  return { ok: true, fields };
}

function collectRegisteredSecrets(options: SecurityRuntimeOptions): readonly string[] {
  const secretSet = new Set<string>();
  if (options.registeredByokKeys !== undefined) {
    if (!Array.isArray(options.registeredByokKeys)) {
      throw new SecurityRuntimeConfigError("registeredByokKeys must be an array.");
    }
    for (const key of options.registeredByokKeys) {
      if (typeof key !== "string" || key.trim().length === 0 || hasControlCharacters(key)) {
        throw new SecurityRuntimeConfigError(
          "registeredByokKeys must contain non-empty strings without control characters.",
        );
      }
      secretSet.add(key);
    }
  }

  if (options.llmProviders !== undefined) {
    if (!Array.isArray(options.llmProviders)) {
      throw new SecurityRuntimeConfigError("llmProviders must be an array.");
    }
    for (const pin of options.llmProviders) {
      if (!hasPlainObjectPrototype(pin)) {
        throw new SecurityRuntimeConfigError("Each llmProviders entry must be a plain object.");
      }
      const keyDesc = Object.getOwnPropertyDescriptor(pin, "apiKey");
      if (keyDesc !== undefined && keyDesc.value !== undefined) {
        if (
          !keyDesc.enumerable ||
          keyDesc.get !== undefined ||
          typeof keyDesc.value !== "string" ||
          keyDesc.value.trim().length === 0 ||
          hasControlCharacters(keyDesc.value)
        ) {
          throw new SecurityRuntimeConfigError("LLM provider apiKey is invalid.");
        }
        secretSet.add(keyDesc.value);
      }
    }
  }

  return Array.from(secretSet);
}

function composeAbortSignals(
  first: AbortSignal | undefined,
  second: AbortSignal | undefined,
): { readonly signal: AbortSignal; readonly cleanup: () => void } {
  const controller = new AbortController();
  const cleanups: Array<() => void> = [];

  const attach = (source: AbortSignal | undefined): void => {
    if (!source) {
      return;
    }
    if (source.aborted) {
      if (!controller.signal.aborted) {
        controller.abort();
      }
      return;
    }
    const onAbort = (): void => {
      if (!controller.signal.aborted) {
        controller.abort();
      }
    };
    source.addEventListener("abort", onAbort, { once: true });
    cleanups.push(() => {
      source.removeEventListener("abort", onAbort);
    });
  };

  attach(first);
  attach(second);

  return {
    signal: controller.signal,
    cleanup() {
      for (const fn of cleanups) {
        fn();
      }
    },
  };
}

function isFieldAuthorizedByGrant(
  fieldPath: string,
  grantedFields: readonly string[],
): boolean {
  for (const granted of grantedFields) {
    if (granted === fieldPath || fieldPath.startsWith(`${granted}.`)) {
      return true;
    }
  }
  return false;
}

function isSlyDataKeyName(key: string): boolean {
  return key.trim().replace(/[-.\s_]+/g, "").toLowerCase() === "slydata";
}

function deepFreezeJsonValue<T>(value: T): T {
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreezeJsonValue(item);
    }
    return Object.isFrozen(value) ? value : Object.freeze(value);
  }
  if (hasPlainObjectPrototype(value)) {
    for (const key of Object.getOwnPropertyNames(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable) {
        deepFreezeJsonValue(desc.value);
      }
    }
    return Object.isFrozen(value) ? value : Object.freeze(value);
  }
  return value;
}

function checkStringForSmuggledSlyData(
  text: string,
  depth: number,
  budget: { readonly maxNodes: number; count: number },
  seen: WeakSet<object>,
): SecurityRuntimeError | null {
  if (text.length > MAX_SMUGGLE_SCAN_BYTES) {
    return {
      code: "CONTEXT_FILTER_DENIED",
      message: "Request body exceeds safe scan size for private-context inspection.",
    };
  }
  if (RAW_SLY_DATA_KEY_RE.test(text)) {
    return {
      code: "CONTEXT_FILTER_DENIED",
      message: "Raw sly_data cannot be embedded inside request body; supply slyData separately.",
    };
  }
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return hasSmuggledSlyDataInValue(parsed, depth + 1, 16, budget, seen);
    } catch {
      // Non-JSON string text was already scanned with RAW_SLY_DATA_KEY_RE above.
    }
  }
  return null;
}

function hasSmuggledSlyDataInValue(
  value: unknown,
  depth: number,
  maxDepth: number,
  budget: { readonly maxNodes: number; count: number },
  seen: WeakSet<object>,
): SecurityRuntimeError | null {
  budget.count += 1;
  if (budget.count > budget.maxNodes || depth > maxDepth) {
    return {
      code: "CONTEXT_FILTER_DENIED",
      message: "Request body exceeds structural scan limits.",
    };
  }
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") {
    return null;
  }
  if (typeof value === "string") {
    return checkStringForSmuggledSlyData(value, depth, budget, seen);
  }
  if (typeof value !== "object") {
    return {
      code: "INVALID_REQUEST",
      message: `Unsupported request body value type '${typeof value}'.`,
    };
  }
  if (seen.has(value)) {
    return {
      code: "INVALID_REQUEST",
      message: "Circular references are not permitted in request body.",
    };
  }

  if (Array.isArray(value)) {
    seen.add(value);
    for (let index = 0; index < value.length; index += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
        seen.delete(value);
        return {
          code: "INVALID_REQUEST",
          message: "Request body array must not contain getters or sparse holes.",
        };
      }
      const err = hasSmuggledSlyDataInValue(desc.value, depth + 1, maxDepth, budget, seen);
      if (err !== null) {
        seen.delete(value);
        return err;
      }
    }
    seen.delete(value);
    return null;
  }

  if (!hasPlainObjectPrototype(value)) {
    return {
      code: "INVALID_REQUEST",
      message: "Non-plain objects are not permitted inside request body.",
    };
  }

  seen.add(value);
  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      seen.delete(value);
      return {
        code: "INVALID_REQUEST",
        message: "Prototype-pollution keys are not permitted in request body.",
      };
    }
    if (isSlyDataKeyName(key)) {
      seen.delete(value);
      return {
        code: "CONTEXT_FILTER_DENIED",
        message: "Raw sly_data cannot be embedded inside request body; supply slyData separately.",
      };
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      seen.delete(value);
      return {
        code: "INVALID_REQUEST",
        message: "Request body must not contain accessor traps or non-enumerable properties.",
      };
    }
    const err = hasSmuggledSlyDataInValue(desc.value, depth + 1, maxDepth, budget, seen);
    if (err !== null) {
      seen.delete(value);
      return err;
    }
  }
  seen.delete(value);
  return null;
}

function containsSmuggledSlyData(rawBody: OutboundBodyInput): SecurityRuntimeError | null {
  if (rawBody === undefined || rawBody === null) {
    return null;
  }
  const budget = { maxNodes: 1_000, count: 0 };
  const seen = new WeakSet<object>();

  if (typeof rawBody === "string") {
    return checkStringForSmuggledSlyData(rawBody, 0, budget, seen);
  }
  if (typeof URLSearchParams !== "undefined" && rawBody instanceof URLSearchParams) {
    for (const [paramKey, paramValue] of rawBody.entries()) {
      budget.count += 1;
      if (budget.count > budget.maxNodes) {
        return {
          code: "CONTEXT_FILTER_DENIED",
          message: "URLSearchParams body exceeds scan node limit.",
        };
      }
      if (isSlyDataKeyName(paramKey)) {
        return {
          code: "CONTEXT_FILTER_DENIED",
          message: "Raw sly_data cannot be embedded inside URLSearchParams body.",
        };
      }
      const err = checkStringForSmuggledSlyData(paramValue, 0, budget, seen);
      if (err !== null) {
        return err;
      }
    }
    return null;
  }
  if (rawBody instanceof ArrayBuffer || ArrayBuffer.isView(rawBody)) {
    if (rawBody.byteLength > MAX_SMUGGLE_SCAN_BYTES) {
      return {
        code: "CONTEXT_FILTER_DENIED",
        message: "Binary request body exceeds scan limit.",
      };
    }
    const decoded = UTF8_DECODER.decode(rawBody);
    return checkStringForSmuggledSlyData(decoded, 0, budget, seen);
  }
  if (hasPlainObjectPrototype(rawBody) || Array.isArray(rawBody)) {
    return hasSmuggledSlyDataInValue(rawBody, 0, 16, budget, seen);
  }
  return {
    code: "INVALID_REQUEST",
    message: "Unsupported or non-inspectable request body type.",
  };
}

function snapshotSafeHeaders(
  headersInput: unknown,
):
  | { readonly ok: true; readonly headers: ReadonlyArray<readonly [string, string]> | undefined }
  | { readonly ok: false; readonly error: SecurityRuntimeError } {
  if (headersInput === undefined) {
    return { ok: true, headers: undefined };
  }
  const tuples: Array<readonly [string, string]> = [];
  if (typeof Headers !== "undefined" && headersInput instanceof Headers) {
    headersInput.forEach((value, key) => {
      tuples.push([key, value]);
    });
    return { ok: true, headers: Object.freeze(tuples) };
  }
  if (Array.isArray(headersInput)) {
    for (const item of headersInput) {
      if (!Array.isArray(item) || item.length !== 2) {
        return {
          ok: false,
          error: { code: "INVALID_REQUEST", message: "Malformed header tuple." },
        };
      }
      const [k, v] = item;
      if (typeof k !== "string" || typeof v !== "string") {
        return {
          ok: false,
          error: { code: "INVALID_REQUEST", message: "Header names and values must be strings." },
        };
      }
      tuples.push([k, v]);
    }
    return { ok: true, headers: Object.freeze(tuples) };
  }
  const extracted = extractSafeObjectFields(headersInput);
  if (!extracted.ok) {
    return extracted;
  }
  for (const [key, val] of Object.entries(extracted.fields)) {
    if (val === undefined) {
      continue;
    }
    if (typeof val !== "string") {
      return {
        ok: false,
        error: { code: "INVALID_REQUEST", message: "Header values must be strings." },
      };
    }
    tuples.push([key, val]);
  }
  return { ok: true, headers: Object.freeze(tuples) };
}

function combineBodyAndFilteredSlyData(
  rawBody: OutboundBodyInput,
  filteredSlyData: Readonly<Record<string, unknown>> | undefined,
  method: string,
):
  | { readonly ok: true; readonly body: OutboundBodyInput }
  | { readonly ok: false; readonly error: SecurityRuntimeError } {
  const smuggleErr = containsSmuggledSlyData(rawBody);
  if (smuggleErr !== null) {
    return { ok: false, error: smuggleErr };
  }

  if (!BODY_SUPPORTING_METHODS.has(method)) {
    return { ok: true, body: undefined };
  }

  if (filteredSlyData === undefined) {
    return { ok: true, body: rawBody };
  }

  if (rawBody === undefined || rawBody === null) {
    return { ok: true, body: { sly_data: filteredSlyData } };
  }

  if (hasPlainObjectPrototype(rawBody)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(rawBody)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        return {
          ok: false,
          error: {
            code: "INVALID_REQUEST",
            message: "Prototype-pollution keys are not permitted in request body.",
          },
        };
      }
      const desc = Object.getOwnPropertyDescriptor(rawBody, key);
      if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
        return {
          ok: false,
          error: {
            code: "INVALID_REQUEST",
            message: "Request body must not contain accessor traps or non-enumerable properties.",
          },
        };
      }
      Object.defineProperty(out, key, {
        value: desc.value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    Object.defineProperty(out, "sly_data", {
      value: filteredSlyData,
      enumerable: true,
      configurable: true,
      writable: true,
    });
    return { ok: true, body: out };
  }

  return {
    ok: false,
    error: {
      code: "INVALID_REQUEST",
      message: "Non-object request bodies cannot be combined with slyData payloads.",
    },
  };
}

/**
 * Creates the unified Member 5 runtime security choke point (`MSR-9` / `ST-09`),
 * wiring `origin`, `consent`, `context-filter`, `write-gate`, `outbound-guard`,
 * and `sanitizer` behind a single fail-closed orchestration API.
 */
export function createSecurityRuntime(options: SecurityRuntimeOptions): SecurityRuntime {
  if (!hasPlainObjectPrototype(options) || typeof options.writePresenter !== "function") {
    throw new SecurityRuntimeConfigError(
      "SecurityRuntimeOptions must include a writePresenter function.",
    );
  }

  const nowFn = options.now ?? (() => Date.now());
  if (typeof nowFn !== "function") {
    throw new SecurityRuntimeConfigError("now option must be a function.");
  }

  if (options.onAuditEvent !== undefined && typeof options.onAuditEvent !== "function") {
    throw new SecurityRuntimeConfigError("onAuditEvent option must be a function.");
  }

  const readNow = (): number => {
    const ts = nowFn();
    if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) {
      throw new SecurityRuntimeConfigError("Clock now() must return a finite non-negative timestamp.");
    }
    return ts;
  };

  const maxDelegationDepth = validateIntegerRange(
    options.maxDelegationDepth,
    DEFAULT_MAX_DELEGATION_DEPTH,
    1,
    MAX_ALLOWED_DELEGATION_DEPTH,
    "maxDelegationDepth",
  );
  const maxTotalDispatches = validateIntegerRange(
    options.maxTotalDispatches,
    DEFAULT_MAX_TOTAL_DISPATCHES,
    1,
    MAX_ALLOWED_TOTAL_DISPATCHES,
    "maxTotalDispatches",
  );
  const maxAuditEntries = validateIntegerRange(
    options.maxAuditEntries,
    DEFAULT_MAX_AUDIT_ENTRIES,
    1,
    MAX_ALLOWED_AUDIT_ENTRIES,
    "maxAuditEntries",
  );
  const defaultPolicyVersion = validateIntegerRange(
    options.policyVersion,
    DEFAULT_RUNTIME_POLICY_VERSION,
    1,
    1_000_000,
    "policyVersion",
  );

  const originOptions = options.originOptions ?? {};
  const registeredSecrets = collectRegisteredSecrets(options);
  const contextPolicy = options.contextPolicy ?? { entries: [] };

  const policyCheck = validateContextPolicy(contextPolicy, { originOptions });
  if (!policyCheck.ok) {
    throw new SecurityRuntimeConfigError(
      `Invalid contextPolicy: ${policyCheck.error.message}`,
    );
  }

  const auditBuffer: RuntimeAuditEntry[] = [];
  let auditCounter = 0;

  function recordAudit(
    action: string,
    outcome: RuntimeAuditOutcome,
    fields: {
      readonly code?: string;
      readonly agentId?: string;
      readonly origin?: string;
      readonly purpose?: string;
      readonly details?: Readonly<Record<string, unknown>>;
    } = {},
  ): void {
    auditCounter += 1;
    const rawEntry: Record<string, unknown> = {
      eventId: `sec_${auditCounter}`,
      timestamp: readNow(),
      action,
      outcome,
      ...(fields.code !== undefined ? { code: fields.code } : {}),
      ...(fields.agentId !== undefined ? { agentId: fields.agentId } : {}),
      ...(fields.origin !== undefined ? { origin: fields.origin } : {}),
      ...(fields.purpose !== undefined ? { purpose: fields.purpose } : {}),
      ...(fields.details !== undefined ? { details: fields.details } : {}),
    };

    let sanitizedEntry: RuntimeAuditEntry;
    try {
      const domTraceJson = sanitizeForDomTrace(rawEntry, {
        registeredSecrets,
      });
      sanitizedEntry = deepFreezeJsonValue(
        JSON.parse(domTraceJson) as RuntimeAuditEntry,
      );
    } catch {
      sanitizedEntry = Object.freeze({
        eventId: `sec_${auditCounter}`,
        timestamp: readNow(),
        action,
        outcome: "error",
        code: "AUDIT_SANITIZATION_FALLBACK",
      });
    }

    if (auditBuffer.length >= maxAuditEntries) {
      auditBuffer.shift();
    }
    auditBuffer.push(sanitizedEntry);

    if (options.onAuditEvent) {
      try {
        options.onAuditEvent(sanitizedEntry);
      } catch {
        // Isolate audit sink errors so enforcement cannot be disrupted.
      }
    }
  }

  let consentManager: ConsentManager;
  let outboundGuard: OutboundGuard;
  let writeGate: WriteGate;

  try {
    consentManager = createConsentManager({
      originOptions,
      now: readNow,
      ...(options.maxSessionTtlMs !== undefined ? { maxSessionTtlMs: options.maxSessionTtlMs } : {}),
      ...(options.defaultDenialTtlMs !== undefined
        ? { defaultDenialTtlMs: options.defaultDenialTtlMs }
        : {}),
      auditSink: (evt: ConsentAuditEvent) => {
        recordAudit(`consent:${evt.type}`, evt.type.includes("denied") || evt.type.includes("aborted") || evt.type.includes("rejected") ? "denied" : "allowed", {
          ...(evt.reason !== undefined ? { code: evt.reason } : {}),
          ...(evt.agentId !== undefined ? { agentId: evt.agentId } : {}),
          ...(evt.origin !== undefined ? { origin: evt.origin } : {}),
        });
      },
    });

    outboundGuard = createOutboundGuard({
      originOptions,
      ...(options.llmProviders !== undefined ? { llmProviders: options.llmProviders } : {}),
      ...(registeredSecrets.length > 0 ? { registeredByokKeys: registeredSecrets } : {}),
      ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
      ...(options.additionalAllowedPeerHeaders !== undefined
        ? { additionalAllowedPeerHeaders: options.additionalAllowedPeerHeaders }
        : {}),
      ...(options.maxRedirectHops !== undefined ? { maxRedirectHops: options.maxRedirectHops } : {}),
    });

    writeGate = createWriteGate({
      presenter: options.writePresenter,
      originOptions,
      registeredSecrets,
      now: readNow,
      ...(options.approvalTtlMs !== undefined ? { approvalTtlMs: options.approvalTtlMs } : {}),
      ...(options.maxPendingApprovals !== undefined
        ? { maxPendingApprovals: options.maxPendingApprovals }
        : {}),
    });
  } catch (error) {
    if (
      error instanceof ConsentValidationError ||
      error instanceof OutboundGuardConfigError ||
      error instanceof WriteGateConfigError ||
      error instanceof SanitizerConfigError
    ) {
      throw new SecurityRuntimeConfigError(sanitizeError(error, { registeredSecrets }).message);
    }
    throw error;
  }

  let totalDispatches = 0;
  let disposed = false;
  const disposalController = new AbortController();

  function denyPeerCall(
    code: SecurityRuntimeErrorCode,
    message: string,
    context: {
      readonly origin?: string;
      readonly agentId?: string;
      readonly purpose?: string;
      readonly reason?: string;
      readonly details?: OriginValidationError;
    } = {},
  ): PeerCallResult {
    recordAudit("peer_dispatch", "denied", {
      code,
      ...(context.agentId !== undefined ? { agentId: context.agentId } : {}),
      ...(context.origin !== undefined ? { origin: context.origin } : {}),
      ...(context.purpose !== undefined ? { purpose: context.purpose } : {}),
      ...(context.reason !== undefined ? { details: { reason: context.reason } } : {}),
    });
    return {
      ok: false,
      error: {
        code,
        message,
        ...(context.origin !== undefined ? { origin: context.origin } : {}),
        ...(context.reason !== undefined ? { reason: context.reason } : {}),
        ...(context.details !== undefined ? { details: context.details } : {}),
      },
    };
  }

  function validateDelegation(
    normalizedOrigin: string,
    normalizedAgentId: string,
    rawDepth: unknown,
    rawChain: unknown,
  ): SecurityRuntimeError | null {
    if (rawDepth !== undefined && (typeof rawDepth !== "number" || !Number.isInteger(rawDepth) || rawDepth < 0)) {
      return {
        code: "INVALID_REQUEST",
        origin: normalizedOrigin,
        message: "delegationDepth must be a non-negative integer.",
      };
    }
    const chainLength = Array.isArray(rawChain) ? rawChain.length : 0;
    const depth = rawDepth === undefined ? chainLength : (rawDepth as number);
    if (depth > maxDelegationDepth) {
      return {
        code: "DELEGATION_DEPTH_EXCEEDED",
        origin: normalizedOrigin,
        message: `Delegation depth (${depth}) exceeds maximum allowed depth (${maxDelegationDepth}).`,
      };
    }

    if (rawChain === undefined) {
      return null;
    }
    if (!Array.isArray(rawChain)) {
      return {
        code: "INVALID_REQUEST",
        origin: normalizedOrigin,
        message: "delegationChain must be an array.",
      };
    }
    if (rawChain.length > maxDelegationDepth) {
      return {
        code: "DELEGATION_DEPTH_EXCEEDED",
        origin: normalizedOrigin,
        message: `Delegation chain length (${rawChain.length}) exceeds maximum depth (${maxDelegationDepth}).`,
      };
    }
    if (depth < rawChain.length) {
      return {
        code: "INVALID_REQUEST",
        origin: normalizedOrigin,
        message: "delegationDepth cannot be less than delegationChain length.",
      };
    }

    const normalizedAgentKey = normalizedAgentId.toLowerCase();
    const seenAgents = new Set<string>();
    const seenOrigins = new Set<string>();

    for (const hop of rawChain) {
      if (typeof hop === "string") {
        const trimmed = hop.trim();
        if (trimmed.length === 0 || hasControlCharacters(trimmed)) {
          return {
            code: "INVALID_REQUEST",
            origin: normalizedOrigin,
            message: "Delegation hop string must be non-empty without control characters.",
          };
        }
        const parsedHop = parseOrigin(trimmed, originOptions);
        if (parsedHop.ok) {
          if (
            parsedHop.value.origin === normalizedOrigin ||
            seenOrigins.has(parsedHop.value.origin)
          ) {
            return {
              code: "DELEGATION_CYCLE_DETECTED",
              origin: normalizedOrigin,
              message: "Circular origin delegation chain detected.",
            };
          }
          seenOrigins.add(parsedHop.value.origin);
        } else if (trimmed.includes("://")) {
          return {
            code: "INVALID_REQUEST",
            origin: normalizedOrigin,
            message: "Invalid origin URL in delegationChain.",
            details: parsedHop.error,
          };
        } else {
          const hopAgentKey = trimmed.toLowerCase();
          if (hopAgentKey === normalizedAgentKey || seenAgents.has(hopAgentKey)) {
            return {
              code: "DELEGATION_CYCLE_DETECTED",
              origin: normalizedOrigin,
              message: "Circular agent delegation chain detected.",
            };
          }
          seenAgents.add(hopAgentKey);
        }
        continue;
      }

      const hopFields = extractSafeObjectFields(hop);
      if (!hopFields.ok) {
        return { ...hopFields.error, origin: normalizedOrigin };
      }

      const hopAgent = hopFields.fields["agentId"];
      const hopOrigin = hopFields.fields["origin"];
      if (hopAgent === undefined && hopOrigin === undefined) {
        return {
          code: "INVALID_REQUEST",
          origin: normalizedOrigin,
          message: "Delegation hop object must specify origin or agentId.",
        };
      }

      if (hopAgent !== undefined) {
        if (
          typeof hopAgent !== "string" ||
          hopAgent.trim().length === 0 ||
          hasControlCharacters(hopAgent)
        ) {
          return {
            code: "INVALID_REQUEST",
            origin: normalizedOrigin,
            message: "Delegation hop agentId must be a non-empty string.",
          };
        }
        const trimmedAgentKey = hopAgent.trim().toLowerCase();
        if (trimmedAgentKey === normalizedAgentKey || seenAgents.has(trimmedAgentKey)) {
          return {
            code: "DELEGATION_CYCLE_DETECTED",
            origin: normalizedOrigin,
            message: "Circular agent delegation chain detected.",
          };
        }
        seenAgents.add(trimmedAgentKey);
      }

      if (hopOrigin !== undefined) {
        if (typeof hopOrigin !== "string") {
          return {
            code: "INVALID_REQUEST",
            origin: normalizedOrigin,
            message: "Delegation hop origin must be a string.",
          };
        }
        const parsedHopOrigin = parseOrigin(hopOrigin, originOptions);
        if (!parsedHopOrigin.ok) {
          return {
            code: "INVALID_REQUEST",
            origin: normalizedOrigin,
            message: "Invalid origin in delegationChain.",
            details: parsedHopOrigin.error,
          };
        }
        if (
          parsedHopOrigin.value.origin === normalizedOrigin ||
          seenOrigins.has(parsedHopOrigin.value.origin)
        ) {
          return {
            code: "DELEGATION_CYCLE_DETECTED",
            origin: normalizedOrigin,
            message: "Circular origin delegation chain detected.",
          };
        }
        seenOrigins.add(parsedHopOrigin.value.origin);
      }
    }

    return null;
  }

  async function dispatchPeerCall(request: PeerCallRequest): Promise<PeerCallResult> {
    if (disposed) {
      return denyPeerCall("RUNTIME_DISPOSED", "Security runtime has been disposed.");
    }

    const extracted = extractSafeObjectFields(request);
    if (!extracted.ok) {
      return denyPeerCall(extracted.error.code, extracted.error.message);
    }
    const fields = extracted.fields;

    const rawSignal = fields["signal"];
    if (rawSignal !== undefined && typeof AbortSignal !== "undefined" && !(rawSignal instanceof AbortSignal)) {
      return denyPeerCall("INVALID_REQUEST", "Request signal must be an AbortSignal.");
    }
    const callerSignal = rawSignal as AbortSignal | undefined;
    if (callerSignal?.aborted) {
      return denyPeerCall("ABORTED", "Peer call was aborted before execution.");
    }

    // Step 1: Origin & URL validation (origin.ts)
    if (typeof fields["origin"] !== "string" || typeof fields["targetUrl"] !== "string") {
      return denyPeerCall("INVALID_REQUEST", "Request origin and targetUrl must be strings.");
    }
    const parsedOrigin = parseOrigin(fields["origin"], originOptions);
    if (!parsedOrigin.ok) {
      return denyPeerCall("INVALID_REQUEST", "Invalid peer origin.", {
        details: parsedOrigin.error,
      });
    }
    const parsedTarget = parseOrigin(fields["targetUrl"], originOptions);
    if (!parsedTarget.ok) {
      return denyPeerCall("INVALID_REQUEST", "Invalid peer targetUrl.", {
        origin: parsedOrigin.value.origin,
        details: parsedTarget.error,
      });
    }
    if (parsedTarget.value.origin !== parsedOrigin.value.origin) {
      return denyPeerCall(
        "INVALID_REQUEST",
        "Request targetUrl origin does not match declared origin.",
        { origin: parsedOrigin.value.origin },
      );
    }

    const rawAgentId = fields["agentId"];
    const rawPurpose = fields["purpose"];
    const rawMethod = fields["method"];
    const rawActionType = fields["actionType"];
    if (
      typeof rawAgentId !== "string" ||
      rawAgentId.trim().length === 0 ||
      hasControlCharacters(rawAgentId) ||
      typeof rawPurpose !== "string" ||
      rawPurpose.trim().length === 0 ||
      hasControlCharacters(rawPurpose) ||
      typeof rawMethod !== "string" ||
      rawMethod.trim().length === 0 ||
      hasControlCharacters(rawMethod) ||
      typeof rawActionType !== "string" ||
      rawActionType.trim().length === 0 ||
      hasControlCharacters(rawActionType)
    ) {
      return denyPeerCall(
        "INVALID_REQUEST",
        "agentId, purpose, method, and actionType must be non-empty strings without control chars.",
        { origin: parsedOrigin.value.origin },
      );
    }

    const agentId = rawAgentId.trim();
    const purpose = rawPurpose.trim();
    const method = rawMethod.trim().toUpperCase();
    const actionType = rawActionType.trim();
    const rawEffect = fields["effect"];
    const effect = typeof rawEffect === "string" ? rawEffect.trim() : undefined;

    // Step 2: Delegation & resource limits (ST-10 / ST-22)
    const delegationErr = validateDelegation(
      parsedOrigin.value.origin,
      agentId,
      fields["delegationDepth"],
      fields["delegationChain"],
    );
    if (delegationErr !== null) {
      return denyPeerCall(delegationErr.code, delegationErr.message, {
        origin: parsedOrigin.value.origin,
        agentId,
        purpose,
        details: delegationErr.details,
      });
    }

    if (totalDispatches >= maxTotalDispatches) {
      return denyPeerCall(
        "DISPATCH_BUDGET_EXCEEDED",
        `Total runtime dispatch budget (${maxTotalDispatches}) exceeded.`,
        { origin: parsedOrigin.value.origin, agentId, purpose },
      );
    }
    totalDispatches += 1;

    // Step 3: Consent verification & AbortSignal linking (MSR-1 / ST-01 / ST-14 / ST-16)
    const actionRisk = classifyWriteAction({ method, actionType, effect });
    const defaultCapability: Capability =
      actionRisk.classification === "irreversible"
        ? "irreversible"
        : actionRisk.classification === "read-only"
          ? "read"
          : "write";
    const capabilities =
      fields["capabilities"] !== undefined
        ? (fields["capabilities"] as readonly Capability[])
        : [defaultCapability];

    const requiresConfirmation =
      actionRisk.requiresConfirmation ||
      (Array.isArray(capabilities) &&
        capabilities.some((cap) => cap === "write" || cap === "irreversible"));

    const manifestFingerprint =
      typeof fields["manifestFingerprint"] === "string"
        ? fields["manifestFingerprint"]
        : DEFAULT_MANIFEST_FINGERPRINT;
    const policyVersion =
      fields["policyVersion"] !== undefined
        ? (fields["policyVersion"] as number)
        : defaultPolicyVersion;

    const consentScope: ConsentScope = {
      agentId,
      destinationUrl: parsedTarget.value.origin,
      purpose,
      capabilities,
      fields: [],
      manifestFingerprint,
      policyVersion,
    };

    const execStart = consentManager.beginExecution(consentScope, { signal: callerSignal });
    if (!execStart.ok) {
      const mappedCode: SecurityRuntimeErrorCode =
        execStart.reason === "manifest-changed"
          ? "MANIFEST_DRIFT_DETECTED"
          : execStart.reason === "policy-changed"
            ? "POLICY_DRIFT_DETECTED"
            : execStart.reason === "aborted"
              ? "ABORTED"
              : "CONSENT_DENIED";
      return denyPeerCall(mappedCode, "Consent check failed for peer request.", {
        origin: parsedOrigin.value.origin,
        agentId,
        purpose,
        reason: execStart.reason,
      });
    }

    const handle: ExecutionHandle = execStart.handle;
    const linkedSignal = composeAbortSignals(callerSignal, handle.signal);

    try {
      const check1 = handle.recheck();
      if (!check1.ok) {
        return denyPeerCall(
          check1.reason === "manifest-changed"
            ? "MANIFEST_DRIFT_DETECTED"
            : check1.reason === "policy-changed"
              ? "POLICY_DRIFT_DETECTED"
              : check1.reason === "aborted"
                ? "ABORTED"
                : "CONSENT_DENIED",
          "Consent invalidated prior to context filtering.",
          { origin: parsedOrigin.value.origin, agentId, purpose, reason: check1.reason },
        );
      }

      // Step 4: Private-context filtering (MSR-3 / ST-03)
      let filteredSlyData: Readonly<Record<string, unknown>> | undefined;
      if (fields["slyData"] !== undefined) {
        const filterRes = filterPrivateContext(
          fields["slyData"],
          {
            destinationUrl: parsedOrigin.value.origin,
            purpose,
            direction: "to_downstream",
          },
          contextPolicy,
          { originOptions },
        );
        if (!filterRes.ok) {
          return denyPeerCall("CONTEXT_FILTER_DENIED", "Private-context filter rejected slyData.", {
            origin: parsedOrigin.value.origin,
            agentId,
            purpose,
            reason: filterRes.error.code,
          });
        }

        for (const releasedField of filterRes.releasedFieldNames) {
          if (!isFieldAuthorizedByGrant(releasedField, handle.grant.fields)) {
            return denyPeerCall(
              "CONSENT_DENIED",
              "Released private-context field is not covered by active consent grant.",
              { origin: parsedOrigin.value.origin, agentId, purpose, reason: "insufficient-scope" },
            );
          }
        }
        filteredSlyData = filterRes.data;
      }

      const rawBody = fields["body"] as OutboundBodyInput;
      const combinedBodyRes = combineBodyAndFilteredSlyData(rawBody, filteredSlyData, method);
      if (!combinedBodyRes.ok) {
        return denyPeerCall(combinedBodyRes.error.code, combinedBodyRes.error.message, {
          origin: parsedOrigin.value.origin,
          agentId,
          purpose,
        });
      }

      const check2 = handle.recheck();
      if (!check2.ok || linkedSignal.signal.aborted) {
        return denyPeerCall(
          check2.ok || check2.reason === "aborted" ? "ABORTED" : "CONSENT_DENIED",
          "Consent revoked prior to outbound dispatch.",
          { origin: parsedOrigin.value.origin, agentId, purpose, reason: check2.ok ? "aborted" : check2.reason },
        );
      }

      // Step 5 & 6: Write-action confirmation (MSR-5 / ST-05 / ST-13) + Guarded fetch (MSR-2 / MSR-4)
      const headersSnapshotRes = snapshotSafeHeaders(fields["headers"]);
      if (!headersSnapshotRes.ok) {
        return denyPeerCall(headersSnapshotRes.error.code, headersSnapshotRes.error.message, {
          origin: parsedOrigin.value.origin,
          agentId,
          purpose,
        });
      }
      const headers = headersSnapshotRes.headers;
      const peerSummary =
        typeof fields["peerSummary"] === "string" ? fields["peerSummary"] : undefined;

      if (requiresConfirmation) {
        const proposal: WriteActionProposal = {
          origin: parsedOrigin.value.origin,
          targetUrl: parsedTarget.value.href,
          method,
          actionType,
          purpose,
          agentId,
          policyVersion,
          payload: combinedBodyRes.body ?? null,
          ...(peerSummary !== undefined ? { peerSummary } : {}),
        };

        const writeResult = await writeGate.executeGuardedWrite(
          proposal,
          async (approvedSnapshot: ApprovedWriteSnapshot) => {
            const checkPreFetch = handle.recheck();
            if (!checkPreFetch.ok || linkedSignal.signal.aborted) {
              return {
                ok: false as const,
                stageError: {
                  code: "ABORTED" as SecurityRuntimeErrorCode,
                  message: "Consent revoked prior to guarded peer fetch.",
                  reason: checkPreFetch.ok ? "aborted" : checkPreFetch.reason,
                },
              };
            }

            const fetchRes = await outboundGuard.fetchPeer(approvedSnapshot.targetUrl, {
              method: approvedSnapshot.method,
              ...(headers !== undefined ? { headers: headers as HeadersInit } : {}),
              ...(BODY_SUPPORTING_METHODS.has(approvedSnapshot.method) &&
              approvedSnapshot.payload !== null
                ? { body: approvedSnapshot.payload as OutboundBodyInput }
                : {}),
              signal: linkedSignal.signal,
            });
            return { ok: true as const, fetchRes };
          },
          { signal: linkedSignal.signal },
        );

        if (!writeResult.ok) {
          const code: SecurityRuntimeErrorCode =
            writeResult.error.code === "ABORTED" || writeResult.error.code === "APPROVAL_REVOKED"
              ? writeResult.error.code === "ABORTED"
                ? "ABORTED"
                : "CONSENT_DENIED"
              : "WRITE_CONFIRMATION_DENIED";
          return denyPeerCall(code, writeResult.error.message, {
            origin: parsedOrigin.value.origin,
            agentId,
            purpose,
            reason: writeResult.error.code,
          });
        }

        if (!writeResult.value.ok) {
          return denyPeerCall(
            writeResult.value.stageError.code,
            writeResult.value.stageError.message,
            {
              origin: parsedOrigin.value.origin,
              agentId,
              purpose,
              reason: writeResult.value.stageError.reason,
            },
          );
        }

        const fetchRes = writeResult.value.fetchRes;
        if (!fetchRes.ok) {
          const code: SecurityRuntimeErrorCode =
            fetchRes.error.code === "ABORTED" ? "ABORTED" : "OUTBOUND_GUARD_BLOCKED";
          return denyPeerCall(code, fetchRes.error.message, {
            origin: parsedOrigin.value.origin,
            agentId,
            purpose,
            reason: fetchRes.error.code,
          });
        }

        const postCheck = handle.recheck();
        if (!postCheck.ok || linkedSignal.signal.aborted) {
          return denyPeerCall(
            "ABORTED",
            "Execution aborted due to consent revocation before completion.",
            { origin: parsedOrigin.value.origin, agentId, purpose, reason: postCheck.ok ? "aborted" : postCheck.reason },
          );
        }

        recordAudit("peer_dispatch", "allowed", {
          agentId,
          origin: fetchRes.origin,
          purpose,
          details: {
            method,
            actionType,
            classification: actionRisk.classification,
            redirectHops: fetchRes.redirectHops,
            snapshotDigest: writeResult.snapshotDigest,
          },
        });

        return {
          ok: true,
          response: fetchRes.response,
          finalUrl: fetchRes.finalUrl,
          origin: fetchRes.origin,
          redirectHops: fetchRes.redirectHops,
          ...(filteredSlyData !== undefined ? { filteredSlyData } : {}),
          approvalSnapshotDigest: writeResult.snapshotDigest,
        };
      }

      // Read-only path: bypass write confirmation, still enforce outboundGuard.fetchPeer
      const fetchRes = await outboundGuard.fetchPeer(parsedTarget.value.href, {
        method,
        ...(headers !== undefined ? { headers: headers as HeadersInit } : {}),
        ...(combinedBodyRes.body !== undefined ? { body: combinedBodyRes.body } : {}),
        signal: linkedSignal.signal,
      });

      if (!fetchRes.ok) {
        const code: SecurityRuntimeErrorCode =
          fetchRes.error.code === "ABORTED" ? "ABORTED" : "OUTBOUND_GUARD_BLOCKED";
        return denyPeerCall(code, fetchRes.error.message, {
          origin: parsedOrigin.value.origin,
          agentId,
          purpose,
          reason: fetchRes.error.code,
        });
      }

      const postCheck = handle.recheck();
      if (!postCheck.ok || linkedSignal.signal.aborted) {
        return denyPeerCall(
          "ABORTED",
          "Execution aborted due to consent revocation before completion.",
          { origin: parsedOrigin.value.origin, agentId, purpose, reason: postCheck.ok ? "aborted" : postCheck.reason },
        );
      }

      recordAudit("peer_dispatch", "allowed", {
        agentId,
        origin: fetchRes.origin,
        purpose,
        details: {
          method,
          actionType,
          classification: actionRisk.classification,
          redirectHops: fetchRes.redirectHops,
        },
      });

      return {
        ok: true,
        response: fetchRes.response,
        finalUrl: fetchRes.finalUrl,
        origin: fetchRes.origin,
        redirectHops: fetchRes.redirectHops,
        ...(filteredSlyData !== undefined ? { filteredSlyData } : {}),
      };
    } finally {
      linkedSignal.cleanup();
      handle.complete();
    }
  }

  async function dispatchLlmCall(request: LlmCallRequest): Promise<LlmCallResult> {
    if (disposed) {
      recordAudit("llm_dispatch", "denied", { code: "RUNTIME_DISPOSED" });
      return {
        ok: false,
        error: { code: "RUNTIME_DISPOSED", message: "Security runtime has been disposed." },
      };
    }

    const extracted = extractSafeObjectFields(request);
    if (!extracted.ok) {
      recordAudit("llm_dispatch", "denied", { code: extracted.error.code });
      return { ok: false, error: extracted.error };
    }
    const fields = extracted.fields;

    const rawSignal = fields["signal"];
    if (rawSignal !== undefined && typeof AbortSignal !== "undefined" && !(rawSignal instanceof AbortSignal)) {
      return {
        ok: false,
        error: { code: "INVALID_REQUEST", message: "Request signal must be an AbortSignal." },
      };
    }
    const signal = rawSignal as AbortSignal | undefined;
    if (signal?.aborted) {
      recordAudit("llm_dispatch", "denied", { code: "ABORTED" });
      return { ok: false, error: { code: "ABORTED", message: "LLM call was aborted." } };
    }

    if (typeof fields["origin"] !== "string" || typeof fields["targetUrl"] !== "string") {
      recordAudit("llm_dispatch", "denied", { code: "INVALID_REQUEST" });
      return {
        ok: false,
        error: { code: "INVALID_REQUEST", message: "LLM origin and targetUrl must be strings." },
      };
    }

    const parsedOrigin = parseOrigin(fields["origin"], originOptions);
    if (!parsedOrigin.ok) {
      recordAudit("llm_dispatch", "denied", { code: "INVALID_REQUEST" });
      return {
        ok: false,
        error: { code: "INVALID_REQUEST", message: "Invalid LLM origin.", details: parsedOrigin.error },
      };
    }
    const parsedTarget = parseOrigin(fields["targetUrl"], originOptions);
    if (!parsedTarget.ok || parsedTarget.value.origin !== parsedOrigin.value.origin) {
      recordAudit("llm_dispatch", "denied", {
        code: "INVALID_REQUEST",
        origin: parsedOrigin.value.origin,
      });
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          origin: parsedOrigin.value.origin,
          message: "LLM targetUrl is invalid or does not match declared origin.",
        },
      };
    }

    const rawAgentId = fields["agentId"];
    if (
      typeof rawAgentId !== "string" ||
      rawAgentId.trim().length === 0 ||
      hasControlCharacters(rawAgentId)
    ) {
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          origin: parsedOrigin.value.origin,
          message: "agentId must be a non-empty string without control chars.",
        },
      };
    }
    const agentId = rawAgentId.trim();
    const purpose = typeof fields["purpose"] === "string" ? fields["purpose"].trim() : undefined;

    if (totalDispatches >= maxTotalDispatches) {
      recordAudit("llm_dispatch", "denied", {
        code: "DISPATCH_BUDGET_EXCEEDED",
        agentId,
        origin: parsedOrigin.value.origin,
      });
      return {
        ok: false,
        error: {
          code: "DISPATCH_BUDGET_EXCEEDED",
          origin: parsedOrigin.value.origin,
          message: `Total runtime dispatch budget (${maxTotalDispatches}) exceeded.`,
        },
      };
    }
    totalDispatches += 1;

    const method = typeof fields["method"] === "string" ? fields["method"].trim().toUpperCase() : "POST";
    const headers = fields["headers"] as
      | HeadersInit
      | Readonly<Record<string, string>>
      | undefined;
    const body = fields["body"] as OutboundBodyInput;

    const linkedLlmSignal = composeAbortSignals(signal, disposalController.signal);
    let fetchRes;
    try {
      fetchRes = await outboundGuard.fetchLlm(parsedTarget.value.href, {
        method,
        ...(headers !== undefined ? { headers } : {}),
        ...(body !== undefined ? { body } : {}),
        signal: linkedLlmSignal.signal,
      });
    } finally {
      linkedLlmSignal.cleanup();
    }

    if (disposed) {
      recordAudit("llm_dispatch", "denied", {
        code: "RUNTIME_DISPOSED",
        agentId,
        origin: parsedOrigin.value.origin,
      });
      return {
        ok: false,
        error: {
          code: "RUNTIME_DISPOSED",
          origin: parsedOrigin.value.origin,
          message: "Security runtime was disposed while LLM request was in flight.",
        },
      };
    }

    if (signal?.aborted) {
      recordAudit("llm_dispatch", "denied", {
        code: "ABORTED",
        agentId,
        origin: parsedOrigin.value.origin,
      });
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: parsedOrigin.value.origin,
          message: "LLM request was aborted.",
        },
      };
    }

    if (!fetchRes.ok) {
      const code: SecurityRuntimeErrorCode =
        fetchRes.error.code === "ABORTED" ? "ABORTED" : "OUTBOUND_GUARD_BLOCKED";
      recordAudit("llm_dispatch", "denied", {
        code,
        agentId,
        origin: parsedOrigin.value.origin,
        ...(purpose !== undefined ? { purpose } : {}),
        details: { reason: fetchRes.error.code },
      });
      return {
        ok: false,
        error: {
          code,
          origin: parsedOrigin.value.origin,
          reason: fetchRes.error.code,
          message: fetchRes.error.message,
        },
      };
    }

    recordAudit("llm_dispatch", "allowed", {
      agentId,
      origin: fetchRes.origin,
      ...(purpose !== undefined ? { purpose } : {}),
      details: { method, redirectHops: fetchRes.redirectHops },
    });

    return {
      ok: true,
      response: fetchRes.response,
      finalUrl: fetchRes.finalUrl,
      origin: fetchRes.origin,
      redirectHops: fetchRes.redirectHops,
    };
  }

  function grantConsent(input: GrantConsentInput): GrantConsentResult {
    if (disposed) {
      return {
        ok: false,
        error: { code: "RUNTIME_DISPOSED", message: "Security runtime has been disposed." },
      };
    }
    const extracted = extractSafeObjectFields(input);
    if (!extracted.ok) {
      return { ok: false, error: extracted.error };
    }
    const fields = extracted.fields;

    if (typeof fields["origin"] !== "string") {
      return {
        ok: false,
        error: { code: "INVALID_REQUEST", message: "Consent grant origin must be a string." },
      };
    }
    const parsedOrigin = parseOrigin(fields["origin"], originOptions);
    if (!parsedOrigin.ok) {
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          message: "Invalid origin in grantConsent.",
          details: parsedOrigin.error,
        },
      };
    }

    const capabilities = (fields["capabilities"] ?? []) as readonly Capability[];
    const approvedFields = (fields["fields"] ?? []) as readonly string[];
    const lifetime: GrantLifetime = (fields["lifetime"] as GrantLifetime | undefined) ?? "session";

    const scope: ConsentScope = {
      agentId: fields["agentId"] as string,
      destinationUrl: parsedOrigin.value.origin,
      purpose: fields["purpose"] as string,
      capabilities,
      fields: approvedFields,
      manifestFingerprint:
        typeof fields["manifestFingerprint"] === "string"
          ? fields["manifestFingerprint"]
          : DEFAULT_MANIFEST_FINGERPRINT,
      policyVersion:
        fields["policyVersion"] !== undefined
          ? (fields["policyVersion"] as number)
          : defaultPolicyVersion,
    };

    const decision: ConsentDecision = {
      decision: "approve",
      approvedCapabilities: capabilities,
      approvedFields,
      lifetime,
      ...(fields["ttlMs"] !== undefined ? { ttlMs: fields["ttlMs"] as number } : {}),
    };

    try {
      const result = consentManager.recordDecision(scope, decision);
      if (!result.granted) {
        return {
          ok: false,
          error: {
            code: "CONSENT_DENIED",
            origin: parsedOrigin.value.origin,
            reason: result.reason,
            message: "Consent decision was not granted.",
          },
        };
      }
      return { ok: true, decision: result };
    } catch (error) {
      const safeMsg = sanitizeError(error, { registeredSecrets }).message;
      return {
        ok: false,
        error: {
          code: "INVALID_REQUEST",
          origin: parsedOrigin.value.origin,
          message: safeMsg,
        },
      };
    }
  }

  function revokeByOrigin(originUrl: string): RuntimeRevokeResult {
    const parsed = parseOrigin(originUrl, originOptions);
    if (!parsed.ok) {
      throw new SecurityRuntimeConfigError("revokeByOrigin requires a valid origin URL.");
    }
    const consentRes = consentManager.revoke({ type: "origin", origin: parsed.value.origin });
    const writeRevoked = writeGate.revokeByOrigin(parsed.value.origin);
    recordAudit("revoke_origin", "allowed", {
      origin: parsed.value.origin,
      details: {
        consentCount: consentRes.revokedGrantIds.length,
        abortedExecutions: consentRes.abortedExecutionCount,
        writeApprovalsRevoked: writeRevoked,
      },
    });
    return {
      consentRevokedIds: consentRes.revokedGrantIds,
      abortedExecutions: consentRes.abortedExecutionCount,
      writeApprovalsRevoked: writeRevoked,
    };
  }

  function revokeByAgent(agentId: string): RuntimeRevokeResult {
    const consentRes = consentManager.revoke({ type: "agent", agentId });
    const writeRevoked = writeGate.revokeByAgent(agentId);
    recordAudit("revoke_agent", "allowed", {
      agentId,
      details: {
        consentCount: consentRes.revokedGrantIds.length,
        abortedExecutions: consentRes.abortedExecutionCount,
        writeApprovalsRevoked: writeRevoked,
      },
    });
    return {
      consentRevokedIds: consentRes.revokedGrantIds,
      abortedExecutions: consentRes.abortedExecutionCount,
      writeApprovalsRevoked: writeRevoked,
    };
  }

  function revokeAll(): RuntimeRevokeResult {
    const writeRevoked = writeGate.revokeAll();
    consentManager.clearSession("revoked-all");
    recordAudit("revoke_all", "allowed", {
      details: { writeApprovalsRevoked: writeRevoked },
    });
    return {
      consentRevokedIds: Object.freeze([]),
      abortedExecutions: 0,
      writeApprovalsRevoked: writeRevoked,
    };
  }

  function invalidateManifest(
    agentId: string,
    currentFingerprint?: string | null,
  ): RuntimeRevokeResult {
    const consentRes = consentManager.invalidateManifest(agentId, currentFingerprint);
    const writeRevoked = writeGate.revokeByAgent(agentId);
    recordAudit("invalidate_manifest", "allowed", {
      agentId,
      code: consentRes.reason,
      details: {
        consentCount: consentRes.invalidatedGrantIds.length,
        abortedExecutions: consentRes.abortedExecutionCount,
        writeApprovalsRevoked: writeRevoked,
      },
    });
    return {
      consentRevokedIds: consentRes.invalidatedGrantIds,
      abortedExecutions: consentRes.abortedExecutionCount,
      writeApprovalsRevoked: writeRevoked,
    };
  }

  function scanBundle(
    files: readonly ExportBundleFile[],
    scanOptions: ExportScanOptions = {},
  ): ExportScanResult {
    const mergedSecrets = Array.from(
      new Set([...registeredSecrets, ...(scanOptions.registeredSecrets ?? [])]),
    );
    const result = scanExportBundle(files, {
      ...scanOptions,
      ...(mergedSecrets.length > 0 ? { registeredSecrets: mergedSecrets } : {}),
    });
    recordAudit("export_scan", result.safe ? "allowed" : "denied", {
      code: result.safe ? "EXPORT_CLEAN" : "EXPORT_SECRETS_BLOCKED",
      details: {
        scannedFiles: result.scannedFiles,
        findingCount: result.safe ? 0 : result.findings.length,
      },
    });
    return result;
  }

  function getAuditLog(): readonly RuntimeAuditEntry[] {
    return Object.freeze([...auditBuffer]);
  }

  function getDispatchCount(): number {
    return totalDispatches;
  }

  function dispose(): void {
    if (disposed) {
      return;
    }
    disposed = true;
    disposalController.abort("disposed");
    writeGate.revokeAll();
    consentManager.dispose();
    recordAudit("runtime_disposed", "allowed");
  }

  return {
    pinnedLlmOrigins: outboundGuard.pinnedLlmOrigins,
    dispatchPeerCall,
    dispatchLlmCall,
    grantConsent,
    revokeByOrigin,
    revokeByAgent,
    revokeAll,
    invalidateManifest,
    scanExportBundle: scanBundle,
    getAuditLog,
    getDispatchCount,
    dispose,
  };
}
