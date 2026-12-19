import {
  parseOrigin,
  type NormalizedOrigin,
  type OriginValidationError,
  type OriginValidationOptions,
} from "./origin.js";

export type Capability = string;
export type GrantLifetime = "once" | "session";

export interface ConsentScope {
  readonly agentId: string;
  readonly destinationUrl: string;
  readonly purpose: string;
  readonly capabilities: readonly Capability[];
  readonly fields: readonly string[];
  readonly manifestFingerprint: string;
  readonly policyVersion: number;
}

export interface NormalizedConsentScope {
  readonly agentId: string;
  readonly exactOrigin: NormalizedOrigin;
  readonly origin: string;
  readonly purpose: string;
  readonly capabilities: readonly Capability[];
  readonly fields: readonly string[];
  readonly manifestFingerprint: string;
  readonly policyVersion: number;
}

/** Frozen readonly inspection snapshot; never reusable as authorization proof. */
export interface ConsentGrant {
  readonly grantId: string;
  readonly agentId: string;
  readonly origin: string;
  readonly purpose: string;
  readonly capabilities: readonly Capability[];
  readonly fields: readonly string[];
  readonly manifestFingerprint: string;
  readonly policyVersion: number;
  readonly lifetime: GrantLifetime;
  readonly createdAt: number;
  readonly expiresAt: number | null;
  readonly revokedAt: number | null;
  readonly expiredAt: number | null;
  readonly consumed: boolean;
  readonly consumedAt: number | null;
}

export type ConsentDecision =
  | {
      readonly decision: "approve";
      readonly approvedCapabilities: readonly Capability[];
      readonly approvedFields: readonly string[];
      readonly lifetime: GrantLifetime;
      readonly ttlMs?: number;
    }
  | {
      readonly decision: "deny";
      readonly cacheDenial?: boolean;
      readonly ttlMs?: number;
      readonly reason?: string;
    };

export type ConsentPromptFn = (
  scope: NormalizedConsentScope,
) => Promise<ConsentDecision | null | undefined> | ConsentDecision | null | undefined;

export type ConsentValidationErrorCode =
  | "INVALID_SCOPE"
  | "INVALID_DECISION"
  | "INVALID_AGENT_ID"
  | "INVALID_REVOKE_TARGET"
  | "INVALID_CONFIG"
  | "MANAGER_DISPOSED";

export class ConsentValidationError extends Error {
  readonly code: ConsentValidationErrorCode;
  readonly details?: OriginValidationError;

  constructor(code: ConsentValidationErrorCode, message: string, details?: OriginValidationError) {
    super(message);
    this.name = "ConsentValidationError";
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export type ConsentFailureReason =
  | "invalid-scope"
  | "missing"
  | "denied"
  | "denied-cached"
  | "partial-consent"
  | "insufficient-scope"
  | "manifest-changed"
  | "invalid-fingerprint"
  | "policy-changed"
  | "expired"
  | "revoked"
  | "aborted"
  | "session-cleared"
  | "prompt-failed";

export type ScopeValidationResult =
  | { readonly ok: true; readonly scope: NormalizedConsentScope }
  | { readonly ok: false; readonly error: ConsentValidationError };

export type ConsentCheckResult =
  | {
      readonly allowed: true;
      /** Inspection-only frozen snapshot; never reusable authorization proof. */
      readonly grant: ConsentGrant;
    }
  | {
      readonly allowed: false;
      readonly reason:
        | "invalid-scope"
        | "missing"
        | "denied-cached"
        | "insufficient-scope"
        | "manifest-changed"
        | "policy-changed"
        | "expired"
        | "session-cleared";
      readonly error?: ConsentValidationError;
      readonly grant?: ConsentGrant;
      readonly missingCapabilities?: readonly Capability[];
      readonly missingFields?: readonly string[];
      readonly previousFingerprints?: readonly string[];
      readonly invalidatedGrantIds?: readonly string[];
    };

export type ConsentDecisionResult =
  | {
      readonly granted: true;
      readonly partial: false;
      readonly grant: ConsentGrant;
      readonly approvedScope: NormalizedConsentScope;
    }
  | {
      readonly granted: true;
      readonly partial: true;
      readonly grant: ConsentGrant;
      readonly approvedScope: NormalizedConsentScope;
      readonly missingCapabilities: readonly Capability[];
      readonly missingFields: readonly string[];
    }
  | {
      readonly granted: false;
      readonly reason: "denied" | "denied-cached" | "prompt-failed" | "session-cleared" | "aborted";
      readonly cached: boolean;
      readonly error?: Error;
    };

export interface BeginExecutionOptions {
  /** Optional parent cancellation signal; pre-aborted signals prevent dispatch without consuming once grants. */
  readonly signal?: AbortSignal;
}

export type ExecutionRecheckFailureReason =
  | "revoked"
  | "expired"
  | "manifest-changed"
  | "invalid-fingerprint"
  | "policy-changed"
  | "aborted"
  | "session-cleared"
  | "completed";

export interface ExecutionHandle {
  readonly executionId: string;
  readonly grant: ConsentGrant;
  readonly authorizedScope: NormalizedConsentScope;
  readonly signal: AbortSignal;
  /** Synchronous step-boundary check verifying ownership (for once grants), active state, expiry, revocation, and drift. */
  recheck():
    | { readonly ok: true }
    | { readonly ok: false; readonly reason: ExecutionRecheckFailureReason };
  /** Retires the handle, removes parent signal listeners, and clears active execution tracking. Idempotent. */
  complete(): void;
}

export type ExecutionStartResult =
  | { readonly ok: true; readonly handle: ExecutionHandle }
  | {
      readonly ok: false;
      readonly reason:
        | "invalid-scope"
        | "missing"
        | "denied-cached"
        | "insufficient-scope"
        | "manifest-changed"
        | "policy-changed"
        | "expired"
        | "aborted"
        | "session-cleared";
      readonly check?: Extract<ConsentCheckResult, { readonly allowed: false }>;
    };

export interface RunAuthorizedOptions extends BeginExecutionOptions {
  readonly promptFn?: ConsentPromptFn;
  readonly promptOnMissing?: boolean;
}

export type RunAuthorizedResult<T> =
  | {
      readonly ok: true;
      readonly value: T;
      readonly grant: ConsentGrant;
      readonly authorizedScope: NormalizedConsentScope;
    }
  | {
      readonly ok: false;
      readonly reason: ConsentFailureReason;
      readonly approvedScope?: NormalizedConsentScope;
      readonly missingCapabilities?: readonly Capability[];
      readonly missingFields?: readonly string[];
      readonly error?: Error;
    };

export type RevokeTarget =
  | { readonly type: "grant"; readonly grantId: string }
  | { readonly type: "agent"; readonly agentId: string }
  | { readonly type: "origin"; readonly origin: string };

export interface RevokeResult {
  readonly revokedGrantIds: readonly string[];
  readonly abortedExecutionCount: number;
}

export interface ManifestInvalidationResult {
  readonly ok: boolean;
  readonly reason: "unchanged" | "manifest-changed" | "invalid-fingerprint" | "session-cleared";
  readonly invalidatedGrantIds: readonly string[];
  readonly abortedExecutionCount: number;
}

export type ConsentAuditEventType =
  | "consent-requested"
  | "consent-granted"
  | "consent-partial-granted"
  | "consent-denied"
  | "consent-denied-cached"
  | "consent-revoked"
  | "grant-expired"
  | "grant-consumed"
  | "manifest-changed"
  | "manifest-invalidated-fail-closed"
  | "policy-changed"
  | "execution-started"
  | "execution-aborted"
  | "execution-completed"
  | "validation-rejected"
  | "prompt-failed"
  | "session-cleared";

export interface ConsentAuditEvent {
  readonly eventId: string;
  readonly timestamp: number;
  readonly type: ConsentAuditEventType;
  readonly agentId?: string;
  readonly origin?: string;
  readonly grantId?: string;
  readonly executionId?: string;
  readonly capabilities?: readonly Capability[];
  /** Approved or requested field NAMES only — never field values. */
  readonly fieldNames?: readonly string[];
  /** Opaque runtime manifest identifier only — never raw content or secrets. */
  readonly manifestFingerprint?: string;
  readonly policyVersion?: number;
  readonly reason?: string;
}

export type ConsentAuditSink = (event: ConsentAuditEvent) => void;

export interface ConsentManagerOptions {
  readonly originOptions?: OriginValidationOptions;
  readonly auditSink?: ConsentAuditSink;
  readonly maxSessionTtlMs?: number;
  readonly defaultDenialTtlMs?: number;
  readonly now?: () => number;
}

export interface ConsentManager {
  validateScope(scope: ConsentScope): ScopeValidationResult;
  checkConsent(scope: ConsentScope): ConsentCheckResult;
  recordDecision(scope: ConsentScope, decision: ConsentDecision): ConsentDecisionResult;
  requestConsent(
    scope: ConsentScope,
    promptFn: ConsentPromptFn,
    options?: BeginExecutionOptions,
  ): Promise<ConsentDecisionResult>;
  beginExecution(scope: ConsentScope, options?: BeginExecutionOptions): ExecutionStartResult;
  runAuthorized<T>(
    scope: ConsentScope,
    options: RunAuthorizedOptions,
    fn: (handle: ExecutionHandle) => Promise<T> | T,
  ): Promise<RunAuthorizedResult<T>>;
  revoke(target: RevokeTarget): RevokeResult;
  invalidateManifest(agentId: string, currentFingerprint?: string | null): ManifestInvalidationResult;
  clearSession(reason?: string): void;
  dispose(): void;
}

type InternalAbortReason =
  | "parent-aborted"
  | "revoked"
  | "expired"
  | "manifest-changed"
  | "policy-changed"
  | "invalid-manifest-fingerprint"
  | "session-cleared"
  | "disposed";

interface InternalConsentGrant {
  readonly grantId: string;
  readonly agentId: string;
  readonly origin: string;
  readonly purpose: string;
  readonly capabilities: readonly Capability[];
  readonly fields: readonly string[];
  readonly manifestFingerprint: string;
  readonly policyVersion: number;
  readonly lifetime: GrantLifetime;
  readonly createdAt: number;
  readonly expiresAt: number | null;
  revokedAt: number | null;
  expiredAt: number | null;
  consumed: boolean;
  consumedAt: number | null;
  consumedByExecutionId: string | null;
}

interface InternalDeniedEntry {
  readonly expiresAt: number;
}

interface InternalActiveExecution {
  readonly executionId: string;
  readonly grantId: string;
  readonly agentId: string;
  readonly origin: string;
  readonly boundGeneration: number;
  readonly authorizedScope: NormalizedConsentScope;
  readonly controller: AbortController;
  completed: boolean;
  abortReason: InternalAbortReason | null;
  parentCleanup: (() => void) | null;
}

const DEFAULT_MAX_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_DENIAL_TTL_MS = 5 * 60 * 1000;
const MAX_TIMEOUT_DELAY_MS = 2_147_483_647;

function hasControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function validateNonEmptyOpaqueString(value: unknown, label: string): string | ConsentValidationError {
  if (typeof value !== "string") {
    return new ConsentValidationError("INVALID_SCOPE", `${label} must be a string.`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || hasControlCharacters(value)) {
    return new ConsentValidationError(
      "INVALID_SCOPE",
      `${label} must be non-empty and free of control characters.`,
    );
  }
  return trimmed;
}

function validateTokenList(
  values: unknown,
  label: string,
  options: { readonly allowEmpty: boolean },
): readonly string[] | ConsentValidationError {
  if (!Array.isArray(values)) {
    return new ConsentValidationError("INVALID_SCOPE", `${label} must be an array.`);
  }
  if (!options.allowEmpty && values.length === 0) {
    return new ConsentValidationError("INVALID_SCOPE", `${label} must not be empty.`);
  }

  const deduped = new Set<string>();
  for (const item of values) {
    if (typeof item !== "string") {
      return new ConsentValidationError("INVALID_SCOPE", `${label} entries must be strings.`);
    }
    const trimmed = item.trim();
    if (trimmed.length === 0 || hasControlCharacters(item)) {
      return new ConsentValidationError(
        "INVALID_SCOPE",
        `${label} entries must be non-empty and free of control characters.`,
      );
    }
    if (trimmed.includes("*") || trimmed.includes("?")) {
      return new ConsentValidationError(
        "INVALID_SCOPE",
        `${label} entries must not contain wildcard characters.`,
      );
    }
    deduped.add(trimmed);
  }

  return Array.from(deduped).sort();
}

function freezeNormalizedScope(scope: {
  agentId: string;
  exactOrigin: NormalizedOrigin;
  purpose: string;
  capabilities: readonly Capability[];
  fields: readonly string[];
  manifestFingerprint: string;
  policyVersion: number;
}): NormalizedConsentScope {
  return Object.freeze({
    agentId: scope.agentId,
    exactOrigin: Object.freeze({ ...scope.exactOrigin }),
    origin: scope.exactOrigin.origin,
    purpose: scope.purpose,
    capabilities: Object.freeze([...scope.capabilities]),
    fields: Object.freeze([...scope.fields]),
    manifestFingerprint: scope.manifestFingerprint,
    policyVersion: scope.policyVersion,
  });
}

function toGrantSnapshot(grant: InternalConsentGrant): ConsentGrant {
  return Object.freeze({
    grantId: grant.grantId,
    agentId: grant.agentId,
    origin: grant.origin,
    purpose: grant.purpose,
    capabilities: Object.freeze([...grant.capabilities]),
    fields: Object.freeze([...grant.fields]),
    manifestFingerprint: grant.manifestFingerprint,
    policyVersion: grant.policyVersion,
    lifetime: grant.lifetime,
    createdAt: grant.createdAt,
    expiresAt: grant.expiresAt,
    revokedAt: grant.revokedAt,
    expiredAt: grant.expiredAt,
    consumed: grant.consumed,
    consumedAt: grant.consumedAt,
  });
}

function buildDenialKey(scope: NormalizedConsentScope): string {
  return JSON.stringify([
    scope.agentId,
    scope.origin,
    scope.purpose,
    scope.capabilities,
    scope.fields,
    scope.manifestFingerprint,
    scope.policyVersion,
  ]);
}

function isSubsetOf(required: readonly string[], allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return required.every((item) => allowedSet.has(item));
}

function findMissingItems(required: readonly string[], allowed: readonly string[]): readonly string[] {
  const allowedSet = new Set(allowed);
  return Object.freeze(required.filter((item) => !allowedSet.has(item)));
}

function mapAbortReason(abortReason: InternalAbortReason | null): ExecutionRecheckFailureReason {
  switch (abortReason) {
    case "parent-aborted":
      return "aborted";
    case "revoked":
      return "revoked";
    case "expired":
      return "expired";
    case "manifest-changed":
      return "manifest-changed";
    case "policy-changed":
      return "policy-changed";
    case "invalid-manifest-fingerprint":
      return "invalid-fingerprint";
    case "session-cleared":
    case "disposed":
      return "session-cleared";
    case null:
      return "aborted";
  }
}

function createId(prefix: string, counter: number): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return `${prefix}_${globalThis.crypto.randomUUID()}`;
  }
  return `${prefix}_${counter}`;
}

export function createConsentManager(options: ConsentManagerOptions = {}): ConsentManager {
  const maxSessionTtlMs = options.maxSessionTtlMs ?? DEFAULT_MAX_SESSION_TTL_MS;
  const defaultDenialTtlMs = options.defaultDenialTtlMs ?? DEFAULT_DENIAL_TTL_MS;

  if (
    typeof maxSessionTtlMs !== "number" ||
    !Number.isFinite(maxSessionTtlMs) ||
    maxSessionTtlMs <= 0
  ) {
    throw new ConsentValidationError(
      "INVALID_CONFIG",
      "maxSessionTtlMs must be a finite positive number.",
    );
  }
  if (
    typeof defaultDenialTtlMs !== "number" ||
    !Number.isFinite(defaultDenialTtlMs) ||
    defaultDenialTtlMs <= 0
  ) {
    throw new ConsentValidationError(
      "INVALID_CONFIG",
      "defaultDenialTtlMs must be a finite positive number.",
    );
  }

  const now = options.now ?? (() => Date.now());

  const grantStore = new Map<string, InternalConsentGrant>();
  const denialCache = new Map<string, InternalDeniedEntry>();
  const activeExecutions = new Map<string, InternalActiveExecution>();
  const expiryTimers = new Map<string, ReturnType<typeof setTimeout>>();

  let sessionGeneration = 0;
  let disposed = false;
  let idCounter = 0;

  function nextId(prefix: string): string {
    idCounter += 1;
    return createId(prefix, idCounter);
  }

  function emitAudit(
    type: ConsentAuditEventType,
    fields: Omit<ConsentAuditEvent, "eventId" | "timestamp" | "type"> = {},
  ): void {
    if (!options.auditSink) {
      return;
    }
    const event: ConsentAuditEvent = Object.freeze({
      eventId: nextId("evt"),
      timestamp: now(),
      type,
      ...(fields.agentId !== undefined ? { agentId: fields.agentId } : {}),
      ...(fields.origin !== undefined ? { origin: fields.origin } : {}),
      ...(fields.grantId !== undefined ? { grantId: fields.grantId } : {}),
      ...(fields.executionId !== undefined ? { executionId: fields.executionId } : {}),
      ...(fields.capabilities !== undefined
        ? { capabilities: Object.freeze([...fields.capabilities]) }
        : {}),
      ...(fields.fieldNames !== undefined
        ? { fieldNames: Object.freeze([...fields.fieldNames]) }
        : {}),
      ...(fields.manifestFingerprint !== undefined
        ? { manifestFingerprint: fields.manifestFingerprint }
        : {}),
      ...(fields.policyVersion !== undefined ? { policyVersion: fields.policyVersion } : {}),
      ...(fields.reason !== undefined ? { reason: fields.reason } : {}),
    });

    try {
      options.auditSink(event);
    } catch {
      // Isolate audit sink failures so security enforcement never aborts mid-transition.
    }
  }

  function clearGrantTimer(grantId: string): void {
    const timer = expiryTimers.get(grantId);
    if (timer !== undefined) {
      clearTimeout(timer);
      expiryTimers.delete(grantId);
    }
  }

  function scheduleExpiryTimer(grantId: string, expiresAt: number): void {
    clearGrantTimer(grantId);
    const remaining = expiresAt - now();
    if (remaining <= 0) {
      processExpirations();
      return;
    }
    const delay = Math.min(remaining, MAX_TIMEOUT_DELAY_MS);
    const timer = setTimeout(() => {
      expiryTimers.delete(grantId);
      const grant = grantStore.get(grantId);
      if (!grant || grant.revokedAt !== null || grant.expiredAt !== null) {
        return;
      }
      if (now() >= expiresAt) {
        processExpirations();
      } else {
        scheduleExpiryTimer(grantId, expiresAt);
      }
    }, delay);
    expiryTimers.set(grantId, timer);
  }

  function hasActiveExecutionForGrant(grantId: string): boolean {
    for (const exec of activeExecutions.values()) {
      if (exec.grantId === grantId && !exec.completed) {
        return true;
      }
    }
    return false;
  }

  function isAvailableForNewAuthorization(grant: InternalConsentGrant): boolean {
    return grant.revokedAt === null && grant.expiredAt === null && !grant.consumed;
  }

  function isDriftEligible(grant: InternalConsentGrant): boolean {
    return (
      grant.revokedAt === null &&
      grant.expiredAt === null &&
      (!grant.consumed || hasActiveExecutionForGrant(grant.grantId))
    );
  }

  function abortExecution(executionId: string, reason: InternalAbortReason): boolean {
    const exec = activeExecutions.get(executionId);
    if (!exec || exec.completed || exec.controller.signal.aborted) {
      return false;
    }

    exec.abortReason = reason;
    if (exec.parentCleanup) {
      exec.parentCleanup();
      exec.parentCleanup = null;
    }
    exec.controller.abort(reason);
    activeExecutions.delete(executionId);

    emitAudit("execution-aborted", {
      agentId: exec.agentId,
      origin: exec.origin,
      grantId: exec.grantId,
      executionId: exec.executionId,
      reason: mapAbortReason(reason),
    });
    return true;
  }

  function abortExecutionsForGrant(grantId: string, reason: InternalAbortReason): number {
    let abortedCount = 0;
    for (const exec of Array.from(activeExecutions.values())) {
      if (exec.grantId === grantId && !exec.completed) {
        if (abortExecution(exec.executionId, reason)) {
          abortedCount += 1;
        }
      }
    }
    return abortedCount;
  }

  function processExpirations(): void {
    const currentTime = now();
    for (const grant of grantStore.values()) {
      if (
        grant.expiresAt !== null &&
        grant.expiredAt === null &&
        grant.revokedAt === null &&
        currentTime >= grant.expiresAt
      ) {
        grant.expiredAt = currentTime;
        clearGrantTimer(grant.grantId);
        abortExecutionsForGrant(grant.grantId, "expired");
        emitAudit("grant-expired", {
          agentId: grant.agentId,
          origin: grant.origin,
          grantId: grant.grantId,
          manifestFingerprint: grant.manifestFingerprint,
          policyVersion: grant.policyVersion,
        });
      }
    }

    for (const [key, entry] of denialCache.entries()) {
      if (currentTime >= entry.expiresAt) {
        denialCache.delete(key);
      }
    }
  }

  function validateScope(scope: ConsentScope): ScopeValidationResult {
    if (typeof scope !== "object" || scope === null || Array.isArray(scope)) {
      return {
        ok: false,
        error: new ConsentValidationError("INVALID_SCOPE", "Consent scope must be an object."),
      };
    }

    const agentId = validateNonEmptyOpaqueString(scope.agentId, "agentId");
    if (agentId instanceof ConsentValidationError) {
      return { ok: false, error: agentId };
    }

    const purpose = validateNonEmptyOpaqueString(scope.purpose, "purpose");
    if (purpose instanceof ConsentValidationError) {
      return { ok: false, error: purpose };
    }

    if (typeof scope.destinationUrl !== "string") {
      return {
        ok: false,
        error: new ConsentValidationError("INVALID_SCOPE", "destinationUrl must be a string."),
      };
    }
    const originResult = parseOrigin(scope.destinationUrl, options.originOptions);
    if (!originResult.ok) {
      return {
        ok: false,
        error: new ConsentValidationError(
          "INVALID_SCOPE",
          originResult.error.message,
          originResult.error,
        ),
      };
    }

    const capabilities = validateTokenList(scope.capabilities, "capabilities", {
      allowEmpty: false,
    });
    if (capabilities instanceof ConsentValidationError) {
      return { ok: false, error: capabilities };
    }

    const fields = validateTokenList(scope.fields, "fields", { allowEmpty: true });
    if (fields instanceof ConsentValidationError) {
      return { ok: false, error: fields };
    }

    const manifestFingerprint = validateNonEmptyOpaqueString(
      scope.manifestFingerprint,
      "manifestFingerprint",
    );
    if (manifestFingerprint instanceof ConsentValidationError) {
      return { ok: false, error: manifestFingerprint };
    }

    if (
      typeof scope.policyVersion !== "number" ||
      !Number.isInteger(scope.policyVersion) ||
      scope.policyVersion < 1
    ) {
      return {
        ok: false,
        error: new ConsentValidationError(
          "INVALID_SCOPE",
          "policyVersion must be an integer >= 1.",
        ),
      };
    }

    return {
      ok: true,
      scope: freezeNormalizedScope({
        agentId,
        exactOrigin: originResult.value,
        purpose,
        capabilities,
        fields,
        manifestFingerprint,
        policyVersion: scope.policyVersion,
      }),
    };
  }

  function validateDecision(
    normalizedScope: NormalizedConsentScope,
    decision: ConsentDecision,
  ):
    | {
        readonly ok: true;
        readonly kind: "approve";
        readonly approvedCapabilities: readonly Capability[];
        readonly approvedFields: readonly string[];
        readonly lifetime: GrantLifetime;
        readonly ttlMs: number | undefined;
      }
    | {
        readonly ok: true;
        readonly kind: "deny";
        readonly cacheDenial: boolean;
        readonly ttlMs: number | undefined;
        readonly reason: string | undefined;
      }
    | { readonly ok: false; readonly error: ConsentValidationError } {
    if (typeof decision !== "object" || decision === null || Array.isArray(decision)) {
      return {
        ok: false,
        error: new ConsentValidationError("INVALID_DECISION", "Decision must be an object."),
      };
    }

    if (decision.decision === "approve") {
      const approvedCapabilities = validateTokenList(
        decision.approvedCapabilities,
        "approvedCapabilities",
        { allowEmpty: false },
      );
      if (approvedCapabilities instanceof ConsentValidationError) {
        return {
          ok: false,
          error: new ConsentValidationError("INVALID_DECISION", approvedCapabilities.message),
        };
      }
      if (!isSubsetOf(approvedCapabilities, normalizedScope.capabilities)) {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "approvedCapabilities must be a subset of requested capabilities.",
          ),
        };
      }

      const approvedFields = validateTokenList(decision.approvedFields, "approvedFields", {
        allowEmpty: true,
      });
      if (approvedFields instanceof ConsentValidationError) {
        return {
          ok: false,
          error: new ConsentValidationError("INVALID_DECISION", approvedFields.message),
        };
      }
      if (!isSubsetOf(approvedFields, normalizedScope.fields)) {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "approvedFields must be a subset of requested fields.",
          ),
        };
      }

      if (decision.lifetime !== "once" && decision.lifetime !== "session") {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "lifetime must be 'once' or 'session'.",
          ),
        };
      }

      if (decision.ttlMs !== undefined) {
        if (decision.lifetime === "once") {
          return {
            ok: false,
            error: new ConsentValidationError(
              "INVALID_DECISION",
              "ttlMs is not valid for 'once' grants.",
            ),
          };
        }
        if (
          typeof decision.ttlMs !== "number" ||
          !Number.isFinite(decision.ttlMs) ||
          decision.ttlMs <= 0 ||
          decision.ttlMs > maxSessionTtlMs
        ) {
          return {
            ok: false,
            error: new ConsentValidationError(
              "INVALID_DECISION",
              "ttlMs must be a finite positive number within maxSessionTtlMs.",
            ),
          };
        }
      }

      return {
        ok: true,
        kind: "approve",
        approvedCapabilities,
        approvedFields,
        lifetime: decision.lifetime,
        ttlMs: decision.ttlMs,
      };
    }

    if (decision.decision === "deny") {
      const record = decision as unknown as Record<string, unknown>;
      if (
        record["approvedCapabilities"] !== undefined ||
        record["approvedFields"] !== undefined ||
        record["lifetime"] !== undefined
      ) {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "Deny decisions must not carry approval-only properties.",
          ),
        };
      }

      if (decision.cacheDenial !== undefined && typeof decision.cacheDenial !== "boolean") {
        return {
          ok: false,
          error: new ConsentValidationError("INVALID_DECISION", "cacheDenial must be a boolean."),
        };
      }

      if (
        decision.ttlMs !== undefined &&
        (typeof decision.ttlMs !== "number" ||
          !Number.isFinite(decision.ttlMs) ||
          decision.ttlMs <= 0 ||
          decision.ttlMs > maxSessionTtlMs)
      ) {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "Denial ttlMs must be a finite positive number within maxSessionTtlMs.",
          ),
        };
      }

      if (
        decision.reason !== undefined &&
        (typeof decision.reason !== "string" || hasControlCharacters(decision.reason))
      ) {
        return {
          ok: false,
          error: new ConsentValidationError(
            "INVALID_DECISION",
            "Denial reason must be a string without control characters.",
          ),
        };
      }

      return {
        ok: true,
        kind: "deny",
        cacheDenial: decision.cacheDenial === true,
        ttlMs: decision.ttlMs,
        reason: decision.reason,
      };
    }

    return {
      ok: false,
      error: new ConsentValidationError("INVALID_DECISION", "Unknown consent decision type."),
    };
  }

  function checkNormalizedConsent(normalizedScope: NormalizedConsentScope): ConsentCheckResult {
    processExpirations();

    // Step 4: Unified manifest & policy drift scan across drift-eligible grants for agentId.
    const manifestStale: InternalConsentGrant[] = [];
    const policyStale: InternalConsentGrant[] = [];

    for (const grant of grantStore.values()) {
      if (grant.agentId !== normalizedScope.agentId || !isDriftEligible(grant)) {
        continue;
      }
      if (grant.manifestFingerprint !== normalizedScope.manifestFingerprint) {
        manifestStale.push(grant);
      }
      if (grant.policyVersion !== normalizedScope.policyVersion) {
        policyStale.push(grant);
      }
    }

    if (manifestStale.length > 0) {
      const currentTime = now();
      const previousFingerprints = Array.from(
        new Set(manifestStale.map((grant) => grant.manifestFingerprint)),
      );
      const manifestSet = new Set(manifestStale);
      const allStale = Array.from(new Set([...manifestStale, ...policyStale]));
      const invalidatedGrantIds: string[] = [];
      const policyOnlyInvalidatedIds: string[] = [];

      for (const grant of allStale) {
        grant.revokedAt = currentTime;
        clearGrantTimer(grant.grantId);
        invalidatedGrantIds.push(grant.grantId);
        if (manifestSet.has(grant)) {
          abortExecutionsForGrant(grant.grantId, "manifest-changed");
        } else {
          policyOnlyInvalidatedIds.push(grant.grantId);
          abortExecutionsForGrant(grant.grantId, "policy-changed");
        }
      }

      emitAudit("manifest-changed", {
        agentId: normalizedScope.agentId,
        manifestFingerprint: normalizedScope.manifestFingerprint,
        policyVersion: normalizedScope.policyVersion,
        reason: `invalidated=${invalidatedGrantIds.length}`,
      });

      if (policyOnlyInvalidatedIds.length > 0) {
        emitAudit("policy-changed", {
          agentId: normalizedScope.agentId,
          manifestFingerprint: normalizedScope.manifestFingerprint,
          policyVersion: normalizedScope.policyVersion,
          reason: `invalidated=${policyOnlyInvalidatedIds.length}`,
        });
      }

      return {
        allowed: false,
        reason: "manifest-changed",
        previousFingerprints: Object.freeze(previousFingerprints),
        invalidatedGrantIds: Object.freeze(invalidatedGrantIds),
      };
    }

    if (policyStale.length > 0) {
      const currentTime = now();
      const invalidatedGrantIds: string[] = [];

      for (const grant of policyStale) {
        grant.revokedAt = currentTime;
        clearGrantTimer(grant.grantId);
        invalidatedGrantIds.push(grant.grantId);
        abortExecutionsForGrant(grant.grantId, "policy-changed");
      }

      emitAudit("policy-changed", {
        agentId: normalizedScope.agentId,
        manifestFingerprint: normalizedScope.manifestFingerprint,
        policyVersion: normalizedScope.policyVersion,
        reason: `invalidated=${invalidatedGrantIds.length}`,
      });

      return {
        allowed: false,
        reason: "policy-changed",
        invalidatedGrantIds: Object.freeze(invalidatedGrantIds),
      };
    }

    // Step 5: Complete-scope denial cache lookup.
    const denialKey = buildDenialKey(normalizedScope);
    const cachedDenial = denialCache.get(denialKey);
    if (cachedDenial !== undefined) {
      if (now() < cachedDenial.expiresAt) {
        emitAudit("consent-denied-cached", {
          agentId: normalizedScope.agentId,
          origin: normalizedScope.origin,
          capabilities: normalizedScope.capabilities,
          fieldNames: normalizedScope.fields,
          manifestFingerprint: normalizedScope.manifestFingerprint,
          policyVersion: normalizedScope.policyVersion,
        });
        return { allowed: false, reason: "denied-cached" };
      }
      denialCache.delete(denialKey);
    }

    // Step 6: Available grant lookup for (agentId, origin, purpose).
    const availableMatchingPurpose: InternalConsentGrant[] = [];
    for (const grant of grantStore.values()) {
      if (
        isAvailableForNewAuthorization(grant) &&
        grant.agentId === normalizedScope.agentId &&
        grant.origin === normalizedScope.origin &&
        grant.purpose === normalizedScope.purpose
      ) {
        availableMatchingPurpose.push(grant);
      }
    }

    if (availableMatchingPurpose.length > 0) {
      for (let index = availableMatchingPurpose.length - 1; index >= 0; index -= 1) {
        const candidate = availableMatchingPurpose[index];
        if (
          candidate &&
          isSubsetOf(normalizedScope.capabilities, candidate.capabilities) &&
          isSubsetOf(normalizedScope.fields, candidate.fields)
        ) {
          return {
            allowed: true,
            grant: toGrantSnapshot(candidate),
          };
        }
      }

      const latest = availableMatchingPurpose[availableMatchingPurpose.length - 1];
      if (latest) {
        return {
          allowed: false,
          reason: "insufficient-scope",
          grant: toGrantSnapshot(latest),
          missingCapabilities: findMissingItems(
            normalizedScope.capabilities,
            latest.capabilities,
          ),
          missingFields: findMissingItems(normalizedScope.fields, latest.fields),
        };
      }
    }

    // Distinguish an expired matching grant from a never-existing grant using the latest matching record.
    const allGrants = Array.from(grantStore.values());
    for (let index = allGrants.length - 1; index >= 0; index -= 1) {
      const grant = allGrants[index];
      if (
        grant &&
        grant.agentId === normalizedScope.agentId &&
        grant.origin === normalizedScope.origin &&
        grant.purpose === normalizedScope.purpose &&
        grant.manifestFingerprint === normalizedScope.manifestFingerprint &&
        grant.policyVersion === normalizedScope.policyVersion
      ) {
        if (grant.expiredAt !== null && grant.revokedAt === null && !grant.consumed) {
          return { allowed: false, reason: "expired" };
        }
        break;
      }
    }

    return { allowed: false, reason: "missing" };
  }

  function checkConsent(scope: ConsentScope): ConsentCheckResult {
    if (disposed) {
      return { allowed: false, reason: "session-cleared" };
    }
    const validated = validateScope(scope);
    if (!validated.ok) {
      return { allowed: false, reason: "invalid-scope", error: validated.error };
    }
    return checkNormalizedConsent(validated.scope);
  }

  function recordDecisionInternal(
    normalizedScope: NormalizedConsentScope,
    decision: ConsentDecision,
  ): ConsentDecisionResult {
    const validatedDecision = validateDecision(normalizedScope, decision);
    if (!validatedDecision.ok) {
      emitAudit("validation-rejected", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        reason: validatedDecision.error.code,
      });
      throw validatedDecision.error;
    }

    const currentTime = now();

    if (validatedDecision.kind === "deny") {
      if (validatedDecision.cacheDenial) {
        const ttl = validatedDecision.ttlMs ?? defaultDenialTtlMs;
        denialCache.set(buildDenialKey(normalizedScope), {
          expiresAt: currentTime + ttl,
        });
      }
      emitAudit("consent-denied", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        capabilities: normalizedScope.capabilities,
        fieldNames: normalizedScope.fields,
        manifestFingerprint: normalizedScope.manifestFingerprint,
        policyVersion: normalizedScope.policyVersion,
        reason: validatedDecision.cacheDenial ? "cached" : "denied",
      });
      return {
        granted: false,
        reason: "denied",
        cached: validatedDecision.cacheDenial,
      };
    }

    // Supersede any prior expired grants for the same (agentId, origin, purpose).
    for (const [existingId, existingGrant] of grantStore.entries()) {
      if (
        existingGrant.expiredAt !== null &&
        existingGrant.agentId === normalizedScope.agentId &&
        existingGrant.origin === normalizedScope.origin &&
        existingGrant.purpose === normalizedScope.purpose
      ) {
        grantStore.delete(existingId);
      }
    }

    const grantId = nextId("grant");
    const expiresAt =
      validatedDecision.lifetime === "session" && validatedDecision.ttlMs !== undefined
        ? currentTime + validatedDecision.ttlMs
        : null;

    const internalGrant: InternalConsentGrant = {
      grantId,
      agentId: normalizedScope.agentId,
      origin: normalizedScope.origin,
      purpose: normalizedScope.purpose,
      capabilities: validatedDecision.approvedCapabilities,
      fields: validatedDecision.approvedFields,
      manifestFingerprint: normalizedScope.manifestFingerprint,
      policyVersion: normalizedScope.policyVersion,
      lifetime: validatedDecision.lifetime,
      createdAt: currentTime,
      expiresAt,
      revokedAt: null,
      expiredAt: null,
      consumed: false,
      consumedAt: null,
      consumedByExecutionId: null,
    };

    grantStore.set(grantId, internalGrant);

    if (expiresAt !== null) {
      scheduleExpiryTimer(grantId, expiresAt);
    }

    const missingCapabilities = findMissingItems(
      normalizedScope.capabilities,
      validatedDecision.approvedCapabilities,
    );
    const missingFields = findMissingItems(
      normalizedScope.fields,
      validatedDecision.approvedFields,
    );
    const partial = missingCapabilities.length > 0 || missingFields.length > 0;

    const approvedScope = freezeNormalizedScope({
      agentId: normalizedScope.agentId,
      exactOrigin: normalizedScope.exactOrigin,
      purpose: normalizedScope.purpose,
      capabilities: validatedDecision.approvedCapabilities,
      fields: validatedDecision.approvedFields,
      manifestFingerprint: normalizedScope.manifestFingerprint,
      policyVersion: normalizedScope.policyVersion,
    });

    const snapshot = toGrantSnapshot(internalGrant);

    emitAudit(partial ? "consent-partial-granted" : "consent-granted", {
      agentId: internalGrant.agentId,
      origin: internalGrant.origin,
      grantId: internalGrant.grantId,
      capabilities: internalGrant.capabilities,
      fieldNames: internalGrant.fields,
      manifestFingerprint: internalGrant.manifestFingerprint,
      policyVersion: internalGrant.policyVersion,
    });

    if (partial) {
      return {
        granted: true,
        partial: true,
        grant: snapshot,
        approvedScope,
        missingCapabilities,
        missingFields,
      };
    }

    return {
      granted: true,
      partial: false,
      grant: snapshot,
      approvedScope,
    };
  }

  function recordDecision(scope: ConsentScope, decision: ConsentDecision): ConsentDecisionResult {
    if (disposed) {
      throw new ConsentValidationError("MANAGER_DISPOSED", "Consent manager has been disposed.");
    }
    const validatedScope = validateScope(scope);
    if (!validatedScope.ok) {
      emitAudit("validation-rejected", { reason: validatedScope.error.code });
      throw validatedScope.error;
    }
    return recordDecisionInternal(validatedScope.scope, decision);
  }

  async function requestConsent(
    scope: ConsentScope,
    promptFn: ConsentPromptFn,
    requestOptions?: BeginExecutionOptions,
  ): Promise<ConsentDecisionResult> {
    if (disposed) {
      return { granted: false, reason: "session-cleared", cached: false };
    }

    const validatedScope = validateScope(scope);
    if (!validatedScope.ok) {
      emitAudit("validation-rejected", { reason: validatedScope.error.code });
      throw validatedScope.error;
    }

    if (requestOptions?.signal?.aborted) {
      emitAudit("execution-aborted", {
        agentId: validatedScope.scope.agentId,
        origin: validatedScope.scope.origin,
        reason: "parent-aborted",
      });
      return { granted: false, reason: "aborted", cached: false };
    }

    const normalizedScope = validatedScope.scope;
    const preCheck = checkNormalizedConsent(normalizedScope);
    if (preCheck.allowed) {
      return {
        granted: true,
        partial: false,
        grant: preCheck.grant,
        approvedScope: normalizedScope,
      };
    }
    if (preCheck.reason === "denied-cached") {
      return { granted: false, reason: "denied-cached", cached: true };
    }

    const startGeneration = sessionGeneration;
    emitAudit("consent-requested", {
      agentId: normalizedScope.agentId,
      origin: normalizedScope.origin,
      capabilities: normalizedScope.capabilities,
      fieldNames: normalizedScope.fields,
      manifestFingerprint: normalizedScope.manifestFingerprint,
      policyVersion: normalizedScope.policyVersion,
    });

    let promptDecision: ConsentDecision | null | undefined;
    try {
      promptDecision = await promptFn(normalizedScope);
    } catch (error) {
      if (disposed || sessionGeneration !== startGeneration) {
        emitAudit("execution-aborted", {
          agentId: normalizedScope.agentId,
          origin: normalizedScope.origin,
          reason: "session-cleared",
        });
        return { granted: false, reason: "session-cleared", cached: false };
      }
      if (requestOptions?.signal?.aborted) {
        return { granted: false, reason: "aborted", cached: false };
      }
      emitAudit("prompt-failed", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
      });
      return {
        granted: false,
        reason: "prompt-failed",
        cached: false,
        error: error instanceof Error ? error : new Error("Consent prompt failed."),
      };
    }

    if (disposed || sessionGeneration !== startGeneration) {
      emitAudit("execution-aborted", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        reason: "session-cleared",
      });
      return { granted: false, reason: "session-cleared", cached: false };
    }

    if (requestOptions?.signal?.aborted) {
      emitAudit("execution-aborted", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        reason: "parent-aborted",
      });
      return { granted: false, reason: "aborted", cached: false };
    }

    if (promptDecision === null || promptDecision === undefined) {
      emitAudit("consent-denied", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        capabilities: normalizedScope.capabilities,
        fieldNames: normalizedScope.fields,
        manifestFingerprint: normalizedScope.manifestFingerprint,
        policyVersion: normalizedScope.policyVersion,
        reason: "dismissed",
      });
      return { granted: false, reason: "denied", cached: false };
    }

    return recordDecisionInternal(normalizedScope, promptDecision);
  }

  function beginExecution(
    scope: ConsentScope,
    beginOptions?: BeginExecutionOptions,
  ): ExecutionStartResult {
    if (disposed) {
      return { ok: false, reason: "session-cleared" };
    }

    const validatedScope = validateScope(scope);
    if (!validatedScope.ok) {
      return {
        ok: false,
        reason: "invalid-scope",
        check: { allowed: false, reason: "invalid-scope", error: validatedScope.error },
      };
    }

    const normalizedScope = validatedScope.scope;

    // Check parent AbortSignal BEFORE consuming any once grant.
    if (beginOptions?.signal?.aborted) {
      emitAudit("execution-aborted", {
        agentId: normalizedScope.agentId,
        origin: normalizedScope.origin,
        reason: "parent-aborted",
      });
      return { ok: false, reason: "aborted" };
    }

    const check = checkNormalizedConsent(normalizedScope);
    if (!check.allowed) {
      return { ok: false, reason: check.reason, check };
    }

    const internalGrant = grantStore.get(check.grant.grantId);
    if (!internalGrant || !isAvailableForNewAuthorization(internalGrant)) {
      return { ok: false, reason: "missing" };
    }

    const executionId = nextId("exec");
    const currentTime = now();

    if (internalGrant.lifetime === "once") {
      internalGrant.consumed = true;
      internalGrant.consumedAt = currentTime;
      internalGrant.consumedByExecutionId = executionId;
      emitAudit("grant-consumed", {
        agentId: internalGrant.agentId,
        origin: internalGrant.origin,
        grantId: internalGrant.grantId,
        executionId,
      });
    }

    const controller = new AbortController();
    const exec: InternalActiveExecution = {
      executionId,
      grantId: internalGrant.grantId,
      agentId: internalGrant.agentId,
      origin: internalGrant.origin,
      boundGeneration: sessionGeneration,
      authorizedScope: normalizedScope,
      controller,
      completed: false,
      abortReason: null,
      parentCleanup: null,
    };

    if (beginOptions?.signal) {
      const parentSignal = beginOptions.signal;
      const onParentAbort = (): void => {
        abortExecution(executionId, "parent-aborted");
      };
      parentSignal.addEventListener("abort", onParentAbort, { once: true });
      exec.parentCleanup = () => {
        parentSignal.removeEventListener("abort", onParentAbort);
      };
    }

    activeExecutions.set(executionId, exec);

    const grantSnapshot = toGrantSnapshot(internalGrant);

    emitAudit("execution-started", {
      agentId: internalGrant.agentId,
      origin: internalGrant.origin,
      grantId: internalGrant.grantId,
      executionId,
      capabilities: normalizedScope.capabilities,
      fieldNames: normalizedScope.fields,
    });

    const handle: ExecutionHandle = {
      executionId,
      grant: grantSnapshot,
      authorizedScope: normalizedScope,
      signal: controller.signal,
      recheck() {
        if (exec.completed) {
          return { ok: false, reason: "completed" };
        }
        if (disposed || exec.boundGeneration !== sessionGeneration) {
          return { ok: false, reason: "session-cleared" };
        }

        processExpirations();

        if (exec.controller.signal.aborted) {
          return { ok: false, reason: mapAbortReason(exec.abortReason) };
        }

        const liveGrant = grantStore.get(exec.grantId);
        if (!liveGrant || liveGrant.revokedAt !== null) {
          return { ok: false, reason: "revoked" };
        }
        if (liveGrant.expiredAt !== null) {
          return { ok: false, reason: "expired" };
        }
        if (
          liveGrant.lifetime === "once" &&
          (!liveGrant.consumed || liveGrant.consumedByExecutionId !== exec.executionId)
        ) {
          return { ok: false, reason: "revoked" };
        }
        if (liveGrant.manifestFingerprint !== exec.authorizedScope.manifestFingerprint) {
          return { ok: false, reason: "manifest-changed" };
        }
        if (liveGrant.policyVersion !== exec.authorizedScope.policyVersion) {
          return { ok: false, reason: "policy-changed" };
        }

        return { ok: true };
      },
      complete() {
        if (exec.completed) {
          return;
        }
        exec.completed = true;
        if (exec.parentCleanup) {
          exec.parentCleanup();
          exec.parentCleanup = null;
        }
        activeExecutions.delete(exec.executionId);
        emitAudit("execution-completed", {
          agentId: exec.agentId,
          origin: exec.origin,
          grantId: exec.grantId,
          executionId: exec.executionId,
        });
      },
    };

    return { ok: true, handle };
  }

  async function runAuthorized<T>(
    scope: ConsentScope,
    runOptions: RunAuthorizedOptions,
    fn: (handle: ExecutionHandle) => Promise<T> | T,
  ): Promise<RunAuthorizedResult<T>> {
    if (disposed) {
      return { ok: false, reason: "session-cleared" };
    }

    const validatedScope = validateScope(scope);
    if (!validatedScope.ok) {
      emitAudit("validation-rejected", { reason: validatedScope.error.code });
      throw validatedScope.error;
    }

    if (runOptions.signal?.aborted) {
      emitAudit("execution-aborted", {
        agentId: validatedScope.scope.agentId,
        origin: validatedScope.scope.origin,
        reason: "parent-aborted",
      });
      return { ok: false, reason: "aborted" };
    }

    let startResult = beginExecution(scope, { signal: runOptions.signal });

    const shouldPrompt =
      !startResult.ok &&
      runOptions.promptFn !== undefined &&
      runOptions.promptOnMissing !== false &&
      (startResult.reason === "missing" ||
        startResult.reason === "insufficient-scope" ||
        startResult.reason === "manifest-changed" ||
        startResult.reason === "policy-changed" ||
        startResult.reason === "expired");

    if (shouldPrompt && runOptions.promptFn) {
      const decisionResult = await requestConsent(scope, runOptions.promptFn, {
        signal: runOptions.signal,
      });

      if (!decisionResult.granted) {
        return {
          ok: false,
          reason: decisionResult.reason,
          ...(decisionResult.error !== undefined ? { error: decisionResult.error } : {}),
        };
      }

      if (decisionResult.partial) {
        return {
          ok: false,
          reason: "partial-consent",
          approvedScope: decisionResult.approvedScope,
          missingCapabilities: decisionResult.missingCapabilities,
          missingFields: decisionResult.missingFields,
        };
      }

      if (runOptions.signal?.aborted) {
        return { ok: false, reason: "aborted" };
      }

      startResult = beginExecution(scope, { signal: runOptions.signal });
    }

    if (!startResult.ok) {
      return {
        ok: false,
        reason: startResult.reason,
        ...(startResult.check?.error !== undefined ? { error: startResult.check.error } : {}),
      };
    }

    const { handle } = startResult;
    try {
      const value = await fn(handle);
      const postCheck = handle.recheck();
      if (!postCheck.ok) {
        return {
          ok: false,
          reason: postCheck.reason === "completed" ? "aborted" : postCheck.reason,
        };
      }
      return {
        ok: true,
        value,
        grant: handle.grant,
        authorizedScope: handle.authorizedScope,
      };
    } finally {
      handle.complete();
    }
  }

  function revoke(target: RevokeTarget): RevokeResult {
    if (typeof target !== "object" || target === null) {
      throw new ConsentValidationError("INVALID_REVOKE_TARGET", "Revoke target must be an object.");
    }

    let normalizedOriginFilter: string | null = null;
    if (target.type === "grant") {
      if (
        typeof target.grantId !== "string" ||
        target.grantId.trim().length === 0 ||
        hasControlCharacters(target.grantId)
      ) {
        throw new ConsentValidationError("INVALID_REVOKE_TARGET", "grantId must be non-empty.");
      }
    } else if (target.type === "agent") {
      if (
        typeof target.agentId !== "string" ||
        target.agentId.trim().length === 0 ||
        hasControlCharacters(target.agentId)
      ) {
        throw new ConsentValidationError("INVALID_REVOKE_TARGET", "agentId must be non-empty.");
      }
    } else if (target.type === "origin") {
      const parsed = parseOrigin(target.origin, options.originOptions);
      if (!parsed.ok) {
        throw new ConsentValidationError(
          "INVALID_REVOKE_TARGET",
          parsed.error.message,
          parsed.error,
        );
      }
      normalizedOriginFilter = parsed.value.origin;
    } else {
      throw new ConsentValidationError("INVALID_REVOKE_TARGET", "Unknown revoke target type.");
    }

    if (disposed) {
      return { revokedGrantIds: Object.freeze([]), abortedExecutionCount: 0 };
    }

    processExpirations();

    const currentTime = now();
    const revokedGrantIds: string[] = [];
    let abortedExecutionCount = 0;

    for (const grant of grantStore.values()) {
      if (!isDriftEligible(grant)) {
        continue;
      }
      const matches =
        (target.type === "grant" && grant.grantId === target.grantId.trim()) ||
        (target.type === "agent" && grant.agentId === target.agentId.trim()) ||
        (target.type === "origin" && grant.origin === normalizedOriginFilter);

      if (!matches) {
        continue;
      }

      grant.revokedAt = currentTime;
      clearGrantTimer(grant.grantId);
      revokedGrantIds.push(grant.grantId);
      abortedExecutionCount += abortExecutionsForGrant(grant.grantId, "revoked");
      emitAudit("consent-revoked", {
        agentId: grant.agentId,
        origin: grant.origin,
        grantId: grant.grantId,
      });
    }

    return {
      revokedGrantIds: Object.freeze(revokedGrantIds),
      abortedExecutionCount,
    };
  }

  function invalidateManifest(
    agentId: string,
    currentFingerprint?: string | null,
  ): ManifestInvalidationResult {
    if (
      typeof agentId !== "string" ||
      agentId.trim().length === 0 ||
      hasControlCharacters(agentId)
    ) {
      throw new ConsentValidationError(
        "INVALID_AGENT_ID",
        "agentId must be non-empty and free of control characters.",
      );
    }

    if (disposed) {
      return {
        ok: false,
        reason: "session-cleared",
        invalidatedGrantIds: Object.freeze([]),
        abortedExecutionCount: 0,
      };
    }

    processExpirations();

    const trimmedAgentId = agentId.trim();
    const currentTime = now();
    const hasValidFingerprint =
      typeof currentFingerprint === "string" &&
      currentFingerprint.trim().length > 0 &&
      !hasControlCharacters(currentFingerprint);

    if (!hasValidFingerprint) {
      const invalidatedGrantIds: string[] = [];
      let abortedExecutionCount = 0;

      for (const grant of grantStore.values()) {
        if (grant.agentId === trimmedAgentId && isDriftEligible(grant)) {
          grant.revokedAt = currentTime;
          clearGrantTimer(grant.grantId);
          invalidatedGrantIds.push(grant.grantId);
          abortedExecutionCount += abortExecutionsForGrant(
            grant.grantId,
            "invalid-manifest-fingerprint",
          );
        }
      }

      emitAudit("manifest-invalidated-fail-closed", {
        agentId: trimmedAgentId,
        reason: `invalidated=${invalidatedGrantIds.length}`,
      });

      return {
        ok: false,
        reason: "invalid-fingerprint",
        invalidatedGrantIds: Object.freeze(invalidatedGrantIds),
        abortedExecutionCount,
      };
    }

    const trimmedFingerprint = currentFingerprint.trim();
    const invalidatedGrantIds: string[] = [];
    let abortedExecutionCount = 0;

    for (const grant of grantStore.values()) {
      if (
        grant.agentId === trimmedAgentId &&
        isDriftEligible(grant) &&
        grant.manifestFingerprint !== trimmedFingerprint
      ) {
        grant.revokedAt = currentTime;
        clearGrantTimer(grant.grantId);
        invalidatedGrantIds.push(grant.grantId);
        abortedExecutionCount += abortExecutionsForGrant(grant.grantId, "manifest-changed");
      }
    }

    if (invalidatedGrantIds.length > 0) {
      emitAudit("manifest-changed", {
        agentId: trimmedAgentId,
        manifestFingerprint: trimmedFingerprint,
        reason: `invalidated=${invalidatedGrantIds.length}`,
      });
    }

    return {
      ok: true,
      reason: invalidatedGrantIds.length > 0 ? "manifest-changed" : "unchanged",
      invalidatedGrantIds: Object.freeze(invalidatedGrantIds),
      abortedExecutionCount,
    };
  }

  function resetSessionState(auditReason: "session-cleared" | "disposed"): void {
    sessionGeneration += 1;

    const abortReason: InternalAbortReason =
      auditReason === "disposed" ? "disposed" : "session-cleared";

    for (const executionId of Array.from(activeExecutions.keys())) {
      abortExecution(executionId, abortReason);
    }

    for (const grantId of Array.from(expiryTimers.keys())) {
      clearGrantTimer(grantId);
    }

    grantStore.clear();
    denialCache.clear();

    emitAudit("session-cleared", {
      reason: auditReason,
    });
  }

  function clearSession(): void {
    if (disposed) {
      return;
    }
    resetSessionState("session-cleared");
  }

  function dispose(): void {
    if (disposed) {
      return;
    }
    disposed = true;
    resetSessionState("disposed");
  }

  return {
    validateScope,
    checkConsent,
    recordDecision,
    requestConsent,
    beginExecution,
    runAuthorized,
    revoke,
    invalidateManifest,
    clearSession,
    dispose,
  };
}
