/**
 * Outbound BYOK isolation, peer/MCP header & payload secret guard, and
 * redirect-enforcing fetch wrapper (MSR-4 / ST-04 and MSR-2 / ST-02 / ST-20).
 *
 * Security boundaries and assumptions:
 * - Registered BYOK secrets may ONLY be attached when calling an explicitly pinned
 *   LLM provider origin validated through `origin.ts` (exact normalized origin).
 * - External peer agents, discovery endpoints, and MCP servers NEVER receive
 *   BYOK keys, cookies (`credentials: "omit"`), or credential-bearing headers.
 * - All outbound fetches force `redirect: "manual"` and `credentials: "omit"`,
 *   inspecting every redirect hop via `detectRedirectOriginChange()` so cross-origin
 *   redirects, protocol downgrades, and `opaqueredirect` responses fail closed.
 * - Error objects and metadata never echo secret values, raw credential headers,
 *   URL query strings, or raw request payloads (MSR-6 alignment).
 */

import {
  detectRedirectOriginChange,
  parseOrigin,
  type NormalizedOrigin,
  type OriginValidationError,
  type OriginValidationOptions,
} from "./origin.js";

export const DEFAULT_MAX_REDIRECT_HOPS = 3;
export const MAX_ALLOWED_REDIRECT_HOPS = 5;
export const DEFAULT_MAX_BODY_DEPTH = 16;
export const MAX_ALLOWED_BODY_DEPTH = 64;
export const DEFAULT_MAX_BODY_NODES = 1_000;
export const MAX_ALLOWED_BODY_NODES = 10_000;
export const DEFAULT_MAX_TEXT_SCAN_BYTES = 512 * 1024;
export const MAX_ALLOWED_TEXT_SCAN_BYTES = 2 * 1024 * 1024;

export type OutboundFetchImpl = (input: string, init?: RequestInit) => Promise<Response>;

export type OutboundBodyInput =
  | string
  | URLSearchParams
  | Readonly<Record<string, unknown>>
  | readonly unknown[]
  | ArrayBuffer
  | ArrayBufferView
  | null
  | undefined;

export type SerializedOutboundBody =
  | string
  | ArrayBuffer
  | Uint8Array<ArrayBuffer>
  | URLSearchParams
  | undefined;

export interface SafeFetchRequestInit {
  readonly method?: string;
  readonly headers?: HeadersInit | Readonly<Record<string, string>>;
  readonly body?: OutboundBodyInput;
  /** Ignored on outbound calls: `credentials` is always forced to `"omit"`. */
  readonly credentials?: RequestCredentials;
  /** Ignored on outbound calls: `redirect` is always forced to `"manual"`. */
  readonly redirect?: RequestRedirect;
  readonly signal?: AbortSignal;
}

export interface LlmProviderPin {
  readonly providerId?: string;
  readonly originUrl: string;
  /** Optional BYOK secret bound exclusively to this pinned LLM provider origin. */
  readonly apiKey?: string;
  /** Header used when attaching `apiKey` to this provider (default `"authorization"`). */
  readonly authHeaderName?: string;
  /** Optional prefix placed before `apiKey` (defaults to `"Bearer "` for `authorization`, `""` otherwise). */
  readonly authSchemePrefix?: string;
}

export interface OutboundGuardOptions {
  readonly originOptions?: OriginValidationOptions;
  /** Explicitly pinned LLM provider origins eligible for BYOK key attachment. */
  readonly llmProviders?: readonly LlmProviderPin[];
  /** Additional known BYOK secrets to block from ever leaving on peer/discovery/MCP calls. */
  readonly registeredByokKeys?: readonly string[];
  /** Additional benign header names permitted on outbound peer requests (never auth headers). */
  readonly additionalAllowedPeerHeaders?: readonly string[];
  /** Maximum same-origin redirects allowed (0..5, default 3). */
  readonly maxRedirectHops?: number;
  /** Maximum nesting depth when scanning plain-object bodies (1..64, default 16). */
  readonly maxBodyDepth?: number;
  /** Maximum inspected nodes/entries in body or URLSearchParams (1..10000, default 1000). */
  readonly maxBodyNodes?: number;
  /** Maximum UTF-8 byte length allowed for scanned text, URLs, and header values (1..2097152, default 524288). */
  readonly maxTextScanBytes?: number;
  /** Injectable fetch implementation for deterministic testing (defaults to `globalThis.fetch`). */
  readonly fetchImpl?: OutboundFetchImpl;
}

export type OutboundGuardConfigErrorCode = "INVALID_CONFIG";

export class OutboundGuardConfigError extends Error {
  readonly code: OutboundGuardConfigErrorCode;
  readonly details?: OriginValidationError;

  constructor(message: string, details?: OriginValidationError) {
    super(message);
    this.name = "OutboundGuardConfigError";
    this.code = "INVALID_CONFIG";
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export type OutboundGuardErrorCode =
  | "INVALID_URL"
  | "EMBEDDED_CREDENTIALS"
  | "UNSUPPORTED_PROTOCOL"
  | "INSECURE_HTTP_ORIGIN"
  | "WILDCARD_ORIGIN_NOT_ALLOWED"
  | "UNPINNED_LLM_ORIGIN"
  | "MISSING_BYOK_KEY"
  | "FORBIDDEN_HEADER"
  | "DISALLOWED_HEADER"
  | "SECRET_LEAK_DETECTED"
  | "UNSAFE_BODY_VALUE"
  | "RESOURCE_LIMIT_EXCEEDED"
  | "REDIRECT_ORIGIN_CHANGED"
  | "REDIRECT_PROTOCOL_DOWNGRADE"
  | "OPAQUE_REDIRECT"
  | "INVALID_REDIRECT_LOCATION"
  | "REDIRECT_LIMIT_EXCEEDED"
  | "ABORTED"
  | "NETWORK_ERROR";

export type SecretLeakSurface =
  | "url-pathname"
  | "url-query"
  | "url-hash"
  | "header-name"
  | "header-value"
  | "body";

export interface OutboundGuardError {
  readonly code: OutboundGuardErrorCode;
  readonly message: string;
  /** Safe normalized origin tuple (`scheme://host[:port]`) when available; never contains query, hash, or secrets. */
  readonly origin?: string;
  readonly surface?: SecretLeakSurface;
  readonly details?: OriginValidationError;
}

export interface PeerRequestValidationResultSuccess {
  readonly ok: true;
  readonly target: NormalizedOrigin;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly serializedBody: SerializedOutboundBody;
  readonly credentials: "omit";
  readonly redirect: "manual";
}

export type PeerRequestValidationResult =
  | PeerRequestValidationResultSuccess
  | { readonly ok: false; readonly error: OutboundGuardError };

export interface LlmRequestValidationResultSuccess {
  readonly ok: true;
  readonly target: NormalizedOrigin;
  readonly providerId?: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly serializedBody: SerializedOutboundBody;
  readonly credentials: "omit";
  readonly redirect: "manual";
}

export type LlmRequestValidationResult =
  | LlmRequestValidationResultSuccess
  | { readonly ok: false; readonly error: OutboundGuardError };

export type SafeFetchResult =
  | {
    readonly ok: true;
    readonly response: Response;
    readonly finalUrl: string;
    readonly origin: string;
    readonly redirectHops: number;
  }
  | {
    readonly ok: false;
    readonly error: OutboundGuardError;
  };

export interface OutboundGuard {
  readonly pinnedLlmOrigins: readonly string[];
  validatePeerRequest(url: string, init?: SafeFetchRequestInit): PeerRequestValidationResult;
  validateLlmRequest(url: string, init?: SafeFetchRequestInit): LlmRequestValidationResult;
  fetchPeer(url: string, init?: SafeFetchRequestInit): Promise<SafeFetchResult>;
  fetchLlm(url: string, init?: SafeFetchRequestInit): Promise<SafeFetchResult>;
}

interface NormalizedLlmPin {
  readonly providerId?: string;
  readonly origin: NormalizedOrigin;
  readonly apiKey?: string;
  readonly authHeaderName: string;
  readonly authSchemePrefix: string;
}

interface ResourceLimits {
  readonly maxRedirectHops: number;
  readonly maxBodyDepth: number;
  readonly maxBodyNodes: number;
  readonly maxTextScanBytes: number;
}

interface NodeBudget {
  readonly maxNodes: number;
  count: number;
}

export interface SecretScanOutcome {
  readonly detected: boolean;
  readonly exceededLimit?: boolean;
  readonly reason?: string;
}

const DEFAULT_ALLOWED_PEER_HEADERS: ReadonlySet<string> = new Set([
  "accept",
  "accept-language",
  "cache-control",
  "content-type",
  "if-modified-since",
  "if-none-match",
  "pragma",
]);

const DEFAULT_ALLOWED_LLM_HEADERS: ReadonlySet<string> = new Set([
  ...DEFAULT_ALLOWED_PEER_HEADERS,
  "openai-beta",
  "anthropic-version",
  "x-stainless-lang",
  "x-title",
]);

const FORBIDDEN_AUTH_EXACT_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "proxy_authorization",
  "www_authenticate",
  "proxy_authenticate",
  "cookie",
  "cookie2",
  "set_cookie",
  "set_cookie2",
  "x_api_key",
  "api_key",
  "apikey",
  "x_auth_token",
  "auth_token",
  "x_access_token",
  "access_token",
  "x_refresh_token",
  "refresh_token",
  "x_session_token",
  "session_token",
  "x_session_id",
  "session_id",
  "x_csrf_token",
  "x_xsrf_token",
  "x_secret",
  "x_client_secret",
  "client_secret",
  "x_credentials",
  "x_byok",
  "x_byok_key",
  "byok_key",
  "llm_key",
  "inference_key",
  "x_openai_api_key",
  "x_anthropic_api_key",
  "x_goog_api_key",
  "x_gemini_api_key",
  "x_forwarded_authorization",
]);

const FORBIDDEN_AUTH_INFIX_TOKENS: ReadonlySet<string> = new Set([
  "authorization",
  "auth",
  "oauth",
  "token",
  "tokens",
  "session",
  "cookie",
  "cookies",
  "apikey",
  "byok",
  "secret",
  "secrets",
  "password",
  "passwd",
  "passphrase",
  "credential",
  "credentials",
  "jwt",
  "bearer",
]);

const FORBIDDEN_AUTH_INFIX_BIGRAMS: ReadonlySet<string> = new Set([
  "api_key",
  "auth_token",
  "access_token",
  "refresh_token",
  "session_token",
  "id_token",
  "csrf_token",
  "xsrf_token",
  "auth_header",
  "set_cookie",
  "session_id",
  "client_secret",
  "private_key",
  "signing_key",
  "llm_key",
  "inference_key",
  "proxy_authorization",
]);

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const HIGH_CONFIDENCE_SECRET_PATTERNS: ReadonlyArray<{
  readonly label: string;
  readonly pattern: RegExp;
}> = [
    { label: "bearer-token", pattern: /\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*/i },
    { label: "basic-auth", pattern: /\bbasic\s+[A-Za-z0-9+/]{8,}=*/i },
    { label: "nsdeploy-link-override", pattern: /nsdeploy-link-v1::/i },
    { label: "openai-or-sk-key", pattern: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}/ },
    { label: "google-api-key", pattern: /\bAIza[0-9A-Za-z_-]{20,}/ },
    { label: "github-token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/ },
    { label: "github-pat", pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}/ },
    { label: "aws-access-key", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
    { label: "slack-token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
    {
      label: "jwt-token",
      pattern: /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/,
    },
  ];

const REDIRECT_STATUS_CODES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
const BODY_PRESERVING_REDIRECT_CODES: ReadonlySet<number> = new Set([307, 308]);
const ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return hasPlainObjectPrototype(value);
}

const DISALLOWED_LLM_AUTH_HEADER_NAMES: ReadonlySet<string> = new Set([
  "cookie",
  "cookie2",
  "set-cookie",
  "set-cookie2",
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "proxy-authorization",
]);

const UTF8_ENCODER = new TextEncoder();

function mapOriginError(error: OriginValidationError): OutboundGuardError {
  switch (error.code) {
    case "EMBEDDED_CREDENTIALS":
      return { code: "EMBEDDED_CREDENTIALS", message: error.message, details: error };
    case "UNSUPPORTED_PROTOCOL":
      return {
        code: "UNSUPPORTED_PROTOCOL",
        message: "Unsupported URL protocol; only HTTPS (or dev localhost HTTP) is permitted.",
        details: { code: error.code, message: "Unsupported URL protocol." },
      };
    case "INSECURE_HTTP_ORIGIN":
      return { code: "INSECURE_HTTP_ORIGIN", message: error.message, details: error };
    case "WILDCARD_ORIGIN_NOT_ALLOWED":
      return { code: "WILDCARD_ORIGIN_NOT_ALLOWED", message: error.message, details: error };
    case "EMPTY_URL":
    case "MALFORMED_URL":
    case "OPAQUE_ORIGIN":
      return { code: "INVALID_URL", message: error.message, details: error };
  }
}

function normalizeHeaderLookupKey(rawName: string): string {
  return rawName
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

function isForbiddenAuthHeaderName(rawName: string): boolean {
  const normalized = normalizeHeaderLookupKey(rawName);
  if (normalized.length === 0) {
    return false;
  }
  if (FORBIDDEN_AUTH_EXACT_HEADERS.has(normalized)) {
    return true;
  }

  const tokens = normalized.split("_");
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token !== undefined && FORBIDDEN_AUTH_INFIX_TOKENS.has(token)) {
      return true;
    }
    const nextToken = tokens[index + 1];
    if (
      token !== undefined &&
      nextToken !== undefined &&
      FORBIDDEN_AUTH_INFIX_BIGRAMS.has(`${token}_${nextToken}`)
    ) {
      return true;
    }
  }
  return false;
}

function isValidHttpHeaderToken(name: string): boolean {
  return /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name);
}

function safeDecodePercentSequences(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (sequence) => {
      try {
        return decodeURIComponent(sequence);
      } catch {
        return sequence;
      }
    });
  }
}

function collectTextScanVariants(input: string): readonly string[] {
  const variants = new Set<string>();
  variants.add(input);

  if (input.includes("+")) {
    variants.add(input.replace(/\+/g, " "));
  }

  let current = input;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = safeDecodePercentSequences(current);
    if (decoded === current) {
      break;
    }
    variants.add(decoded);
    if (decoded.includes("+")) {
      variants.add(decoded.replace(/\+/g, " "));
    }
    current = decoded;
  }

  return Array.from(variants);
}

function exceedsUtf8ScanLimit(text: string, maxTextScanBytes: number): boolean {
  if (
    typeof maxTextScanBytes !== "number" ||
    !Number.isInteger(maxTextScanBytes) ||
    maxTextScanBytes < 1 ||
    maxTextScanBytes > MAX_ALLOWED_TEXT_SCAN_BYTES
  ) {
    return true;
  }
  if (text.length > maxTextScanBytes) {
    return true;
  }
  return UTF8_ENCODER.encode(text).byteLength > maxTextScanBytes;
}

/**
 * Checks whether `text` contains any registered BYOK secret (including URL-encoded
 * and form-encoded variants) or high-confidence credential/override patterns.
 * Fails closed (`detected: true, exceededLimit: true`) if `text` exceeds `maxTextScanBytes`
 * so oversized inputs can never silently pass uninspected. Never echoes secret material.
 */
export function scanTextForSecrets(
  text: string,
  registeredSecrets: readonly string[] = [],
  maxTextScanBytes: number = DEFAULT_MAX_TEXT_SCAN_BYTES,
): SecretScanOutcome {
  if (exceedsUtf8ScanLimit(text, maxTextScanBytes)) {
    return { detected: true, exceededLimit: true, reason: "scan-limit-exceeded" };
  }

  if (text.length === 0) {
    return { detected: false };
  }

  const variants = collectTextScanVariants(text);

  for (const secret of registeredSecrets) {
    if (secret.length === 0) {
      continue;
    }
    const encodedSecret = encodeURIComponent(secret);
    for (const variant of variants) {
      if (variant.includes(secret) || variant.includes(encodedSecret)) {
        return { detected: true, reason: "registered-byok-secret" };
      }
    }
  }

  for (const variant of variants) {
    for (const rule of HIGH_CONFIDENCE_SECRET_PATTERNS) {
      if (rule.pattern.test(variant)) {
        return { detected: true, reason: rule.label };
      }
    }
  }

  return { detected: false };
}

function consumeNodeBudget(budget: NodeBudget): OutboundGuardError | null {
  budget.count += 1;
  if (budget.count > budget.maxNodes) {
    return {
      code: "RESOURCE_LIMIT_EXCEEDED",
      message: `Outbound request payload exceeds maximum inspected node count (${budget.maxNodes}).`,
    };
  }
  return null;
}

function scanStructuredValueForSecrets(
  value: unknown,
  depth: number,
  limits: ResourceLimits,
  budget: NodeBudget,
  seen: WeakSet<object>,
  registeredSecrets: readonly string[],
): { readonly ok: true } | { readonly ok: false; readonly error: OutboundGuardError } {
  const budgetError = consumeNodeBudget(budget);
  if (budgetError !== null) {
    return { ok: false, error: budgetError };
  }

  if (depth > limits.maxBodyDepth) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_LIMIT_EXCEEDED",
        message: `Outbound request payload exceeds maximum nesting depth (${limits.maxBodyDepth}).`,
      },
    };
  }

  if (value === null || value === undefined || typeof value === "boolean") {
    return { ok: true };
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Non-finite numbers are not allowed in outbound payloads.",
        },
      };
    }
    return { ok: true };
  }

  if (typeof value === "string") {
    const scan = scanTextForSecrets(value, registeredSecrets, limits.maxTextScanBytes);
    if (scan.exceededLimit) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "body",
          message: `Outbound request body string exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
        },
      };
    }
    if (scan.detected) {
      return {
        ok: false,
        error: {
          code: "SECRET_LEAK_DETECTED",
          surface: "body",
          message: "Outbound request body contains disallowed secret or credential material.",
        },
      };
    }
    return { ok: true };
  }

  if (typeof value !== "object") {
    return {
      ok: false,
      error: {
        code: "UNSAFE_BODY_VALUE",
        message: `Unsupported outbound payload value type '${typeof value}'.`,
      },
    };
  }

  if (seen.has(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_BODY_VALUE",
        message: "Circular references are not allowed in outbound payloads.",
      },
    };
  }

  if (Array.isArray(value)) {
    if (value.length > budget.maxNodes) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          message: `Outbound array length exceeds maximum allowed node count (${budget.maxNodes}).`,
        },
      };
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Symbol properties are not allowed in outbound payloads.",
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
            code: "UNSAFE_BODY_VALUE",
            message: "Unexpected extra properties on array are not allowed in outbound payloads.",
          },
        };
      }
    }

    seen.add(value);
    for (let index = 0; index < value.length; index += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
        seen.delete(value);
        return {
          ok: false,
          error: {
            code: "UNSAFE_BODY_VALUE",
            message: "Accessor properties or sparse holes in arrays are not allowed.",
          },
        };
      }
      const nested = scanStructuredValueForSecrets(
        desc.value,
        depth + 1,
        limits,
        budget,
        seen,
        registeredSecrets,
      );
      if (!nested.ok) {
        seen.delete(value);
        return nested;
      }
    }
    seen.delete(value);
    return { ok: true };
  }

  if (!isPlainObject(value)) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_BODY_VALUE",
        message: "Non-plain object instances are not allowed in outbound payloads.",
      },
    };
  }

  if (Object.getOwnPropertySymbols(value).length > 0) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_BODY_VALUE",
        message: "Symbol properties are not allowed in outbound payloads.",
      },
    };
  }

  seen.add(value);
  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Prototype-pollution keys are not permitted in outbound payloads.",
        },
      };
    }

    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Accessor getters/setters and non-enumerable properties are not allowed.",
        },
      };
    }

    const keyScan = scanTextForSecrets(key, registeredSecrets, limits.maxTextScanBytes);
    if (keyScan.exceededLimit) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "body",
          message: `Outbound request body key exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
        },
      };
    }
    if (keyScan.detected) {
      seen.delete(value);
      return {
        ok: false,
        error: {
          code: "SECRET_LEAK_DETECTED",
          surface: "body",
          message: "Outbound request body key contains disallowed secret material.",
        },
      };
    }

    const nested = scanStructuredValueForSecrets(
      desc.value,
      depth + 1,
      limits,
      budget,
      seen,
      registeredSecrets,
    );
    if (!nested.ok) {
      seen.delete(value);
      return nested;
    }
  }
  seen.delete(value);
  return { ok: true };
}

function safeCloneStructuredJson(
  value: unknown,
  seen: WeakSet<object> = new WeakSet<object>(),
): unknown {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    typeof value === "number"
  ) {
    return value;
  }
  if (Array.isArray(value)) {
    seen.add(value);
    const items = value.map((_, idx) => {
      const desc = Object.getOwnPropertyDescriptor(value, idx);
      return safeCloneStructuredJson(desc?.value, seen);
    });
    seen.delete(value);
    return items;
  }
  if (isPlainObject(value)) {
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable && desc.value !== undefined) {
        Object.defineProperty(out, key, {
          value: safeCloneStructuredJson(desc.value, seen),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    seen.delete(value);
    return out;
  }
  return undefined;
}

function extractHeaderPairs(
  headersInput: HeadersInit | Readonly<Record<string, string>> | undefined,
):
  | { readonly ok: true; readonly pairs: ReadonlyArray<readonly [string, string]> }
  | { readonly ok: false; readonly error: OutboundGuardError } {
  if (headersInput === undefined) {
    return { ok: true, pairs: [] };
  }

  const pairs: Array<readonly [string, string]> = [];

  if (typeof Headers !== "undefined" && headersInput instanceof Headers) {
    headersInput.forEach((value, key) => {
      pairs.push([key, value]);
    });
    return { ok: true, pairs };
  }

  if (Array.isArray(headersInput)) {
    for (const entry of headersInput) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        return {
          ok: false,
          error: { code: "DISALLOWED_HEADER", message: "Malformed header tuple entry." },
        };
      }
      const [rawKey, rawValue] = entry;
      if (typeof rawKey !== "string" || typeof rawValue !== "string") {
        return {
          ok: false,
          error: {
            code: "DISALLOWED_HEADER",
            message: "Header names and values must be strings.",
          },
        };
      }
      pairs.push([rawKey, rawValue]);
    }
    return { ok: true, pairs };
  }

  if (!isPlainObject(headersInput) || Object.getOwnPropertySymbols(headersInput).length > 0) {
    return {
      ok: false,
      error: {
        code: "DISALLOWED_HEADER",
        message: "Headers must be a Headers instance, tuple array, or plain object.",
      },
    };
  }

  for (const key of Object.getOwnPropertyNames(headersInput)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return {
        ok: false,
        error: {
          code: "FORBIDDEN_HEADER",
          message: "Prototype-pollution keys are not permitted in headers.",
        },
      };
    }
    const desc = Object.getOwnPropertyDescriptor(headersInput, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        error: {
          code: "DISALLOWED_HEADER",
          message: "Header objects must not contain accessors or non-enumerable properties.",
        },
      };
    }
    if (desc.value === undefined) {
      continue;
    }
    if (typeof desc.value !== "string") {
      return {
        ok: false,
        error: { code: "DISALLOWED_HEADER", message: "Header values must be strings." },
      };
    }
    pairs.push([key, desc.value]);
  }

  return { ok: true, pairs };
}

function validateAndFilterHeaders(
  headersInput: HeadersInit | Readonly<Record<string, string>> | undefined,
  allowedHeaderSet: ReadonlySet<string>,
  registeredSecrets: readonly string[],
  maxTextScanBytes: number,
):
  | { readonly ok: true; readonly headers: Record<string, string> }
  | { readonly ok: false; readonly error: OutboundGuardError } {
  const extracted = extractHeaderPairs(headersInput);
  if (!extracted.ok) {
    return extracted;
  }

  const normalizedOut: Record<string, string> = {};

  for (const [rawName, rawValue] of extracted.pairs) {
    const trimmedName = rawName.trim();
    if (
      trimmedName.length === 0 ||
      hasControlCharacters(rawName) ||
      hasControlCharacters(rawValue) ||
      !isValidHttpHeaderToken(trimmedName)
    ) {
      return {
        ok: false,
        error: {
          code: "DISALLOWED_HEADER",
          message: "Outbound header name or value is malformed or contains control characters.",
        },
      };
    }

    const lowerName = trimmedName.toLowerCase();
    if (PROTOTYPE_POLLUTION_KEYS.has(lowerName)) {
      return {
        ok: false,
        error: {
          code: "FORBIDDEN_HEADER",
          message: "Prototype-pollution keys are not permitted in headers.",
        },
      };
    }

    const nameSecretScan = scanTextForSecrets(trimmedName, registeredSecrets, maxTextScanBytes);
    if (nameSecretScan.exceededLimit) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "header-name",
          message: `Outbound header name exceeds maximum scan byte limit (${maxTextScanBytes}).`,
        },
      };
    }
    if (nameSecretScan.detected) {
      return {
        ok: false,
        error: {
          code: "SECRET_LEAK_DETECTED",
          surface: "header-name",
          message: "Outbound header name contains disallowed secret material.",
        },
      };
    }

    if (isForbiddenAuthHeaderName(lowerName)) {
      return {
        ok: false,
        error: {
          code: "FORBIDDEN_HEADER",
          message: "Credential, cookie, or API-key header is forbidden on this outbound request.",
        },
      };
    }

    if (!allowedHeaderSet.has(lowerName)) {
      return {
        ok: false,
        error: {
          code: "DISALLOWED_HEADER",
          message: "Outbound header is not on the strict benign allowlist.",
        },
      };
    }

    const valueSecretScan = scanTextForSecrets(rawValue, registeredSecrets, maxTextScanBytes);
    if (valueSecretScan.exceededLimit) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "header-value",
          message: `Outbound header value exceeds maximum scan byte limit (${maxTextScanBytes}).`,
        },
      };
    }
    if (valueSecretScan.detected) {
      return {
        ok: false,
        error: {
          code: "SECRET_LEAK_DETECTED",
          surface: "header-value",
          message: "Outbound header value contains disallowed secret or credential material.",
        },
      };
    }

    normalizedOut[lowerName] = rawValue;
  }

  return { ok: true, headers: normalizedOut };
}

function scanUrlForSecrets(
  parsedUrl: URL,
  registeredSecrets: readonly string[],
  maxTextScanBytes: number,
): OutboundGuardError | null {
  if (exceedsUtf8ScanLimit(parsedUrl.href, maxTextScanBytes)) {
    return {
      code: "RESOURCE_LIMIT_EXCEEDED",
      message: `Outbound URL exceeds maximum scan byte limit (${maxTextScanBytes}).`,
    };
  }

  const pathScan = scanTextForSecrets(parsedUrl.pathname, registeredSecrets, maxTextScanBytes);
  if (pathScan.exceededLimit) {
    return {
      code: "RESOURCE_LIMIT_EXCEEDED",
      surface: "url-pathname",
      message: `Outbound URL pathname exceeds maximum scan byte limit (${maxTextScanBytes}).`,
    };
  }
  if (pathScan.detected) {
    return {
      code: "SECRET_LEAK_DETECTED",
      surface: "url-pathname",
      message: "Outbound URL pathname contains disallowed secret or credential material.",
    };
  }

  if (parsedUrl.search.length > 0) {
    const rawSearchScan = scanTextForSecrets(parsedUrl.search, registeredSecrets, maxTextScanBytes);
    if (rawSearchScan.exceededLimit) {
      return {
        code: "RESOURCE_LIMIT_EXCEEDED",
        surface: "url-query",
        message: `Outbound URL query exceeds maximum scan byte limit (${maxTextScanBytes}).`,
      };
    }
    if (rawSearchScan.detected) {
      return {
        code: "SECRET_LEAK_DETECTED",
        surface: "url-query",
        message: "Outbound URL query string contains disallowed secret or credential material.",
      };
    }
    for (const [paramKey, paramValue] of parsedUrl.searchParams.entries()) {
      const keyScan = scanTextForSecrets(paramKey, registeredSecrets, maxTextScanBytes);
      const valueScan = scanTextForSecrets(paramValue, registeredSecrets, maxTextScanBytes);
      if (keyScan.exceededLimit || valueScan.exceededLimit) {
        return {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "url-query",
          message: `Outbound URL query parameter exceeds maximum scan byte limit (${maxTextScanBytes}).`,
        };
      }
      if (keyScan.detected || valueScan.detected) {
        return {
          code: "SECRET_LEAK_DETECTED",
          surface: "url-query",
          message: "Outbound URL query parameter contains disallowed secret or credential material.",
        };
      }
    }
  }

  if (parsedUrl.hash.length > 0) {
    const hashScan = scanTextForSecrets(parsedUrl.hash, registeredSecrets, maxTextScanBytes);
    if (hashScan.exceededLimit) {
      return {
        code: "RESOURCE_LIMIT_EXCEEDED",
        surface: "url-hash",
        message: `Outbound URL fragment exceeds maximum scan byte limit (${maxTextScanBytes}).`,
      };
    }
    if (hashScan.detected) {
      return {
        code: "SECRET_LEAK_DETECTED",
        surface: "url-hash",
        message: "Outbound URL fragment contains disallowed secret or credential material.",
      };
    }
  }

  return null;
}

function validateAndSerializeBody(
  body: OutboundBodyInput,
  limits: ResourceLimits,
  registeredSecrets: readonly string[],
  mustInspectStringBodyForSecrets: boolean,
):
  | {
    readonly ok: true;
    readonly serializedBody: SerializedOutboundBody;
    readonly inferredJsonContentType: boolean;
  }
  | { readonly ok: false; readonly error: OutboundGuardError } {
  if (body === undefined || body === null) {
    return { ok: true, serializedBody: undefined, inferredJsonContentType: false };
  }

  const budget: NodeBudget = { maxNodes: limits.maxBodyNodes, count: 0 };

  if (typeof body === "string") {
    if (exceedsUtf8ScanLimit(body, limits.maxTextScanBytes)) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "body",
          message: `Outbound string body exceeds maximum allowed size (${limits.maxTextScanBytes} bytes).`,
        },
      };
    }
    if (mustInspectStringBodyForSecrets) {
      const strScan = scanTextForSecrets(body, registeredSecrets, limits.maxTextScanBytes);
      if (strScan.exceededLimit) {
        return {
          ok: false,
          error: {
            code: "RESOURCE_LIMIT_EXCEEDED",
            surface: "body",
            message: `Outbound string body exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
          },
        };
      }
      if (strScan.detected) {
        return {
          ok: false,
          error: {
            code: "SECRET_LEAK_DETECTED",
            surface: "body",
            message: "Outbound request body contains disallowed secret or credential material.",
          },
        };
      }
      const trimmed = body.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        try {
          const parsedJson: unknown = JSON.parse(trimmed);
          const jsonScan = scanStructuredValueForSecrets(
            parsedJson,
            0,
            limits,
            budget,
            new WeakSet<object>(),
            registeredSecrets,
          );
          if (!jsonScan.ok) {
            return jsonScan;
          }
        } catch {
          // Non-JSON string bodies were already scanned as raw/decoded text above.
        }
      }
    }
    return { ok: true, serializedBody: body, inferredJsonContentType: false };
  }

  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    let totalBytes = 0;
    for (const [paramKey, paramValue] of body.entries()) {
      const budgetError = consumeNodeBudget(budget);
      if (budgetError !== null) {
        return { ok: false, error: budgetError };
      }
      if (
        exceedsUtf8ScanLimit(paramKey, limits.maxTextScanBytes) ||
        exceedsUtf8ScanLimit(paramValue, limits.maxTextScanBytes)
      ) {
        return {
          ok: false,
          error: {
            code: "RESOURCE_LIMIT_EXCEEDED",
            surface: "body",
            message: `Outbound URLSearchParams entry exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
          },
        };
      }
      totalBytes +=
        UTF8_ENCODER.encode(paramKey).byteLength + UTF8_ENCODER.encode(paramValue).byteLength;
      if (totalBytes > limits.maxTextScanBytes) {
        return {
          ok: false,
          error: {
            code: "RESOURCE_LIMIT_EXCEEDED",
            surface: "body",
            message: `Outbound URLSearchParams body exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
          },
        };
      }
      if (mustInspectStringBodyForSecrets) {
        const keyScan = scanTextForSecrets(paramKey, registeredSecrets, limits.maxTextScanBytes);
        const valueScan = scanTextForSecrets(paramValue, registeredSecrets, limits.maxTextScanBytes);
        if (keyScan.exceededLimit || valueScan.exceededLimit) {
          return {
            ok: false,
            error: {
              code: "RESOURCE_LIMIT_EXCEEDED",
              surface: "body",
              message: `Outbound URLSearchParams entry exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
            },
          };
        }
        if (keyScan.detected || valueScan.detected) {
          return {
            ok: false,
            error: {
              code: "SECRET_LEAK_DETECTED",
              surface: "body",
              message: "Outbound URLSearchParams body contains disallowed secret material.",
            },
          };
        }
      }
    }
    return { ok: true, serializedBody: body, inferredJsonContentType: false };
  }

  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
    const byteLength = body.byteLength;
    if (byteLength > limits.maxTextScanBytes) {
      return {
        ok: false,
        error: {
          code: "RESOURCE_LIMIT_EXCEEDED",
          surface: "body",
          message: `Outbound binary body exceeds maximum allowed size (${limits.maxTextScanBytes} bytes).`,
        },
      };
    }
    if (mustInspectStringBodyForSecrets) {
      const decoded = new TextDecoder().decode(body);
      const binScan = scanTextForSecrets(decoded, registeredSecrets, limits.maxTextScanBytes);
      if (binScan.exceededLimit) {
        return {
          ok: false,
          error: {
            code: "RESOURCE_LIMIT_EXCEEDED",
            surface: "body",
            message: `Outbound binary body exceeds maximum scan byte limit (${limits.maxTextScanBytes}).`,
          },
        };
      }
      if (binScan.detected) {
        return {
          ok: false,
          error: {
            code: "SECRET_LEAK_DETECTED",
            surface: "body",
            message: "Outbound binary body contains disallowed secret or credential material.",
          },
        };
      }
    }
    if (body instanceof ArrayBuffer) {
      return { ok: true, serializedBody: body.slice(0), inferredJsonContentType: false };
    }
    const copy = new Uint8Array(body.byteLength);
    copy.set(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
    return { ok: true, serializedBody: copy, inferredJsonContentType: false };
  }

  if (isPlainObject(body) || Array.isArray(body)) {
    const scanResult = scanStructuredValueForSecrets(
      body,
      0,
      limits,
      budget,
      new WeakSet<object>(),
      mustInspectStringBodyForSecrets ? registeredSecrets : [],
    );
    if (!scanResult.ok) {
      return scanResult;
    }

    const cloned = safeCloneStructuredJson(body);
    return {
      ok: true,
      serializedBody: JSON.stringify(cloned),
      inferredJsonContentType: true,
    };
  }

  return {
    ok: false,
    error: {
      code: "UNSAFE_BODY_VALUE",
      message: "Unsupported or non-inspectable outbound request body type.",
    },
  };
}

function normalizeMethod(rawMethod: string | undefined): string | null {
  const method = (rawMethod ?? "GET").trim().toUpperCase();
  return ALLOWED_HTTP_METHODS.has(method) ? method : null;
}

function resolveLimits(options: OutboundGuardOptions): ResourceLimits {
  const maxRedirectHops = options.maxRedirectHops ?? DEFAULT_MAX_REDIRECT_HOPS;
  if (
    typeof maxRedirectHops !== "number" ||
    !Number.isInteger(maxRedirectHops) ||
    maxRedirectHops < 0 ||
    maxRedirectHops > MAX_ALLOWED_REDIRECT_HOPS
  ) {
    throw new OutboundGuardConfigError(
      `maxRedirectHops must be an integer between 0 and ${MAX_ALLOWED_REDIRECT_HOPS}.`,
    );
  }

  const maxBodyDepth = options.maxBodyDepth ?? DEFAULT_MAX_BODY_DEPTH;
  if (
    typeof maxBodyDepth !== "number" ||
    !Number.isInteger(maxBodyDepth) ||
    maxBodyDepth < 1 ||
    maxBodyDepth > MAX_ALLOWED_BODY_DEPTH
  ) {
    throw new OutboundGuardConfigError(
      `maxBodyDepth must be an integer between 1 and ${MAX_ALLOWED_BODY_DEPTH}.`,
    );
  }

  const maxBodyNodes = options.maxBodyNodes ?? DEFAULT_MAX_BODY_NODES;
  if (
    typeof maxBodyNodes !== "number" ||
    !Number.isInteger(maxBodyNodes) ||
    maxBodyNodes < 1 ||
    maxBodyNodes > MAX_ALLOWED_BODY_NODES
  ) {
    throw new OutboundGuardConfigError(
      `maxBodyNodes must be an integer between 1 and ${MAX_ALLOWED_BODY_NODES}.`,
    );
  }

  const maxTextScanBytes = options.maxTextScanBytes ?? DEFAULT_MAX_TEXT_SCAN_BYTES;
  if (
    typeof maxTextScanBytes !== "number" ||
    !Number.isInteger(maxTextScanBytes) ||
    maxTextScanBytes < 1 ||
    maxTextScanBytes > MAX_ALLOWED_TEXT_SCAN_BYTES
  ) {
    throw new OutboundGuardConfigError(
      `maxTextScanBytes must be an integer between 1 and ${MAX_ALLOWED_TEXT_SCAN_BYTES}.`,
    );
  }

  return { maxRedirectHops, maxBodyDepth, maxBodyNodes, maxTextScanBytes };
}

function buildAllowedPeerHeaderSet(
  additionalHeaders: readonly string[] | undefined,
): ReadonlySet<string> {
  if (additionalHeaders === undefined) {
    return DEFAULT_ALLOWED_PEER_HEADERS;
  }
  const result = new Set<string>(DEFAULT_ALLOWED_PEER_HEADERS);
  for (const rawHeader of additionalHeaders) {
    if (typeof rawHeader !== "string" || hasControlCharacters(rawHeader)) {
      throw new OutboundGuardConfigError("Invalid additional peer header name.");
    }
    const trimmed = rawHeader.trim().toLowerCase();
    if (trimmed.length === 0 || !isValidHttpHeaderToken(trimmed)) {
      throw new OutboundGuardConfigError("Invalid HTTP header token in additionalAllowedPeerHeaders.");
    }
    if (isForbiddenAuthHeaderName(trimmed)) {
      throw new OutboundGuardConfigError(
        "Credential, cookie, or API-key headers cannot be added to additionalAllowedPeerHeaders.",
      );
    }
    result.add(trimmed);
  }
  return result;
}

function normalizeConfig(options: OutboundGuardOptions): {
  readonly originOptions: OriginValidationOptions;
  readonly limits: ResourceLimits;
  readonly pinnedProviders: ReadonlyMap<string, NormalizedLlmPin>;
  readonly registeredSecrets: readonly string[];
  readonly allowedPeerHeaders: ReadonlySet<string>;
  readonly fetchImpl: OutboundFetchImpl;
} {
  if (!hasPlainObjectPrototype(options)) {
    throw new OutboundGuardConfigError("OutboundGuardOptions must be a plain object.");
  }

  const originOptions = options.originOptions ?? {};
  const limits = resolveLimits(options);
  const allowedPeerHeaders = buildAllowedPeerHeaderSet(options.additionalAllowedPeerHeaders);
  const secretSet = new Set<string>();

  if (options.registeredByokKeys !== undefined) {
    if (!Array.isArray(options.registeredByokKeys)) {
      throw new OutboundGuardConfigError("registeredByokKeys must be an array.");
    }
    for (const key of options.registeredByokKeys) {
      if (typeof key !== "string" || key.trim().length === 0 || hasControlCharacters(key)) {
        throw new OutboundGuardConfigError(
          "Registered BYOK keys must be non-empty strings without control characters.",
        );
      }
      secretSet.add(key);
    }
  }

  const pinnedProviders = new Map<string, NormalizedLlmPin>();
  if (options.llmProviders !== undefined) {
    if (!Array.isArray(options.llmProviders)) {
      throw new OutboundGuardConfigError("llmProviders must be an array.");
    }
    for (const entry of options.llmProviders) {
      if (!hasPlainObjectPrototype(entry) || typeof entry.originUrl !== "string") {
        throw new OutboundGuardConfigError("Each LLM provider pin must include originUrl.");
      }
      if (entry.providerId !== undefined && typeof entry.providerId !== "string") {
        throw new OutboundGuardConfigError("LLM provider providerId must be a string.");
      }
      const parsedOrigin = parseOrigin(entry.originUrl, originOptions);
      if (!parsedOrigin.ok) {
        throw new OutboundGuardConfigError(
          `Invalid pinned LLM provider origin: ${parsedOrigin.error.message}`,
          parsedOrigin.error,
        );
      }
      if (pinnedProviders.has(parsedOrigin.value.origin)) {
        throw new OutboundGuardConfigError(
          `Duplicate pinned LLM provider origin '${parsedOrigin.value.origin}'.`,
        );
      }

      let apiKey: string | undefined;
      if (entry.apiKey !== undefined) {
        if (
          typeof entry.apiKey !== "string" ||
          entry.apiKey.trim().length === 0 ||
          hasControlCharacters(entry.apiKey)
        ) {
          throw new OutboundGuardConfigError(
            "LLM provider apiKey must be a non-empty string without control characters.",
          );
        }
        apiKey = entry.apiKey;
        secretSet.add(entry.apiKey);
      }

      if (entry.authHeaderName !== undefined && typeof entry.authHeaderName !== "string") {
        throw new OutboundGuardConfigError("authHeaderName in LLM provider pin must be a string.");
      }
      const rawHeaderName = (entry.authHeaderName ?? "authorization").trim().toLowerCase();
      if (
        rawHeaderName.length === 0 ||
        hasControlCharacters(rawHeaderName) ||
        !isValidHttpHeaderToken(rawHeaderName) ||
        DISALLOWED_LLM_AUTH_HEADER_NAMES.has(rawHeaderName)
      ) {
        throw new OutboundGuardConfigError("Invalid authHeaderName in LLM provider pin.");
      }

      if (entry.authSchemePrefix !== undefined && typeof entry.authSchemePrefix !== "string") {
        throw new OutboundGuardConfigError("authSchemePrefix in LLM provider pin must be a string.");
      }
      const authSchemePrefix =
        entry.authSchemePrefix !== undefined
          ? entry.authSchemePrefix
          : rawHeaderName === "authorization"
            ? "Bearer "
            : "";

      if (hasControlCharacters(authSchemePrefix)) {
        throw new OutboundGuardConfigError("Invalid authSchemePrefix in LLM provider pin.");
      }

      pinnedProviders.set(parsedOrigin.value.origin, {
        ...(entry.providerId !== undefined ? { providerId: entry.providerId } : {}),
        origin: parsedOrigin.value,
        ...(apiKey !== undefined ? { apiKey } : {}),
        authHeaderName: rawHeaderName,
        authSchemePrefix,
      });
    }
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new OutboundGuardConfigError("A valid fetch implementation must be available.");
  }

  return {
    originOptions,
    limits,
    pinnedProviders,
    registeredSecrets: Array.from(secretSet),
    allowedPeerHeaders,
    fetchImpl,
  };
}

function resolveNextHopRedirect(
  currentOrigin: NormalizedOrigin,
  response: Response,
  originOptions: OriginValidationOptions,
):
  | { readonly action: "return" }
  | { readonly action: "follow"; readonly nextUrl: string }
  | { readonly action: "block"; readonly error: OutboundGuardError } {
  if (response.type === "opaqueredirect") {
    return {
      action: "block",
      error: {
        code: "OPAQUE_REDIRECT",
        origin: currentOrigin.origin,
        message: "Opaque redirect responses are blocked because the target origin cannot be verified.",
      },
    };
  }

  if (!REDIRECT_STATUS_CODES.has(response.status)) {
    return { action: "return" };
  }

  const location = response.headers.get("location");
  if (location === null || location.trim().length === 0 || hasControlCharacters(location)) {
    return {
      action: "block",
      error: {
        code: "INVALID_REDIRECT_LOCATION",
        origin: currentOrigin.origin,
        message: "Redirect response is missing a valid Location header.",
      },
    };
  }

  let resolved: URL;
  try {
    resolved = new URL(location.trim(), currentOrigin.href);
  } catch {
    return {
      action: "block",
      error: {
        code: "INVALID_REDIRECT_LOCATION",
        origin: currentOrigin.origin,
        message: "Redirect Location header could not be resolved to a valid URL.",
      },
    };
  }

  if (currentOrigin.protocol === "https:" && resolved.protocol === "http:") {
    return {
      action: "block",
      error: {
        code: "REDIRECT_PROTOCOL_DOWNGRADE",
        origin: currentOrigin.origin,
        message: "HTTPS-to-HTTP protocol downgrade redirects are forbidden.",
      },
    };
  }

  if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
    return {
      action: "block",
      error: {
        code: "UNSUPPORTED_PROTOCOL",
        origin: currentOrigin.origin,
        message: `Unsupported redirect URL protocol: ${resolved.protocol}`,
      },
    };
  }

  const redirectCheck = detectRedirectOriginChange(
    currentOrigin.href,
    resolved.href,
    originOptions,
  );
  if (!redirectCheck.valid) {
    return {
      action: "block",
      error: {
        ...mapOriginError(redirectCheck.error),
        origin: currentOrigin.origin,
      },
    };
  }

  if (redirectCheck.originChanged) {
    return {
      action: "block",
      error: {
        code: "REDIRECT_ORIGIN_CHANGED",
        origin: currentOrigin.origin,
        message: "Cross-origin redirect blocked; fresh user consent is required for the new origin.",
      },
    };
  }

  return { action: "follow", nextUrl: resolved.href };
}

function extractSafeRequestInit(
  initInput: SafeFetchRequestInit | undefined,
):
  | { readonly ok: true; readonly init: SafeFetchRequestInit }
  | { readonly ok: false; readonly error: OutboundGuardError } {
  if (initInput === undefined) {
    return { ok: true, init: {} };
  }
  if (
    !hasPlainObjectPrototype(initInput) ||
    Object.getOwnPropertySymbols(initInput).length > 0
  ) {
    return {
      ok: false,
      error: {
        code: "UNSAFE_BODY_VALUE",
        message: "Request init must be a plain object without symbol properties.",
      },
    };
  }

  const rawValues: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(initInput)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Prototype-pollution keys are not permitted in request init.",
        },
      };
    }
    const desc = Object.getOwnPropertyDescriptor(initInput, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Request init must not contain accessors or non-enumerable properties.",
        },
      };
    }
    rawValues[key] = desc.value;
  }

  const method = rawValues["method"];
  if (method !== undefined && typeof method !== "string") {
    return {
      ok: false,
      error: {
        code: "INVALID_URL",
        message: "Request init method must be a string.",
      },
    };
  }

  const signal = rawValues["signal"];
  if (signal !== undefined) {
    if (typeof AbortSignal !== "undefined" && !(signal instanceof AbortSignal)) {
      return {
        ok: false,
        error: {
          code: "UNSAFE_BODY_VALUE",
          message: "Request init signal must be a valid AbortSignal.",
        },
      };
    }
  }

  const safeHeaders = rawValues["headers"] as
    | HeadersInit
    | Readonly<Record<string, string>>
    | undefined;
  const safeBody = rawValues["body"] as OutboundBodyInput;

  return {
    ok: true,
    init: {
      ...(method !== undefined ? { method } : {}),
      ...(safeHeaders !== undefined ? { headers: safeHeaders } : {}),
      ...(safeBody !== undefined ? { body: safeBody } : {}),
      ...(signal !== undefined ? { signal: signal as AbortSignal } : {}),
    },
  };
}

function stripBodyHeadersForMethodChange(
  headersInput: HeadersInit | Readonly<Record<string, string>> | undefined,
): HeadersInit | undefined {
  if (headersInput === undefined) {
    return undefined;
  }
  const extracted = extractHeaderPairs(headersInput);
  if (!extracted.ok) {
    return headersInput;
  }
  const filtered: Array<[string, string]> = [];
  for (const [name, value] of extracted.pairs) {
    const lower = name.trim().toLowerCase();
    if (lower === "content-type" || lower === "content-length") {
      continue;
    }
    filtered.push([name, value]);
  }
  return filtered;
}

function validatePeerRequestInternal(
  url: string,
  init: SafeFetchRequestInit,
  originOptions: OriginValidationOptions,
  limits: ResourceLimits,
  allowedPeerHeaders: ReadonlySet<string>,
  registeredSecrets: readonly string[],
): PeerRequestValidationResult {
  const safeInitResult = extractSafeRequestInit(init);
  if (!safeInitResult.ok) {
    return safeInitResult;
  }
  const safeInit = safeInitResult.init;

  const originResult = parseOrigin(url, originOptions);
  if (!originResult.ok) {
    return { ok: false, error: mapOriginError(originResult.error) };
  }

  const method = normalizeMethod(safeInit.method);
  if (method === null) {
    return {
      ok: false,
      error: {
        code: "INVALID_URL",
        origin: originResult.value.origin,
        message: "Unsupported or invalid HTTP method for outbound peer request.",
      },
    };
  }

  const parsedUrl = new URL(originResult.value.href);
  const urlSecretError = scanUrlForSecrets(parsedUrl, registeredSecrets, limits.maxTextScanBytes);
  if (urlSecretError !== null) {
    return {
      ok: false,
      error: { ...urlSecretError, origin: originResult.value.origin },
    };
  }

  const headerCheck = validateAndFilterHeaders(
    safeInit.headers,
    allowedPeerHeaders,
    registeredSecrets,
    limits.maxTextScanBytes,
  );
  if (!headerCheck.ok) {
    return {
      ok: false,
      error: { ...headerCheck.error, origin: originResult.value.origin },
    };
  }

  const bodyCheck = validateAndSerializeBody(safeInit.body, limits, registeredSecrets, true);
  if (!bodyCheck.ok) {
    return {
      ok: false,
      error: { ...bodyCheck.error, origin: originResult.value.origin },
    };
  }

  const headers = { ...headerCheck.headers };
  if (bodyCheck.inferredJsonContentType && headers["content-type"] === undefined) {
    headers["content-type"] = "application/json";
  }

  return {
    ok: true,
    target: originResult.value,
    method,
    headers: Object.freeze(headers),
    serializedBody: bodyCheck.serializedBody,
    credentials: "omit",
    redirect: "manual",
  };
}

function validateLlmRequestInternal(
  url: string,
  init: SafeFetchRequestInit,
  originOptions: OriginValidationOptions,
  limits: ResourceLimits,
  pinnedProviders: ReadonlyMap<string, NormalizedLlmPin>,
  registeredSecrets: readonly string[],
): LlmRequestValidationResult {
  const safeInitResult = extractSafeRequestInit(init);
  if (!safeInitResult.ok) {
    return safeInitResult;
  }
  const safeInit = safeInitResult.init;

  const originResult = parseOrigin(url, originOptions);
  if (!originResult.ok) {
    return { ok: false, error: mapOriginError(originResult.error) };
  }

  const pin = pinnedProviders.get(originResult.value.origin);
  if (!pin) {
    return {
      ok: false,
      error: {
        code: "UNPINNED_LLM_ORIGIN",
        origin: originResult.value.origin,
        message: "Target origin is not an explicitly pinned LLM provider; BYOK access denied.",
      },
    };
  }

  if (pin.apiKey === undefined) {
    return {
      ok: false,
      error: {
        code: "MISSING_BYOK_KEY",
        origin: originResult.value.origin,
        message: "No BYOK API key is bound to the pinned LLM provider origin.",
      },
    };
  }

  const method = normalizeMethod(safeInit.method);
  if (method === null) {
    return {
      ok: false,
      error: {
        code: "INVALID_URL",
        origin: originResult.value.origin,
        message: "Unsupported or invalid HTTP method for LLM request.",
      },
    };
  }

  const parsedUrl = new URL(originResult.value.href);
  const urlSecretError = scanUrlForSecrets(parsedUrl, registeredSecrets, limits.maxTextScanBytes);
  if (urlSecretError !== null) {
    return {
      ok: false,
      error: { ...urlSecretError, origin: originResult.value.origin },
    };
  }

  // Reject caller-supplied auth headers or cookies; only the pinned BYOK key may be attached.
  const headerCheck = validateAndFilterHeaders(
    safeInit.headers,
    DEFAULT_ALLOWED_LLM_HEADERS,
    registeredSecrets,
    limits.maxTextScanBytes,
  );
  if (!headerCheck.ok) {
    return {
      ok: false,
      error: { ...headerCheck.error, origin: originResult.value.origin },
    };
  }

  const bodyCheck = validateAndSerializeBody(safeInit.body, limits, registeredSecrets, true);
  if (!bodyCheck.ok) {
    return {
      ok: false,
      error: { ...bodyCheck.error, origin: originResult.value.origin },
    };
  }

  const headers: Record<string, string> = { ...headerCheck.headers };
  if (bodyCheck.inferredJsonContentType && headers["content-type"] === undefined) {
    headers["content-type"] = "application/json";
  }
  headers[pin.authHeaderName] = `${pin.authSchemePrefix}${pin.apiKey}`;

  return {
    ok: true,
    target: originResult.value,
    ...(pin.providerId !== undefined ? { providerId: pin.providerId } : {}),
    method,
    headers: Object.freeze(headers),
    serializedBody: bodyCheck.serializedBody,
    credentials: "omit",
    redirect: "manual",
  };
}

async function executeGuardedFetchLoop(
  initialUrl: string,
  initialInit: SafeFetchRequestInit,
  originOptions: OriginValidationOptions,
  maxRedirectHops: number,
  fetchImpl: OutboundFetchImpl,
  validateHop: (
    url: string,
    init: SafeFetchRequestInit,
  ) =>
    | {
      readonly ok: true;
      readonly target: NormalizedOrigin;
      readonly method: string;
      readonly headers: Readonly<Record<string, string>>;
      readonly serializedBody: SerializedOutboundBody;
    }
    | { readonly ok: false; readonly error: OutboundGuardError },
): Promise<SafeFetchResult> {
  const safeInitialResult = extractSafeRequestInit(initialInit);
  if (!safeInitialResult.ok) {
    return safeInitialResult;
  }

  if (safeInitialResult.init.signal?.aborted) {
    return {
      ok: false,
      error: { code: "ABORTED", message: "Outbound request was aborted before dispatch." },
    };
  }

  let currentUrl = initialUrl;
  let currentInit: SafeFetchRequestInit = safeInitialResult.init;
  let hops = 0;

  while (true) {
    if (currentInit.signal?.aborted) {
      return {
        ok: false,
        error: { code: "ABORTED", message: "Outbound request was aborted." },
      };
    }

    const validated = validateHop(currentUrl, currentInit);
    if (!validated.ok) {
      return validated;
    }

    const requestInit: RequestInit = {
      method: validated.method,
      headers: validated.headers,
      credentials: "omit",
      redirect: "manual",
      ...(validated.serializedBody !== undefined ? { body: validated.serializedBody } : {}),
      ...(currentInit.signal !== undefined ? { signal: currentInit.signal } : {}),
    };

    let response: Response;
    try {
      response = await fetchImpl(validated.target.href, requestInit);
    } catch (error) {
      if (
        currentInit.signal?.aborted ||
        (error instanceof Error && error.name === "AbortError")
      ) {
        return {
          ok: false,
          error: {
            code: "ABORTED",
            origin: validated.target.origin,
            message: "Outbound request was aborted.",
          },
        };
      }
      return {
        ok: false,
        error: {
          code: "NETWORK_ERROR",
          origin: validated.target.origin,
          message: "Outbound network request failed.",
        },
      };
    }

    if (currentInit.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "ABORTED",
          origin: validated.target.origin,
          message: "Outbound request was aborted.",
        },
      };
    }

    const redirectDecision = resolveNextHopRedirect(validated.target, response, originOptions);
    if (redirectDecision.action === "block") {
      return { ok: false, error: redirectDecision.error };
    }

    if (redirectDecision.action === "return") {
      return {
        ok: true,
        response,
        finalUrl: validated.target.href,
        origin: validated.target.origin,
        redirectHops: hops,
      };
    }

    if (hops >= maxRedirectHops) {
      return {
        ok: false,
        error: {
          code: "REDIRECT_LIMIT_EXCEEDED",
          origin: validated.target.origin,
          message: `Same-origin redirect count exceeded maximum allowed hops (${maxRedirectHops}).`,
        },
      };
    }

    hops += 1;
    const preserveBodyAndMethod = BODY_PRESERVING_REDIRECT_CODES.has(response.status);
    const nextMethod = preserveBodyAndMethod
      ? validated.method
      : validated.method === "HEAD"
        ? "HEAD"
        : "GET";
    const keepBody =
      preserveBodyAndMethod && nextMethod !== "GET" && nextMethod !== "HEAD";
    const nextHeaders = keepBody
      ? currentInit.headers
      : stripBodyHeadersForMethodChange(currentInit.headers);

    currentUrl = redirectDecision.nextUrl;
    currentInit = {
      method: nextMethod,
      ...(nextHeaders !== undefined ? { headers: nextHeaders } : {}),
      ...(keepBody && currentInit.body !== undefined ? { body: currentInit.body } : {}),
      ...(currentInit.signal !== undefined ? { signal: currentInit.signal } : {}),
    };
  }
}

/**
 * Validates an outbound peer, discovery, or MCP request synchronously without issuing
 * a network call. Enforces exact origin validation, strict benign header allowlisting,
 * zero auth/cookie/API-key headers, and secret scanning across URL, headers, and body.
 */
export function validatePeerRequest(
  url: string,
  init: SafeFetchRequestInit = {},
  options: OutboundGuardOptions = {},
): PeerRequestValidationResult {
  const config = normalizeConfig(options);
  return validatePeerRequestInternal(
    url,
    init,
    config.originOptions,
    config.limits,
    config.allowedPeerHeaders,
    config.registeredSecrets,
  );
}

/**
 * Standalone fail-closed wrapper for external peer, discovery, and MCP `fetch` calls.
 * Always forces `credentials: "omit"` and `redirect: "manual"`, scans URL/headers/body
 * for leaked BYOK keys or credential patterns, and blocks cross-origin redirects.
 */
export async function safePeerFetch(
  url: string,
  init: SafeFetchRequestInit = {},
  options: OutboundGuardOptions = {},
): Promise<SafeFetchResult> {
  const config = normalizeConfig(options);
  return executeGuardedFetchLoop(
    url,
    init,
    config.originOptions,
    config.limits.maxRedirectHops,
    config.fetchImpl,
    (hopUrl, hopInit) =>
      validatePeerRequestInternal(
        hopUrl,
        hopInit,
        config.originOptions,
        config.limits,
        config.allowedPeerHeaders,
        config.registeredSecrets,
      ),
  );
}

/**
 * Creates a configured outbound security guard isolating BYOK keys strictly to
 * explicitly pinned LLM provider origins while shielding peer, discovery, and MCP
 * requests from credential leakage and cross-origin redirects.
 */
export function createOutboundGuard(options: OutboundGuardOptions = {}): OutboundGuard {
  const config = normalizeConfig(options);
  const pinnedLlmOrigins = Object.freeze(Array.from(config.pinnedProviders.keys()).sort());

  return {
    pinnedLlmOrigins,

    validatePeerRequest(url: string, init: SafeFetchRequestInit = {}): PeerRequestValidationResult {
      return validatePeerRequestInternal(
        url,
        init,
        config.originOptions,
        config.limits,
        config.allowedPeerHeaders,
        config.registeredSecrets,
      );
    },

    validateLlmRequest(url: string, init: SafeFetchRequestInit = {}): LlmRequestValidationResult {
      return validateLlmRequestInternal(
        url,
        init,
        config.originOptions,
        config.limits,
        config.pinnedProviders,
        config.registeredSecrets,
      );
    },

    async fetchPeer(url: string, init: SafeFetchRequestInit = {}): Promise<SafeFetchResult> {
      return executeGuardedFetchLoop(
        url,
        init,
        config.originOptions,
        config.limits.maxRedirectHops,
        config.fetchImpl,
        (hopUrl, hopInit) =>
          validatePeerRequestInternal(
            hopUrl,
            hopInit,
            config.originOptions,
            config.limits,
            config.allowedPeerHeaders,
            config.registeredSecrets,
          ),
      );
    },

    async fetchLlm(url: string, init: SafeFetchRequestInit = {}): Promise<SafeFetchResult> {
      return executeGuardedFetchLoop(
        url,
        init,
        config.originOptions,
        config.limits.maxRedirectHops,
        config.fetchImpl,
        (hopUrl, hopInit) =>
          validateLlmRequestInternal(
            hopUrl,
            hopInit,
            config.originOptions,
            config.limits,
            config.pinnedProviders,
            config.registeredSecrets,
          ),
      );
    },
  };
}
