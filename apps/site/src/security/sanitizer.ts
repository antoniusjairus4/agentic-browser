/**
 * Runtime log, trace, and error sanitization, safe Inspector DOM trace formatting,
 * and pre-export ZIP/bundle secret scanning (MSR-4, MSR-6, MSR-8, ST-06, ST-12, ST-23).
 *
 * Security boundaries and assumptions:
 * - Zero raw secrets, credentials, `sly_data.http_headers`, `nsdeploy-link-v1::`
 *   overrides, or PII values should reach execution logs, IndexedDB, Security
 *   Inspector DOM views, or exported ZIP bundles.
 * - Oversized strings exceeding `maxStringBytes` are NEVER silently truncated with
 *   uninspected suffixes left intact; they are replaced with `"[REDACTED_OVERSIZED]"`
 *   in logs and fail closed with `SCAN_LIMIT_EXCEEDED` in bundle export scanning.
 * - Externally supplied objects are traversed via `Object.getOwnPropertyDescriptor`
 *   without invoking getter traps, skipping prototype-pollution keys, and bounding
 *   depth, node count, and Error cause-chain depth.
 */

export const REDACTED_PLACEHOLDER = "[REDACTED]";
export const REDACTED_OVERSIZED_PLACEHOLDER = "[REDACTED_OVERSIZED]";
export const UNSAFE_VALUE_PLACEHOLDER = "[UNSAFE_VALUE]";
export const CIRCULAR_PLACEHOLDER = "[CIRCULAR]";

export const DEFAULT_MAX_DEPTH = 16;
export const MAX_ALLOWED_DEPTH = 64;
export const DEFAULT_MAX_NODES = 1_000;
export const MAX_ALLOWED_NODES = 10_000;
export const DEFAULT_MAX_STRING_BYTES = 64 * 1024;
export const MAX_ALLOWED_STRING_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_CAUSE_DEPTH = 4;
export const MAX_ALLOWED_CAUSE_DEPTH = 16;

export const DEFAULT_MAX_EXPORT_FILES = 200;
export const MAX_ALLOWED_EXPORT_FILES = 2_000;
export const DEFAULT_MAX_EXPORT_FILE_BYTES = 512 * 1024;
export const MAX_ALLOWED_EXPORT_FILE_BYTES = 5 * 1024 * 1024;
export const DEFAULT_MAX_EXPORT_TOTAL_BYTES = 5 * 1024 * 1024;
export const MAX_ALLOWED_EXPORT_TOTAL_BYTES = 50 * 1024 * 1024;

export interface SanitizerOptions {
  /** Known in-memory BYOK keys or session secrets to redact in raw and encoded forms. */
  readonly registeredSecrets?: readonly string[];
  /** Whether to redact emails, phone numbers, and credit-card-like numbers (default `true`). */
  readonly redactPii?: boolean;
  /** Maximum object/array nesting depth (1..64, default 16). */
  readonly maxDepth?: number;
  /** Maximum visited nodes/values per sanitization call (1..10000, default 1000). */
  readonly maxNodes?: number;
  /** Maximum UTF-8 byte length per string before failing closed to `[REDACTED_OVERSIZED]` (default 65536). */
  readonly maxStringBytes?: number;
  /** Maximum Error.cause chain depth (0..16, default 4). */
  readonly maxCauseDepth?: number;
}

export interface SanitizedError {
  readonly name: string;
  readonly message: string;
  readonly stack?: string;
  readonly cause?: SanitizedError | unknown;
}

export interface ExportBundleFile {
  readonly path: string;
  readonly content: string | Uint8Array;
}

export interface ExportScanOptions {
  readonly registeredSecrets?: readonly string[];
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly maxTotalBytes?: number;
  readonly maxDepth?: number;
  readonly maxNodes?: number;
}

export type ExportSecretFindingCode =
  | "INVALID_BUNDLE_INPUT"
  | "INVALID_BUNDLE_ENTRY"
  | "INVALID_JSON_ARTIFACT"
  | "SCAN_LIMIT_EXCEEDED"
  | "SUSPICIOUS_SECRET_FILE"
  | "SECRET_IN_PATH"
  | "REGISTERED_SECRET_DETECTED"
  | "NSDEPLOY_LINK_OVERRIDE_DETECTED"
  | "SECRET_PATTERN_DETECTED"
  | "FORBIDDEN_SECRET_FIELD_IN_CONFIG"
  | "FORBIDDEN_ENV_SUBSTITUTION";

export interface ExportSecretFinding {
  readonly path: string;
  readonly code: ExportSecretFindingCode;
  readonly message: string;
}

export type ExportScanResult =
  | {
      readonly safe: true;
      readonly scannedFiles: number;
    }
  | {
      readonly safe: false;
      readonly scannedFiles: number;
      readonly findings: readonly ExportSecretFinding[];
    };

export class SanitizerConfigError extends Error {
  readonly code = "INVALID_CONFIG";

  constructor(message: string) {
    super(message);
    this.name = "SanitizerConfigError";
  }
}

interface NormalizedSanitizerConfig {
  readonly registeredSecrets: readonly string[];
  readonly redactPii: boolean;
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxStringBytes: number;
  readonly maxCauseDepth: number;
}

interface NodeBudget {
  readonly maxNodes: number;
  count: number;
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder();

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const BENIGN_MANIFEST_KEYS: ReadonlySet<string> = new Set(["byok_router"]);

const FORBIDDEN_EXACT_FIELDS: ReadonlySet<string> = new Set([
  "http_headers",
  "httpheaders",
  "headers",
  "authorization",
  "proxy_authorization",
  "www_authenticate",
  "proxy_authenticate",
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
  "x_byok",
  "x_byok_key",
  "x_forwarded_authorization",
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
  "xsrf_token",
  "http_headers",
  "request_headers",
  "auth_header",
  "set_cookie",
  "session_id",
  "client_secret",
  "proxy_authorization",
]);

const SAFE_ENV_EXAMPLE_NAMES: ReadonlySet<string> = new Set([
  ".env.example",
  ".env.template",
  ".env.sample",
]);

const SUSPICIOUS_EXACT_FILENAMES: ReadonlySet<string> = new Set([
  ".env",
  "credentials.json",
  "secrets.json",
  "service-account.json",
  "serviceaccount.json",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  ".npmrc",
  ".netrc",
  ".pypirc",
]);

const SUSPICIOUS_EXTENSIONS: readonly string[] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];

const AUTH_SCHEME_RE = /\b(bearer|basic)\s+[A-Za-z0-9._~+/-]{8,}=*/gi;
const NSDEPLOY_LINK_RE = /nsdeploy-link-v1::[^\s"'`<>]+/gi;
const SK_KEY_RE = /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}/g;
const GOOGLE_KEY_RE = /\bAIza[0-9A-Za-z_-]{20,}/g;
const GITHUB_TOKEN_RE = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g;
const GITHUB_PAT_RE = /\bgithub_pat_[A-Za-z0-9_]{20,}/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const SLACK_TOKEN_RE = /\bxox[baprs]-[A-Za-z0-9-]{10,}/g;
const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/g;
const INLINE_HEADER_NAMES_PATTERN =
  "authorization|proxy-authorization|cookie|cookie2|set-cookie|set-cookie2|x-api-key\\d*|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-byok(?:-key)?|x-goog-api-key|x-openai-api-key|x-anthropic-api-key";
const QUOTED_INLINE_AUTH_HEADER_RE = new RegExp(
  `(["'])(${INLINE_HEADER_NAMES_PATTERN})\\1(\\s*:\\s*)(?:(["'])(?:\\\\.|(?!\\4)[^\\\\\\r\\n])*\\4|[^,}\\]\\r\\n]+)`,
  "gi",
);
const INLINE_AUTH_HEADER_RE = new RegExp(
  `(^|[\\r\\n,;{}]\\s*|\\b)(${INLINE_HEADER_NAMES_PATTERN})(\\s*[:=]\\s*)(?:(["'])(?:\\\\.|(?!\\4)[^\\\\\\r\\n])*\\4|[^\\r\\n]+)`,
  "gi",
);
const URL_USERINFO_RE = /\b(https?:\/\/)([^/\s@?#"'<>\\]+?)@/gi;
const SENSITIVE_QUERY_PARAM_RE =
  /([?&#])(api_?key\d*|apikey\d*|access_?token|auth_?token|refresh_?token|session_?token|id_?token|csrf_?token|xsrf_?token|secret\d*|client_?secret|password\d*|passwd|passphrase|token\d*|auth\d*|key\d*|jwt|bearer|byok(?:_?key)?|session_?id|cookie\d*|credential\d*)=([^&#\s"'<>]+)/gi;

const EMAIL_PII_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_PII_RE =
  /(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d{2,4}[\s.-]?){2,4}\d{2,4}\b|\(\d{2,4}\)[\s.-]?\d{3}[\s.-]\d{4}\b|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;

const ENV_SUBSTITUTION_RE = /\$\{[A-Za-z0-9_.-]+\}/;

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

function isPrototypePollutionKey(key: string): boolean {
  return PROTOTYPE_POLLUTION_KEYS.has(key);
}

function utf8ByteLength(text: string): number {
  return UTF8_ENCODER.encode(text).byteLength;
}

function exceedsUtf8ByteLimit(text: string, maxBytes: number): boolean {
  if (text.length > maxBytes) {
    return true;
  }
  return utf8ByteLength(text) > maxBytes;
}

function validateIntegerRange(
  value: unknown,
  defaultValue: number,
  min: number,
  max: number,
  label: string,
): number {
  const resolved = value === undefined ? defaultValue : value;
  if (typeof resolved !== "number" || !Number.isInteger(resolved) || resolved < min || resolved > max) {
    throw new SanitizerConfigError(`${label} must be an integer between ${min} and ${max}.`);
  }
  return resolved;
}

function normalizeRegisteredSecrets(rawSecrets: unknown): readonly string[] {
  if (rawSecrets === undefined) {
    return [];
  }
  if (!Array.isArray(rawSecrets)) {
    throw new SanitizerConfigError("registeredSecrets must be an array.");
  }
  const deduped = new Set<string>();
  for (const secret of rawSecrets) {
    if (typeof secret !== "string" || secret.trim().length === 0 || hasControlCharacters(secret)) {
      throw new SanitizerConfigError(
        "registeredSecrets entries must be non-empty strings without control characters.",
      );
    }
    deduped.add(secret);
  }
  return Array.from(deduped).sort((left, right) => right.length - left.length);
}

function normalizeSanitizerOptions(options: SanitizerOptions = {}): NormalizedSanitizerConfig {
  if (!hasPlainObjectPrototype(options)) {
    throw new SanitizerConfigError("SanitizerOptions must be a plain object.");
  }
  if (options.redactPii !== undefined && typeof options.redactPii !== "boolean") {
    throw new SanitizerConfigError("redactPii must be a boolean.");
  }
  return {
    registeredSecrets: normalizeRegisteredSecrets(options.registeredSecrets),
    redactPii: options.redactPii ?? true,
    maxDepth: validateIntegerRange(options.maxDepth, DEFAULT_MAX_DEPTH, 1, MAX_ALLOWED_DEPTH, "maxDepth"),
    maxNodes: validateIntegerRange(options.maxNodes, DEFAULT_MAX_NODES, 1, MAX_ALLOWED_NODES, "maxNodes"),
    maxStringBytes: validateIntegerRange(
      options.maxStringBytes,
      DEFAULT_MAX_STRING_BYTES,
      1,
      MAX_ALLOWED_STRING_BYTES,
      "maxStringBytes",
    ),
    maxCauseDepth: validateIntegerRange(
      options.maxCauseDepth,
      DEFAULT_MAX_CAUSE_DEPTH,
      0,
      MAX_ALLOWED_CAUSE_DEPTH,
      "maxCauseDepth",
    ),
  };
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

/**
 * Returns `true` if a key name identifies `http_headers`, credentials, API keys,
 * BYOK keys, cookies, JWTs, or other secret-bearing fields.
 */
export function isSecretFieldName(key: string): boolean {
  const normalized = normalizeFieldToken(key);
  if (normalized.length === 0 || BENIGN_MANIFEST_KEYS.has(normalized)) {
    return false;
  }

  const base = stripTrailingNumericTokens(normalized);
  for (const candidate of new Set([normalized, base])) {
    if (BENIGN_MANIFEST_KEYS.has(candidate)) {
      continue;
    }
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

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildPercentAwareCharPattern(char: string): string {
  const bytes = UTF8_ENCODER.encode(char);
  const encodedParts: string[] = [];
  const doubleEncodedParts: string[] = [];
  for (const byte of bytes) {
    const hex = byte.toString(16).padStart(2, "0");
    encodedParts.push(`%${hex}`);
    doubleEncodedParts.push(`%25${hex}`);
  }
  const encodedSeq = encodedParts.join("");
  const doubleEncodedSeq = doubleEncodedParts.join("");
  const alternatives = new Set<string>([escapeRegExp(char), encodedSeq, doubleEncodedSeq]);
  if (char === " ") {
    alternatives.add("\\+");
    alternatives.add("%2b");
    alternatives.add("%252b");
  }
  return `(?:${Array.from(alternatives).join("|")})`;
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

function hasEncodedOrRawSecret(text: string, secret: string): boolean {
  if (text.includes(secret)) {
    return true;
  }
  const encoded = encodeURIComponent(secret);
  if (text.toLowerCase().includes(encoded.toLowerCase())) {
    return true;
  }
  let current = text;
  for (let pass = 0; pass < 2; pass += 1) {
    const plusNormalized = current.includes("+") ? current.replace(/\+/g, " ") : current;
    if (plusNormalized.includes(secret)) {
      return true;
    }
    const decoded = safeDecodePercentSequences(current);
    if (decoded === current) {
      break;
    }
    if (decoded.includes(secret) || decoded.replace(/\+/g, " ").includes(secret)) {
      return true;
    }
    current = decoded;
  }
  return false;
}

function redactRegisteredSecrets(text: string, registeredSecrets: readonly string[]): string {
  let result = text;
  for (const secret of registeredSecrets) {
    if (!hasEncodedOrRawSecret(result, secret)) {
      continue;
    }
    result = result.split(secret).join(REDACTED_PLACEHOLDER);

    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) {
      result = result.replace(new RegExp(escapeRegExp(encoded), "gi"), REDACTED_PLACEHOLDER);
      const formEncoded = encoded.replace(/%20/g, "+");
      if (formEncoded !== encoded) {
        result = result.replace(new RegExp(escapeRegExp(formEncoded), "gi"), REDACTED_PLACEHOLDER);
      }
    }

    const doubleEncoded = encodeURIComponent(encoded);
    result = result.replace(new RegExp(escapeRegExp(doubleEncoded), "gi"), REDACTED_PLACEHOLDER);

    if (hasEncodedOrRawSecret(result, secret) && secret.length <= 256) {
      const charPatterns = Array.from(secret, (ch) => buildPercentAwareCharPattern(ch)).join("");
      result = result.replace(new RegExp(charPatterns, "gi"), REDACTED_PLACEHOLDER);
    }
  }
  return result;
}

function passesLuhnCheck(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    const code = digits.charCodeAt(index) - 48;
    if (code < 0 || code > 9) {
      return false;
    }
    let digit = code;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function sanitizeTextInternal(text: string, config: NormalizedSanitizerConfig): string {
  if (exceedsUtf8ByteLimit(text, config.maxStringBytes)) {
    return REDACTED_OVERSIZED_PLACEHOLDER;
  }

  let output = text;
  if (config.registeredSecrets.length > 0) {
    output = redactRegisteredSecrets(output, config.registeredSecrets);
  }

  output = output
    .replace(URL_USERINFO_RE, `$1${REDACTED_PLACEHOLDER}@`)
    .replace(
      QUOTED_INLINE_AUTH_HEADER_RE,
      (_match, keyQuote: string, headerName: string, sep: string, valQuote?: string) => {
        if (valQuote) {
          return `${keyQuote}${headerName}${keyQuote}${sep}${valQuote}${REDACTED_PLACEHOLDER}${valQuote}`;
        }
        return `${keyQuote}${headerName}${keyQuote}${sep}${REDACTED_PLACEHOLDER}`;
      },
    )
    .replace(
      INLINE_AUTH_HEADER_RE,
      (_match, prefix: string, headerName: string, sep: string, valQuote?: string) => {
        if (valQuote) {
          return `${prefix}${headerName}${sep}${valQuote}${REDACTED_PLACEHOLDER}${valQuote}`;
        }
        return `${prefix}${headerName}${sep}${REDACTED_PLACEHOLDER}`;
      },
    )
    .replace(AUTH_SCHEME_RE, `$1 ${REDACTED_PLACEHOLDER}`)
    .replace(NSDEPLOY_LINK_RE, `nsdeploy-link-v1::${REDACTED_PLACEHOLDER}`)
    .replace(SENSITIVE_QUERY_PARAM_RE, `$1$2=${REDACTED_PLACEHOLDER}`)
    .replace(SK_KEY_RE, REDACTED_PLACEHOLDER)
    .replace(GOOGLE_KEY_RE, REDACTED_PLACEHOLDER)
    .replace(GITHUB_TOKEN_RE, REDACTED_PLACEHOLDER)
    .replace(GITHUB_PAT_RE, REDACTED_PLACEHOLDER)
    .replace(AWS_KEY_RE, REDACTED_PLACEHOLDER)
    .replace(SLACK_TOKEN_RE, REDACTED_PLACEHOLDER)
    .replace(JWT_TOKEN_RE, REDACTED_PLACEHOLDER);

  if (config.redactPii) {
    output = output
      .replace(EMAIL_PII_RE, REDACTED_PLACEHOLDER)
      .replace(PHONE_PII_RE, REDACTED_PLACEHOLDER)
      .replace(CARD_CANDIDATE_RE, (candidate) => {
        const digitsOnly = candidate.replace(/[ -]/g, "");
        if (digitsOnly.length < 13 || digitsOnly.length > 19) {
          return candidate;
        }
        const hasGrouping = /[ -]/.test(candidate);
        if (passesLuhnCheck(digitsOnly) || (hasGrouping && digitsOnly.length >= 15)) {
          return REDACTED_PLACEHOLDER;
        }
        return candidate;
      });
  }

  return output;
}

/**
 * Redacts registered secrets (raw and percent/form-encoded), high-confidence
 * credentials, auth headers, URL userinfo, sensitive query params, and optional PII
 * from text. Fails closed to `"[REDACTED_OVERSIZED]"` if exceeding `maxStringBytes`.
 */
export function sanitizeText(text: string, options: SanitizerOptions = {}): string {
  const config = normalizeSanitizerOptions(options);
  if (typeof text !== "string") {
    return UNSAFE_VALUE_PLACEHOLDER;
  }
  return sanitizeTextInternal(text, config);
}

function isSafeNativeStackGetter(getter: unknown): boolean {
  if (typeof getter !== "function") {
    return false;
  }
  try {
    const source = Function.prototype.toString.call(getter);
    return /^function\s*(?:get\s+stack\s*)?\(\)\s*\{\s*\[native code\]\s*\}$/.test(source);
  } catch {
    return false;
  }
}

function readSafeOwnErrorString(
  error: Error,
  propName: "name" | "message" | "stack",
): { readonly present: boolean; readonly value?: string; readonly unsafe?: boolean } {
  const ownDesc = Object.getOwnPropertyDescriptor(error, propName);
  if (ownDesc !== undefined) {
    if (ownDesc.get !== undefined || ownDesc.set !== undefined) {
      if (propName === "stack" && ownDesc.get !== undefined && isSafeNativeStackGetter(ownDesc.get)) {
        try {
          const val = (error as unknown as Record<string, unknown>)[propName];
          return typeof val === "string"
            ? { present: true, value: val }
            : { present: true, unsafe: true };
        } catch {
          return { present: true, unsafe: true };
        }
      }
      return { present: true, unsafe: true };
    }
    return typeof ownDesc.value === "string"
      ? { present: true, value: ownDesc.value }
      : { present: true, unsafe: true };
  }

  if (propName === "stack") {
    const proto = Object.getPrototypeOf(error);
    if (proto !== null && typeof proto === "object") {
      const protoDesc = Object.getOwnPropertyDescriptor(proto, "stack");
      if (protoDesc?.get !== undefined && !isSafeNativeStackGetter(protoDesc.get)) {
        return { present: true, unsafe: true };
      }
    }
    try {
      const val = (error as unknown as Record<string, unknown>)["stack"];
      return typeof val === "string" ? { present: true, value: val } : { present: false };
    } catch {
      return { present: true, unsafe: true };
    }
  }

  if (propName === "name") {
    const proto = Object.getPrototypeOf(error);
    if (proto !== null && typeof proto === "object") {
      const protoDesc = Object.getOwnPropertyDescriptor(proto, "name");
      if (protoDesc && protoDesc.get === undefined && typeof protoDesc.value === "string") {
        return { present: true, value: protoDesc.value };
      }
    }
    return { present: true, value: "Error" };
  }

  return { present: false };
}

function sanitizeErrorInternal(
  error: Error,
  config: NormalizedSanitizerConfig,
  budget: NodeBudget,
  seen: WeakSet<object>,
  causeDepth: number,
  depth: number,
): SanitizedError | string {
  budget.count += 1;
  if (budget.count > budget.maxNodes || depth > config.maxDepth) {
    return REDACTED_OVERSIZED_PLACEHOLDER;
  }
  if (seen.has(error)) {
    return CIRCULAR_PLACEHOLDER;
  }
  seen.add(error);

  const nameInfo = readSafeOwnErrorString(error, "name");
  const safeName = nameInfo.unsafe
    ? UNSAFE_VALUE_PLACEHOLDER
    : sanitizeTextInternal(nameInfo.value ?? "Error", config);

  const msgInfo = readSafeOwnErrorString(error, "message");
  const safeMessage = msgInfo.unsafe
    ? UNSAFE_VALUE_PLACEHOLDER
    : sanitizeTextInternal(msgInfo.value ?? "", config);

  let safeStack: string | undefined;
  if (nameInfo.unsafe || msgInfo.unsafe) {
    // V8's `Error.prototype.stack` getter invokes `this.name` and `this.message`;
    // skip reading `stack` whenever either property is an accessor/unsafe trap.
    safeStack = UNSAFE_VALUE_PLACEHOLDER;
  } else {
    const stackInfo = readSafeOwnErrorString(error, "stack");
    if (stackInfo.present) {
      safeStack = stackInfo.unsafe
        ? UNSAFE_VALUE_PLACEHOLDER
        : sanitizeTextInternal(stackInfo.value ?? "", config);
    }
  }

  let safeCause: unknown;
  let hasCause = false;
  const causeDesc = Object.getOwnPropertyDescriptor(error, "cause");
  if (causeDesc !== undefined) {
    hasCause = true;
    if (causeDesc.get !== undefined || causeDesc.set !== undefined) {
      safeCause = UNSAFE_VALUE_PLACEHOLDER;
    } else if (causeDepth >= config.maxCauseDepth) {
      safeCause = REDACTED_OVERSIZED_PLACEHOLDER;
    } else if (causeDesc.value instanceof Error) {
      safeCause = sanitizeErrorInternal(
        causeDesc.value,
        config,
        budget,
        seen,
        causeDepth + 1,
        depth + 1,
      );
    } else {
      safeCause = sanitizeLogValueInternal(causeDesc.value, config, budget, seen, depth + 1, causeDepth + 1);
    }
  }

  seen.delete(error);
  return Object.freeze({
    name: safeName,
    message: safeMessage,
    ...(safeStack !== undefined ? { stack: safeStack } : {}),
    ...(hasCause ? { cause: safeCause } : {}),
  });
}

function sanitizeLogValueInternal(
  value: unknown,
  config: NormalizedSanitizerConfig,
  budget: NodeBudget,
  seen: WeakSet<object>,
  depth: number,
  causeDepth: number,
): unknown {
  budget.count += 1;
  if (budget.count > budget.maxNodes || depth > config.maxDepth) {
    return REDACTED_OVERSIZED_PLACEHOLDER;
  }

  if (value === null || value === undefined || typeof value === "boolean") {
    return value;
  }

  if (typeof value === "number") {
    return Number.isFinite(value) ? value : UNSAFE_VALUE_PLACEHOLDER;
  }

  if (typeof value === "string") {
    return sanitizeTextInternal(value, config);
  }

  if (typeof value !== "object") {
    return UNSAFE_VALUE_PLACEHOLDER;
  }

  if (seen.has(value)) {
    return CIRCULAR_PLACEHOLDER;
  }

  if (value instanceof Error) {
    return sanitizeErrorInternal(value, config, budget, seen, causeDepth, depth);
  }

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? UNSAFE_VALUE_PLACEHOLDER : value.toISOString();
  }

  if (typeof URL !== "undefined" && value instanceof URL) {
    return sanitizeTextInternal(value.href, config);
  }

  if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams) {
    const out: Record<string, unknown> = {};
    for (const [paramKey, paramValue] of value.entries()) {
      budget.count += 1;
      if (budget.count > budget.maxNodes) {
        return REDACTED_OVERSIZED_PLACEHOLDER;
      }
      if (isPrototypePollutionKey(paramKey)) {
        continue;
      }
      const safeKey = sanitizeTextInternal(paramKey, config);
      const safeVal = isSecretFieldName(paramKey)
        ? REDACTED_PLACEHOLDER
        : sanitizeTextInternal(paramValue, config);
      Object.defineProperty(out, safeKey, {
        value: safeVal,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return Object.freeze(out);
  }

  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    if (value.byteLength > config.maxStringBytes) {
      return REDACTED_OVERSIZED_PLACEHOLDER;
    }
    return sanitizeTextInternal(UTF8_DECODER.decode(value), config);
  }

  if (Array.isArray(value)) {
    seen.add(value);
    const items: unknown[] = [];
    for (let index = 0; index < value.length; index += 1) {
      if (budget.count >= budget.maxNodes) {
        items.push(REDACTED_OVERSIZED_PLACEHOLDER);
        break;
      }
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
        items.push(UNSAFE_VALUE_PLACEHOLDER);
      } else {
        items.push(sanitizeLogValueInternal(desc.value, config, budget, seen, depth + 1, causeDepth));
      }
    }
    seen.delete(value);
    return Object.freeze(items);
  }

  if (!isPlainObject(value)) {
    return UNSAFE_VALUE_PLACEHOLDER;
  }

  seen.add(value);
  const out: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(value)) {
    if (isPrototypePollutionKey(key)) {
      continue;
    }
    if (budget.count >= budget.maxNodes) {
      Object.defineProperty(out, "__truncated__", {
        value: REDACTED_OVERSIZED_PLACEHOLDER,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      break;
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    const safeKey = sanitizeTextInternal(key, config);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      Object.defineProperty(out, safeKey, {
        value: UNSAFE_VALUE_PLACEHOLDER,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      continue;
    }

    const sanitizedValue = isSecretFieldName(key)
      ? REDACTED_PLACEHOLDER
      : sanitizeLogValueInternal(desc.value, config, budget, seen, depth + 1, causeDepth);

    Object.defineProperty(out, safeKey, {
      value: sanitizedValue,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  seen.delete(value);
  return Object.freeze(out);
}

/**
 * Safely clones and sanitizes an arbitrary log/trace value without mutating inputs,
 * without invoking getter traps, and while neutralizing prototype-pollution keys,
 * circular references, and oversized strings or structures.
 */
export function sanitizeLogValue(value: unknown, options: SanitizerOptions = {}): unknown {
  const config = normalizeSanitizerOptions(options);
  const budget: NodeBudget = { maxNodes: config.maxNodes, count: 0 };
  return sanitizeLogValueInternal(value, config, budget, new WeakSet<object>(), 0, 0);
}

/**
 * Sanitizes a structured execution log entry prior to IndexedDB persistence or UI rendering.
 */
export function sanitizeLogEntry(
  entry: Readonly<Record<string, unknown>>,
  options: SanitizerOptions = {},
): Readonly<Record<string, unknown>> {
  const config = normalizeSanitizerOptions(options);
  if (!isPlainObject(entry)) {
    return Object.freeze({ entry: UNSAFE_VALUE_PLACEHOLDER });
  }
  const budget: NodeBudget = { maxNodes: config.maxNodes, count: 0 };
  const result = sanitizeLogValueInternal(entry, config, budget, new WeakSet<object>(), 0, 0);
  return isPlainObject(result) ? result : Object.freeze({ entry: UNSAFE_VALUE_PLACEHOLDER });
}

/**
 * Safely extracts and redacts an Error (`name`, `message`, `stack`, and bounded `cause`).
 */
export function sanitizeError(error: unknown, options: SanitizerOptions = {}): SanitizedError {
  const config = normalizeSanitizerOptions(options);
  const budget: NodeBudget = { maxNodes: config.maxNodes, count: 0 };
  if (error instanceof Error) {
    const sanitized = sanitizeErrorInternal(error, config, budget, new WeakSet<object>(), 0, 0);
    if (typeof sanitized !== "string") {
      return sanitized;
    }
    return Object.freeze({ name: "Error", message: sanitized });
  }
  if (typeof error === "string") {
    return Object.freeze({ name: "Error", message: sanitizeTextInternal(error, config) });
  }
  return Object.freeze({ name: "Error", message: UNSAFE_VALUE_PLACEHOLDER });
}

function stripDangerousDomControlChars(text: string): string {
  let out = "";
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (
      code === 0x00 ||
      (code >= 0x01 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    out += text[index] ?? "";
  }
  return out;
}

/**
 * Strips null bytes and bidi-override control characters, then escapes HTML
 * metacharacters (`&`, `<`, `>`, `"`, `'`, `` ` ``) for safe plain-text rendering.
 */
export function escapeHtml(text: string): string {
  if (typeof text !== "string") {
    return UNSAFE_VALUE_PLACEHOLDER;
  }
  return stripDangerousDomControlChars(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

function escapeStructuredDomStrings(value: unknown, seen: WeakSet<object> = new WeakSet<object>()): unknown {
  if (typeof value === "string") {
    return escapeHtml(value);
  }
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value !== "object" || seen.has(value)) {
    return value;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const escapedItems = value.map((item) => escapeStructuredDomStrings(item, seen));
    seen.delete(value);
    return escapedItems;
  }
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(value)) {
      if (isPrototypePollutionKey(key)) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable && desc.get === undefined && desc.set === undefined) {
        Object.defineProperty(out, escapeHtml(key), {
          value: escapeStructuredDomStrings(desc.value, seen),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    seen.delete(value);
    return out;
  }
  seen.delete(value);
  return UNSAFE_VALUE_PLACEHOLDER;
}

/**
 * Sanitizes secrets/PII, strips null bytes and bidi-override characters, and
 * HTML-escapes strings and structured traces for safe rendering in Security Inspector.
 */
export function sanitizeForDomTrace(value: unknown, options: SanitizerOptions = {}): string {
  const sanitized = sanitizeLogValue(value, options);
  if (typeof sanitized === "string") {
    return escapeHtml(sanitized);
  }
  const escapedStructured = escapeStructuredDomStrings(sanitized);
  return JSON.stringify(escapedStructured);
}

function isEnvExampleFilename(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").trim();
  const baseName = (normalized.split("/").pop() ?? "").toLowerCase();
  return SAFE_ENV_EXAMPLE_NAMES.has(baseName);
}

const ENV_EXAMPLE_PLACEHOLDER_VALUE_RE =
  /^(?:<[^>\r\n]+>|YOUR_[A-Z0-9_]+|CHANGE_ME(?:_[A-Z0-9_]+)?|PLACEHOLDER(?:_[A-Z0-9_]+)?|REPLACE_WITH_[A-Z0-9_]+|x{4,}|\*{4,})$/i;

function hasPopulatedEnvExampleSecret(text: string): boolean {
  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }
    const withoutExport = trimmed.startsWith("export ")
      ? trimmed.slice("export ".length).trimStart()
      : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = withoutExport.slice(0, eqIndex).trim();
    let val = withoutExport.slice(eqIndex + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1).trim();
    } else {
      const commentIdx = val.search(/\s+#/);
      if (commentIdx !== -1) {
        val = val.slice(0, commentIdx).trim();
      }
    }
    if (val.length === 0 || ENV_EXAMPLE_PLACEHOLDER_VALUE_RE.test(val)) {
      continue;
    }
    if (
      isSecretFieldName(key) ||
      /(?:_KEY|_SECRET|_TOKEN|_PASSWORD|_PASSWD|_PASSPHRASE|_CREDENTIAL|_CREDENTIALS|_AUTH|_COOKIE|_PRIVATE_KEY|_BYOK)$/i.test(
        key,
      )
    ) {
      return true;
    }
  }
  return false;
}

const RAW_CONFIG_SECRET_KEY_RE =
  /(?:^|[^A-Za-z0-9_])["']?(?:sly_data\s*\.\s*http_headers|http_headers|httpheaders|byok_key|client_secret|access_token|refresh_token|session_token|id_token|private_key|signing_key|encryption_key|master_key|api_key\d*|apikey\d*)["']?\s*[:=]/im;

function isSuspiciousSecretFilename(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").trim();
  const baseName = (normalized.split("/").pop() ?? "").toLowerCase();
  if (baseName.length === 0) {
    return false;
  }
  if (SAFE_ENV_EXAMPLE_NAMES.has(baseName)) {
    return false;
  }
  if (SUSPICIOUS_EXACT_FILENAMES.has(baseName) || baseName.startsWith(".env.")) {
    return true;
  }
  for (const ext of SUSPICIOUS_EXTENSIONS) {
    if (baseName.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

function textContainsSecretPattern(text: string): boolean {
  const patterns: readonly RegExp[] = [
    /\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{8,}=*/i,
    /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}/,
    /\bAIza[0-9A-Za-z_-]{20,}/,
    /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/,
    /\bgithub_pat_[A-Za-z0-9_]{20,}/,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    /\bxox[baprs]-[A-Za-z0-9-]{10,}/,
    /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/,
    new RegExp(`["']?\\b(?:${INLINE_HEADER_NAMES_PATTERN})["']?\\s*[:=]\\s*[^\\r\\n]+`, "i"),
    /\bhttps?:\/\/[^/\s@?#"'<>\\]+?@/i,
    /[?&#](?:api_?key\d*|apikey\d*|access_?token|auth_?token|refresh_?token|session_?token|id_?token|csrf_?token|xsrf_?token|secret\d*|client_?secret|password\d*|passwd|passphrase|token\d*|auth\d*|key\d*|jwt|bearer|byok(?:_?key)?|session_?id|cookie\d*|credential\d*)=[^&#\s"'<>]+/i,
  ];
  return patterns.some((pattern) => pattern.test(text));
}

function scanStructuredExportJson(
  value: unknown,
  depth: number,
  maxDepth: number,
  budget: NodeBudget,
  seen: WeakSet<object>,
  registeredSecrets: readonly string[],
): ExportSecretFindingCode | null {
  budget.count += 1;
  if (budget.count > budget.maxNodes || depth > maxDepth) {
    return "SCAN_LIMIT_EXCEEDED";
  }
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") {
    return null;
  }
  if (typeof value === "string") {
    for (const secret of registeredSecrets) {
      if (hasEncodedOrRawSecret(value, secret)) {
        return "REGISTERED_SECRET_DETECTED";
      }
    }
    if (/nsdeploy-link-v1::/i.test(value)) {
      return "NSDEPLOY_LINK_OVERRIDE_DETECTED";
    }
    if (textContainsSecretPattern(value)) {
      return "SECRET_PATTERN_DETECTED";
    }
    return null;
  }
  if (typeof value !== "object" || seen.has(value)) {
    return null;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      const code = scanStructuredExportJson(item, depth + 1, maxDepth, budget, seen, registeredSecrets);
      if (code !== null) {
        seen.delete(value);
        return code;
      }
    }
    seen.delete(value);
    return null;
  }
  if (isPlainObject(value)) {
    for (const key of Object.getOwnPropertyNames(value)) {
      if (isPrototypePollutionKey(key)) {
        seen.delete(value);
        return "FORBIDDEN_SECRET_FIELD_IN_CONFIG";
      }
      if (isSecretFieldName(key)) {
        seen.delete(value);
        return "FORBIDDEN_SECRET_FIELD_IN_CONFIG";
      }
      for (const secret of registeredSecrets) {
        if (hasEncodedOrRawSecret(key, secret)) {
          seen.delete(value);
          return "REGISTERED_SECRET_DETECTED";
        }
      }
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && desc.enumerable && desc.get === undefined && desc.set === undefined) {
        const nestedCode = scanStructuredExportJson(
          desc.value,
          depth + 1,
          maxDepth,
          budget,
          seen,
          registeredSecrets,
        );
        if (nestedCode !== null) {
          seen.delete(value);
          return nestedCode;
        }
      }
    }
  }
  seen.delete(value);
  return null;
}

function makeFindingMessage(code: ExportSecretFindingCode): string {
  switch (code) {
    case "INVALID_BUNDLE_INPUT":
      return "Export bundle input must be an array of file entries.";
    case "INVALID_BUNDLE_ENTRY":
      return "Export bundle entry is malformed or contains unsupported fields.";
    case "INVALID_JSON_ARTIFACT":
      return "Malformed JSON artifact failed parsing and cannot be verified for export.";
    case "SCAN_LIMIT_EXCEEDED":
      return "Export scan limit exceeded; failing closed without releasing bundle.";
    case "SUSPICIOUS_SECRET_FILE":
      return "Suspicious credential or private-key file cannot be included in exported ZIP.";
    case "SECRET_IN_PATH":
      return "Export file path contains secret or credential material.";
    case "REGISTERED_SECRET_DETECTED":
      return "Registered BYOK or session secret detected in exportable file.";
    case "NSDEPLOY_LINK_OVERRIDE_DETECTED":
      return "Browser localStorage nsdeploy-link-v1 override cannot be exported.";
    case "SECRET_PATTERN_DETECTED":
      return "Credential or secret pattern detected in exportable file.";
    case "FORBIDDEN_SECRET_FIELD_IN_CONFIG":
      return "Secret-bearing configuration key (e.g., sly_data.http_headers or credentials) is forbidden in export.";
    case "FORBIDDEN_ENV_SUBSTITUTION":
      return "Forbidden ${ENV} substitution found in published network JSON.";
  }
}

/**
 * Performs a fail-closed pre-export secret scan over files queued for ZIP packaging
 * (`ST-12` / `MSR-4` / `MSR-6`). Never echoes raw secret values in findings.
 */
export function scanExportBundle(
  files: readonly ExportBundleFile[],
  options: ExportScanOptions = {},
): ExportScanResult {
  if (!hasPlainObjectPrototype(options)) {
    throw new SanitizerConfigError("ExportScanOptions must be a plain object.");
  }

  const registeredSecrets = normalizeRegisteredSecrets(options.registeredSecrets);
  const maxFiles = validateIntegerRange(
    options.maxFiles,
    DEFAULT_MAX_EXPORT_FILES,
    1,
    MAX_ALLOWED_EXPORT_FILES,
    "maxFiles",
  );
  const maxFileBytes = validateIntegerRange(
    options.maxFileBytes,
    DEFAULT_MAX_EXPORT_FILE_BYTES,
    1,
    MAX_ALLOWED_EXPORT_FILE_BYTES,
    "maxFileBytes",
  );
  const maxTotalBytes = validateIntegerRange(
    options.maxTotalBytes,
    DEFAULT_MAX_EXPORT_TOTAL_BYTES,
    1,
    MAX_ALLOWED_EXPORT_TOTAL_BYTES,
    "maxTotalBytes",
  );
  const maxDepth = validateIntegerRange(
    options.maxDepth,
    DEFAULT_MAX_DEPTH,
    1,
    MAX_ALLOWED_DEPTH,
    "maxDepth",
  );
  const maxNodes = validateIntegerRange(
    options.maxNodes,
    DEFAULT_MAX_NODES,
    1,
    MAX_ALLOWED_NODES,
    "maxNodes",
  );

  if (!Array.isArray(files)) {
    return {
      safe: false,
      scannedFiles: 0,
      findings: Object.freeze([
        {
          path: "<bundle>",
          code: "INVALID_BUNDLE_INPUT",
          message: makeFindingMessage("INVALID_BUNDLE_INPUT"),
        },
      ]),
    };
  }

  if (files.length > maxFiles) {
    return {
      safe: false,
      scannedFiles: 0,
      findings: Object.freeze([
        {
          path: "<bundle>",
          code: "SCAN_LIMIT_EXCEEDED",
          message: makeFindingMessage("SCAN_LIMIT_EXCEEDED"),
        },
      ]),
    };
  }

  const pathSanitizerConfig: NormalizedSanitizerConfig = {
    registeredSecrets,
    redactPii: false,
    maxDepth,
    maxNodes,
    maxStringBytes: maxFileBytes,
    maxCauseDepth: 0,
  };

  const findings: ExportSecretFinding[] = [];
  let totalBytes = 0;
  let scannedFiles = 0;

  for (const entry of files) {
    if (!isPlainObject(entry)) {
      findings.push({
        path: "<entry>",
        code: "INVALID_BUNDLE_ENTRY",
        message: makeFindingMessage("INVALID_BUNDLE_ENTRY"),
      });
      continue;
    }

    const pathDesc = Object.getOwnPropertyDescriptor(entry, "path");
    const contentDesc = Object.getOwnPropertyDescriptor(entry, "content");
    if (
      !pathDesc ||
      !pathDesc.enumerable ||
      pathDesc.get !== undefined ||
      pathDesc.set !== undefined ||
      typeof pathDesc.value !== "string" ||
      pathDesc.value.trim().length === 0 ||
      hasControlCharacters(pathDesc.value) ||
      !contentDesc ||
      !contentDesc.enumerable ||
      contentDesc.get !== undefined ||
      contentDesc.set !== undefined
    ) {
      findings.push({
        path: "<entry>",
        code: "INVALID_BUNDLE_ENTRY",
        message: makeFindingMessage("INVALID_BUNDLE_ENTRY"),
      });
      continue;
    }

    const rawPath = pathDesc.value;
    const safePath = sanitizeTextInternal(rawPath, pathSanitizerConfig);
    const rawContent = contentDesc.value;

    let fileBytes: number;
    if (typeof rawContent === "string") {
      fileBytes = rawContent.length > maxFileBytes ? rawContent.length : utf8ByteLength(rawContent);
    } else if (rawContent instanceof Uint8Array) {
      fileBytes = rawContent.byteLength;
    } else {
      findings.push({
        path: safePath,
        code: "INVALID_BUNDLE_ENTRY",
        message: makeFindingMessage("INVALID_BUNDLE_ENTRY"),
      });
      continue;
    }

    scannedFiles += 1;

    if (fileBytes > maxFileBytes) {
      findings.push({
        path: safePath,
        code: "SCAN_LIMIT_EXCEEDED",
        message: makeFindingMessage("SCAN_LIMIT_EXCEEDED"),
      });
      continue;
    }

    totalBytes += fileBytes;
    if (totalBytes > maxTotalBytes) {
      findings.push({
        path: safePath,
        code: "SCAN_LIMIT_EXCEEDED",
        message: makeFindingMessage("SCAN_LIMIT_EXCEEDED"),
      });
      break;
    }

    if (isSuspiciousSecretFilename(rawPath)) {
      findings.push({
        path: safePath,
        code: "SUSPICIOUS_SECRET_FILE",
        message: makeFindingMessage("SUSPICIOUS_SECRET_FILE"),
      });
    }

    if (
      registeredSecrets.some((secret) => hasEncodedOrRawSecret(rawPath, secret)) ||
      /nsdeploy-link-v1::/i.test(rawPath) ||
      textContainsSecretPattern(rawPath)
    ) {
      findings.push({
        path: safePath,
        code: "SECRET_IN_PATH",
        message: makeFindingMessage("SECRET_IN_PATH"),
      });
    }

    const textContent =
      typeof rawContent === "string" ? rawContent : UTF8_DECODER.decode(rawContent);

    if (registeredSecrets.some((secret) => hasEncodedOrRawSecret(textContent, secret))) {
      findings.push({
        path: safePath,
        code: "REGISTERED_SECRET_DETECTED",
        message: makeFindingMessage("REGISTERED_SECRET_DETECTED"),
      });
    }

    if (/nsdeploy-link-v1::/i.test(textContent)) {
      findings.push({
        path: safePath,
        code: "NSDEPLOY_LINK_OVERRIDE_DETECTED",
        message: makeFindingMessage("NSDEPLOY_LINK_OVERRIDE_DETECTED"),
      });
    }

    if (textContainsSecretPattern(textContent)) {
      findings.push({
        path: safePath,
        code: "SECRET_PATTERN_DETECTED",
        message: makeFindingMessage("SECRET_PATTERN_DETECTED"),
      });
    }

    const lowerPath = rawPath.trim().toLowerCase();
    const trimmedContent = textContent.trim();
    const isEnvExample = isEnvExampleFilename(rawPath);

    if (isEnvExample && hasPopulatedEnvExampleSecret(textContent)) {
      findings.push({
        path: safePath,
        code: "FORBIDDEN_SECRET_FIELD_IN_CONFIG",
        message: makeFindingMessage("FORBIDDEN_SECRET_FIELD_IN_CONFIG"),
      });
    }

    if (
      lowerPath.endsWith(".network.json") &&
      ENV_SUBSTITUTION_RE.test(textContent)
    ) {
      findings.push({
        path: safePath,
        code: "FORBIDDEN_ENV_SUBSTITUTION",
        message: makeFindingMessage("FORBIDDEN_ENV_SUBSTITUTION"),
      });
    }

    const isJsonFile = lowerPath.endsWith(".json");
    if (isJsonFile || trimmedContent.startsWith("{") || trimmedContent.startsWith("[")) {
      try {
        const parsed: unknown = JSON.parse(trimmedContent);
        const jsonCode = scanStructuredExportJson(
          parsed,
          0,
          maxDepth,
          { maxNodes, count: 0 },
          new WeakSet<object>(),
          registeredSecrets,
        );
        if (jsonCode !== null) {
          findings.push({
            path: safePath,
            code: jsonCode,
            message: makeFindingMessage(jsonCode),
          });
        }
      } catch {
        if (isJsonFile) {
          findings.push({
            path: safePath,
            code: "INVALID_JSON_ARTIFACT",
            message: makeFindingMessage("INVALID_JSON_ARTIFACT"),
          });
        } else if (!isEnvExample && RAW_CONFIG_SECRET_KEY_RE.test(textContent)) {
          findings.push({
            path: safePath,
            code: "FORBIDDEN_SECRET_FIELD_IN_CONFIG",
            message: makeFindingMessage("FORBIDDEN_SECRET_FIELD_IN_CONFIG"),
          });
        }
      }
    } else if (!isEnvExample && RAW_CONFIG_SECRET_KEY_RE.test(textContent)) {
      findings.push({
        path: safePath,
        code: "FORBIDDEN_SECRET_FIELD_IN_CONFIG",
        message: makeFindingMessage("FORBIDDEN_SECRET_FIELD_IN_CONFIG"),
      });
    }
  }

  if (findings.length === 0) {
    return { safe: true, scannedFiles };
  }

  return {
    safe: false,
    scannedFiles,
    findings: Object.freeze(findings),
  };
}
