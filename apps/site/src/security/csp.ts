/**
 * Strict Content Security Policy (CSP) builder, validator, and security
 * response-header helpers (MSR-7 / ST-08 / ST-17).
 *
 * Security model:
 * - Fail-closed baseline (`default-src 'none'`, `script-src 'self'`,
 *   `object-src 'none'`, `frame-ancestors 'none'`, `frame-src 'none'`,
 *   `base-uri 'self'`, `form-action 'self'`).
 * - Never allows `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`,
 *   wildcards (`*`), or broad scheme sources (`http:`, `data:`, `blob:`) on
 *   script/connect/default directives.
 * - `connect-src` allows `'self'` plus explicitly normalized peer and LLM
 *   origins validated via `parseOrigin()` (HTTPS required outside explicit
 *   development localhost opt-in).
 */

import { parseOrigin, type OriginValidationOptions } from "./origin.js";

export class CspConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CspConfigError";
  }
}

export interface StrictCspOptions extends OriginValidationOptions {
  /** Optional cryptographic nonces (`'nonce-<base64>'`) for `script-src`. */
  readonly scriptNonces?: readonly string[];
  /** Optional single cryptographic nonce for `script-src`. */
  readonly scriptNonce?: string;
  /** Optional cryptographic nonces (`'nonce-<base64>'`) for `style-src`. */
  readonly styleNonces?: readonly string[];
  /** Optional single cryptographic nonce for `style-src`. */
  readonly styleNonce?: string;
  /** Explicitly approved peer agent/discovery origins for `connect-src`. */
  readonly allowedPeerOrigins?: readonly string[];
  /** Explicitly pinned LLM provider origins for `connect-src`. */
  readonly allowedLlmOrigins?: readonly string[];
  /**
   * Permit `data:` in `img-src` alongside `'self'` (`true` by default).
   * Set to `false` for strict `img-src 'self'`.
   */
  readonly allowDataImages?: boolean;
  /**
   * Emit `upgrade-insecure-requests`. Defaults to `true` in production mode
   * and `false` when `allowLocalhostHttp: true`.
   */
  readonly includeUpgradeInsecureRequests?: boolean;
}

export interface FirebaseHostingHeadersOptions extends StrictCspOptions {
  /** Firebase Hosting route glob pattern. Defaults to `"**"`. */
  readonly source?: string;
}

export type CspValidationOptions = OriginValidationOptions;

export type CspViolationCode =
  | "EMPTY_HEADER"
  | "MALFORMED_HEADER"
  | "DUPLICATE_DIRECTIVE"
  | "MISSING_REQUIRED_DIRECTIVE"
  | "FORBIDDEN_TOKEN"
  | "WILDCARD_SOURCE"
  | "INSECURE_SOURCE"
  | "DIRECTIVE_VALUE_MISMATCH";

export interface CspViolation {
  readonly code: CspViolationCode;
  readonly directive: string;
  readonly token?: string;
  readonly message: string;
}

export type CspValidationResult =
  | {
      readonly valid: true;
      readonly directives: Readonly<Record<string, readonly string[]>>;
    }
  | {
      readonly valid: false;
      readonly violations: readonly CspViolation[];
    };

export interface FirebaseHostingHeaderEntry {
  readonly key: string;
  readonly value: string;
}

export interface FirebaseHostingHeaderRule {
  readonly source: string;
  readonly headers: readonly FirebaseHostingHeaderEntry[];
}

const MAX_LIST_ITEMS = 200;
const MIN_NONCE_LENGTH = 22;
const MAX_NONCE_LENGTH = 256;
const SAFE_NONCE_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

const FORBIDDEN_UNSAFE_TOKENS: ReadonlySet<string> = new Set([
  "'unsafe-inline'",
  "'unsafe-eval'",
  "'unsafe-hashes'",
  "'wasm-unsafe-eval'",
]);

const FORBIDDEN_BROAD_SCHEMES: ReadonlySet<string> = new Set([
  "http:",
  "https:",
  "ws:",
  "wss:",
  "data:",
  "blob:",
  "filesystem:",
  "mediastream:",
]);

const DEFAULT_PERMISSIONS_POLICY =
  "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()";

const REQUIRED_NON_EMPTY_DIRECTIVES: readonly string[] = [
  "default-src",
  "script-src",
  "style-src",
  "connect-src",
  "object-src",
  "base-uri",
  "form-action",
  "frame-ancestors",
  "frame-src",
];

function hasPlainObjectPrototype(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function readSafeDataProperty(
  obj: Record<string, unknown>,
  key: string,
  contextLabel: string,
): unknown {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (!desc) {
    return undefined;
  }
  if (!("value" in desc) || !desc.enumerable) {
    throw new CspConfigError(
      `Property '${key}' on ${contextLabel} must be an enumerable data property.`,
    );
  }
  return desc.value;
}

function isPrintableAscii(value: string, allowTab = false): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (allowTab && code === 0x09) {
      continue;
    }
    if (code < 0x20 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

function trimAsciiWhitespace(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, "");
}

function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function assertNoHeaderInjection(value: string, label: string): void {
  if (hasControlCharacters(value)) {
    throw new CspConfigError(`${label} must not contain control characters or CRLF sequences.`);
  }
  if (value.includes(";") || value.includes(",")) {
    throw new CspConfigError(`${label} must not contain directive separators (';' or ',').`);
  }
  if (value.includes("*")) {
    throw new CspConfigError(`${label} must not contain wildcard '*'.`);
  }
  const lower = value.toLowerCase();
  for (const forbidden of FORBIDDEN_UNSAFE_TOKENS) {
    if (lower.includes(forbidden)) {
      throw new CspConfigError(`${label} must not contain forbidden token ${forbidden}.`);
    }
  }
}

function readStringArrayOption(
  obj: Record<string, unknown>,
  key: string,
  contextLabel: string,
): readonly string[] {
  const raw = readSafeDataProperty(obj, key, contextLabel);
  if (raw === undefined) {
    return [];
  }
  if (!Array.isArray(raw)) {
    throw new CspConfigError(`${key} must be an array of strings.`);
  }
  if (raw.length > MAX_LIST_ITEMS) {
    throw new CspConfigError(`${key} exceeds maximum length of ${MAX_LIST_ITEMS}.`);
  }
  const values: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    if (!(i in raw)) {
      throw new CspConfigError(`${key} must not be a sparse array.`);
    }
    const item = raw[i];
    if (typeof item !== "string") {
      throw new CspConfigError(`${key}[${i}] must be a string.`);
    }
    values.push(item);
  }
  return values;
}

function normalizeAndValidateNonce(rawNonce: string, label: string): string {
  if (typeof rawNonce !== "string" || rawNonce.length === 0) {
    throw new CspConfigError(`${label} must be a non-empty string.`);
  }
  if (rawNonce !== rawNonce.trim() || /\s/.test(rawNonce)) {
    throw new CspConfigError(`${label} must not contain whitespace.`);
  }
  assertNoHeaderInjection(rawNonce, label);
  if (rawNonce.length < MIN_NONCE_LENGTH || rawNonce.length > MAX_NONCE_LENGTH) {
    throw new CspConfigError(
      `${label} length must be between ${MIN_NONCE_LENGTH} and ${MAX_NONCE_LENGTH} characters.`,
    );
  }
  if (!SAFE_NONCE_RE.test(rawNonce)) {
    throw new CspConfigError(
      `${label} must contain only base64 or URL-safe nonce characters.`,
    );
  }
  return `'nonce-${rawNonce}'`;
}

function collectValidatedNonces(
  obj: Record<string, unknown>,
  singularKey: string,
  pluralKey: string,
): readonly string[] {
  const result: string[] = [];
  const seen = new Set<string>();

  const singleRaw = readSafeDataProperty(obj, singularKey, "CSP options");
  if (singleRaw !== undefined) {
    if (typeof singleRaw !== "string") {
      throw new CspConfigError(`${singularKey} must be a string.`);
    }
    const token = normalizeAndValidateNonce(singleRaw, singularKey);
    seen.add(token);
    result.push(token);
  }

  const listRaw = readStringArrayOption(obj, pluralKey, "CSP options");
  for (let i = 0; i < listRaw.length; i += 1) {
    const token = normalizeAndValidateNonce(listRaw[i]!, `${pluralKey}[${i}]`);
    if (!seen.has(token)) {
      seen.add(token);
      result.push(token);
    }
  }

  if (result.length > MAX_LIST_ITEMS) {
    throw new CspConfigError(`${pluralKey} exceeds maximum allowed count.`);
  }
  return result;
}

function collectValidatedOrigins(
  obj: Record<string, unknown>,
  key: string,
  originOptions: OriginValidationOptions,
  seen: Set<string>,
  target: string[],
): void {
  const rawList = readStringArrayOption(obj, key, "CSP options");
  for (let i = 0; i < rawList.length; i += 1) {
    const rawOrigin = rawList[i]!;
    assertNoHeaderInjection(rawOrigin, `${key}[${i}]`);
    if (/\s/.test(rawOrigin)) {
      throw new CspConfigError(`${key}[${i}] must not contain whitespace.`);
    }
    const parsed = parseOrigin(rawOrigin, originOptions);
    if (!parsed.ok) {
      throw new CspConfigError(
        `Invalid origin in ${key}[${i}] (${parsed.error.code}): ${parsed.error.message}`,
      );
    }
    const normalized = parsed.value.origin;
    assertNoHeaderInjection(normalized, `${key}[${i}]`);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      target.push(normalized);
    }
  }
}

interface ParsedCspOptions {
  readonly allowLocalhostHttp: boolean;
  readonly allowDataImages: boolean;
  readonly includeUpgradeInsecureRequests: boolean;
  readonly scriptNonceTokens: readonly string[];
  readonly styleNonceTokens: readonly string[];
  readonly connectOrigins: readonly string[];
  readonly safeObj: Record<string, unknown>;
}

function parseStrictCspOptions(options: StrictCspOptions | undefined): ParsedCspOptions {
  if (options !== undefined && !hasPlainObjectPrototype(options)) {
    throw new CspConfigError("CSP options must be a plain object.");
  }
  const safeObj = (options ?? {}) as Record<string, unknown>;

  const rawAllowLocalhost = readSafeDataProperty(safeObj, "allowLocalhostHttp", "CSP options");
  if (rawAllowLocalhost !== undefined && typeof rawAllowLocalhost !== "boolean") {
    throw new CspConfigError("allowLocalhostHttp must be a boolean.");
  }
  const allowLocalhostHttp = rawAllowLocalhost === true;

  const rawAllowDataImages = readSafeDataProperty(safeObj, "allowDataImages", "CSP options");
  if (rawAllowDataImages !== undefined && typeof rawAllowDataImages !== "boolean") {
    throw new CspConfigError("allowDataImages must be a boolean.");
  }
  const allowDataImages = rawAllowDataImages !== false;

  const rawUpgrade = readSafeDataProperty(
    safeObj,
    "includeUpgradeInsecureRequests",
    "CSP options",
  );
  if (rawUpgrade !== undefined && typeof rawUpgrade !== "boolean") {
    throw new CspConfigError("includeUpgradeInsecureRequests must be a boolean.");
  }
  const includeUpgradeInsecureRequests =
    rawUpgrade !== undefined ? rawUpgrade : !allowLocalhostHttp;

  const originOptions: OriginValidationOptions = { allowLocalhostHttp };
  const scriptNonceTokens = collectValidatedNonces(safeObj, "scriptNonce", "scriptNonces");
  const styleNonceTokens = collectValidatedNonces(safeObj, "styleNonce", "styleNonces");

  const seenOrigins = new Set<string>();
  const connectOrigins: string[] = [];
  collectValidatedOrigins(safeObj, "allowedPeerOrigins", originOptions, seenOrigins, connectOrigins);
  collectValidatedOrigins(safeObj, "allowedLlmOrigins", originOptions, seenOrigins, connectOrigins);

  if (connectOrigins.length > MAX_LIST_ITEMS) {
    throw new CspConfigError("Combined connect-src origins exceed maximum allowed count.");
  }

  return {
    allowLocalhostHttp,
    allowDataImages,
    includeUpgradeInsecureRequests,
    scriptNonceTokens,
    styleNonceTokens,
    connectOrigins,
    safeObj,
  };
}

function buildStrictCspHeaderFromParsed(parsed: ParsedCspOptions): string {
  const directives: string[] = [
    "default-src 'none'",
    ["script-src", "'self'", ...parsed.scriptNonceTokens].join(" "),
    ["style-src", "'self'", ...parsed.styleNonceTokens].join(" "),
    parsed.allowDataImages ? "img-src 'self' data:" : "img-src 'self'",
    "font-src 'self'",
    ["connect-src", "'self'", ...parsed.connectOrigins].join(" "),
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "worker-src 'self'",
  ];

  if (parsed.includeUpgradeInsecureRequests) {
    directives.push("upgrade-insecure-requests");
  }

  return directives.join("; ");
}

/**
 * Builds a strict Content-Security-Policy header string following MSR-7 / ST-08 / ST-17.
 */
export function buildStrictCspHeader(options?: StrictCspOptions): string {
  const parsed = parseStrictCspOptions(options);
  return buildStrictCspHeaderFromParsed(parsed);
}

/**
 * Builds the full set of strict security response headers for static hosting or edge middleware.
 */
export function buildSecurityHeaders(options?: StrictCspOptions): Readonly<Record<string, string>> {
  const parsed = parseStrictCspOptions(options);
  const headers: Record<string, string> = {
    "Content-Security-Policy": buildStrictCspHeaderFromParsed(parsed),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": DEFAULT_PERMISSIONS_POLICY,
  };

  if (!parsed.allowLocalhostHttp) {
    headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains";
  }

  return Object.freeze(headers);
}

/**
 * Builds a `firebase.json` `hosting.headers` rule array with strict CSP and transport headers.
 */
export function buildFirebaseHostingHeaders(
  options?: FirebaseHostingHeadersOptions,
): readonly FirebaseHostingHeaderRule[] {
  const parsed = parseStrictCspOptions(options);
  const rawSource = readSafeDataProperty(parsed.safeObj, "source", "Firebase hosting options");

  let source = "**";
  if (rawSource !== undefined) {
    if (typeof rawSource !== "string" || trimAsciiWhitespace(rawSource).length === 0) {
      throw new CspConfigError("Firebase hosting source glob must be a non-empty string.");
    }
    if (
      hasControlCharacters(rawSource) ||
      !isPrintableAscii(rawSource) ||
      rawSource !== trimAsciiWhitespace(rawSource)
    ) {
      throw new CspConfigError(
        "Firebase hosting source glob must contain only printable ASCII without surrounding whitespace or control chars.",
      );
    }
    source = rawSource;
  }

  const securityHeaders = buildSecurityHeaders(options);
  const entries: FirebaseHostingHeaderEntry[] = Object.entries(securityHeaders).map(
    ([key, value]) => Object.freeze({ key, value }),
  );

  return Object.freeze([
    Object.freeze({
      source,
      headers: Object.freeze(entries),
    }),
  ]);
}

function isQuotedNonceToken(lowerToken: string, rawToken: string): boolean {
  if (!lowerToken.startsWith("'nonce-") || !rawToken.endsWith("'")) {
    return false;
  }
  const inner = rawToken.slice("'nonce-".length, -1);
  return (
    inner.length >= MIN_NONCE_LENGTH &&
    inner.length <= MAX_NONCE_LENGTH &&
    SAFE_NONCE_RE.test(inner)
  );
}

function validateSourceTokenCommon(
  directive: string,
  rawToken: string,
  violations: CspViolation[],
): string {
  const lower = rawToken.toLowerCase();

  if (FORBIDDEN_UNSAFE_TOKENS.has(lower)) {
    violations.push({
      code: "FORBIDDEN_TOKEN",
      directive,
      token: rawToken,
      message: `Directive '${directive}' contains forbidden unsafe token '${rawToken}'.`,
    });
  }

  if (rawToken.includes("*")) {
    violations.push({
      code: "WILDCARD_SOURCE",
      directive,
      token: rawToken,
      message: `Directive '${directive}' must not contain wildcard source '${rawToken}'.`,
    });
  }

  return lower;
}

function validateDirectiveTokens(
  directive: string,
  tokens: readonly string[],
  originOptions: OriginValidationOptions,
  violations: CspViolation[],
): void {
  if (directive === "upgrade-insecure-requests") {
    if (tokens.length > 0) {
      violations.push({
        code: "MALFORMED_HEADER",
        directive,
        message: "Directive 'upgrade-insecure-requests' must not accept source tokens.",
      });
    }
    return;
  }

  if (tokens.length === 0) {
    violations.push({
      code: "MALFORMED_HEADER",
      directive,
      message: `Directive '${directive}' must include at least one source value.`,
    });
    return;
  }

  if (tokens.some((t) => t.toLowerCase() === "'none'") && tokens.length > 1) {
    violations.push({
      code: "DIRECTIVE_VALUE_MISMATCH",
      directive,
      token: "'none'",
      message: `Directive '${directive}' cannot combine 'none' with other sources.`,
    });
  }

  for (const token of tokens) {
    validateSourceTokenCommon(directive, token, violations);
  }

  if (directive === "object-src" || directive === "frame-ancestors" || directive === "frame-src") {
    if (tokens.length !== 1 || tokens[0]!.toLowerCase() !== "'none'") {
      violations.push({
        code: "DIRECTIVE_VALUE_MISMATCH",
        directive,
        message: `Directive '${directive}' must be strictly 'none'.`,
      });
    }
    return;
  }

  if (directive === "default-src") {
    if (
      tokens.length !== 1 ||
      (tokens[0]!.toLowerCase() !== "'none'" && tokens[0]!.toLowerCase() !== "'self'")
    ) {
      violations.push({
        code: "DIRECTIVE_VALUE_MISMATCH",
        directive,
        message: "Directive 'default-src' must be strictly 'none' or 'self'.",
      });
    }
    return;
  }

  if (directive === "base-uri" || directive === "form-action") {
    if (
      tokens.length !== 1 ||
      (tokens[0]!.toLowerCase() !== "'none'" && tokens[0]!.toLowerCase() !== "'self'")
    ) {
      violations.push({
        code: "DIRECTIVE_VALUE_MISMATCH",
        directive,
        message: `Directive '${directive}' must be strictly 'none' or 'self'.`,
      });
    }
    return;
  }

  if (
    directive === "script-src" ||
    directive === "script-src-elem" ||
    directive === "script-src-attr"
  ) {
    for (const token of tokens) {
      const lower = token.toLowerCase();
      if (lower === "'self'" || lower === "'none'" || isQuotedNonceToken(lower, token)) {
        continue;
      }
      if (!FORBIDDEN_UNSAFE_TOKENS.has(lower) && !token.includes("*")) {
        violations.push({
          code: "INSECURE_SOURCE",
          directive,
          token,
          message: `Directive '${directive}' permits only 'self', 'none', or validated nonces (found '${token}').`,
        });
      }
    }
    return;
  }

  if (
    directive === "style-src" ||
    directive === "style-src-elem" ||
    directive === "style-src-attr"
  ) {
    for (const token of tokens) {
      const lower = token.toLowerCase();
      if (lower === "'self'" || lower === "'none'" || isQuotedNonceToken(lower, token)) {
        continue;
      }
      if (!FORBIDDEN_UNSAFE_TOKENS.has(lower) && !token.includes("*")) {
        violations.push({
          code: "INSECURE_SOURCE",
          directive,
          token,
          message: `Directive '${directive}' permits only 'self', 'none', or validated nonces (found '${token}').`,
        });
      }
    }
    return;
  }

  if (directive === "img-src") {
    for (const token of tokens) {
      const lower = token.toLowerCase();
      if (lower === "'self'" || lower === "'none'" || lower === "data:") {
        continue;
      }
      if (!FORBIDDEN_UNSAFE_TOKENS.has(lower) && !token.includes("*")) {
        violations.push({
          code: "INSECURE_SOURCE",
          directive,
          token,
          message: `Directive 'img-src' permits only 'self', 'none', or 'data:' (found '${token}').`,
        });
      }
    }
    return;
  }

  if (directive === "connect-src") {
    for (const token of tokens) {
      const lower = token.toLowerCase();
      if (lower === "'self'" || lower === "'none'") {
        continue;
      }
      if (FORBIDDEN_UNSAFE_TOKENS.has(lower) || token.includes("*")) {
        continue;
      }
      if (FORBIDDEN_BROAD_SCHEMES.has(lower)) {
        violations.push({
          code: "INSECURE_SOURCE",
          directive,
          token,
          message: `Directive 'connect-src' must not use broad scheme source '${token}'.`,
        });
        continue;
      }
      const parsed = parseOrigin(token, originOptions);
      if (!parsed.ok) {
        violations.push({
          code: "INSECURE_SOURCE",
          directive,
          token,
          message: `Directive 'connect-src' source '${token}' is invalid (${parsed.error.code}).`,
        });
      }
    }
    return;
  }

  // Remaining directives (`font-src`, `worker-src`, `child-src`, `media-src`, etc.)
  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === "'self'" || lower === "'none'") {
      continue;
    }
    if (!FORBIDDEN_UNSAFE_TOKENS.has(lower) && !token.includes("*")) {
      violations.push({
        code: "INSECURE_SOURCE",
        directive,
        token,
        message: `Directive '${directive}' contains disallowed source '${token}'.`,
      });
    }
  }
}

/**
 * Parses and verifies a Content-Security-Policy header string against ST-08 / MSR-7 rules.
 */
export function validateCspHeader(
  headerValue: string,
  options?: CspValidationOptions,
): CspValidationResult {
  if (typeof headerValue !== "string" || headerValue.length === 0) {
    return {
      valid: false,
      violations: [
        {
          code: "EMPTY_HEADER",
          directive: "*",
          message: "CSP header must be a non-empty string.",
        },
      ],
    };
  }

  if (options !== undefined && !hasPlainObjectPrototype(options)) {
    throw new CspConfigError("CSP validation options must be a plain object.");
  }
  const safeOpts = (options ?? {}) as Record<string, unknown>;
  const rawAllowLocalhost = readSafeDataProperty(
    safeOpts,
    "allowLocalhostHttp",
    "CSP validation options",
  );
  if (rawAllowLocalhost !== undefined && typeof rawAllowLocalhost !== "boolean") {
    throw new CspConfigError("allowLocalhostHttp must be a boolean.");
  }
  const originOptions: OriginValidationOptions = {
    allowLocalhostHttp: rawAllowLocalhost === true,
  };

  if (hasControlCharacters(headerValue) || !isPrintableAscii(headerValue, true)) {
    return {
      valid: false,
      violations: [
        {
          code: "MALFORMED_HEADER",
          directive: "*",
          message: "CSP header must contain only printable ASCII characters without control chars or CRLF sequences.",
        },
      ],
    };
  }

  if (trimAsciiWhitespace(headerValue).length === 0) {
    return {
      valid: false,
      violations: [
        {
          code: "EMPTY_HEADER",
          directive: "*",
          message: "CSP header must be a non-empty string.",
        },
      ],
    };
  }

  if (headerValue.includes(",")) {
    return {
      valid: false,
      violations: [
        {
          code: "MALFORMED_HEADER",
          directive: "*",
          message: "CSP header must not contain comma (',') multi-policy separators.",
        },
      ],
    };
  }

  const violations: CspViolation[] = [];
  const rawSegments = headerValue.split(";");
  const directives: Record<string, readonly string[]> = {};
  const seenDirectives = new Set<string>();

  for (let i = 0; i < rawSegments.length; i += 1) {
    const trimmed = trimAsciiWhitespace(rawSegments[i]!);
    const isTrailingEmpty = trimmed.length === 0 && i === rawSegments.length - 1;
    if (isTrailingEmpty) {
      continue;
    }
    if (trimmed.length === 0) {
      violations.push({
        code: "MALFORMED_HEADER",
        directive: "*",
        message: "CSP header contains an empty directive segment.",
      });
      continue;
    }

    const parts = trimmed.split(/[ \t]+/);
    const directiveName = parts[0]!.toLowerCase();
    if (!/^[a-z0-9-]+$/.test(directiveName)) {
      violations.push({
        code: "MALFORMED_HEADER",
        directive: directiveName,
        message: `Malformed CSP directive name '${directiveName}'.`,
      });
      continue;
    }

    const tokens = parts.slice(1);

    if (seenDirectives.has(directiveName)) {
      violations.push({
        code: "DUPLICATE_DIRECTIVE",
        directive: directiveName,
        message: `Duplicate CSP directive '${directiveName}' is disallowed.`,
      });
      validateDirectiveTokens(directiveName, tokens, originOptions, violations);
      continue;
    }

    seenDirectives.add(directiveName);
    directives[directiveName] = Object.freeze([...tokens]);
    validateDirectiveTokens(directiveName, tokens, originOptions, violations);
  }

  for (const requiredDirective of REQUIRED_NON_EMPTY_DIRECTIVES) {
    if (!seenDirectives.has(requiredDirective)) {
      violations.push({
        code: "MISSING_REQUIRED_DIRECTIVE",
        directive: requiredDirective,
        message: `Missing required CSP directive '${requiredDirective}'.`,
      });
    }
  }

  if (violations.length > 0) {
    return {
      valid: false,
      violations: Object.freeze(violations),
    };
  }

  return {
    valid: true,
    directives: Object.freeze(directives),
  };
}
