/**
 * Origin parsing, normalization, exact comparison, and redirect-boundary helpers.
 *
 * Security boundaries and assumptions:
 * - Origin validation is strictly syntactic/structural normalization and comparison.
 *   Passing origin validation NEVER implies user consent, destination approval,
 *   or authorization to access private context or perform actions.
 * - Remote production origins require HTTPS. Plain HTTP is rejected by default and
 *   may only be permitted for `localhost`, `127.0.0.1`, or `[::1]` when
 *   `allowLocalhostHttp: true` is explicitly supplied for local development.
 * - Browser fetch limitation: checking a final response URL (such as `response.url`
 *   after `fetch(..., { redirect: "follow" })`) reveals ONLY the final URL. It does
 *   NOT expose intermediate hops in a browser-managed redirect chain (for example,
 *   `Origin A -> Origin B -> Origin A`) and does not stop a redirect before the
 *   browser follows it. Runtime redirect gating should therefore use manual
 *   redirect inspection (`redirect: "manual"`) or navigation interception hooks
 *   where supported.
 */

export type SupportedProtocol = "https:" | "http:";

export interface OriginValidationOptions {
  /**
   * Explicit development-only override permitting plain HTTP exclusively for
   * `localhost`, `127.0.0.1`, and `[::1]`. Defaults to `false`.
   */
  readonly allowLocalhostHttp?: boolean;
}

export type OriginValidationErrorCode =
  | "EMPTY_URL"
  | "MALFORMED_URL"
  | "EMBEDDED_CREDENTIALS"
  | "UNSUPPORTED_PROTOCOL"
  | "INSECURE_HTTP_ORIGIN"
  | "WILDCARD_ORIGIN_NOT_ALLOWED"
  | "OPAQUE_ORIGIN";

export interface OriginValidationError {
  readonly code: OriginValidationErrorCode;
  readonly message: string;
}

export interface NormalizedOrigin {
  /** Canonical origin string (`scheme://hostname[:nonDefaultPort]`). */
  readonly origin: string;
  readonly protocol: SupportedProtocol;
  readonly hostname: string;
  /** Explicit non-default port, or `""` when using the protocol default port. */
  readonly port: string;
  /** Resolved port (`"443"` for default HTTPS, `"80"` for default HTTP, or explicit port). */
  readonly effectivePort: string;
  readonly href: string;
}

export type OriginParseResult =
  | {
      readonly ok: true;
      readonly value: NormalizedOrigin;
    }
  | {
      readonly ok: false;
      readonly error: OriginValidationError;
    };

export type OriginComparisonResult =
  | {
      readonly ok: true;
      readonly sameOrigin: boolean;
      readonly left: NormalizedOrigin;
      readonly right: NormalizedOrigin;
    }
  | {
      readonly ok: false;
      readonly sameOrigin: false;
      readonly error: OriginValidationError;
    };

export type RedirectOriginCheckResult =
  | {
      readonly valid: true;
      readonly originChanged: boolean;
      /**
       * Indicates whether a cross-origin transition occurred (`originChanged === true`).
       * Note: `requiresFreshConsent === false` only means both URLs share an origin;
       * it does NOT mean user consent already exists for that origin.
       */
      readonly requiresFreshConsent: boolean;
      readonly originalOrigin: NormalizedOrigin;
      readonly finalOrigin: NormalizedOrigin;
    }
  | {
      readonly valid: false;
      readonly originChanged: true;
      readonly requiresFreshConsent: true;
      readonly error: OriginValidationError;
    };

const DEFAULT_PORTS: Readonly<Record<SupportedProtocol, string>> = {
  "https:": "443",
  "http:": "80",
};

const LOCALHOST_HOSTNAMES: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

function fail(code: OriginValidationErrorCode, message: string): OriginParseResult {
  return {
    ok: false,
    error: { code, message },
  };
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

function extractHttpAuthority(rawUrl: string, schemeLength: number): string | null {
  const afterScheme = rawUrl.slice(schemeLength + 3);
  let authorityEnd = afterScheme.length;
  for (const delimiter of ["/", "?", "#"]) {
    const idx = afterScheme.indexOf(delimiter);
    if (idx !== -1 && idx < authorityEnd) {
      authorityEnd = idx;
    }
  }
  return afterScheme.slice(0, authorityEnd);
}

function extractRawHostname(authority: string): { hostname: string; hasEmptyPort: boolean } | null {
  if (authority.length === 0) {
    return null;
  }

  if (authority.startsWith("[")) {
    const closeBracket = authority.indexOf("]");
    if (closeBracket === -1) {
      return null;
    }
    const rest = authority.slice(closeBracket + 1);
    if (rest === ":") {
      return { hostname: authority.slice(0, closeBracket + 1), hasEmptyPort: true };
    }
    if (rest !== "" && !rest.startsWith(":")) {
      return null;
    }
    return { hostname: authority.slice(0, closeBracket + 1), hasEmptyPort: false };
  }

  const colonIndex = authority.indexOf(":");
  if (colonIndex !== -1) {
    const portPart = authority.slice(colonIndex + 1);
    if (portPart === "") {
      return { hostname: authority.slice(0, colonIndex), hasEmptyPort: true };
    }
    return { hostname: authority.slice(0, colonIndex), hasEmptyPort: false };
  }

  return { hostname: authority, hasEmptyPort: false };
}

function isSupportedProtocol(protocol: string): protocol is SupportedProtocol {
  return protocol === "https:" || protocol === "http:";
}

/**
 * Returns `true` only for the exact loopback hostnames permitted under the
 * explicit development-mode HTTP exception (`localhost`, `127.0.0.1`, `[::1]`).
 */
export function isLocalhostHostname(hostname: string): boolean {
  return LOCALHOST_HOSTNAMES.has(hostname.toLowerCase());
}

/**
 * Parses and normalizes a URL into an exact origin tuple using the native `URL` API.
 *
 * Rejects empty/malformed URLs, control characters, leading/trailing whitespace,
 * non-hierarchical HTTP(S) syntax (missing `://`), backslashes or empty ports in
 * the authority, embedded credentials, non-HTTP(S) protocols (such as `javascript:`
 * and `data:`), wildcard hostnames (`*`), opaque origins, and plain HTTP outside
 * the explicit literal localhost development exception (`localhost`, `127.0.0.1`, `[::1]`).
 */
export function parseOrigin(
  rawUrl: string,
  options: OriginValidationOptions = {},
): OriginParseResult {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    return fail("EMPTY_URL", "URL must be a non-empty string.");
  }

  if (rawUrl !== rawUrl.trim() || hasControlCharacters(rawUrl)) {
    return fail("MALFORMED_URL", "URL must not contain surrounding whitespace or control chars.");
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(rawUrl);
  if (!schemeMatch) {
    return fail("MALFORMED_URL", "URL must include an explicit scheme.");
  }

  const rawScheme = (schemeMatch[1] ?? "").toLowerCase();
  if (rawScheme !== "https" && rawScheme !== "http") {
    return fail("UNSUPPORTED_PROTOCOL", `Unsupported URL protocol: ${rawScheme}:`);
  }

  if (rawUrl.slice(rawScheme.length, rawScheme.length + 3) !== "://") {
    return fail("MALFORMED_URL", "HTTP(S) URLs must contain '://' immediately after the scheme.");
  }

  const authority = extractHttpAuthority(rawUrl, rawScheme.length);
  if (authority === null || authority.length === 0 || authority.includes("\\")) {
    return fail("MALFORMED_URL", "URL authority is empty or contains disallowed backslashes.");
  }

  if (authority.includes("@")) {
    return fail("EMBEDDED_CREDENTIALS", "URLs containing embedded credentials are not allowed.");
  }

  const rawHostInfo = extractRawHostname(authority);
  if (rawHostInfo === null || rawHostInfo.hasEmptyPort) {
    return fail("MALFORMED_URL", "URL authority or explicit port is malformed.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return fail("MALFORMED_URL", "URL could not be parsed by the native URL API.");
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return fail("EMBEDDED_CREDENTIALS", "URLs containing embedded credentials are not allowed.");
  }

  if (!isSupportedProtocol(parsed.protocol)) {
    return fail("UNSUPPORTED_PROTOCOL", `Unsupported URL protocol: ${parsed.protocol}`);
  }

  if (parsed.hostname === "" || parsed.origin === "null") {
    return fail("OPAQUE_ORIGIN", "URL does not resolve to a concrete network origin.");
  }

  if (parsed.hostname.includes("*")) {
    return fail("WILDCARD_ORIGIN_NOT_ALLOWED", "Wildcard hostnames are not permitted.");
  }

  if (parsed.protocol === "http:") {
    const allowLocalhostHttp = options.allowLocalhostHttp === true;
    if (
      !allowLocalhostHttp ||
      !isLocalhostHostname(rawHostInfo.hostname) ||
      !isLocalhostHostname(parsed.hostname)
    ) {
      return fail(
        "INSECURE_HTTP_ORIGIN",
        "HTTPS is required; plain HTTP is restricted to literal localhost in development mode.",
      );
    }
  }

  const effectivePort = parsed.port !== "" ? parsed.port : DEFAULT_PORTS[parsed.protocol];

  return {
    ok: true,
    value: {
      origin: parsed.origin,
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port,
      effectivePort,
      href: parsed.href,
    },
  };
}

/**
 * Normalizes a valid URL into its canonical origin string (`scheme://hostname[:port]`),
 * or returns `null` when validation fails.
 */
export function normalizeOrigin(
  rawUrl: string,
  options: OriginValidationOptions = {},
): string | null {
  const result = parseOrigin(rawUrl, options);
  return result.ok ? result.value.origin : null;
}

/**
 * Safely compares two URLs or origin strings using exact protocol, hostname,
 * and effective port equality. Never performs wildcard or suffix matching.
 */
export function compareOrigins(
  leftUrl: string,
  rightUrl: string,
  options: OriginValidationOptions = {},
): OriginComparisonResult {
  const left = parseOrigin(leftUrl, options);
  if (!left.ok) {
    return { ok: false, sameOrigin: false, error: left.error };
  }

  const right = parseOrigin(rightUrl, options);
  if (!right.ok) {
    return { ok: false, sameOrigin: false, error: right.error };
  }

  const sameOrigin =
    left.value.protocol === right.value.protocol &&
    left.value.hostname === right.value.hostname &&
    left.value.effectivePort === right.value.effectivePort;

  return {
    ok: true,
    sameOrigin,
    left: left.value,
    right: right.value,
  };
}

/**
 * Convenience fail-closed predicate returning `true` only when both inputs are
 * valid origins with identical scheme, hostname, and effective port.
 */
export function isSameOrigin(
  leftUrl: string,
  rightUrl: string,
  options: OriginValidationOptions = {},
): boolean {
  return compareOrigins(leftUrl, rightUrl, options).sameOrigin;
}

/**
 * Detects whether a redirect's final URL resolves to a different origin than the
 * original request URL, failing closed when either URL is invalid.
 *
 * IMPORTANT LIMITATION:
 * Checking only `originalUrl` against the final `finalUrl` (such as `Response.url`
 * after `fetch` with `redirect: "follow"`) does NOT reveal intermediate redirect
 * hops in a browser-managed redirect chain (e.g., `A -> B -> A`). For pre-dispatch
 * enforcement across intermediate redirects, intercept redirects hop-by-hop with
 * `redirect: "manual"` or runtime navigation hooks before transmitting payloads.
 */
export function detectRedirectOriginChange(
  originalUrl: string,
  finalUrl: string,
  options: OriginValidationOptions = {},
): RedirectOriginCheckResult {
  const comparison = compareOrigins(originalUrl, finalUrl, options);
  if (!comparison.ok) {
    return {
      valid: false,
      originChanged: true,
      requiresFreshConsent: true,
      error: comparison.error,
    };
  }

  const originChanged = !comparison.sameOrigin;
  return {
    valid: true,
    originChanged,
    requiresFreshConsent: originChanged,
    originalOrigin: comparison.left,
    finalOrigin: comparison.right,
  };
}
