import { describe, expect, it, vi } from "vitest";
import {
  CIRCULAR_PLACEHOLDER,
  REDACTED_OVERSIZED_PLACEHOLDER,
  REDACTED_PLACEHOLDER,
  SanitizerConfigError,
  UNSAFE_VALUE_PLACEHOLDER,
  escapeHtml,
  isSecretFieldName,
  sanitizeError,
  sanitizeForDomTrace,
  sanitizeLogEntry,
  sanitizeLogValue,
  sanitizeText,
  scanExportBundle,
} from "./sanitizer.js";

describe("sanitizer (MSR-6 / ST-06 / ST-12 / ST-23)", () => {
  const TEST_BYOK = "sk-proj-Member5SecretKey+Alpha/123=";
  const TEST_CUSTOM_SECRET = "my-byok-custom-secret-987654";
  const TEST_GOOGLE_KEY = "AIzaSyMember5TestGeminiKey1234567890";
  const TEST_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.signatureValue12345";

  describe("sanitizeText & inline credential / PII redaction (ST-06 / ST-23)", () => {
    it("redacts registered BYOK secrets in raw, URL-encoded, double-encoded, and hex-escaped forms", () => {
      const encoded = encodeURIComponent(TEST_BYOK);
      const doubleEncoded = encodeURIComponent(encoded);
      const hexPrefixed = `%73%6b${TEST_BYOK.slice(2)}`;

      const rawOut = sanitizeText(`leak=${TEST_BYOK}`, { registeredSecrets: [TEST_BYOK] });
      const encOut = sanitizeText(`url=https://peer.example?k=${encoded}`, {
        registeredSecrets: [TEST_BYOK],
      });
      const dblOut = sanitizeText(`url=https://peer.example?k=${doubleEncoded}`, {
        registeredSecrets: [TEST_BYOK],
      });
      const hexOut = sanitizeText(`url=https://peer.example?k=${hexPrefixed}`, {
        registeredSecrets: [TEST_BYOK],
      });

      for (const out of [rawOut, encOut, dblOut, hexOut]) {
        expect(out).not.toContain(TEST_BYOK);
        expect(out).not.toContain(encoded);
        expect(out).not.toContain("Member5SecretKey");
        expect(out).toContain(REDACTED_PLACEHOLDER);
      }
    });

    it("redacts Bearer/Basic auth, nsdeploy-link-v1::, API key prefixes, inline headers, URL userinfo, and sensitive query params", () => {
      const sample = [
        "Authorization: Bearer topSecretBearer123456",
        "Cookie: session=abc987; csrf=def",
        "Set-Cookie: sid=xyz123; HttpOnly",
        "X-API-Key: inline-secret-header",
        "https://alice:hunter2pass@peer.example/path?api_key=abc&token=t1&secret=s1&key=k1&auth=a1&password=p1&page=2",
        "link=nsdeploy-link-v1::https://site.example::net::slot",
        `openai=${TEST_BYOK} google=${TEST_GOOGLE_KEY} jwt=${TEST_JWT}`,
        "gh=ghp_1234567890abcdefghij1234 aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-1234567890-abcdef",
      ].join("\n");

      const sanitized = sanitizeText(sample);
      expect(sanitized).not.toContain("topSecretBearer123456");
      expect(sanitized).not.toContain("session=abc987");
      expect(sanitized).not.toContain("sid=xyz123");
      expect(sanitized).not.toContain("inline-secret-header");
      expect(sanitized).not.toContain("hunter2pass");
      expect(sanitized).not.toContain("api_key=abc");
      expect(sanitized).not.toContain("token=t1");
      expect(sanitized).not.toContain("secret=s1");
      expect(sanitized).not.toContain("key=k1");
      expect(sanitized).not.toContain("auth=a1");
      expect(sanitized).not.toContain("password=p1");
      expect(sanitized).not.toContain("https://site.example::net::slot");
      expect(sanitized).not.toContain(TEST_BYOK);
      expect(sanitized).not.toContain(TEST_GOOGLE_KEY);
      expect(sanitized).not.toContain(TEST_JWT);
      expect(sanitized).not.toContain("ghp_1234567890");
      expect(sanitized).not.toContain("AKIAIOSFODNN7EXAMPLE");
      expect(sanitized).not.toContain("xoxb-1234567890");
      expect(sanitized).toContain("page=2");
    });

    it("redacts PII by default while preserving benign timestamps and allowing opt-out", () => {
      const input = "email=user@example.com phone=+1-555-019-9999 card=4111-1111-1111-1111 ts=1766123103000";
      const defaultOut = sanitizeText(input);
      expect(defaultOut).not.toContain("user@example.com");
      expect(defaultOut).not.toContain("555-019-9999");
      expect(defaultOut).not.toContain("4111-1111-1111-1111");
      expect(defaultOut).toContain("ts=1766123103000");

      const noPiiOut = sanitizeText("email=user@example.com", { redactPii: false });
      expect(noPiiOut).toBe("email=user@example.com");
    });

    it("never truncates oversized strings to leave uninspected secrets; replaces with [REDACTED_OVERSIZED]", () => {
      const padded = `${"A".repeat(300)}${TEST_CUSTOM_SECRET}`;
      const sanitized = sanitizeText(padded, {
        registeredSecrets: [TEST_CUSTOM_SECRET],
        maxStringBytes: 128,
      });
      expect(sanitized).toBe(REDACTED_OVERSIZED_PLACEHOLDER);
      expect(sanitized).not.toContain(TEST_CUSTOM_SECRET);
      expect(sanitized).not.toContain("AAA");
    });
  });

  describe("structured log, error, and DOM sanitization (ST-06 / ST-23)", () => {
    it("redacts secret-named object keys without mutating input and preserves benign log fields", () => {
      const original = {
        status: 200,
        token_count: 150,
        prompt_tokens: 100,
        max_tokens: 4096,
        table_headers: ["name", "tier"],
        section_headers: ["intro"],
        primary_key_id: "row-7",
        llm_router: { byok_router: "https://api.otari.ai/api/v1" },
        http_headers: { authorization: "Bearer raw-secret" },
        password: "secret-password",
        secret: "raw-secret",
        apiKey: TEST_BYOK,
        apiKey1: "legacy-key",
        auth_secret_dev: "dev-secret",
        authorization: "Bearer abc",
        cookie: "sid=123",
        access_token: "tok-123",
        "x-api-key2": "key-v2",
        nested: {
          note: `sent to https://peer.example?token=${TEST_CUSTOM_SECRET}`,
        },
      };

      const snapshotBefore = JSON.stringify(original);
      const entry = sanitizeLogEntry(original, {
        registeredSecrets: [TEST_BYOK, TEST_CUSTOM_SECRET],
      });

      // Non-mutating
      expect(JSON.stringify(original)).toBe(snapshotBefore);

      // Benign fields intact
      expect(entry["status"]).toBe(200);
      expect(entry["token_count"]).toBe(150);
      expect(entry["prompt_tokens"]).toBe(100);
      expect(entry["max_tokens"]).toBe(4096);
      expect(entry["table_headers"]).toEqual(["name", "tier"]);
      expect(entry["section_headers"]).toEqual(["intro"]);
      expect(entry["primary_key_id"]).toBe("row-7");
      expect((entry["llm_router"] as Record<string, unknown>)["byok_router"]).toBe(
        "https://api.otari.ai/api/v1",
      );

      // Secret keys redacted
      for (const secretKey of [
        "http_headers",
        "password",
        "secret",
        "apiKey",
        "apiKey1",
        "auth_secret_dev",
        "authorization",
        "cookie",
        "access_token",
        "x-api-key2",
      ]) {
        expect(entry[secretKey]).toBe(REDACTED_PLACEHOLDER);
      }

      const serialized = JSON.stringify(entry);
      expect(serialized).not.toContain(TEST_BYOK);
      expect(serialized).not.toContain(TEST_CUSTOM_SECRET);
      expect(serialized).not.toContain("secret-password");
      expect(serialized).not.toContain("raw-secret");
      expect(serialized).not.toContain("legacy-key");
      expect(serialized).not.toContain("dev-secret");
    });

    it("sanitizes Error name, message, stack, and bounded cause chain safely", () => {
      const root = new Error(`Root cause token=${TEST_CUSTOM_SECRET}`);
      const middle = new Error(`Middle failed ${TEST_BYOK}`, { cause: root });
      const outer = new Error(`Outer failed user@example.com`, { cause: middle });

      const sanitized = sanitizeError(outer, {
        registeredSecrets: [TEST_BYOK, TEST_CUSTOM_SECRET],
        maxCauseDepth: 1,
      });

      const serialized = JSON.stringify(sanitized);
      expect(serialized).not.toContain(TEST_BYOK);
      expect(serialized).not.toContain(TEST_CUSTOM_SECRET);
      expect(serialized).not.toContain("user@example.com");
      expect(sanitized.name).toBe("Error");
      expect(sanitized.message).toContain(REDACTED_PLACEHOLDER);
      expect(sanitized.stack).toBeDefined();

      const midCause = sanitized.cause as { message: string; cause: unknown };
      expect(midCause.message).toContain(REDACTED_PLACEHOLDER);
      // Cause depth > maxCauseDepth (1) becomes redacted oversized marker.
      expect(midCause.cause).toBe(REDACTED_OVERSIZED_PLACEHOLDER);

      // Getter trap on Error message/cause does not execute.
      const msgGetterSpy = vi.fn(() => "boom");
      const trappedError = new Error("initial");
      Object.defineProperty(trappedError, "message", { get: msgGetterSpy });
      Object.defineProperty(trappedError, "cause", { get: msgGetterSpy });
      const safeTrapped = sanitizeError(trappedError);
      expect(msgGetterSpy).not.toHaveBeenCalled();
      expect(safeTrapped.message).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(safeTrapped.cause).toBe(UNSAFE_VALUE_PLACEHOLDER);
    });

    it("escapes Inspector DOM XSS payloads and strips null bytes / bidi overrides", () => {
      const payload =
        `<script>alert('${TEST_BYOK}')</script>` +
        `<img src=x onerror="fetch(\`evil\`)">` +
        "\u0000\u202Espoof\u2066";

      const escaped = escapeHtml(payload);
      expect(escaped).not.toContain("<");
      expect(escaped).not.toContain(">");
      expect(escaped).not.toContain("`");
      expect(escaped).not.toContain("\u0000");
      expect(escaped).not.toContain("\u202E");
      expect(escaped).not.toContain("\u2066");
      expect(escaped).toContain("&lt;script&gt;");

      const domTrace = sanitizeForDomTrace(
        {
          html: payload,
          err: new Error(`<svg onload=alert(1)> ${TEST_CUSTOM_SECRET}`),
        },
        { registeredSecrets: [TEST_BYOK, TEST_CUSTOM_SECRET] },
      );

      expect(domTrace).not.toContain("<script");
      expect(domTrace).not.toContain("<img");
      expect(domTrace).not.toContain("<svg");
      expect(domTrace).not.toContain(TEST_BYOK);
      expect(domTrace).not.toContain(TEST_CUSTOM_SECRET);
      expect(domTrace).toContain("&lt;script&gt;");
      expect(domTrace).toContain(REDACTED_PLACEHOLDER);
    });

    it("handles circular references, getter traps, non-enumerables, __proto__, sparse arrays, and depth/node caps", () => {
      const getterSpy = vi.fn(() => "should-not-run");
      const trapped: Record<string, unknown> = { ok: "yes" };
      Object.defineProperty(trapped, "trap", { enumerable: true, get: getterSpy });
      Object.defineProperty(trapped, "hidden", { enumerable: false, value: "secret" });

      const circular: Record<string, unknown> = { safe: 1 };
      circular["self"] = circular;

      const protoObj = JSON.parse('{"__proto__": {"polluted": true}, "normal": "ok"}') as Record<
        string,
        unknown
      >;

      // eslint-disable-next-line no-sparse-arrays
      const sparse = ["a", , "c"];

      const safeTrapped = sanitizeLogValue(trapped) as Record<string, unknown>;
      expect(getterSpy).not.toHaveBeenCalled();
      expect(safeTrapped["ok"]).toBe("yes");
      expect(safeTrapped["trap"]).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(safeTrapped["hidden"]).toBe(UNSAFE_VALUE_PLACEHOLDER);

      const safeCircular = sanitizeLogValue(circular) as Record<string, unknown>;
      expect(safeCircular["safe"]).toBe(1);
      expect(safeCircular["self"]).toBe(CIRCULAR_PLACEHOLDER);

      const safeProto = sanitizeLogValue(protoObj) as Record<string, unknown>;
      expect(Object.prototype.hasOwnProperty.call(safeProto, "__proto__")).toBe(false);
      expect(safeProto["normal"]).toBe("ok");

      const safeSparse = sanitizeLogValue(sparse) as unknown[];
      expect(safeSparse).toEqual(["a", UNSAFE_VALUE_PLACEHOLDER, "c"]);

      // Non-plain object instance & non-finite numbers
      expect(sanitizeLogValue(new Map())).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(sanitizeLogValue(Number.NaN)).toBe(UNSAFE_VALUE_PLACEHOLDER);

      // Oversized padded nested value inside object
      const oversizedObj = sanitizeLogValue(
        { msg: `${"B".repeat(200)}${TEST_CUSTOM_SECRET}` },
        { registeredSecrets: [TEST_CUSTOM_SECRET], maxStringBytes: 64 },
      ) as Record<string, unknown>;
      expect(oversizedObj["msg"]).toBe(REDACTED_OVERSIZED_PLACEHOLDER);
      expect(JSON.stringify(oversizedObj)).not.toContain(TEST_CUSTOM_SECRET);

      // Depth & node caps (root=0, a=1, b=2, c=3 > maxDepth: 2)
      const deep = sanitizeLogValue({ a: { b: { c: "leaf" } } }, { maxDepth: 2 }) as {
        a: { b: { c: unknown } };
      };
      expect(deep.a.b.c).toBe(REDACTED_OVERSIZED_PLACEHOLDER);

      const shallow = sanitizeLogValue({ a: { b: { c: "leaf" } } }, { maxDepth: 1 }) as {
        a: { b: unknown };
      };
      expect(shallow.a.b).toBe(REDACTED_OVERSIZED_PLACEHOLDER);

      const capped = sanitizeLogValue([1, 2, 3, 4], { maxNodes: 3 }) as unknown[];
      expect(capped).toContain(REDACTED_OVERSIZED_PLACEHOLDER);
    });

    it("detects secret field names without false positives on benign fields", () => {
      for (const secretName of [
        "http_headers",
        "HTTPHeaders",
        "apiKey1",
        "auth_secret_dev",
        "x-api-key2",
        "sessionCookie2",
        "userByok",
      ]) {
        expect(isSecretFieldName(secretName)).toBe(true);
      }

      for (const benignName of [
        "token_count",
        "prompt_tokens",
        "max_tokens",
        "table_headers",
        "section_headers",
        "primary_key_id",
        "byok_router",
      ]) {
        expect(isSecretFieldName(benignName)).toBe(false);
      }
    });
  });

  describe("scanExportBundle pre-export ZIP scanner (ST-12 / MSR-4)", () => {
    it("allows a clean MVP Profile 0.3 static export bundle (including byok_router, allow.sly_data, and .env.example)", () => {
      const result = scanExportBundle(
        [
          {
            path: "agent-manifest.json",
            content: JSON.stringify({
              brand: "Evloid Agent",
              networks: [
                {
                  name: "local_services",
                  front_man: "guide",
                  hocon: "./local_services.network.json",
                },
              ],
              llm_router: {
                base_url: "https://api.otari.ai/api/v1",
                byok_router: "https://api.otari.ai/api/v1",
                publisher_funded: false,
              },
              allowed_peers: ["https://peer.example"],
            }),
          },
          {
            path: "local_services.network.json",
            content: JSON.stringify({
              metadata: { description: "Guide for {site_name}" },
              commondefs: { replacement_strings: { site_name: "Evloid" } },
              tools: [
                {
                  name: "guide",
                  instructions: "Help the visitor",
                  allow: { to_downstream: { sly_data: ["applicant_tier"] } },
                },
              ],
            }),
          },
          {
            path: ".env.example",
            content: "INFERENCE_PROXY_API_KEY=\n",
          },
        ],
        { registeredSecrets: [TEST_BYOK, TEST_CUSTOM_SECRET] },
      );

      expect(result).toEqual({ safe: true, scannedFiles: 3 });
    });

    it("blocks bundles containing BYOK keys, nsdeploy-link-v1::, sly_data.http_headers, .env files, ${ENV} substitutions, or secret paths without echoing secrets", () => {
      const encodedByok = encodeURIComponent(TEST_CUSTOM_SECRET);
      const rawPrefix = new TextEncoder().encode("IGNORE_PREFIX|");
      const rawSecret = new TextEncoder().encode(JSON.stringify({ k: TEST_BYOK }));
      const joined = new Uint8Array(rawPrefix.length + rawSecret.length);
      joined.set(rawPrefix, 0);
      joined.set(rawSecret, rawPrefix.length);
      const secretSubarray = joined.subarray(rawPrefix.length);
      expect(secretSubarray.byteOffset).toBeGreaterThan(0);

      const res = scanExportBundle(
        [
          { path: "a.txt", content: `leak=${encodedByok}` },
          { path: "links.json", content: "nsdeploy-link-v1::https://peer.example::net::slot" },
          {
            path: "context.json",
            content: JSON.stringify({
              sly_data: {
                http_headers: { "https://mcp.example": { Authorization: "Bearer secret123456" } },
              },
            }),
          },
          { path: ".env", content: "VITE_FLAG=true" },
          { path: "certs/dev.pem", content: "placeholder" },
          { path: "config/credentials.json", content: "{}" },
          { path: "bad.network.json", content: '{"url":"${API_KEY}"}' },
          { path: `dir/${TEST_CUSTOM_SECRET}.txt`, content: "ok" },
          { path: "binary.json", content: secretSubarray },
        ],
        { registeredSecrets: [TEST_BYOK, TEST_CUSTOM_SECRET] },
      );

      expect(res.safe).toBe(false);
      if (!res.safe) {
        const codes = new Set(res.findings.map((f) => f.code));
        expect(codes.has("REGISTERED_SECRET_DETECTED")).toBe(true);
        expect(codes.has("NSDEPLOY_LINK_OVERRIDE_DETECTED")).toBe(true);
        expect(codes.has("FORBIDDEN_SECRET_FIELD_IN_CONFIG")).toBe(true);
        expect(codes.has("SUSPICIOUS_SECRET_FILE")).toBe(true);
        expect(codes.has("FORBIDDEN_ENV_SUBSTITUTION")).toBe(true);
        expect(codes.has("SECRET_IN_PATH")).toBe(true);

        const serializedFindings = JSON.stringify(res.findings);
        expect(serializedFindings).not.toContain(TEST_BYOK);
        expect(serializedFindings).not.toContain(TEST_CUSTOM_SECRET);
        expect(serializedFindings).not.toContain(encodedByok);
        expect(serializedFindings).not.toContain("secret123456");
      }
    });

    it("fails closed with SCAN_LIMIT_EXCEEDED when file bytes, total bytes, or file counts exceed limits", () => {
      const overFileRes = scanExportBundle(
        [{ path: "big.txt", content: `${"a".repeat(200)}${TEST_CUSTOM_SECRET}` }],
        { maxFileBytes: 100, registeredSecrets: [TEST_CUSTOM_SECRET] },
      );
      expect(overFileRes.safe).toBe(false);
      if (!overFileRes.safe) {
        expect(overFileRes.findings[0]?.code).toBe("SCAN_LIMIT_EXCEEDED");
        expect(JSON.stringify(overFileRes.findings)).not.toContain(TEST_CUSTOM_SECRET);
      }

      const overTotalRes = scanExportBundle(
        [
          { path: "1.txt", content: "a".repeat(60) },
          { path: "2.txt", content: "b".repeat(60) },
        ],
        { maxTotalBytes: 100 },
      );
      expect(overTotalRes.safe).toBe(false);
      if (!overTotalRes.safe) {
        expect(overTotalRes.findings[0]?.code).toBe("SCAN_LIMIT_EXCEEDED");
      }

      const overCountRes = scanExportBundle(
        [
          { path: "1.txt", content: "a" },
          { path: "2.txt", content: "b" },
        ],
        { maxFiles: 1 },
      );
      expect(overCountRes.safe).toBe(false);
      if (!overCountRes.safe) {
        expect(overCountRes.findings[0]?.code).toBe("SCAN_LIMIT_EXCEEDED");
      }
    });

    it("rejects invalid SanitizerConfig options fail-closed", () => {
      expect(() => sanitizeText("ok", { registeredSecrets: ["   "] })).toThrow(SanitizerConfigError);
      expect(() => sanitizeText("ok", { maxStringBytes: 0 })).toThrow(SanitizerConfigError);
      expect(() => sanitizeLogValue({}, { maxDepth: 0 })).toThrow(SanitizerConfigError);
      expect(() => scanExportBundle([], { maxFileBytes: -1 })).toThrow(SanitizerConfigError);
    });
  });

  describe("audit regressions (fragments, quoted headers, malformed JSON, .env.example, traps, types)", () => {
    it("redacts URL hash fragment secrets, uppercase query params, quoted JSON headers, and regex-metacharacter secrets", () => {
      const fragmentOut = sanitizeText(
        "cb=https://app.example/callback#access_token=opaqueTok123&state=ok next=https://peer.example/a#api_key=abc987",
      );
      expect(fragmentOut).not.toContain("opaqueTok123");
      expect(fragmentOut).not.toContain("abc987");
      expect(fragmentOut).toContain("#access_token=[REDACTED]");
      expect(fragmentOut).toContain("#api_key=[REDACTED]");
      expect(fragmentOut).toContain("state=ok");

      const upperQueryOut = sanitizeText("https://peer.example/api?API_KEY=secret123&page=1");
      expect(upperQueryOut).not.toContain("secret123");
      expect(upperQueryOut).toContain("?API_KEY=[REDACTED]&page=1");

      const quotedHeadersOut = sanitizeText(
        '{"X-API-Key":"opaqueKey","Cookie":"sid=xyz","status":"ok"}',
      );
      expect(quotedHeadersOut).not.toContain("opaqueKey");
      expect(quotedHeadersOut).not.toContain("sid=xyz");
      expect(quotedHeadersOut).toBe('{"X-API-Key":"[REDACTED]","Cookie":"[REDACTED]","status":"ok"}');

      const metaSecret = "sk+test.*$(1)[2]";
      const metaOut = sanitizeText(
        `raw=${metaSecret} enc=${encodeURIComponent(metaSecret)}`,
        { registeredSecrets: [metaSecret] },
      );
      expect(metaOut).not.toContain(metaSecret);
      expect(metaOut).not.toContain(encodeURIComponent(metaSecret));
      expect(metaOut).toBe(`raw=${REDACTED_PLACEHOLDER} enc=${REDACTED_PLACEHOLDER}`);
    });

    it("enforces UTF-8 multi-byte byte limits rather than UTF-16 code unit length", () => {
      // 20 emoji = 40 UTF-16 code units, 80 UTF-8 bytes (> maxStringBytes: 64)
      const multiByte = `${"😀".repeat(20)}${TEST_CUSTOM_SECRET}`;
      expect(multiByte.length).toBeLessThan(64 + TEST_CUSTOM_SECRET.length);
      const out = sanitizeText(multiByte, {
        registeredSecrets: [TEST_CUSTOM_SECRET],
        maxStringBytes: 64,
      });
      expect(out).toBe(REDACTED_OVERSIZED_PLACEHOLDER);
      expect(out).not.toContain(TEST_CUSTOM_SECRET);
    });

    it("handles secret/XSS object keys, key collisions, non-plain types, Error subclasses, stack getter traps, and cyclic causes", () => {
      const keySecretOut = sanitizeLogValue({
        "sk-proj-FirstSecretKey123456": "v1",
        "AIzaSySecondSecretKey1234567890abcd": "v2",
      }) as Record<string, unknown>;
      expect(Object.keys(keySecretOut)).toEqual([REDACTED_PLACEHOLDER]);
      expect(JSON.stringify(keySecretOut)).not.toContain("sk-proj-");
      expect(JSON.stringify(keySecretOut)).not.toContain("AIza");

      const xssKeyDom = sanitizeForDomTrace({ "<script>": "v1" });
      expect(xssKeyDom).not.toContain("<script>");
      expect(xssKeyDom).toContain("&lt;script&gt;");

      expect(sanitizeLogValue(new Set(["a"]))).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(sanitizeLogValue(new Headers({ Accept: "application/json" }))).toBe(
        UNSAFE_VALUE_PLACEHOLDER,
      );
      expect(sanitizeLogValue(new Date("invalid"))).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(sanitizeLogValue(new URL("https://user:pass@peer.example/x?token=sec123"))).toBe(
        "https://[REDACTED]@peer.example/x?token=[REDACTED]",
      );

      const usp = new URLSearchParams([
        ["api_key", "secretVal"],
        ["q", "safe"],
      ]);
      expect(sanitizeLogValue(usp)).toEqual({ api_key: REDACTED_PLACEHOLDER, q: "safe" });

      const symObj: Record<string | symbol, unknown> = { ok: 1 };
      symObj[Symbol("secret")] = TEST_CUSTOM_SECRET;
      expect(sanitizeLogValue(symObj)).toEqual({ ok: 1 });

      // Error subclass extra enumerable properties are omitted, never leaked
      class HttpError extends Error {
        headers = { Authorization: `Bearer ${TEST_CUSTOM_SECRET}` };
      }
      const httpErr = sanitizeError(new HttpError("failed"), {
        registeredSecrets: [TEST_CUSTOM_SECRET],
      });
      expect(JSON.stringify(httpErr)).not.toContain(TEST_CUSTOM_SECRET);
      expect((httpErr as unknown as Record<string, unknown>)["headers"]).toBeUndefined();

      // Own stack getter trap is never invoked
      const stackSpy = vi.fn(() => "trapped-stack");
      const trappedStackErr = new Error("safe msg");
      Object.defineProperty(trappedStackErr, "stack", { get: stackSpy });
      const safeStackErr = sanitizeError(trappedStackErr);
      expect(stackSpy).not.toHaveBeenCalled();
      expect(safeStackErr.stack).toBe(UNSAFE_VALUE_PLACEHOLDER);

      // Cyclic Error.cause chain resolves safely to [CIRCULAR]
      const e1 = new Error("one");
      const e2 = new Error("two", { cause: e1 });
      (e1 as Error & { cause?: unknown }).cause = e2;
      const safeCycle = sanitizeError(e1);
      expect((safeCycle.cause as { cause?: unknown })?.cause).toBe(CIRCULAR_PLACEHOLDER);
    });

    it("fails closed on hash fragments, suspicious filename variants, populated .env.example, compromised byok_router, malformed JSON, HOCON/JS secret keys, entry traps, and binary bytes", () => {
      // Malformed JSON fails closed with INVALID_JSON_ARTIFACT
      const malformedRes = scanExportBundle([
        { path: "context.json", content: '{ "sly_data": { "http_headers": { ' },
      ]);
      expect(malformedRes.safe).toBe(false);
      if (!malformedRes.safe) {
        expect(malformedRes.findings.some((f) => f.code === "INVALID_JSON_ARTIFACT")).toBe(true);
      }

      // Fragment secret, suspicious variants, populated .env.example, compromised byok_router, non-JSON HOCON/JS http_headers, entry trap, non-UTF8 bytes
      const entryGetterSpy = vi.fn(() => "trap.txt");
      const trappedEntry = { content: "ok" } as { path: string; content: string };
      Object.defineProperty(trappedEntry, "path", { enumerable: true, get: entryGetterSpy });

      const scanRes = scanExportBundle(
        [
          { path: "cb.txt", content: "https://app.example/callback#access_token=opaqueTok123" },
          { path: ".ENV", content: "A=1" },
          { path: ".env.local", content: "A=1" },
          { path: "dir/.env", content: "A=1" },
          { path: "keys/id_rsa", content: "placeholder" },
          { path: "certs/foo.PEM", content: "placeholder" },
          { path: ".env.example", content: "OPENAI_API_KEY=plain-secret-value\n" },
          {
            path: "agent-manifest.json",
            content: JSON.stringify({
              llm_router: { byok_router: `https://router.example?k=${TEST_CUSTOM_SECRET}` },
            }),
          },
          { path: "agent.hocon", content: 'allow { http_headers: { "x": "y" } }' },
          { path: "binary.bin", content: new Uint8Array([0xff, 0xfe, 0x00, 0x41]) },
          trappedEntry,
        ],
        { registeredSecrets: [TEST_CUSTOM_SECRET] },
      );

      expect(entryGetterSpy).not.toHaveBeenCalled();
      expect(scanRes.safe).toBe(false);
      if (!scanRes.safe) {
        const byPath = new Map<string, string[]>();
        for (const f of scanRes.findings) {
          const list = byPath.get(f.path) ?? [];
          list.push(f.code);
          byPath.set(f.path, list);
        }
        expect(byPath.get("cb.txt")).toContain("SECRET_PATTERN_DETECTED");
        expect(byPath.get(".ENV")).toContain("SUSPICIOUS_SECRET_FILE");
        expect(byPath.get(".env.local")).toContain("SUSPICIOUS_SECRET_FILE");
        expect(byPath.get("dir/.env")).toContain("SUSPICIOUS_SECRET_FILE");
        expect(byPath.get("keys/id_rsa")).toContain("SUSPICIOUS_SECRET_FILE");
        expect(byPath.get("certs/foo.PEM")).toContain("SUSPICIOUS_SECRET_FILE");
        expect(byPath.get(".env.example")).toContain("FORBIDDEN_SECRET_FIELD_IN_CONFIG");
        expect(byPath.get("agent-manifest.json")).toContain("REGISTERED_SECRET_DETECTED");
        expect(byPath.get("agent.hocon")).toContain("FORBIDDEN_SECRET_FIELD_IN_CONFIG");
        expect(byPath.get("<entry>")).toContain("INVALID_BUNDLE_ENTRY");
        expect(JSON.stringify(scanRes.findings)).not.toContain(TEST_CUSTOM_SECRET);
      }

      // Clean .env.example with empty / <placeholder> / YOUR_* remains allowed
      expect(
        scanExportBundle([
          {
            path: ".env.example",
            content: "INFERENCE_PROXY_API_KEY=\nBACKUP_KEY=<your-key>\nADMIN_TOKEN=YOUR_TOKEN_HERE\n",
          },
        ]),
      ).toEqual({ safe: true, scannedFiles: 1 });
    });

    it("fails closed on nullish inputs and non-finite/float SanitizerConfigError limits", () => {
      expect(sanitizeText(null as unknown as string)).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(escapeHtml(undefined as unknown as string)).toBe(UNSAFE_VALUE_PLACEHOLDER);
      expect(sanitizeLogEntry(null as unknown as Record<string, unknown>)).toEqual({
        entry: UNSAFE_VALUE_PLACEHOLDER,
      });
      expect(sanitizeError(null)).toEqual({ name: "Error", message: UNSAFE_VALUE_PLACEHOLDER });
      expect(scanExportBundle(null as unknown as [])).toMatchObject({ safe: false, scannedFiles: 0 });

      for (const badLimit of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, -1, 0]) {
        expect(() => sanitizeText("ok", { maxStringBytes: badLimit })).toThrow(SanitizerConfigError);
        expect(() => sanitizeLogValue({}, { maxNodes: badLimit })).toThrow(SanitizerConfigError);
        expect(() => scanExportBundle([], { maxFiles: badLimit })).toThrow(SanitizerConfigError);
      }
    });
  });
});
