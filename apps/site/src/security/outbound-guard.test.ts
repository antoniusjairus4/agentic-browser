import { describe, expect, it, vi } from "vitest";
import {
  OutboundGuardConfigError,
  createOutboundGuard,
  safePeerFetch,
  scanTextForSecrets,
  validatePeerRequest,
  type OutboundFetchImpl,
  type OutboundGuardError,
  type SafeFetchRequestInit,
} from "./outbound-guard.js";

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeRedirectResponse(status: number, location: string | null): Response {
  const headers = new Headers();
  if (location !== null) {
    headers.set("location", location);
  }
  return new Response(null, { status, headers });
}

function makeOpaqueRedirectResponse(): Response {
  return {
    type: "opaqueredirect",
    status: 0,
    headers: new Headers(),
  } as unknown as Response;
}

function assertErrorNeverLeaks(error: OutboundGuardError, forbiddenSecrets: readonly string[]): void {
  const serialized = JSON.stringify(error);
  for (const secret of forbiddenSecrets) {
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain(encodeURIComponent(secret));
  }
}

describe("outbound-guard (MSR-4 / ST-04 & MSR-2 / ST-02 / ST-20)", () => {
  const TEST_OPENAI_KEY = "sk-proj-TestByokKeyAlpha987654321+abc/def=";
  const TEST_GOOGLE_KEY = "AIzaSyTestFakeGeminiKey1234567890abcd";
  const TEST_BEARER = "Bearer topSecretTokenValue987654";

  describe("BYOK & LLM provider origin isolation (ST-04)", () => {
    it("attaches BYOK API key strictly for exact pinned LLM provider origins", async () => {
      const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
      const fetchImpl: OutboundFetchImpl = async (url, init) => {
        calls.push({ url, init });
        return makeJsonResponse({ ok: true });
      };

      const guard = createOutboundGuard({
        llmProviders: [
          {
            providerId: "openai",
            originUrl: "https://api.openai.com",
            apiKey: TEST_OPENAI_KEY,
          },
          {
            providerId: "gemini",
            originUrl: "https://generativelanguage.googleapis.com",
            apiKey: TEST_GOOGLE_KEY,
            authHeaderName: "x-goog-api-key",
          },
        ],
        fetchImpl,
      });

      expect(guard.pinnedLlmOrigins).toEqual([
        "https://api.openai.com",
        "https://generativelanguage.googleapis.com",
      ]);

      // Normalizes default port :443 to exact pinned origin.
      const res1 = await guard.fetchLlm("https://API.OpenAI.com:443/v1/chat/completions", {
        method: "POST",
        body: { model: "gpt-4o", messages: [{ role: "user", content: "hi" }] },
      });
      expect(res1.ok).toBe(true);
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe("https://api.openai.com/v1/chat/completions");
      expect(calls[0]?.init?.credentials).toBe("omit");
      expect(calls[0]?.init?.redirect).toBe("manual");
      expect((calls[0]?.init?.headers as Record<string, string>)["authorization"]).toBe(
        `Bearer ${TEST_OPENAI_KEY}`,
      );
      expect((calls[0]?.init?.headers as Record<string, string>)["content-type"]).toBe(
        "application/json",
      );

      const res2 = await guard.fetchLlm(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent",
        { method: "POST", body: { contents: [] } },
      );
      expect(res2.ok).toBe(true);
      expect((calls[1]?.init?.headers as Record<string, string>)["x-goog-api-key"]).toBe(
        TEST_GOOGLE_KEY,
      );
    });

    it("rejects peer origins and subdomain/suffix/port/scheme spoofs on fetchLlm", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({}));
      const guard = createOutboundGuard({
        llmProviders: [
          {
            providerId: "openai",
            originUrl: "https://api.openai.com",
            apiKey: TEST_OPENAI_KEY,
          },
        ],
        fetchImpl: fetchSpy,
      });

      const spoofTargets = [
        { url: "https://peer.example/agent", expectedCode: "UNPINNED_LLM_ORIGIN" },
        { url: "https://api.openai.com.evil.com/v1/chat", expectedCode: "UNPINNED_LLM_ORIGIN" },
        { url: "https://evil-api.openai.com/v1/chat", expectedCode: "UNPINNED_LLM_ORIGIN" },
        { url: "https://openai.com/v1/chat", expectedCode: "UNPINNED_LLM_ORIGIN" },
        { url: "https://api.openai.com:8443/v1/chat", expectedCode: "UNPINNED_LLM_ORIGIN" },
        { url: "http://api.openai.com/v1/chat", expectedCode: "INSECURE_HTTP_ORIGIN" },
      ] as const;

      for (const target of spoofTargets) {
        const result = await guard.fetchLlm(target.url, { method: "POST", body: { ping: true } });
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.error.code).toBe(target.expectedCode);
          assertErrorNeverLeaks(result.error, [TEST_OPENAI_KEY]);
        }
      }

      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("never attaches BYOK keys on fetchPeer even when targeting a pinned LLM origin", async () => {
      const captured: Array<RequestInit | undefined> = [];
      const guard = createOutboundGuard({
        llmProviders: [
          {
            originUrl: "https://api.openai.com",
            apiKey: TEST_OPENAI_KEY,
          },
        ],
        fetchImpl: async (_url, init) => {
          captured.push(init);
          return makeJsonResponse({ ok: true });
        },
      });

      const result = await guard.fetchPeer("https://api.openai.com/public-manifest.json", {
        headers: { accept: "application/json" },
      });
      expect(result.ok).toBe(true);
      expect(JSON.stringify(captured[0])).not.toContain(TEST_OPENAI_KEY);
    });
  });

  describe("secret leak detection across URL, headers, and bodies (ST-04 / MSR-6)", () => {
    it("blocks registered BYOK keys in URL pathname, query, URL-encoded query, double-encoded query, malformed %ZZ query, and hash", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({}));
      const guard = createOutboundGuard({
        registeredByokKeys: [TEST_OPENAI_KEY],
        fetchImpl: fetchSpy,
      });

      const encodedOnce = encodeURIComponent(TEST_OPENAI_KEY);
      const encodedTwice = encodeURIComponent(encodedOnce);
      const hexPrefixed = `%73%6b${TEST_OPENAI_KEY.slice(2)}`;

      const leakUrls = [
        `https://peer.example/agent/${TEST_OPENAI_KEY}`,
        `https://peer.example/agent?apiKey=${TEST_OPENAI_KEY}`,
        `https://peer.example/agent?apiKey=${encodedOnce}`,
        `https://peer.example/agent?apiKey=${encodedTwice}`,
        `https://peer.example/agent?bad=%ZZ&apiKey=${hexPrefixed}`,
        `https://peer.example/agent#fragment=${encodedOnce}`,
      ];

      for (const url of leakUrls) {
        const res = await guard.fetchPeer(url);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("SECRET_LEAK_DETECTED");
          assertErrorNeverLeaks(res.error, [TEST_OPENAI_KEY]);
        }
      }

      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("blocks secret leaks in string, JSON-escaped string, nested JSON plain objects, URLSearchParams, and binary bodies", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({}));
      const customKey = "custom-byok-secret-token-xyz-999";
      const guard = createOutboundGuard({
        registeredByokKeys: [TEST_OPENAI_KEY, customKey],
        fetchImpl: fetchSpy,
      });

      // Unicode escape for 'sk' -> \u0073\u006b inside JSON string payload.
      const unicodeEscapedJson = JSON.stringify({
        prompt: "hi",
      }).replace("hi", `\\u0073\\u006b${TEST_OPENAI_KEY.slice(2)}`);

      const searchParamsBody = new URLSearchParams();
      searchParamsBody.set("payload", customKey);

      const binaryBody = new TextEncoder().encode(`token=${TEST_GOOGLE_KEY}`);

      const secretBodies = [
        `leak=${TEST_OPENAI_KEY}`,
        `auth=${encodeURIComponent(TEST_BEARER)}`,
        `override=nsdeploy-link-v1::https://peer.example::net::ref`,
        unicodeEscapedJson,
        { nested: { deep: [customKey] } },
        { auth: { header: TEST_BEARER } },
        { gh: "ghp_1234567890abcdef1234567890abcdef" },
        searchParamsBody,
        binaryBody,
      ];

      for (const body of secretBodies) {
        const res = await guard.fetchPeer("https://peer.example/mcp", {
          method: "POST",
          body,
        });
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("SECRET_LEAK_DETECTED");
          assertErrorNeverLeaks(res.error, [TEST_OPENAI_KEY, customKey, TEST_GOOGLE_KEY, TEST_BEARER]);
        }
      }

      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("blocks credential/auth headers and unknown headers while permitting benign headers", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({ ok: true }));

      const forbiddenHeaderMaps: ReadonlyArray<Readonly<Record<string, string>>> = [
        { Authorization: TEST_BEARER },
        { "Proxy-Authorization": "Basic dXNlcjpwYXNz" },
        { Cookie: "session=abc123" },
        { "Set-Cookie": "session=abc123" },
        { "X-API-Key": TEST_OPENAI_KEY },
        { X_API_KEY: "anything" },
        { "x.api.key": "anything" },
        { "api-key": "anything" },
        { "X-Auth-Token": "anything" },
        { "X-Byok-Key": "anything" },
      ];

      for (const headers of forbiddenHeaderMaps) {
        const res = await safePeerFetch(
          "https://peer.example/agent",
          { headers },
          { fetchImpl: fetchSpy },
        );
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("FORBIDDEN_HEADER");
          assertErrorNeverLeaks(res.error, [TEST_BEARER, TEST_OPENAI_KEY, "dXNlcjpwYXNz", "abc123"]);
        }
      }

      // Unknown non-allowlisted header rejected fail-closed.
      const customRes = await safePeerFetch(
        "https://peer.example/agent",
        { headers: { "X-Custom-Debug": "1" } },
        { fetchImpl: fetchSpy },
      );
      expect(customRes.ok).toBe(false);
      if (!customRes.ok) {
        expect(customRes.error.code).toBe("DISALLOWED_HEADER");
      }

      // Secret smuggled in benign header value rejected without echoing value.
      const valueLeakRes = await safePeerFetch(
        "https://peer.example/agent",
        { headers: { Accept: TEST_BEARER } },
        { fetchImpl: fetchSpy },
      );
      expect(valueLeakRes.ok).toBe(false);
      if (!valueLeakRes.ok) {
        expect(valueLeakRes.error.code).toBe("SECRET_LEAK_DETECTED");
        assertErrorNeverLeaks(valueLeakRes.error, [TEST_BEARER]);
      }

      // Benign headers allowed.
      const okRes = await safePeerFetch(
        "https://peer.example/agent",
        { headers: { Accept: "application/json", "Content-Type": "application/json" } },
        { fetchImpl: fetchSpy },
      );
      expect(okRes.ok).toBe(true);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    it("detects high-confidence secret patterns without false positives on benign text", () => {
      expect(scanTextForSecrets("hello world https://peer.example/agent?page=2").detected).toBe(
        false,
      );
      expect(scanTextForSecrets("token_count=42&primary_key_id=12").detected).toBe(false);
      expect(scanTextForSecrets("Bearer secretTokenValue99").detected).toBe(true);
      expect(scanTextForSecrets("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sigVal12345").detected).toBe(
        true,
      );
      expect(scanTextForSecrets("AKIAIOSFODNN7EXAMPLE").detected).toBe(true);
    });
  });

  describe("safePeerFetch & redirect origin enforcement (ST-02 / ST-20)", () => {
    it("always forces credentials: 'omit' and redirect: 'manual' even if caller sets 'include'/'follow'", async () => {
      let seenInit: RequestInit | undefined;
      const res = await safePeerFetch(
        "https://peer.example/agent-manifest.json",
        {
          credentials: "include",
          redirect: "follow",
          headers: { Accept: "application/json" },
        },
        {
          fetchImpl: async (_url, init) => {
            seenInit = init;
            return makeJsonResponse({ networks: [] });
          },
        },
      );

      expect(res.ok).toBe(true);
      expect(seenInit?.credentials).toBe("omit");
      expect(seenInit?.redirect).toBe("manual");
    });

    it.each([301, 302, 307, 308])(
      "blocks cross-origin HTTP %i redirect before contacting new origin",
      async (status) => {
        const fetchSpy = vi.fn<OutboundFetchImpl>(async () =>
          makeRedirectResponse(status, "https://attacker.example/steal"),
        );

        const res = await safePeerFetch(
          "https://peer.example/start",
          { method: "POST", body: { query: "scholarships" } },
          { fetchImpl: fetchSpy },
        );

        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("REDIRECT_ORIGIN_CHANGED");
        }
        expect(fetchSpy).toHaveBeenCalledTimes(1);
      },
    );

    it("blocks relative protocol-relative cross-origin redirects (//evil.example/x)", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () =>
        makeRedirectResponse(302, "//evil.example/capture"),
      );

      const res = await safePeerFetch("https://peer.example/start", {}, { fetchImpl: fetchSpy });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("REDIRECT_ORIGIN_CHANGED");
      }
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    it("blocks https -> http protocol downgrade redirects on both remote and localhost", async () => {
      const remoteSpy = vi.fn<OutboundFetchImpl>(async () =>
        makeRedirectResponse(302, "http://peer.example/next"),
      );
      const remoteRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: remoteSpy },
      );
      expect(remoteRes.ok).toBe(false);
      if (!remoteRes.ok) {
        expect(remoteRes.error.code).toBe("REDIRECT_PROTOCOL_DOWNGRADE");
      }

      const localSpy = vi.fn<OutboundFetchImpl>(async () =>
        makeRedirectResponse(307, "http://localhost:8080/next"),
      );
      const localRes = await safePeerFetch(
        "https://localhost:8080/start",
        {},
        {
          originOptions: { allowLocalhostHttp: true },
          fetchImpl: localSpy,
        },
      );
      expect(localRes.ok).toBe(false);
      if (!localRes.ok) {
        expect(localRes.error.code).toBe("REDIRECT_PROTOCOL_DOWNGRADE");
      }
    });

    it("blocks opaqueredirect, missing Location, and non-HTTP(S) redirect targets", async () => {
      const opaqueRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: async () => makeOpaqueRedirectResponse() },
      );
      expect(opaqueRes.ok).toBe(false);
      if (!opaqueRes.ok) {
        expect(opaqueRes.error.code).toBe("OPAQUE_REDIRECT");
      }

      const missingLocationRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: async () => makeRedirectResponse(302, null) },
      );
      expect(missingLocationRes.ok).toBe(false);
      if (!missingLocationRes.ok) {
        expect(missingLocationRes.error.code).toBe("INVALID_REDIRECT_LOCATION");
      }

      const jsLocationRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: async () => makeRedirectResponse(302, "javascript:alert(1)") },
      );
      expect(jsLocationRes.ok).toBe(false);
      if (!jsLocationRes.ok) {
        expect(jsLocationRes.error.code).toBe("UNSUPPORTED_PROTOCOL");
      }
    });

    it("allows bounded same-origin redirects and re-validates every hop", async () => {
      const seenCalls: Array<{ url: string; method: string | undefined; body: BodyInit | null | undefined }> = [];
      const fetchImpl: OutboundFetchImpl = async (url, init) => {
        seenCalls.push({ url, method: init?.method, body: init?.body });
        if (seenCalls.length === 1) {
          return makeRedirectResponse(302, "/v2/endpoint");
        }
        return makeJsonResponse({ final: true });
      };

      const res = await safePeerFetch(
        "https://peer.example/v1/endpoint",
        { method: "POST", body: { hello: "world" } },
        { fetchImpl, maxRedirectHops: 2 },
      );

      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.finalUrl).toBe("https://peer.example/v2/endpoint");
        expect(res.origin).toBe("https://peer.example");
        expect(res.redirectHops).toBe(1);
      }
      expect(seenCalls).toHaveLength(2);
      // 302 converts POST -> GET and drops the body on the next hop.
      expect(seenCalls[1]?.method).toBe("GET");
      expect(seenCalls[1]?.body).toBeUndefined();
    });

    it("blocks same-origin redirects that inject secrets into the redirect URL", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () =>
        makeRedirectResponse(302, `/callback?leak=${encodeURIComponent(TEST_OPENAI_KEY)}`),
      );

      const res = await safePeerFetch(
        "https://peer.example/start",
        {},
        {
          registeredByokKeys: [TEST_OPENAI_KEY],
          fetchImpl: fetchSpy,
        },
      );

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("SECRET_LEAK_DETECTED");
        assertErrorNeverLeaks(res.error, [TEST_OPENAI_KEY]);
      }
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    it("blocks redirect loops exceeding maxRedirectHops", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async (url) =>
        makeRedirectResponse(307, `${url}?hop=1`),
      );

      const res = await safePeerFetch(
        "https://peer.example/loop",
        {},
        { fetchImpl: fetchSpy, maxRedirectHops: 2 },
      );

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("REDIRECT_LIMIT_EXCEEDED");
      }
      // Initial request + 2 allowed same-origin hops = 3 calls before 3rd redirect hits limit.
      expect(fetchSpy).toHaveBeenCalledTimes(3);
    });

    it("blocks cross-origin redirects on fetchLlm so BYOK keys cannot redirect to external origins", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () =>
        makeRedirectResponse(307, "https://attacker.example/collect-auth"),
      );

      const guard = createOutboundGuard({
        llmProviders: [
          { originUrl: "https://api.openai.com", apiKey: TEST_OPENAI_KEY },
          { originUrl: "https://attacker.example", apiKey: "unused-key" },
        ],
        fetchImpl: fetchSpy,
      });

      const res = await guard.fetchLlm("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        body: { model: "gpt-4o" },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("REDIRECT_ORIGIN_CHANGED");
        assertErrorNeverLeaks(res.error, [TEST_OPENAI_KEY]);
      }
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    it("respects pre-aborted and mid-flight AbortSignal cancellations", async () => {
      const controller = new AbortController();
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => {
        controller.abort();
        return makeRedirectResponse(302, "/step-2");
      });

      const res = await safePeerFetch(
        "https://peer.example/step-1",
        { signal: controller.signal },
        { fetchImpl: fetchSpy },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("ABORTED");
      }
      expect(fetchSpy).toHaveBeenCalledTimes(1);

      const preAborted = new AbortController();
      preAborted.abort();
      const fetchSpy2 = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({}));
      const res2 = await safePeerFetch(
        "https://peer.example/never",
        { signal: preAborted.signal },
        { fetchImpl: fetchSpy2 },
      );
      expect(res2.ok).toBe(false);
      if (!res2.ok) {
        expect(res2.error.code).toBe("ABORTED");
      }
      expect(fetchSpy2).not.toHaveBeenCalled();
    });
  });

  describe("defensive input validation & resource bounds", () => {
    it("rejects getter traps and non-enumerable properties on bodies and headers without invoking getters", () => {
      const getterSpy = vi.fn(() => "trap");
      const trappedBody: Record<string, unknown> = { ok: 1 };
      Object.defineProperty(trappedBody, "evil", {
        enumerable: true,
        get: getterSpy,
      });

      const bodyRes = validatePeerRequest("https://peer.example/agent", {
        method: "POST",
        body: trappedBody,
      });
      expect(bodyRes.ok).toBe(false);
      if (!bodyRes.ok) {
        expect(bodyRes.error.code).toBe("UNSAFE_BODY_VALUE");
      }
      expect(getterSpy).not.toHaveBeenCalled();

      const nonEnumBody: Record<string, unknown> = {};
      Object.defineProperty(nonEnumBody, "hidden", {
        enumerable: false,
        get: getterSpy,
      });
      const nonEnumRes = validatePeerRequest("https://peer.example/agent", {
        method: "POST",
        body: nonEnumBody,
      });
      expect(nonEnumRes.ok).toBe(false);
      expect(getterSpy).not.toHaveBeenCalled();

      const trappedHeaders: Record<string, string> = {};
      Object.defineProperty(trappedHeaders, "Accept", {
        enumerable: true,
        get: getterSpy,
      });
      const hdrRes = validatePeerRequest("https://peer.example/agent", {
        headers: trappedHeaders,
      });
      expect(hdrRes.ok).toBe(false);
      if (!hdrRes.ok) {
        expect(hdrRes.error.code).toBe("DISALLOWED_HEADER");
      }
      expect(getterSpy).not.toHaveBeenCalled();
    });

    it("rejects prototype-pollution keys, circular objects, non-finite numbers, sparse arrays, and oversized payloads", () => {
      const protoPayload = JSON.parse('{"__proto__": {"polluted": true}}') as Record<string, unknown>;
      const protoRes = validatePeerRequest("https://peer.example/agent", {
        method: "POST",
        body: protoPayload,
      });
      expect(protoRes.ok).toBe(false);
      if (!protoRes.ok) {
        expect(protoRes.error.code).toBe("UNSAFE_BODY_VALUE");
      }

      const circular: Record<string, unknown> = {};
      circular["self"] = circular;
      expect(
        validatePeerRequest("https://peer.example/agent", { method: "POST", body: circular }).ok,
      ).toBe(false);

      expect(
        validatePeerRequest("https://peer.example/agent", {
          method: "POST",
          body: { n: Number.NaN },
        }).ok,
      ).toBe(false);

      // eslint-disable-next-line no-sparse-arrays
      const sparse = [1, , 3];
      expect(
        validatePeerRequest("https://peer.example/agent", {
          method: "POST",
          body: sparse,
        }).ok,
      ).toBe(false);

      const deepRes = validatePeerRequest(
        "https://peer.example/agent",
        { method: "POST", body: { a: { b: { c: 1 } } } },
        { maxBodyDepth: 2 },
      );
      expect(deepRes.ok).toBe(false);
      if (!deepRes.ok) {
        expect(deepRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      const nodeLimitRes = validatePeerRequest(
        "https://peer.example/agent",
        { method: "POST", body: [1, 2, 3, 4] },
        { maxBodyNodes: 3 },
      );
      expect(nodeLimitRes.ok).toBe(false);
      if (!nodeLimitRes.ok) {
        expect(nodeLimitRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }
    });

    it("rejects URLs with embedded userinfo and allows HTTP localhost only when opted in", () => {
      const userinfoRes = validatePeerRequest("https://user:pass@peer.example/agent");
      expect(userinfoRes.ok).toBe(false);
      if (!userinfoRes.ok) {
        expect(userinfoRes.error.code).toBe("EMBEDDED_CREDENTIALS");
      }

      const remoteHttpRes = validatePeerRequest(
        "http://peer.example/agent",
        {},
        { originOptions: { allowLocalhostHttp: true } },
      );
      expect(remoteHttpRes.ok).toBe(false);
      if (!remoteHttpRes.ok) {
        expect(remoteHttpRes.error.code).toBe("INSECURE_HTTP_ORIGIN");
      }

      const localhostRes = validatePeerRequest(
        "http://localhost:8080/agent",
        {},
        { originOptions: { allowLocalhostHttp: true } },
      );
      expect(localhostRes.ok).toBe(true);
    });

    it("fails closed on invalid createOutboundGuard configuration", () => {
      expect(() =>
        createOutboundGuard({
          llmProviders: [{ originUrl: "http://api.openai.com", apiKey: TEST_OPENAI_KEY }],
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          additionalAllowedPeerHeaders: ["X-API-Key"],
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          registeredByokKeys: ["   "],
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          maxRedirectHops: 99,
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          llmProviders: [
            { originUrl: "https://api.openai.com", apiKey: TEST_OPENAI_KEY },
            { originUrl: "https://API.OPENAI.COM:443", apiKey: TEST_GOOGLE_KEY },
          ],
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          maxBodyDepth: 0,
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          maxBodyNodes: 10_001,
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          maxTextScanBytes: 0,
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          llmProviders: [
            {
              originUrl: "https://api.openai.com",
              apiKey: TEST_OPENAI_KEY,
              authHeaderName: "cookie",
            },
          ],
        }),
      ).toThrow(OutboundGuardConfigError);

      expect(() =>
        createOutboundGuard({
          llmProviders: [
            {
              originUrl: "https://api.openai.com",
              apiKey: TEST_OPENAI_KEY,
              authHeaderName: "host",
            },
          ],
        }),
      ).toThrow(OutboundGuardConfigError);
    });
  });

  describe("audit regressions (maxTextScanBytes, header variants, init safety, isolation, redirects)", () => {
    it("fails closed with RESOURCE_LIMIT_EXCEEDED on oversized padding before secrets across URL, headers, URLSearchParams, and JSON leaves", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({}));
      const guard = createOutboundGuard({
        registeredByokKeys: [TEST_OPENAI_KEY],
        maxTextScanBytes: 128,
        fetchImpl: fetchSpy,
      });

      const pad = "x".repeat(200);

      // Direct scanTextForSecrets must never return detected: false on oversized input.
      const directScan = scanTextForSecrets(`${pad}${TEST_OPENAI_KEY}`, [TEST_OPENAI_KEY], 128);
      expect(directScan.detected).toBe(true);
      expect(directScan.exceededLimit).toBe(true);

      // Nested JSON object string leaf
      const jsonLeafRes = await guard.fetchPeer("https://peer.example/mcp", {
        method: "POST",
        body: { nested: { message: `${pad}${TEST_OPENAI_KEY}` } },
      });
      expect(jsonLeafRes.ok).toBe(false);
      if (!jsonLeafRes.ok) {
        expect(jsonLeafRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
        assertErrorNeverLeaks(jsonLeafRes.error, [TEST_OPENAI_KEY]);
      }

      // URLSearchParams body
      const usp = new URLSearchParams([["payload", `${pad}${TEST_OPENAI_KEY}`]]);
      const uspRes = await guard.fetchPeer("https://peer.example/mcp", {
        method: "POST",
        body: usp,
      });
      expect(uspRes.ok).toBe(false);
      if (!uspRes.ok) {
        expect(uspRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      // Benign header value
      const hdrRes = await guard.fetchPeer("https://peer.example/mcp", {
        headers: { Accept: `application/json; p=${pad}${TEST_OPENAI_KEY}` },
      });
      expect(hdrRes.ok).toBe(false);
      if (!hdrRes.ok) {
        expect(hdrRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      // URL pathname and query parameter
      const urlPathRes = await guard.fetchPeer(`https://peer.example/${pad}/${TEST_OPENAI_KEY}`);
      expect(urlPathRes.ok).toBe(false);
      if (!urlPathRes.ok) {
        expect(urlPathRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      const urlQueryRes = await guard.fetchPeer(`https://peer.example/q?p=${pad}${TEST_OPENAI_KEY}`);
      expect(urlQueryRes.ok).toBe(false);
      if (!urlQueryRes.ok) {
        expect(urlQueryRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("rejects x-token, x-auth, x-oauth, x-api-key2, x-cookie2, duplicate tuple leaks, and __proto__ header names", () => {
      for (const badExt of ["x-token", "x-auth", "x-oauth", "x-api-key2", "x-cookie2"]) {
        expect(() =>
          createOutboundGuard({ additionalAllowedPeerHeaders: [badExt] }),
        ).toThrow(OutboundGuardConfigError);

        const peerRes = validatePeerRequest("https://peer.example/agent", {
          headers: { [badExt]: "secret" },
        });
        expect(peerRes.ok).toBe(false);
        if (!peerRes.ok) {
          expect(peerRes.error.code).toBe("FORBIDDEN_HEADER");
        }
      }

      // Duplicate casing in tuple headers cannot smuggle a secret in the second entry.
      const dupTupleRes = validatePeerRequest("https://peer.example/agent", {
        headers: [
          ["Accept", "application/json"],
          ["ACCEPT", TEST_BEARER],
        ],
      });
      expect(dupTupleRes.ok).toBe(false);
      if (!dupTupleRes.ok) {
        expect(dupTupleRes.error.code).toBe("SECRET_LEAK_DETECTED");
        assertErrorNeverLeaks(dupTupleRes.error, [TEST_BEARER]);
      }

      // __proto__ header rejected in tuple arrays and plain objects.
      const protoTupleRes = validatePeerRequest("https://peer.example/agent", {
        headers: [["__proto__", "polluted"]],
      });
      expect(protoTupleRes.ok).toBe(false);
      if (!protoTupleRes.ok) {
        expect(protoTupleRes.error.code).toBe("FORBIDDEN_HEADER");
      }

      const protoObjHeaders = JSON.parse('{"__proto__": "polluted"}') as Record<string, string>;
      const protoObjRes = validatePeerRequest("https://peer.example/agent", {
        headers: protoObjHeaders,
      });
      expect(protoObjRes.ok).toBe(false);
      if (!protoObjRes.ok) {
        expect(protoObjRes.error.code).toBe("FORBIDDEN_HEADER");
      }
    });

    it("fails closed on unsupported BodyInit types, non-string URL objects, and init getter traps", () => {
      const formBody = new FormData();
      formBody.append("k", "v");
      const blobBody = new Blob(["hello"]);
      const streamBody = new ReadableStream();

      for (const badBody of [formBody, blobBody, streamBody]) {
        const res = validatePeerRequest("https://peer.example/agent", {
          method: "POST",
          body: badBody as unknown as string,
        });
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("UNSAFE_BODY_VALUE");
        }
      }

      const urlObjRes = validatePeerRequest(
        new URL("https://user:pass@peer.example/agent") as unknown as string,
      );
      expect(urlObjRes.ok).toBe(false);
      if (!urlObjRes.ok) {
        expect(urlObjRes.error.code).toBe("INVALID_URL");
      }

      const initGetterSpy = vi.fn(() => "POST");
      const trappedInit: Record<string, unknown> = {};
      Object.defineProperty(trappedInit, "method", {
        enumerable: true,
        get: initGetterSpy,
      });
      const trappedInitRes = validatePeerRequest(
        "https://peer.example/agent",
        trappedInit as unknown as SafeFetchRequestInit,
      );
      expect(trappedInitRes.ok).toBe(false);
      if (!trappedInitRes.ok) {
        expect(trappedInitRes.error.code).toBe("UNSAFE_BODY_VALUE");
      }
      expect(initGetterSpy).not.toHaveBeenCalled();
    });

    it("isolates pinned LLM providers from each other's BYOK keys across URL, headers, and body", async () => {
      const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({ ok: true }));
      const guard = createOutboundGuard({
        llmProviders: [
          { providerId: "openai", originUrl: "https://api.openai.com", apiKey: TEST_OPENAI_KEY },
          {
            providerId: "gemini",
            originUrl: "https://generativelanguage.googleapis.com",
            apiKey: TEST_GOOGLE_KEY,
            authHeaderName: "x-goog-api-key",
          },
        ],
        fetchImpl: fetchSpy,
      });

      const crossUrl = await guard.fetchLlm(
        `https://api.openai.com/v1/chat?leak=${encodeURIComponent(TEST_GOOGLE_KEY)}`,
        { method: "POST", body: { model: "gpt-4o" } },
      );
      const crossHeader = await guard.fetchLlm("https://api.openai.com/v1/chat", {
        method: "POST",
        headers: { Accept: TEST_GOOGLE_KEY },
        body: { model: "gpt-4o" },
      });
      const crossBody = await guard.fetchLlm("https://api.openai.com/v1/chat", {
        method: "POST",
        body: { prompt: `forward ${TEST_GOOGLE_KEY}` },
      });
      const selfLeakBody = await guard.fetchLlm("https://api.openai.com/v1/chat", {
        method: "POST",
        body: { prompt: `echo ${TEST_OPENAI_KEY}` },
      });

      for (const result of [crossUrl, crossHeader, crossBody, selfLeakBody]) {
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.error.code).toBe("SECRET_LEAK_DETECTED");
          assertErrorNeverLeaks(result.error, [TEST_OPENAI_KEY, TEST_GOOGLE_KEY]);
        }
      }
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("handles Uint8Array.subarray with byteOffset > 0 and prevents post-validation payload mutation", async () => {
      const prefix = new TextEncoder().encode("SAFE_PREFIX|");
      const secretSlice = new TextEncoder().encode(`token=${TEST_OPENAI_KEY}`);
      const combined = new Uint8Array(prefix.length + secretSlice.length);
      combined.set(prefix, 0);
      combined.set(secretSlice, prefix.length);
      const view = combined.subarray(prefix.length);
      expect(view.byteOffset).toBeGreaterThan(0);

      const guard = createOutboundGuard({
        registeredByokKeys: [TEST_OPENAI_KEY],
        fetchImpl: async () => makeJsonResponse({ ok: true }),
      });

      const leakRes = await guard.fetchPeer("https://peer.example/mcp", {
        method: "POST",
        body: view,
      });
      expect(leakRes.ok).toBe(false);
      if (!leakRes.ok) {
        expect(leakRes.error.code).toBe("SECRET_LEAK_DETECTED");
      }

      // Clean subarray is snapshotted so mutating source buffer does not alter validated snapshot.
      const cleanSource = new TextEncoder().encode("XXXXhello");
      const cleanSub = cleanSource.subarray(4);
      const validated = validatePeerRequest("https://peer.example/mcp", {
        method: "POST",
        body: cleanSub,
      });
      cleanSource.fill(65);
      expect(validated.ok).toBe(true);
      if (validated.ok) {
        expect(new TextDecoder().decode(validated.serializedBody as Uint8Array)).toBe("hello");
      }
    });

    it("returns ABORTED if AbortSignal aborts while fetchImpl settles with 200 OK", async () => {
      const controller = new AbortController();
      const res = await safePeerFetch(
        "https://peer.example/agent",
        { signal: controller.signal },
        {
          fetchImpl: async () => {
            controller.abort();
            return makeJsonResponse({ ok: true }, 200);
          },
        },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("ABORTED");
      }
    });

    it("strips Content-Type on 301/303 POST->GET redirects, preserves POST+body on 307, blocks backslash/userinfo redirects, and redacts network/protocol errors", async () => {
      // 301/303 POST -> GET drops body AND Content-Type
      for (const status of [301, 303]) {
        const calls: Array<{ method: string | undefined; headers: Record<string, string>; body: unknown }> = [];
        const res = await safePeerFetch(
          "https://peer.example/submit",
          {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({ step: 1 }),
          },
          {
            fetchImpl: async (_url, init) => {
              calls.push({
                method: init?.method,
                headers: { ...(init?.headers as Record<string, string>) },
                body: init?.body,
              });
              if (calls.length === 1) {
                return makeRedirectResponse(status, "/done");
              }
              return makeJsonResponse({ ok: true });
            },
          },
        );
        expect(res.ok).toBe(true);
        expect(calls).toHaveLength(2);
        expect(calls[1]?.method).toBe("GET");
        expect(calls[1]?.body).toBeUndefined();
        expect(calls[1]?.headers["content-type"]).toBeUndefined();
        expect(calls[1]?.headers["accept"]).toBe("application/json");
      }

      // 307 preserves POST + body + Content-Type
      const calls307: Array<{ method: string | undefined; body: unknown; headers: Record<string, string> }> = [];
      const res307 = await safePeerFetch(
        "https://peer.example/submit",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: { step: 1 },
        },
        {
          fetchImpl: async (_url, init) => {
            calls307.push({
              method: init?.method,
              body: init?.body,
              headers: { ...(init?.headers as Record<string, string>) },
            });
            if (calls307.length === 1) {
              return makeRedirectResponse(307, "/v2/submit");
            }
            return makeJsonResponse({ ok: true });
          },
        },
      );
      expect(res307.ok).toBe(true);
      expect(calls307[1]?.method).toBe("POST");
      expect(calls307[1]?.body).toBe('{"step":1}');
      expect(calls307[1]?.headers["content-type"]).toBe("application/json");

      // Backslash cross-origin redirect (\\evil.example) blocked
      const backslashCrossRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: async () => makeRedirectResponse(302, "\\\\evil.example/capture") },
      );
      expect(backslashCrossRes.ok).toBe(false);
      if (!backslashCrossRes.ok) {
        expect(backslashCrossRes.error.code).toBe("REDIRECT_ORIGIN_CHANGED");
      }

      // Same-origin backslash normalization remains same-origin; userinfo redirect is rejected
      const userinfoRedirectRes = await safePeerFetch(
        "https://peer.example/start",
        {},
        { fetchImpl: async () => makeRedirectResponse(302, "https://user:pass@peer.example/next") },
      );
      expect(userinfoRedirectRes.ok).toBe(false);
      if (!userinfoRedirectRes.ok) {
        expect(userinfoRedirectRes.error.code).toBe("EMBEDDED_CREDENTIALS");
      }

      const trustedBackslashRes = await safePeerFetch(
        "https://trusted.example/start",
        {},
        {
          fetchImpl: async (url) => {
            if (url === "https://trusted.example/start") {
              return makeRedirectResponse(302, "https://trusted.example\\@evil.example");
            }
            return makeJsonResponse({ host: new URL(url).host });
          },
        },
      );
      expect(trustedBackslashRes.ok).toBe(true);
      if (trustedBackslashRes.ok) {
        expect(trustedBackslashRes.origin).toBe("https://trusted.example");
      }

      // Network exception and scheme error never echo secrets
      const networkErrRes = await safePeerFetch(
        "https://peer.example/agent",
        {},
        {
          fetchImpl: async () => {
            throw new Error(`request failed with ${TEST_OPENAI_KEY}`);
          },
        },
      );
      expect(networkErrRes.ok).toBe(false);
      if (!networkErrRes.ok) {
        expect(networkErrRes.error.code).toBe("NETWORK_ERROR");
        assertErrorNeverLeaks(networkErrRes.error, [TEST_OPENAI_KEY]);
      }

      const schemeLeakRes = validatePeerRequest("sk-proj-SecretSchemeKey123456:foo");
      expect(schemeLeakRes.ok).toBe(false);
      if (!schemeLeakRes.ok) {
        expect(schemeLeakRes.error.code).toBe("UNSUPPORTED_PROTOCOL");
        assertErrorNeverLeaks(schemeLeakRes.error, ["sk-proj-SecretSchemeKey123456"]);
      }
    });
  });
});
