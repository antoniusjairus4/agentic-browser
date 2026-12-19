import { describe, expect, it } from "vitest";
import {
  compareOrigins,
  detectRedirectOriginChange,
  isLocalhostHostname,
  isSameOrigin,
  normalizeOrigin,
  parseOrigin,
} from "./origin.js";

describe("origin validation and normalization", () => {
  it("rejects non-string input as an empty URL", () => {
    const result = parseOrigin(null as unknown as string);

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe("EMPTY_URL");
    }
  });

  it("parses and normalizes valid HTTPS URLs", () => {
    const result = parseOrigin("https://api.example.com/agents/manifest.json?v=1#top");

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.origin).toBe("https://api.example.com");
      expect(result.value.protocol).toBe("https:");
      expect(result.value.hostname).toBe("api.example.com");
      expect(result.value.port).toBe("");
      expect(result.value.effectivePort).toBe("443");
    }
    expect(normalizeOrigin("https://api.example.com/path")).toBe("https://api.example.com");
  });

  it("normalizes scheme/hostname case and default ports", () => {
    const upperDefaultPort = parseOrigin("HTTPS://Example.COM:443/v1");
    const lowerNoPort = parseOrigin("https://example.com/v2");

    expect(upperDefaultPort.ok).toBe(true);
    expect(lowerNoPort.ok).toBe(true);
    if (upperDefaultPort.ok && lowerNoPort.ok) {
      expect(upperDefaultPort.value.origin).toBe("https://example.com");
      expect(upperDefaultPort.value.port).toBe("");
      expect(upperDefaultPort.value.effectivePort).toBe("443");
    }

    expect(isSameOrigin("HTTPS://Example.COM:443/a", "https://example.com/b")).toBe(true);
    expect(
      isSameOrigin("HTTP://LOCALHOST:80/a", "http://localhost/b", { allowLocalhostHttp: true }),
    ).toBe(true);
  });

  it("rejects HTTP vs HTTPS mismatch even with matching host", () => {
    const comparison = compareOrigins("https://localhost:3000", "http://localhost:3000", {
      allowLocalhostHttp: true,
    });

    expect(comparison.ok).toBe(true);
    expect(comparison.sameOrigin).toBe(false);
    expect(
      isSameOrigin("https://127.0.0.1:8080", "http://127.0.0.1:8080", {
        allowLocalhostHttp: true,
      }),
    ).toBe(false);
  });

  it("treats different ports as different origins", () => {
    expect(isSameOrigin("https://example.com:443", "https://example.com:8443")).toBe(false);
    expect(isSameOrigin("https://example.com:8443", "https://example.com:9443")).toBe(false);
    expect(
      isSameOrigin("http://localhost:3000", "http://localhost:5173", {
        allowLocalhostHttp: true,
      }),
    ).toBe(false);
  });

  it("treats different subdomains as different origins", () => {
    expect(isSameOrigin("https://example.com", "https://sub.example.com")).toBe(false);
    expect(isSameOrigin("https://a.example.com", "https://b.example.com")).toBe(false);
    expect(isSameOrigin("https://evil-example.com", "https://example.com")).toBe(false);
  });

  it("rejects malformed URLs and whitespace/control characters", () => {
    const malformedInputs = [
      "",
      "   ",
      "not-a-url",
      "example.com/path",
      "https://",
      "https:///missing-host",
      " https://example.com",
      "https://example.com ",
      "https://example.com\n",
      "https://example.com/\u0000",
      "https://example.com/\u0009",
      "https://example.com/\u001f",
      "https://example.com/\u007f",
      "https://example.com/\u0085",
      "https://[::1",
    ];

    for (const input of malformedInputs) {
      const result = parseOrigin(input);
      expect(result.ok).toBe(false);
      expect(normalizeOrigin(input)).toBeNull();
    }
  });

  it("requires hierarchical HTTP(S) syntax and rejects backslashes in authority", () => {
    const malformedInputs = [
      "https:example.com",
      "https:/example.com",
      "https:@example.com",
      "https:\\example.com",
      "https:\\\\example.com",
      "https:/\\example.com",
      "https:/\\\\example.com",
      "https://example.com\\@attacker.example",
      "https://example.com\\\\attacker.example",
    ];

    for (const input of malformedInputs) {
      expect(parseOrigin(input).ok, input).toBe(false);
    }
  });

  it("rejects javascript:, data:, and other non-HTTP(S) protocols", () => {
    const disallowedProtocols = [
      "javascript:alert(1)",
      "JAVASCRIPT:void(0)",
      "data:text/html,<script>alert(1)</script>",
      "data:application/json,{}",
      "blob:https://example.com/1234",
      "file:///etc/passwd",
      "ftp://example.com/file",
      "ws://example.com/socket",
      "wss://example.com/socket",
    ];

    for (const url of disallowedProtocols) {
      const result = parseOrigin(url, { allowLocalhostHttp: true });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe("UNSUPPORTED_PROTOCOL");
      }
    }
  });

  it("rejects URLs containing embedded credentials", () => {
    const credentialedUrls = [
      "https://user:pass@example.com/path",
      "https://token@example.com/path",
      "https://:pass@example.com/path",
      "https://@example.com/path",
      "https://user%40name@example.com/path",
      "https://user%3Apass@example.com/path",
      "https://%75ser@example.com/path",
    ];

    for (const url of credentialedUrls) {
      const result = parseOrigin(url);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe("EMBEDDED_CREDENTIALS");
      }
      expect(isSameOrigin(url, "https://example.com/path")).toBe(false);
    }

    // '@' inside path or query is not authority credentials
    expect(parseOrigin("https://example.com/@agent?contact=user@example.com").ok).toBe(true);
  });

  it("detects same-origin redirects cleanly", () => {
    const check = detectRedirectOriginChange(
      "https://Example.com:443/start",
      "https://example.com/dashboard?step=2",
    );

    expect(check.valid).toBe(true);
    expect(check.originChanged).toBe(false);
    expect(check.requiresFreshConsent).toBe(false);
    if (check.valid) {
      expect(check.originalOrigin.origin).toBe("https://example.com");
      expect(check.finalOrigin.origin).toBe("https://example.com");
    }
  });

  it("detects cross-origin redirects and requires fresh consent (failing closed on invalid final URLs)", () => {
    const crossHost = detectRedirectOriginChange(
      "https://trusted.example/auth",
      "https://attacker.example/collect",
    );
    expect(crossHost.valid).toBe(true);
    expect(crossHost.originChanged).toBe(true);
    expect(crossHost.requiresFreshConsent).toBe(true);

    const crossPort = detectRedirectOriginChange(
      "https://trusted.example/start",
      "https://trusted.example:8443/start",
    );
    expect(crossPort.valid).toBe(true);
    expect(crossPort.originChanged).toBe(true);
    expect(crossPort.requiresFreshConsent).toBe(true);

    const crossScheme = detectRedirectOriginChange(
      "https://localhost:3000/start",
      "http://localhost:3000/end",
      { allowLocalhostHttp: true },
    );
    expect(crossScheme.valid).toBe(true);
    expect(crossScheme.originChanged).toBe(true);
    expect(crossScheme.requiresFreshConsent).toBe(true);

    const invalidRedirect = detectRedirectOriginChange(
      "https://trusted.example/start",
      "javascript:alert(1)",
    );
    expect(invalidRedirect.valid).toBe(false);
    expect(invalidRedirect.originChanged).toBe(true);
    expect(invalidRedirect.requiresFreshConsent).toBe(true);
  });

  it("fails closed when either origin comparison input is invalid", () => {
    const invalidLeft = compareOrigins("https:example.com", "https://example.com");
    const invalidRight = compareOrigins("https://example.com", "https:/example.com");

    expect(invalidLeft.ok).toBe(false);
    expect(invalidLeft.sameOrigin).toBe(false);
    expect(invalidRight.ok).toBe(false);
    expect(invalidRight.sameOrigin).toBe(false);
    expect(isSameOrigin("https:example.com", "https://example.com")).toBe(false);
  });

  it("fails closed when either redirect URL is invalid", () => {
    const invalidOriginal = detectRedirectOriginChange(
      "https:trusted.example",
      "https://trusted.example/end",
    );
    const invalidFinal = detectRedirectOriginChange(
      "https://trusted.example/start",
      "https:/attacker.example",
    );

    for (const check of [invalidOriginal, invalidFinal]) {
      expect(check.valid).toBe(false);
      expect(check.originChanged).toBe(true);
      expect(check.requiresFreshConsent).toBe(true);
    }
  });

  it("permits HTTP localhost only in explicit development mode and restricts it to localhost, 127.0.0.1, and [::1]", () => {
    // Rejected by default (production)
    expect(parseOrigin("http://localhost:3000").ok).toBe(false);
    expect(parseOrigin("http://127.0.0.1:8080").ok).toBe(false);
    expect(parseOrigin("http://[::1]:5173").ok).toBe(false);

    // Permitted when allowLocalhostHttp: true
    expect(parseOrigin("http://localhost:3000", { allowLocalhostHttp: true }).ok).toBe(true);
    expect(parseOrigin("http://127.0.0.1:8080", { allowLocalhostHttp: true }).ok).toBe(true);
    const ipv6Result = parseOrigin("http://[::1]:5173", { allowLocalhostHttp: true });
    expect(ipv6Result.ok).toBe(true);
    if (ipv6Result.ok) {
      expect(ipv6Result.value.origin).toBe("http://[::1]:5173");
      expect(ipv6Result.value.effectivePort).toBe("5173");
    }

    // Other loopback-like hosts remain rejected even in development mode
    expect(parseOrigin("http://sub.localhost:3000", { allowLocalhostHttp: true }).ok).toBe(false);
    expect(parseOrigin("http://127.0.0.2:3000", { allowLocalhostHttp: true }).ok).toBe(false);
    expect(parseOrigin("http://0.0.0.0:3000", { allowLocalhostHttp: true }).ok).toBe(false);
    expect(parseOrigin("http://127.1", { allowLocalhostHttp: true }).ok).toBe(false);
    expect(parseOrigin("http://0x7f000001", { allowLocalhostHttp: true }).ok).toBe(false);
    expect(parseOrigin("http://2130706433", { allowLocalhostHttp: true }).ok).toBe(false);

    // URL canonicalization must not turn a non-literal IPv6 spelling into an exception.
    expect(parseOrigin("http://[0:0:0:0:0:0:0:1]", { allowLocalhostHttp: true }).ok).toBe(false);

    expect(isLocalhostHostname("localhost")).toBe(true);
    expect(isLocalhostHostname("127.0.0.1")).toBe(true);
    expect(isLocalhostHostname("[::1]")).toBe(true);
    expect(isLocalhostHostname("sub.localhost")).toBe(false);
  });

  it("accepts only literal IPv6 localhost spelling and preserves port zero", () => {
    const ipv6Localhost = parseOrigin("http://[::1]:5173", { allowLocalhostHttp: true });
    const portZero = parseOrigin("https://example.com:0");

    expect(ipv6Localhost.ok).toBe(true);
    if (ipv6Localhost.ok) {
      expect(ipv6Localhost.value.hostname).toBe("[::1]");
      expect(ipv6Localhost.value.origin).toBe("http://[::1]:5173");
    }

    expect(portZero.ok).toBe(true);
    if (portZero.ok) {
      expect(portZero.value.port).toBe("0");
      expect(portZero.value.effectivePort).toBe("0");
    }
  });

  it("rejects explicitly empty ports and encoded wildcard hostnames", () => {
    for (const input of [
      "https://example.com:",
      "https://example.com:/path",
      "https://[::1]:",
    ]) {
      const result = parseOrigin(input);
      expect(result.ok, input).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe("MALFORMED_URL");
      }
    }

    for (const input of [
      "https://%2A.example.com",
      "https://%2a.example.com",
      "https://%2A%2Eexample.com",
    ]) {
      expect(parseOrigin(input).ok, input).toBe(false);
    }
  });

  it("rejects remote HTTP origins in production and in localhost-dev mode", () => {
    const prodHttp = parseOrigin("http://example.com");
    const devHttp = parseOrigin("http://example.com", { allowLocalhostHttp: true });

    expect(prodHttp.ok).toBe(false);
    expect(devHttp.ok).toBe(false);
    if (!prodHttp.ok) {
      expect(prodHttp.error.code).toBe("INSECURE_HTTP_ORIGIN");
    }
    if (!devHttp.ok) {
      expect(devHttp.error.code).toBe("INSECURE_HTTP_ORIGIN");
    }
  });

  it("rejects wildcard-like and suffix-based origin matching", () => {
    const wildcardUrls = [
      "*.example.com",
      "https://*.example.com",
      "https://api.*.example.com",
      "https://*",
    ];

    for (const pattern of wildcardUrls) {
      expect(parseOrigin(pattern).ok).toBe(false);
      expect(isSameOrigin(pattern, "https://api.example.com")).toBe(false);
    }

    // Suffix-based match attempts must fail exact hostname equality
    expect(isSameOrigin("https://notexample.com", "https://example.com")).toBe(false);
    expect(isSameOrigin("https://example.com.attacker.org", "https://example.com")).toBe(false);
    expect(isSameOrigin("https://sub.example.com", "https://example.com")).toBe(false);
  });
});
