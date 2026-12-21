import { describe, expect, it } from "vitest";
import {
  CspConfigError,
  buildFirebaseHostingHeaders,
  buildSecurityHeaders,
  buildStrictCspHeader,
  validateCspHeader,
} from "./index.js";

describe("csp (MSR-7 / ST-08 / ST-17)", () => {
  it("builds a fail-closed default strict CSP header that passes validateCspHeader (ST-08)", () => {
    const csp = buildStrictCspHeader();

    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("img-src 'self' data:");
    expect(csp).toContain("font-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).toContain("form-action 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("frame-src 'none'");
    expect(csp).toContain("worker-src 'self'");
    expect(csp).toContain("upgrade-insecure-requests");

    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).not.toContain("*");

    const result = validateCspHeader(csp);
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.directives["default-src"]).toEqual(["'none'"]);
      expect(result.directives["object-src"]).toEqual(["'none'"]);
      expect(result.directives["frame-ancestors"]).toEqual(["'none'"]);
    }

    const strictImgCsp = buildStrictCspHeader({ allowDataImages: false });
    expect(strictImgCsp).toContain("img-src 'self';");
    expect(strictImgCsp).not.toContain("data:");
    expect(validateCspHeader(strictImgCsp).valid).toBe(true);
  });

  it("supports validated nonces (>= 22 chars) and rejects malformed, short, or injectable nonces", () => {
    const csp = buildStrictCspHeader({
      scriptNonce: "AbCdEfGh123456789012==",
      scriptNonces: ["AbCdEfGh123456789012==", "urlSafe_Nonce-12345678"],
      styleNonces: ["StyleNonce123456789012"],
    });

    expect(csp).toContain(
      "script-src 'self' 'nonce-AbCdEfGh123456789012==' 'nonce-urlSafe_Nonce-12345678'",
    );
    expect(csp).toContain("style-src 'self' 'nonce-StyleNonce123456789012'");
    expect(validateCspHeader(csp).valid).toBe(true);

    const invalidNonces = [
      "",
      "   ",
      "short",
      "AbCdEfGh12345678==",
      "bad nonce spaces 123456",
      "abc1234567890123456789; script-src 'unsafe-inline'",
      "abc1234567890123456789' 'unsafe-inline'",
      "abc1234567890123456789\r\nX-Injected: 1",
      "abc1234567890123456789*",
      "abc1234567890123456789<script>",
      "abc==123456789012345678",
    ];

    for (const badNonce of invalidNonces) {
      expect(() => buildStrictCspHeader({ scriptNonce: badNonce })).toThrow(CspConfigError);
      expect(() => buildStrictCspHeader({ scriptNonces: [badNonce] })).toThrow(CspConfigError);
      expect(() => buildStrictCspHeader({ styleNonces: [badNonce] })).toThrow(CspConfigError);
    }
  });

  it("scopes connect-src to normalized peer and LLM origins without relaxing script/frame directives (ST-17)", () => {
    const csp = buildStrictCspHeader({
      allowedPeerOrigins: [
        "https://PEER.Example:443/agents/scholarship",
        "https://peer.example/other",
      ],
      allowedLlmOrigins: ["https://api.openai.com/v1", "https://peer.example"],
    });

    expect(csp).toContain("connect-src 'self' https://peer.example https://api.openai.com");
    expect(csp).toContain("script-src 'self';");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");

    const validated = validateCspHeader(csp);
    expect(validated.valid).toBe(true);
    if (validated.valid) {
      expect(validated.directives["connect-src"]).toEqual([
        "'self'",
        "https://peer.example",
        "https://api.openai.com",
      ]);
    }
  });

  it("rejects insecure origins, wildcards, userinfo, and header injection in connect-src options (ST-17)", () => {
    const badOrigins = [
      "http://peer.example",
      "https://*.peer.example",
      "*",
      "https://user:pass@peer.example",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "https://peer.example; script-src 'unsafe-inline'",
      "https://peer.example, https://evil.example",
      "https://peer.example\r\nX-Evil: 1",
      "https://peer.example 'unsafe-eval'",
      "http://127.0.0.1:8080",
    ];

    for (const origin of badOrigins) {
      expect(() => buildStrictCspHeader({ allowedPeerOrigins: [origin] })).toThrow(CspConfigError);
      expect(() => buildStrictCspHeader({ allowedLlmOrigins: [origin] })).toThrow(CspConfigError);
    }

    // Explicit dev localhost opt-in permits literal loopback HTTP while still blocking remote HTTP.
    const devCsp = buildStrictCspHeader({
      allowLocalhostHttp: true,
      allowedPeerOrigins: ["http://localhost:8080", "http://127.0.0.1:9000", "http://[::1]:3000"],
    });
    expect(devCsp).toContain(
      "connect-src 'self' http://localhost:8080 http://127.0.0.1:9000 http://[::1]:3000",
    );
    expect(devCsp).not.toContain("upgrade-insecure-requests");

    expect(() =>
      buildStrictCspHeader({
        allowLocalhostHttp: true,
        allowedPeerOrigins: ["http://peer.example"],
      }),
    ).toThrow(CspConfigError);

    // Production validator must reject HTTP localhost unless dev opt-in is explicitly enabled.
    expect(validateCspHeader(devCsp).valid).toBe(false);
    expect(validateCspHeader(devCsp, { allowLocalhostHttp: true }).valid).toBe(true);
  });

  it("rejects getter traps and malformed option structures fail-closed", () => {
    let getterInvoked = false;
    const trapOptions: Record<string, unknown> = {};
    Object.defineProperty(trapOptions, "allowedPeerOrigins", {
      enumerable: true,
      get() {
        getterInvoked = true;
        return ["https://peer.example"];
      },
    });

    expect(() =>
      buildStrictCspHeader(trapOptions as Parameters<typeof buildStrictCspHeader>[0]),
    ).toThrow(CspConfigError);
    expect(getterInvoked).toBe(false);

    // Sparse arrays rejected
    const sparse: string[] = [];
    sparse.length = 1;
    expect(() => buildStrictCspHeader({ allowedPeerOrigins: sparse })).toThrow(CspConfigError);
  });

  it("fails validateCspHeader on unsafe tokens, wildcards, missing required directives, duplicates, and CRLF (ST-08)", () => {
    const baseParts = {
      defaultSrc: "default-src 'none'",
      scriptSrc: "script-src 'self'",
      styleSrc: "style-src 'self'",
      connectSrc: "connect-src 'self'",
      objectSrc: "object-src 'none'",
      baseUri: "base-uri 'self'",
      formAction: "form-action 'self'",
      frameAncestors: "frame-ancestors 'none'",
      frameSrc: "frame-src 'none'",
    };
    const join = (overrides: Partial<typeof baseParts>): string =>
      Object.values({ ...baseParts, ...overrides }).join("; ");

    expect(validateCspHeader("").valid).toBe(false);
    expect(
      validateCspHeader(`${join({})}\r\nX-Injected: 1`).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src 'self' 'unsafe-inline'" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src 'self' 'unsafe-eval'" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ styleSrc: "style-src 'self' 'unsafe-inline'" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src *" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ connectSrc: "connect-src *" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ defaultSrc: "default-src *" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src 'self' data:" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src 'self' blob:" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ scriptSrc: "script-src 'self' http:" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ connectSrc: "connect-src 'self' https://*.peer.example" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ connectSrc: "connect-src 'self' http://remote.example" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ objectSrc: "object-src 'self'" })).valid,
    ).toBe(false);
    expect(
      validateCspHeader(join({ frameAncestors: "frame-ancestors 'self'" })).valid,
    ).toBe(false);

    // Missing object-src 'none'
    const noObjectSrc = Object.entries(baseParts)
      .filter(([k]) => k !== "objectSrc")
      .map(([, v]) => v)
      .join("; ");
    const noObjRes = validateCspHeader(noObjectSrc);
    expect(noObjRes.valid).toBe(false);
    if (!noObjRes.valid) {
      expect(
        noObjRes.violations.some(
          (v) => v.code === "MISSING_REQUIRED_DIRECTIVE" && v.directive === "object-src",
        ),
      ).toBe(true);
    }

    // Missing frame-ancestors 'none'
    const noFrameAncestors = Object.entries(baseParts)
      .filter(([k]) => k !== "frameAncestors")
      .map(([, v]) => v)
      .join("; ");
    const noFrameRes = validateCspHeader(noFrameAncestors);
    expect(noFrameRes.valid).toBe(false);
    if (!noFrameRes.valid) {
      expect(
        noFrameRes.violations.some(
          (v) => v.code === "MISSING_REQUIRED_DIRECTIVE" && v.directive === "frame-ancestors",
        ),
      ).toBe(true);
    }

    // Duplicate directive bypass attempt (second ignored by browsers)
    const dupRes = validateCspHeader(`${join({})}; script-src 'unsafe-inline'`);
    expect(dupRes.valid).toBe(false);
    if (!dupRes.valid) {
      expect(dupRes.violations.some((v) => v.code === "DUPLICATE_DIRECTIVE")).toBe(true);
    }

    // Bypass via script-src-elem
    expect(
      validateCspHeader(`${join({})}; script-src-elem 'unsafe-inline'`).valid,
    ).toBe(false);
  });

  it("builds full security headers and valid Firebase Hosting header rules", () => {
    const prodHeaders = buildSecurityHeaders({
      allowedPeerOrigins: ["https://peer.example"],
    });

    expect(Object.isFrozen(prodHeaders)).toBe(true);
    expect(prodHeaders["Content-Security-Policy"]).toContain("connect-src 'self' https://peer.example");
    expect(prodHeaders["X-Content-Type-Options"]).toBe("nosniff");
    expect(prodHeaders["Referrer-Policy"]).toBe("no-referrer");
    expect(prodHeaders["X-Frame-Options"]).toBe("DENY");
    expect(prodHeaders["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(prodHeaders["Permissions-Policy"]).toContain("camera=()");
    expect(prodHeaders["Strict-Transport-Security"]).toBe("max-age=63072000; includeSubDomains");
    expect(validateCspHeader(prodHeaders["Content-Security-Policy"]!).valid).toBe(true);

    const devHeaders = buildSecurityHeaders({ allowLocalhostHttp: true });
    expect(devHeaders["Strict-Transport-Security"]).toBeUndefined();

    const firebaseRules = buildFirebaseHostingHeaders({
      source: "**/*.html",
      allowedLlmOrigins: ["https://api.openai.com"],
    });
    expect(firebaseRules).toHaveLength(1);
    const rule = firebaseRules[0]!;
    expect(rule.source).toBe("**/*.html");
    const cspEntry = rule.headers.find((h) => h.key === "Content-Security-Policy");
    expect(cspEntry).toBeDefined();
    expect(cspEntry?.value).toContain("connect-src 'self' https://api.openai.com");
    expect(rule.headers.find((h) => h.key === "X-Frame-Options")?.value).toBe("DENY");
    expect(rule.headers.find((h) => h.key === "X-Content-Type-Options")?.value).toBe("nosniff");
    expect(
      rule.headers.find((h) => h.key === "Strict-Transport-Security")?.value,
    ).toBe("max-age=63072000; includeSubDomains");

    expect(() => buildFirebaseHostingHeaders({ source: "   " })).toThrow(CspConfigError);
    expect(() => buildFirebaseHostingHeaders({ source: "**\r\n" })).toThrow(CspConfigError);
    expect(() => buildFirebaseHostingHeaders({ source: "**\u00A0" })).toThrow(CspConfigError);
  });

  describe("audit regressions (parser differentials, directive overrides, entropy, traps)", () => {
    const validBase = {
      defaultSrc: "default-src 'none'",
      scriptSrc: "script-src 'self'",
      styleSrc: "style-src 'self'",
      connectSrc: "connect-src 'self'",
      objectSrc: "object-src 'none'",
      baseUri: "base-uri 'self'",
      formAction: "form-action 'self'",
      frameAncestors: "frame-ancestors 'none'",
      frameSrc: "frame-src 'none'",
    };
    const buildFrom = (overrides: Partial<typeof validBase>): string =>
      Object.values({ ...validBase, ...overrides }).join("; ");

    it("rejects Unicode whitespace and non-ASCII parser-differential tricks in validateCspHeader", () => {
      const nbspObject = validateCspHeader(
        buildFrom({ objectSrc: "object-src\u00A0'none'" }),
      );
      expect(nbspObject.valid).toBe(false);
      if (!nbspObject.valid) {
        expect(nbspObject.violations[0]?.code).toBe("MALFORMED_HEADER");
      }

      expect(
        validateCspHeader(buildFrom({ defaultSrc: "default-src\u00A0'none'" })).valid,
      ).toBe(false);
      expect(
        validateCspHeader(`\uFEFF${buildFrom({})}`).valid,
      ).toBe(false);
      expect(
        validateCspHeader(buildFrom({ scriptSrc: "script-src 'self'\u2003'none'" })).valid,
      ).toBe(false);
    });

    it("rejects comma-separated multi-policy CSP strings including comma inside connect-src URLs", () => {
      const commaInUrl = validateCspHeader(
        buildFrom({ connectSrc: "connect-src 'self' https://peer.example/a,default-src" }),
      );
      expect(commaInUrl.valid).toBe(false);
      if (!commaInUrl.valid) {
        expect(commaInUrl.violations[0]?.code).toBe("MALFORMED_HEADER");
      }

      const trailingMultiPolicy = validateCspHeader(
        `${buildFrom({})}, script-src 'unsafe-inline'`,
      );
      expect(trailingMultiPolicy.valid).toBe(false);
      if (!trailingMultiPolicy.valid) {
        expect(trailingMultiPolicy.violations[0]?.code).toBe("MALFORMED_HEADER");
      }
    });

    it("rejects mixed/uppercase unsafe directives and tokens, plus combined 'none' sources", () => {
      expect(
        validateCspHeader(buildFrom({ scriptSrc: "SCRIPT-SRC 'Self' 'UNSAFE-INLINE'" })).valid,
      ).toBe(false);
      expect(
        validateCspHeader(buildFrom({ scriptSrc: "SCRIPT-SRC 'Self' 'Unsafe-Eval'" })).valid,
      ).toBe(false);

      const upperStrict = validateCspHeader(
        "DEFAULT-SRC 'NONE'; SCRIPT-SRC 'SELF'; STYLE-SRC 'SELF'; CONNECT-SRC 'SELF'; OBJECT-SRC 'NONE'; BASE-URI 'SELF'; FORM-ACTION 'SELF'; FRAME-ANCESTORS 'NONE'; FRAME-SRC 'NONE'",
      );
      expect(upperStrict.valid).toBe(true);

      expect(
        validateCspHeader(buildFrom({ objectSrc: "object-src 'none' 'self'" })).valid,
      ).toBe(false);
      expect(
        validateCspHeader(
          buildFrom({ frameAncestors: "frame-ancestors 'none' https://evil.example" }),
        ).valid,
      ).toBe(false);
      expect(
        validateCspHeader(
          buildFrom({ connectSrc: "connect-src 'none' https://peer.example" }),
        ).valid,
      ).toBe(false);
    });

    it("blocks directive-override siblings, third-party img-src origins, and malformed CSP header nonces", () => {
      const base = buildFrom({});
      expect(validateCspHeader(`${base}; script-src-attr 'unsafe-inline'`).valid).toBe(false);
      expect(validateCspHeader(`${base}; style-src-elem 'unsafe-inline'`).valid).toBe(false);
      expect(validateCspHeader(`${base}; style-src-attr 'unsafe-inline'`).valid).toBe(false);
      expect(validateCspHeader(`${base}; worker-src blob:`).valid).toBe(false);
      expect(validateCspHeader(`${base}; child-src *`).valid).toBe(false);
      expect(validateCspHeader(`${base}; navigate-to https://evil.example`).valid).toBe(false);
      expect(
        validateCspHeader(buildFrom({ frameSrc: "frame-src https://evil.example" })).valid,
      ).toBe(false);

      // Third-party img-src origins must be rejected
      expect(validateCspHeader(`${base}; img-src https://tracker.example`).valid).toBe(false);
      expect(validateCspHeader(`${base}; img-src 'self' data:`).valid).toBe(true);

      // Malformed/short nonces in validated CSP headers
      expect(
        validateCspHeader(buildFrom({ scriptSrc: "script-src 'self' 'nonce-short'" })).valid,
      ).toBe(false);
      expect(
        validateCspHeader(
          buildFrom({ scriptSrc: "script-src 'self' 'nonce-AbCdEfGh1234567890*!'" }),
        ).valid,
      ).toBe(false);
    });

    it("keeps script-src and frame-ancestors strict in dev localhost mode and rejects getter trap on Firebase source", () => {
      const devCsp = buildStrictCspHeader({
        allowLocalhostHttp: true,
        allowedPeerOrigins: ["http://localhost:8080"],
      });
      expect(devCsp).toContain("script-src 'self'");
      expect(devCsp).toContain("frame-ancestors 'none'");
      expect(devCsp).toContain("object-src 'none'");

      expect(() =>
        buildStrictCspHeader({
          allowLocalhostHttp: true,
          allowedPeerOrigins: ["http://127.0.0.2:8080"],
        }),
      ).toThrow(CspConfigError);
      expect(() =>
        buildStrictCspHeader({
          allowLocalhostHttp: true,
          allowedPeerOrigins: ["http://0x7f000001:8080"],
        }),
      ).toThrow(CspConfigError);

      let sourceGetterCalled = false;
      const trapFirebaseOpts: Record<string, unknown> = {};
      Object.defineProperty(trapFirebaseOpts, "source", {
        enumerable: true,
        get() {
          sourceGetterCalled = true;
          return "**";
        },
      });
      expect(() =>
        buildFirebaseHostingHeaders(
          trapFirebaseOpts as Parameters<typeof buildFirebaseHostingHeaders>[0],
        ),
      ).toThrow(CspConfigError);
      expect(sourceGetterCalled).toBe(false);
    });
  });
});
