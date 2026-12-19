import { describe, expect, it, vi } from "vitest";
import {
  filterPrivateContext,
  isForbiddenSecretField,
  isPrototypePollutionKey,
  validateContextPolicy,
  type ContextFilterPolicy,
} from "./context-filter.js";

function makePolicy(entries: ContextFilterPolicy["entries"]): ContextFilterPolicy {
  return { entries };
}

describe("context-filter (sly_data allowlist enforcement)", () => {
  it("enforces default-deny without enumerating unmatched inputs (MSR-3, ST-03)", () => {
    const slyData = {
      applicant_tier: "gold",
      email: "user@example.com",
      phone: "+1-555-0100",
    };

    const emptyPolicyResult = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer.example/agents/scholarship" },
      makePolicy([]),
    );
    expect(emptyPolicyResult.ok).toBe(true);
    if (emptyPolicyResult.ok) {
      expect(emptyPolicyResult.matched).toBe(false);
      expect(emptyPolicyResult.data).toEqual({});
      expect(emptyPolicyResult.releasedFieldNames).toEqual([]);
      expect(emptyPolicyResult.strippedFieldNames).toEqual([]);
    }

    const explicitEmptyFields = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer.example/agents/scholarship" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: [] }]),
    );
    expect(explicitEmptyFields.ok).toBe(true);
    if (explicitEmptyFields.ok) {
      expect(explicitEmptyFields.matched).toBe(true);
      expect(explicitEmptyFields.data).toEqual({});
      expect(explicitEmptyFields.strippedFieldNames).toEqual([
        "applicant_tier",
        "email",
        "phone",
      ]);
    }

    // Unmatched request must not invoke ownKeys traps before rule matching
    const ownKeysSpy = vi.fn(() => ["applicant_tier"]);
    const proxyInput = new Proxy(
      { applicant_tier: "gold" },
      { ownKeys: ownKeysSpy },
    );
    const unmatchedProxy = filterPrivateContext(
      proxyInput,
      { destinationUrl: "https://unmatched.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["applicant_tier"] }]),
    );
    expect(unmatchedProxy.ok).toBe(true);
    expect(unmatchedProxy.matched).toBe(false);
    expect(ownKeysSpy).not.toHaveBeenCalled();
  });

  it("requires exact (origin, purpose, direction) matching without implicit wildcard fallback (MSR-3, ST-03)", () => {
    const slyData = {
      applicant_tier: "gold",
      eligibility_band: "band-a",
      email: "user@example.com",
      phone: "+1-555-0100",
    };

    const policy = makePolicy([
      {
        destinationUrl: "HTTPS://Peer-A.Example:443/base",
        purpose: "Check eligibility",
        direction: "to_downstream",
        allowedFields: ["applicant_tier"],
      },
      {
        destinationUrl: "https://peer-b.example",
        allowedFields: ["eligibility_band"],
      },
    ]);

    const resA = filterPrivateContext(
      slyData,
      {
        destinationUrl: "https://peer-a.example/agents/run",
        purpose: "Check eligibility",
        direction: "to_downstream",
      },
      policy,
    );
    expect(resA.ok).toBe(true);
    if (resA.ok) {
      expect(resA.origin).toBe("https://peer-a.example");
      expect(resA.data).toEqual({ applicant_tier: "gold" });
      expect(resA.releasedFieldNames).toEqual(["applicant_tier"]);
      expect(resA.strippedFieldNames).toEqual(["eligibility_band", "email", "phone"]);
    }

    // Wrong purpose, wrong direction, or omitted purpose/direction must not match
    for (const mismatchedRequest of [
      {
        destinationUrl: "https://peer-a.example/agents/run",
        purpose: "Marketing profile",
        direction: "to_downstream" as const,
      },
      {
        destinationUrl: "https://peer-a.example/agents/run",
        purpose: "Check eligibility",
        direction: "to_upstream" as const,
      },
      {
        destinationUrl: "https://peer-a.example/agents/run",
        purpose: "Check eligibility",
      },
      {
        destinationUrl: "https://peer-a.example:8443/agents/run",
        purpose: "Check eligibility",
        direction: "to_downstream" as const,
      },
    ]) {
      const mismatched = filterPrivateContext(slyData, mismatchedRequest, policy);
      expect(mismatched.ok).toBe(true);
      expect(mismatched.matched).toBe(false);
      expect(mismatched.data).toEqual({});
    }

    // Destination-only entry (omitted purpose & direction) must NOT authorize requests supplying purpose or direction
    const destOnlyExact = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer-b.example" },
      policy,
    );
    expect(destOnlyExact.ok).toBe(true);
    expect(destOnlyExact.matched).toBe(true);
    expect(destOnlyExact.data).toEqual({ eligibility_band: "band-a" });

    const destOnlyWithPurpose = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer-b.example", purpose: "Different purpose" },
      policy,
    );
    expect(destOnlyWithPurpose.ok).toBe(true);
    expect(destOnlyWithPurpose.matched).toBe(false);
    expect(destOnlyWithPurpose.data).toEqual({});

    const destOnlyWithDirection = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer-b.example", direction: "to_downstream" },
      policy,
    );
    expect(destOnlyWithDirection.ok).toBe(true);
    expect(destOnlyWithDirection.matched).toBe(false);
    expect(destOnlyWithDirection.data).toEqual({});
  });

  it("rejects wildcard '*' and glob permissions and fails closed", () => {
    const slyData = { applicant_tier: "gold", email: "user@example.com" };

    for (const badField of ["*", "user.*", "*.email", "applicant_?"]) {
      const policyRes = validateContextPolicy(
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: [badField] }]),
      );
      expect(policyRes.ok).toBe(false);
      if (!policyRes.ok) {
        expect(policyRes.error.code).toBe("WILDCARD_NOT_ALLOWED");
      }

      const filterRes = filterPrivateContext(
        slyData,
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: [badField] }]),
      );
      expect(filterRes.ok).toBe(false);
      expect(filterRes.data).toEqual({});
    }
  });

  it("rejects http_headers, credentials, and casing/numeric secret variants in policies and nested objects", () => {
    const forbiddenFields = [
      "http_headers",
      "HTTPHeaders",
      "HTTPHeaders1",
      "http__headers",
      "http_headers_map",
      "requestHeaders",
      "authHeader",
      "authorizationHeader",
      "headers",
      "authorization",
      "cookie",
      "set-cookie",
      "sessionCookie",
      "sessionCookie2",
      "x-api-key",
      "x_api_key_backup",
      "api_key",
      "apiKey",
      "apiKey1",
      "api_key_1",
      "apiKeyV2",
      "byok",
      "byokKey",
      "userByok",
      "user_byok_config",
      "userJWT",
      "userJWT1",
      "oauth_jwt_raw",
      "signingKey",
      "access_token",
      "refreshToken",
      "authToken1",
      "auth_token_dev",
      "auth_secret_dev",
      "secret2",
      "password",
      "clientSecret",
      "private_key",
      "credentials",
      "profile.http_headers",
      "profile.HTTPHeaders1",
      "profile.authToken1",
      "profile.api_key_1",
      "profile.apiKeyV2",
      "profile.auth_secret_dev",
    ];

    for (const field of forbiddenFields) {
      const res = filterPrivateContext(
        { profile: { displayName: "Ada" } },
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: [field] }]),
      );
      expect(res.ok, field).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("FORBIDDEN_SECRET_FIELD");
      }
      expect(res.data).toEqual({});
    }

    // Even when a parent nested object 'profile' is allowlisted, nested secret variants are stripped
    const nestedSecretInput = {
      http_headers: { "https://mcp.example": { Authorization: "Bearer secret" } },
      profile: {
        displayName: "Ada",
        preferredCurrency: "USD",
        HTTPHeaders: { Authorization: "Bearer nested-secret" },
        HTTPHeaders1: { Authorization: "Bearer h1" },
        http__headers: { Cookie: "sid=dup" },
        http_headers_map: { a: "secret-map" },
        requestHeaders: { "x-api-key": "k" },
        authHeader: "Bearer ah",
        authorizationHeader: "Basic aaa",
        sessionCookie: "sc=1",
        sessionCookie2: "sc=2",
        userJWT: "eyJ.abc.def",
        userJWT1: "eyJ.111.222",
        oauth_jwt_raw: "eyJ.raw",
        userByok: "sk-byok",
        user_byok_config: "sk-byok-cfg",
        signingKey: "priv-key",
        api_key_1: "sk-numbered",
        apiKey1: "sk-key1",
        apiKeyV2: "sk-keyv2",
        "x-api-key": "sk-hyphen",
        x_api_key_backup: "sk-backup",
        authToken1: "tok-auth1",
        auth_token_dev: "tok-authdev",
        auth_secret_dev: "sec-dev",
        secret2: "sec-2",
        password: "hunter2",
        nested: {
          region: "EU",
          access_token: "tok-123",
          cookie: "sid=abc",
        },
      },
    };

    const filtered = filterPrivateContext(
      nestedSecretInput,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile"] }]),
    );

    expect(filtered.ok).toBe(true);
    if (filtered.ok) {
      expect(filtered.data).toEqual({
        profile: {
          displayName: "Ada",
          preferredCurrency: "USD",
          nested: {
            region: "EU",
          },
        },
      });
      const serialized = JSON.stringify(filtered.data);
      expect(serialized).not.toContain("nested-secret");
      expect(serialized).not.toContain("eyJ.abc.def");
      expect(serialized).not.toContain("eyJ.111.222");
      expect(serialized).not.toContain("eyJ.raw");
      expect(serialized).not.toContain("sk-byok");
      expect(serialized).not.toContain("sk-numbered");
      expect(serialized).not.toContain("sk-key1");
      expect(serialized).not.toContain("sk-keyv2");
      expect(serialized).not.toContain("sk-hyphen");
      expect(serialized).not.toContain("sk-backup");
      expect(serialized).not.toContain("tok-auth1");
      expect(serialized).not.toContain("tok-authdev");
      expect(serialized).not.toContain("sec-dev");
      expect(serialized).not.toContain("sec-2");
      expect(serialized).not.toContain("priv-key");
      expect(serialized).not.toContain("hunter2");
      expect(serialized).not.toContain("tok-123");
      expect(serialized).not.toContain("sid=abc");
    }

    // Harmless fields (including bare token/headers/key terms) are NOT falsely stripped
    const benignFields = [
      "displayName",
      "applicant_tier",
      "authorName",
      "keyboardLayout",
      "monkeyType",
      "sessionCount",
      "token_count",
      "prompt_tokens",
      "max_tokens",
      "table_headers",
      "section_headers",
      "primary_key_id",
      "user_token_dev",
      "mcp_headers_map",
    ];
    for (const benign of benignFields) {
      expect(isForbiddenSecretField(benign), benign).toBe(false);
    }

    const benignData = {
      token_count: 150,
      prompt_tokens: 100,
      max_tokens: 500,
      table_headers: ["Name", "Tier"],
      section_headers: ["Overview"],
      primary_key_id: "pk_123",
      user_token_dev: "non-secret-label",
      mcp_headers_map: "ui-column-map",
    };
    const benignFiltered = filterPrivateContext(
      benignData,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: benignFields.slice(6) }]),
    );
    expect(benignFiltered.ok).toBe(true);
    if (benignFiltered.ok) {
      expect(benignFiltered.data).toEqual(benignData);
    }
  });

  it("isolates dotted nested fields and accurately reports stripped nested field names", () => {
    const slyData = {
      email: "ada@example.com",
      profile: {
        displayName: "Ada",
        ssn: "000-00-0000",
        address: {
          country: "US",
          street: "123 Private Ln",
        },
      },
    };

    const res = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer.example" },
      makePolicy([
        {
          destinationUrl: "https://peer.example",
          allowedFields: ["profile.displayName", "profile.address.country"],
        },
      ]),
    );

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.data).toEqual({
        profile: {
          displayName: "Ada",
          address: {
            country: "US",
          },
        },
      });
      expect(res.releasedFieldNames).toEqual(["profile.address.country", "profile.displayName"]);
      expect(res.strippedFieldNames).toEqual([
        "email",
        "profile.address.street",
        "profile.ssn",
      ]);
    }

    // Overlapping parent + child allowlist paths and secrets inside nested arrays
    const overlapInput = {
      profile: {
        displayName: "Ada",
        items: [{ label: "grant", apiKey: "sk-nested-array" }],
      },
    };
    const overlapRes = filterPrivateContext(
      overlapInput,
      { destinationUrl: "https://peer.example" },
      makePolicy([
        {
          destinationUrl: "https://peer.example",
          allowedFields: ["profile", "profile.displayName"],
        },
      ]),
    );
    expect(overlapRes.ok).toBe(true);
    if (overlapRes.ok) {
      expect(overlapRes.data).toEqual({
        profile: {
          displayName: "Ada",
          items: [{ label: "grant" }],
        },
      });
    }
  });

  it("protects against prototype-pollution keys and handles Object.create(null) inputs safely", () => {
    for (const protoKey of ["__proto__", "constructor", "prototype", "profile.__proto__.admin"]) {
      const res = filterPrivateContext(
        { profile: { name: "Ada" } },
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: [protoKey] }]),
      );
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("PROTOTYPE_POLLUTION_KEY");
      }
      expect(res.data).toEqual({});
    }

    // JSON.parse produces own '__proto__' property on objects; must be stripped without polluting Object.prototype
    const parsedPoison = JSON.parse(
      '{"profile":{"displayName":"Ada","__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"x":2}}}',
    ) as Record<string, unknown>;

    const res = filterPrivateContext(
      parsedPoison,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile"] }]),
    );

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.data).toEqual({ profile: { displayName: "Ada" } });
      expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
      expect(Object.prototype.hasOwnProperty.call(res.data["profile"], "__proto__")).toBe(false);
    }

    // Object.create(null) inputs work safely
    const nullProtoRoot = Object.create(null) as Record<string, unknown>;
    const nullProtoNested = Object.create(null) as Record<string, unknown>;
    nullProtoNested["tier"] = "gold";
    nullProtoNested["secret"] = "drop-me";
    nullProtoRoot["profile"] = nullProtoNested;

    const nullProtoRes = filterPrivateContext(
      nullProtoRoot,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile"] }]),
    );
    expect(nullProtoRes.ok).toBe(true);
    if (nullProtoRes.ok) {
      expect(nullProtoRes.data).toEqual({ profile: { tier: "gold" } });
    }

    // Standard Object.prototype property names (toString, valueOf) handled safely as data keys
    const protoNamedKeys = {
      profile: {
        displayName: "Ada",
        toString: "custom-label",
        valueOf: 42,
      },
    };
    const protoNamedRes = filterPrivateContext(
      protoNamedKeys,
      { destinationUrl: "https://peer.example" },
      makePolicy([
        { destinationUrl: "https://peer.example", allowedFields: ["profile.displayName"] },
      ]),
    );
    expect(protoNamedRes.ok).toBe(true);
    if (protoNamedRes.ok) {
      expect(protoNamedRes.data).toEqual({ profile: { displayName: "Ada" } });
      expect(protoNamedRes.strippedFieldNames).toEqual(["profile.toString", "profile.valueOf"]);
    }

    expect(isPrototypePollutionKey("__proto__")).toBe(true);
    expect(isPrototypePollutionKey("constructor")).toBe(true);
    expect(isPrototypePollutionKey("prototype")).toBe(true);
  });

  it("does not mutate the original input or allow output mutations to leak back", () => {
    const slyData = {
      profile: {
        displayName: "Ada",
        tags: ["student", "stem"],
      },
    };
    const originalSnapshot = JSON.stringify(slyData);

    const res = filterPrivateContext(
      slyData,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile"] }]),
    );

    expect(res.ok).toBe(true);
    if (!res.ok) {
      return;
    }

    expect(Object.isFrozen(res.data)).toBe(true);
    const clonedProfile = res.data["profile"] as { displayName: string; tags: string[] };
    expect(Object.isFrozen(clonedProfile)).toBe(true);
    expect(Object.isFrozen(clonedProfile.tags)).toBe(true);

    slyData.profile.displayName = "Modified";
    slyData.profile.tags.push("extra");

    expect(clonedProfile.displayName).toBe("Ada");
    expect(clonedProfile.tags).toEqual(["student", "stem"]);
    expect(() => {
      clonedProfile.displayName = "Tampered";
    }).toThrow(TypeError);
    expect(originalSnapshot).not.toBe(JSON.stringify(slyData));
  });

  it("leaks zero partial data on multi-field failure, ignores unrequested sibling getters, and rejects unsafe values", () => {
    // 1. Multi-field failure: first field safe, second field unsafe -> output MUST be {}
    const getterSpy = vi.fn(() => "side-effect");
    const partialTrapInput: Record<string, unknown> = {
      safeField: "public-value",
    };
    Object.defineProperty(partialTrapInput, "unsafeField", {
      enumerable: true,
      get: getterSpy,
    });

    const partialFailRes = filterPrivateContext(
      partialTrapInput,
      { destinationUrl: "https://peer.example" },
      makePolicy([
        { destinationUrl: "https://peer.example", allowedFields: ["safeField", "unsafeField"] },
      ]),
    );
    expect(partialFailRes.ok).toBe(false);
    expect(partialFailRes.data).toEqual({});
    expect(partialFailRes.releasedFieldNames).toEqual([]);
    expect(getterSpy).not.toHaveBeenCalled();

    // 2. Unrequested sibling getter is never invoked
    const siblingGetterSpy = vi.fn(() => "should-not-run");
    const siblingTrapInput: Record<string, unknown> = {
      safe: "ok",
    };
    Object.defineProperty(siblingTrapInput, "secretTrap", {
      enumerable: true,
      get: siblingGetterSpy,
    });
    const siblingRes = filterPrivateContext(
      siblingTrapInput,
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["safe"] }]),
    );
    expect(siblingRes.ok).toBe(true);
    expect(siblingRes.data).toEqual({ safe: "ok" });
    expect(siblingGetterSpy).not.toHaveBeenCalled();

    // 3. Non-enumerable property in dotted path fails closed
    const nonEnumProfile: Record<string, unknown> = {};
    Object.defineProperty(nonEnumProfile, "hidden", {
      enumerable: false,
      value: "secret",
    });
    const nonEnumRes = filterPrivateContext(
      { profile: nonEnumProfile },
      { destinationUrl: "https://peer.example" },
      makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile.hidden"] }]),
    );
    expect(nonEnumRes.ok).toBe(false);
    expect(nonEnumRes.data).toEqual({});

    // 4. Sparse arrays, NaN, Infinity, BigInt, Symbol, functions, circular objects, non-plain inputs
    const sparse: unknown[] = [1];
    sparse[2] = 3;
    expect(
      filterPrivateContext(
        { arr: sparse },
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["arr"] }]),
      ).ok,
    ).toBe(false);

    for (const unsafeValue of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      BigInt(42),
      Symbol("sym"),
      () => "fn",
      new Date(),
    ]) {
      const unsafeRes = filterPrivateContext(
        { val: unsafeValue },
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["val"] }]),
      );
      expect(unsafeRes.ok).toBe(false);
      expect(unsafeRes.data).toEqual({});
    }

    const circular: Record<string, unknown> = { name: "Ada" };
    circular["self"] = circular;
    expect(
      filterPrivateContext(
        { profile: circular },
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["profile"] }]),
      ).ok,
    ).toBe(false);

    for (const badRoot of [null, undefined, "string", 42, ["array"], new Date()]) {
      const res = filterPrivateContext(
        badRoot,
        { destinationUrl: "https://peer.example" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["a"] }]),
      );
      expect(res.ok).toBe(false);
      expect(res.data).toEqual({});
    }

    expect(
      filterPrivateContext(
        { a: 1 },
        { destinationUrl: "javascript:alert(1)" },
        makePolicy([{ destinationUrl: "https://peer.example", allowedFields: ["a"] }]),
      ).ok,
    ).toBe(false);

    expect(
      filterPrivateContext(
        { a: 1 },
        { destinationUrl: "https://peer.example" },
        makePolicy([
          { destinationUrl: "https://peer.example", allowedFields: ["a"] },
          { destinationUrl: "HTTPS://Peer.Example:443", allowedFields: ["b"] },
        ]),
      ).ok,
    ).toBe(false);
  });

  it("enforces bounded maxDepth (including dotted path prefix), maxNodes, and rejects invalid limits", () => {
    const validPolicy = makePolicy([
      { destinationUrl: "https://peer.example", allowedFields: ["a.b.c"] },
    ]);

    // Invalid limit configurations fail closed
    for (const badOptions of [
      { maxDepth: 0 },
      { maxDepth: -1 },
      { maxDepth: 65 },
      { maxDepth: 1.5 },
      { maxDepth: Number.NaN },
      { maxNodes: 0 },
      { maxNodes: -5 },
      { maxNodes: 10_001 },
      { maxNodes: 2.5 },
      { maxNodes: Number.POSITIVE_INFINITY },
    ]) {
      expect(validateContextPolicy(validPolicy, badOptions).ok).toBe(false);
      const res = filterPrivateContext(
        { a: { b: { c: "ok" } } },
        { destinationUrl: "https://peer.example" },
        validPolicy,
        badOptions,
      );
      expect(res.ok).toBe(false);
      expect(res.data).toEqual({});
    }

    // Prefix depth is counted: a.b.c has path length 3, plus 1 nested object = depth 4
    const nestedAtPrefix = { a: { b: { c: { d: "leaf" } } } };
    const depth3Fail = filterPrivateContext(
      nestedAtPrefix,
      { destinationUrl: "https://peer.example" },
      validPolicy,
      { maxDepth: 3 },
    );
    expect(depth3Fail.ok).toBe(false);
    if (!depth3Fail.ok) {
      expect(depth3Fail.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
    }
    expect(depth3Fail.data).toEqual({});

    const depth4Pass = filterPrivateContext(
      nestedAtPrefix,
      { destinationUrl: "https://peer.example" },
      validPolicy,
      { maxDepth: 4 },
    );
    expect(depth4Pass.ok).toBe(true);
    if (depth4Pass.ok) {
      expect(depth4Pass.data).toEqual({ a: { b: { c: { d: "leaf" } } } });
    }

    // Node-count budget enforcement across arrays/objects without partial data leakage
    const wideData = { safe: "ok", items: [1, 2, 3, 4, 5] };
    const nodeBudgetFail = filterPrivateContext(
      wideData,
      { destinationUrl: "https://peer.example" },
      makePolicy([
        { destinationUrl: "https://peer.example", allowedFields: ["safe", "items"] },
      ]),
      { maxNodes: 4 },
    );
    expect(nodeBudgetFail.ok).toBe(false);
    if (!nodeBudgetFail.ok) {
      expect(nodeBudgetFail.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
    }
    expect(nodeBudgetFail.data).toEqual({});

    // Traversed dotted path segments are charged to NodeBudget (a.b.c = 3 hops + leaf = 4 nodes)
    const pathBudgetFail = filterPrivateContext(
      { a: { b: { c: "val" } } },
      { destinationUrl: "https://peer.example" },
      validPolicy,
      { maxNodes: 3 },
    );
    expect(pathBudgetFail.ok).toBe(false);
    if (!pathBudgetFail.ok) {
      expect(pathBudgetFail.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
    }
    expect(pathBudgetFail.data).toEqual({});

    const pathBudgetPass = filterPrivateContext(
      { a: { b: { c: "val" } } },
      { destinationUrl: "https://peer.example" },
      validPolicy,
      { maxNodes: 4 },
    );
    expect(pathBudgetPass.ok).toBe(true);
    if (pathBudgetPass.ok) {
      expect(pathBudgetPass.data).toEqual({ a: { b: { c: "val" } } });
    }
  });

  it("supports explicit localhost HTTP only when allowLocalhostHttp is enabled in options", () => {
    const slyData = { applicant_tier: "silver" };
    const policy = makePolicy([
      { destinationUrl: "http://localhost:3000", allowedFields: ["applicant_tier"] },
    ]);

    const prodMode = filterPrivateContext(
      slyData,
      { destinationUrl: "http://localhost:3000" },
      policy,
    );
    expect(prodMode.ok).toBe(false);
    expect(prodMode.data).toEqual({});

    const devMode = filterPrivateContext(
      slyData,
      { destinationUrl: "http://localhost:3000/api" },
      policy,
      { originOptions: { allowLocalhostHttp: true } },
    );
    expect(devMode.ok).toBe(true);
    if (devMode.ok) {
      expect(devMode.data).toEqual({ applicant_tier: "silver" });
    }
  });
});
