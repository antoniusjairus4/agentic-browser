import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ConsentValidationError,
  createConsentManager,
  type ConsentAuditEvent,
  type ConsentDecision,
  type ConsentScope,
} from "./consent.js";

function makeScope(overrides: Partial<ConsentScope> = {}): ConsentScope {
  return {
    agentId: "agent-alpha",
    destinationUrl: "https://api.example.com/v1/resource",
    purpose: "Fetch product metadata",
    capabilities: ["net:read"],
    fields: ["displayName"],
    manifestFingerprint: "manifest-v1",
    policyVersion: 1,
    ...overrides,
  };
}

function makeApproveDecision(
  scope: ConsentScope,
  overrides: Partial<Extract<ConsentDecision, { decision: "approve" }>> = {},
): Extract<ConsentDecision, { decision: "approve" }> {
  return {
    decision: "approve",
    approvedCapabilities: [...scope.capabilities],
    approvedFields: [...scope.fields],
    lifetime: "session",
    ...overrides,
  };
}

describe("consent manager", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  describe("baseline threat-model controls", () => {
    it("enforces destination + purpose binding and exact origin matching (ST-01, ST-02, ST-21)", () => {
      const manager = createConsentManager({
        originOptions: { allowLocalhostHttp: true },
      });
      const scope = makeScope({
        destinationUrl: "HTTPS://Api.Example.com:443/items",
        purpose: "Read catalog",
      });

      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
      manager.recordDecision(scope, makeApproveDecision(scope));

      // Same exact normalized origin + same purpose succeeds
      const exactMatch = manager.checkConsent(
        makeScope({
          destinationUrl: "https://api.example.com/other-path",
          purpose: "Read catalog",
        }),
      );
      expect(exactMatch.allowed).toBe(true);

      // Different scheme, port, subdomain, purpose, or agent fails closed
      expect(
        manager.checkConsent(
          makeScope({
            destinationUrl: "https://api.example.com:8443/items",
            purpose: "Read catalog",
          }),
        ),
      ).toEqual({ allowed: false, reason: "missing" });

      expect(
        manager.checkConsent(
          makeScope({
            destinationUrl: "https://other.example.com/items",
            purpose: "Read catalog",
          }),
        ),
      ).toEqual({ allowed: false, reason: "missing" });

      expect(
        manager.checkConsent(
          makeScope({
            destinationUrl: "https://api.example.com/items",
            purpose: "Submit order",
          }),
        ),
      ).toEqual({ allowed: false, reason: "missing" });

      expect(
        manager.checkConsent(
          makeScope({
            agentId: "agent-beta",
            destinationUrl: "https://api.example.com/items",
            purpose: "Read catalog",
          }),
        ),
      ).toEqual({ allowed: false, reason: "missing" });
    });

    it("supports default-deny empty fields and rejects wildcards (ST-03)", () => {
      const manager = createConsentManager();
      const zeroFieldScope = makeScope({ fields: [] });

      manager.recordDecision(zeroFieldScope, makeApproveDecision(zeroFieldScope));
      expect(manager.checkConsent(zeroFieldScope).allowed).toBe(true);

      const wildcardResult = manager.checkConsent(makeScope({ fields: ["*"] }));
      expect(wildcardResult.allowed).toBe(false);
      if (!wildcardResult.allowed) {
        expect(wildcardResult.reason).toBe("invalid-scope");
      }

      const unapprovedFieldCheck = manager.checkConsent(makeScope({ fields: ["email"] }));
      expect(unapprovedFieldCheck.allowed).toBe(false);
      if (!unapprovedFieldCheck.allowed) {
        expect(unapprovedFieldCheck.reason).toBe("insufficient-scope");
        expect(unapprovedFieldCheck.missingFields).toEqual(["email"]);
      }
    });

    it("revokes active grants and aborts deferred async executions mid-run (ST-14)", async () => {
      const manager = createConsentManager();
      const scope = makeScope();
      manager.recordDecision(scope, makeApproveDecision(scope));

      const start = manager.beginExecution(scope);
      expect(start.ok).toBe(true);
      if (!start.ok) {
        return;
      }

      expect(start.handle.recheck()).toEqual({ ok: true });
      expect(start.handle.signal.aborted).toBe(false);

      const revoked = manager.revoke({ type: "agent", agentId: scope.agentId });
      expect(revoked.revokedGrantIds).toEqual([start.handle.grant.grantId]);
      expect(revoked.abortedExecutionCount).toBe(1);

      expect(start.handle.signal.aborted).toBe(true);
      expect(start.handle.recheck()).toEqual({ ok: false, reason: "revoked" });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });

      start.handle.complete();
      expect(start.handle.recheck()).toEqual({ ok: false, reason: "completed" });
    });
  });

  describe("partial consent and execution separation", () => {
    it("stores only approved subset without mutating caller scope and rejects silent downgrade in runAuthorized", async () => {
      const manager = createConsentManager();
      const originalScope = makeScope({
        capabilities: ["net:read", "action:write"],
        fields: ["displayName", "email"],
      });

      const decisionResult = await manager.requestConsent(originalScope, () => ({
        decision: "approve",
        approvedCapabilities: ["net:read"],
        approvedFields: ["displayName"],
        lifetime: "session",
      }));

      expect(decisionResult.granted).toBe(true);
      if (decisionResult.granted && decisionResult.partial) {
        expect(decisionResult.approvedScope.capabilities).toEqual(["net:read"]);
        expect(decisionResult.approvedScope.fields).toEqual(["displayName"]);
        expect(decisionResult.missingCapabilities).toEqual(["action:write"]);
        expect(decisionResult.missingFields).toEqual(["email"]);
      } else {
        throw new Error("Expected partial grant result.");
      }

      // Caller scope remains unmutated, and checking original full scope fails
      expect(originalScope.capabilities).toEqual(["net:read", "action:write"]);
      expect(originalScope.fields).toEqual(["displayName", "email"]);
      const fullCheck = manager.checkConsent(originalScope);
      expect(fullCheck.allowed).toBe(false);
      if (!fullCheck.allowed) {
        expect(fullCheck.reason).toBe("insufficient-scope");
      }

      // runAuthorized does NOT silently execute with reduced permissions
      const callbackSpy = vi.fn();
      const freshScope = makeScope({
        purpose: "Separate partial flow",
        capabilities: ["net:read", "action:write"],
        fields: ["displayName", "email"],
      });

      const partialRun = await manager.runAuthorized(
        freshScope,
        {
          promptFn: () => ({
            decision: "approve",
            approvedCapabilities: ["net:read"],
            approvedFields: ["displayName"],
            lifetime: "session",
          }),
        },
        callbackSpy,
      );

      expect(callbackSpy).not.toHaveBeenCalled();
      expect(partialRun.ok).toBe(false);
      if (!partialRun.ok) {
        expect(partialRun.reason).toBe("partial-consent");
        expect(partialRun.approvedScope?.capabilities).toEqual(["net:read"]);
        expect(partialRun.approvedScope?.fields).toEqual(["displayName"]);
      }

      // Runtime constructs a narrowed scope and re-runs authorization cleanly
      const narrowedScope = makeScope({
        purpose: "Separate partial flow",
        capabilities: [...(partialRun.ok ? [] : partialRun.approvedScope?.capabilities ?? [])],
        fields: [...(partialRun.ok ? [] : partialRun.approvedScope?.fields ?? [])],
      });
      const narrowedRun = await manager.runAuthorized(narrowedScope, {}, (handle) => {
        expect(handle.authorizedScope.capabilities).toEqual(["net:read"]);
        expect(handle.authorizedScope.fields).toEqual(["displayName"]);
        return "ok-narrowed";
      });

      expect(narrowedRun.ok).toBe(true);
      if (narrowedRun.ok) {
        expect(narrowedRun.value).toBe("ok-narrowed");
      }
    });
  });

  describe("manifest drift, policy drift, and invalidateManifest", () => {
    it("detects v1 -> v2 manifest drift on same or new origin as manifest-changed and aborts active executions (ST-16)", () => {
      const events: ConsentAuditEvent[] = [];
      const manager = createConsentManager({ auditSink: (e) => events.push(e) });
      const v1Scope = makeScope({
        destinationUrl: "https://origin-a.example/data",
        manifestFingerprint: "opaque-v1",
      });

      manager.recordDecision(v1Scope, makeApproveDecision(v1Scope));
      const exec = manager.beginExecution(v1Scope);
      expect(exec.ok).toBe(true);
      if (!exec.ok) {
        return;
      }

      // Check on a newly added origin under v2 still finds v1 grant for agent and reports manifest-changed
      const v2NewOriginCheck = manager.checkConsent(
        makeScope({
          destinationUrl: "https://origin-b.example/data",
          manifestFingerprint: "opaque-v2",
        }),
      );

      expect(v2NewOriginCheck.allowed).toBe(false);
      if (!v2NewOriginCheck.allowed) {
        expect(v2NewOriginCheck.reason).toBe("manifest-changed");
        expect(v2NewOriginCheck.previousFingerprints).toEqual(["opaque-v1"]);
        expect(v2NewOriginCheck.invalidatedGrantIds).toEqual([exec.handle.grant.grantId]);
      }

      expect(exec.handle.signal.aborted).toBe(true);
      expect(exec.handle.recheck()).toEqual({ ok: false, reason: "manifest-changed" });
      expect(events.some((e) => e.type === "manifest-changed")).toBe(true);
    });

    it("detects manifest drift on active consumed once grants via checkConsent() and invalidateManifest()", () => {
      const manager = createConsentManager();
      const v1Scope = makeScope({ manifestFingerprint: "manifest-v1" });

      // Sub-case A: checkConsent() detects drift for active consumed once grant
      manager.recordDecision(v1Scope, makeApproveDecision(v1Scope, { lifetime: "once" }));
      const execA = manager.beginExecution(v1Scope);
      expect(execA.ok).toBe(true);
      if (!execA.ok) {
        return;
      }

      const driftCheck = manager.checkConsent(makeScope({ manifestFingerprint: "manifest-v2" }));
      expect(driftCheck.allowed).toBe(false);
      if (!driftCheck.allowed) {
        expect(driftCheck.reason).toBe("manifest-changed");
      }
      expect(execA.handle.signal.aborted).toBe(true);
      expect(execA.handle.recheck()).toEqual({ ok: false, reason: "manifest-changed" });
      expect(manager.beginExecution(v1Scope).ok).toBe(false);
      execA.handle.complete();

      // Sub-case B: invalidateManifest() detects drift for active consumed once grant
      manager.recordDecision(v1Scope, makeApproveDecision(v1Scope, { lifetime: "once" }));
      const execB = manager.beginExecution(v1Scope);
      expect(execB.ok).toBe(true);
      if (!execB.ok) {
        return;
      }

      const inv = manager.invalidateManifest(v1Scope.agentId, "manifest-v2");
      expect(inv.ok).toBe(true);
      expect(inv.reason).toBe("manifest-changed");
      expect(inv.abortedExecutionCount).toBe(1);
      expect(execB.handle.signal.aborted).toBe(true);
      expect(execB.handle.recheck()).toEqual({ ok: false, reason: "manifest-changed" });
      expect(manager.beginExecution(v1Scope).ok).toBe(false);
    });

    it("detects policy-version drift on active consumed once grants and enforces manifest precedence over policy", () => {
      const events: ConsentAuditEvent[] = [];
      const manager = createConsentManager({ auditSink: (e) => events.push(e) });
      const v1p1Scope = makeScope({ manifestFingerprint: "manifest-v1", policyVersion: 1 });

      // Policy-only drift on active consumed once grant
      manager.recordDecision(v1p1Scope, makeApproveDecision(v1p1Scope, { lifetime: "once" }));
      const execPolicy = manager.beginExecution(v1p1Scope);
      expect(execPolicy.ok).toBe(true);
      if (!execPolicy.ok) {
        return;
      }

      const policyCheck = manager.checkConsent(
        makeScope({ manifestFingerprint: "manifest-v1", policyVersion: 2 }),
      );
      expect(policyCheck.allowed).toBe(false);
      if (!policyCheck.allowed) {
        expect(policyCheck.reason).toBe("policy-changed");
        expect(policyCheck.invalidatedGrantIds).toEqual([execPolicy.handle.grant.grantId]);
      }
      expect(execPolicy.handle.signal.aborted).toBe(true);
      expect(execPolicy.handle.recheck()).toEqual({ ok: false, reason: "policy-changed" });
      expect(events.some((e) => e.type === "policy-changed")).toBe(true);
      expect(manager.beginExecution(v1p1Scope).ok).toBe(false);
      expect(
        manager.beginExecution(makeScope({ manifestFingerprint: "manifest-v1", policyVersion: 2 }))
          .ok,
      ).toBe(false);
      execPolicy.handle.complete();

      // Combined manifest + policy drift: manifest-changed takes deterministic precedence
      manager.recordDecision(v1p1Scope, makeApproveDecision(v1p1Scope, { lifetime: "once" }));
      const execBoth = manager.beginExecution(v1p1Scope);
      expect(execBoth.ok).toBe(true);
      if (!execBoth.ok) {
        return;
      }

      const bothCheck = manager.checkConsent(
        makeScope({ manifestFingerprint: "manifest-v2", policyVersion: 2 }),
      );
      expect(bothCheck.allowed).toBe(false);
      if (!bothCheck.allowed) {
        expect(bothCheck.reason).toBe("manifest-changed");
      }
      expect(execBoth.handle.signal.aborted).toBe(true);
      expect(execBoth.handle.recheck()).toEqual({ ok: false, reason: "manifest-changed" });
    });

    it("fails closed in invalidateManifest() when fingerprint is missing or invalid and maps recheck to invalid-fingerprint", () => {
      const manager = createConsentManager();
      const scopeA = makeScope({ agentId: "agent-a", manifestFingerprint: "v1" });
      const scopeB = makeScope({ agentId: "agent-b", manifestFingerprint: "v1" });

      manager.recordDecision(scopeA, makeApproveDecision(scopeA));
      manager.recordDecision(scopeB, makeApproveDecision(scopeB));

      const execA = manager.beginExecution(scopeA);
      expect(execA.ok).toBe(true);
      if (!execA.ok) {
        return;
      }
      expect(execA.handle.recheck()).toEqual({ ok: true });

      const inv = manager.invalidateManifest("agent-a");
      expect(inv.ok).toBe(false);
      expect(inv.reason).toBe("invalid-fingerprint");
      expect(inv.invalidatedGrantIds).toEqual([execA.handle.grant.grantId]);
      expect(inv.abortedExecutionCount).toBe(1);

      expect(execA.handle.signal.aborted).toBe(true);
      expect(execA.handle.recheck()).toEqual({ ok: false, reason: "invalid-fingerprint" });
      expect(manager.checkConsent(scopeA)).toEqual({ allowed: false, reason: "missing" });
      expect(manager.beginExecution(scopeA).ok).toBe(false);

      // Blank fingerprint also fails closed
      manager.recordDecision(scopeA, makeApproveDecision(scopeA));
      const blankInv = manager.invalidateManifest("agent-a", "   ");
      expect(blankInv.ok).toBe(false);
      expect(blankInv.reason).toBe("invalid-fingerprint");
      expect(manager.checkConsent(scopeA)).toEqual({ allowed: false, reason: "missing" });

      // Other agents remain unaffected
      expect(manager.checkConsent(scopeB).allowed).toBe(true);
    });

    it("does not independently trigger drift for completed once, expired, or previously revoked grants", () => {
      let currentTime = 1_000;
      const manager = createConsentManager({ now: () => currentTime });

      // Completed once grant
      const onceScope = makeScope({ manifestFingerprint: "v1", policyVersion: 1 });
      manager.recordDecision(onceScope, makeApproveDecision(onceScope, { lifetime: "once" }));
      const exec = manager.beginExecution(onceScope);
      expect(exec.ok).toBe(true);
      if (exec.ok) {
        exec.handle.complete();
      }
      expect(
        manager.checkConsent(makeScope({ manifestFingerprint: "v2", policyVersion: 2 })),
      ).toEqual({ allowed: false, reason: "missing" });

      // Previously revoked grant
      const sessionScope = makeScope({ manifestFingerprint: "v1", policyVersion: 1 });
      manager.recordDecision(sessionScope, makeApproveDecision(sessionScope));
      manager.revoke({ type: "agent", agentId: sessionScope.agentId });
      expect(
        manager.checkConsent(makeScope({ manifestFingerprint: "v2", policyVersion: 2 })),
      ).toEqual({ allowed: false, reason: "missing" });
      expect(manager.invalidateManifest(sessionScope.agentId, "v2").reason).toBe("unchanged");

      // Expired grant
      manager.recordDecision(
        sessionScope,
        makeApproveDecision(sessionScope, { lifetime: "session", ttlMs: 500 }),
      );
      currentTime += 600;
      expect(
        manager.checkConsent(makeScope({ manifestFingerprint: "v2", policyVersion: 2 })),
      ).toEqual({ allowed: false, reason: "missing" });
    });
  });

  describe("invalid scopes, invalid decisions, and complete-scope denial caching", () => {
    it("rejects invalid scopes and invalid decisions without storing grants or denials", async () => {
      const manager = createConsentManager();
      const validScope = makeScope({
        capabilities: ["net:read"],
        fields: ["displayName"],
      });

      const invalidScopes: ConsentScope[] = [
        makeScope({ agentId: "   " }),
        makeScope({ purpose: "" }),
        makeScope({ destinationUrl: "javascript:alert(1)" }),
        makeScope({ destinationUrl: "http://remote.example/api" }),
        makeScope({ capabilities: [] }),
        makeScope({ capabilities: ["*"] }),
        makeScope({ fields: ["*"] }),
        makeScope({ manifestFingerprint: "  " }),
        makeScope({ policyVersion: 0 }),
      ];

      for (const badScope of invalidScopes) {
        const check = manager.checkConsent(badScope);
        expect(check.allowed).toBe(false);
        if (!check.allowed) {
          expect(check.reason).toBe("invalid-scope");
        }
        expect(() => manager.recordDecision(badScope, makeApproveDecision(validScope))).toThrow(
          ConsentValidationError,
        );
      }

      const invalidDecisions: ConsentDecision[] = [
        {
          decision: "approve",
          approvedCapabilities: [],
          approvedFields: [],
          lifetime: "session",
        },
        {
          decision: "approve",
          approvedCapabilities: ["action:write"],
          approvedFields: [],
          lifetime: "session",
        },
        {
          decision: "approve",
          approvedCapabilities: ["net:read"],
          approvedFields: ["ssn"],
          lifetime: "session",
        },
        {
          decision: "approve",
          approvedCapabilities: ["net:read"],
          approvedFields: ["displayName"],
          lifetime: "once",
          ttlMs: 1_000,
        },
        {
          decision: "approve",
          approvedCapabilities: ["net:read"],
          approvedFields: ["displayName"],
          lifetime: "session",
          ttlMs: 0,
        },
        {
          decision: "deny",
          ttlMs: -5,
        },
      ];

      for (const badDecision of invalidDecisions) {
        expect(() => manager.recordDecision(validScope, badDecision)).toThrow(
          ConsentValidationError,
        );
      }

      // Nothing invalid was stored
      expect(manager.checkConsent(validScope)).toEqual({ allowed: false, reason: "missing" });
    });

    it("matches cached denials only on complete 7-part scope", async () => {
      const manager = createConsentManager();
      const baseScope = makeScope({
        capabilities: ["net:read", "action:write"],
        fields: ["displayName", "email"],
        manifestFingerprint: "v1",
        policyVersion: 1,
      });

      const promptSpy = vi.fn(
        (): ConsentDecision => ({
          decision: "deny",
          cacheDenial: true,
        }),
      );

      const first = await manager.requestConsent(baseScope, promptSpy);
      expect(first).toEqual({ granted: false, reason: "denied", cached: true });
      expect(promptSpy).toHaveBeenCalledTimes(1);

      // Identical retry hits denial cache without prompting
      expect(manager.checkConsent(baseScope)).toEqual({ allowed: false, reason: "denied-cached" });
      const second = await manager.requestConsent(baseScope, promptSpy);
      expect(second).toEqual({ granted: false, reason: "denied-cached", cached: true });
      expect(promptSpy).toHaveBeenCalledTimes(1);

      // Changing any scope dimension misses denial cache and prompts again
      await manager.requestConsent(makeScope({ ...baseScope, capabilities: ["net:read"] }), promptSpy);
      expect(promptSpy).toHaveBeenCalledTimes(2);

      await manager.requestConsent(makeScope({ ...baseScope, fields: ["displayName"] }), promptSpy);
      expect(promptSpy).toHaveBeenCalledTimes(3);

      await manager.requestConsent(
        makeScope({ ...baseScope, manifestFingerprint: "v2" }),
        promptSpy,
      );
      expect(promptSpy).toHaveBeenCalledTimes(4);

      await manager.requestConsent(makeScope({ ...baseScope, policyVersion: 2 }), promptSpy);
      expect(promptSpy).toHaveBeenCalledTimes(5);
    });
  });

  describe("one-time grant concurrency, ownership, parent cancellation, and prompt races", () => {
    it("consumes once grants atomically at dispatch, blocks concurrent reuse, and never refunds on error", async () => {
      const manager = createConsentManager();
      const scope = makeScope();
      manager.recordDecision(scope, makeApproveDecision(scope, { lifetime: "once" }));

      let releaseFirst: () => void = () => {};
      const firstGate = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });

      const run1Promise = manager.runAuthorized(scope, {}, async (handle) => {
        expect(handle.recheck()).toEqual({ ok: true });
        await firstGate;
        expect(handle.recheck()).toEqual({ ok: true });
        throw new Error("downstream failure");
      });

      const run2Result = await manager.runAuthorized(scope, {}, () => "should-not-run");
      expect(run2Result.ok).toBe(false);
      if (!run2Result.ok) {
        expect(run2Result.reason).toBe("missing");
      }

      releaseFirst();
      await expect(run1Promise).rejects.toThrow("downstream failure");

      // Failed once execution does not refund the grant
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
    });

    it("respects parent AbortSignal without burning once grants and detaches listeners on complete()", () => {
      const manager = createConsentManager();
      const scope = makeScope();
      manager.recordDecision(scope, makeApproveDecision(scope, { lifetime: "once" }));

      const preAborted = new AbortController();
      preAborted.abort("cancel-early");

      const abortedStart = manager.beginExecution(scope, { signal: preAborted.signal });
      expect(abortedStart).toEqual({ ok: false, reason: "aborted" });

      // Pre-aborted call did NOT consume the once grant
      const parentController = new AbortController();
      const removeSpy = vi.spyOn(parentController.signal, "removeEventListener");

      const started = manager.beginExecution(scope, { signal: parentController.signal });
      expect(started.ok).toBe(true);
      if (!started.ok) {
        return;
      }
      started.handle.complete();
      expect(removeSpy).toHaveBeenCalledTimes(1);

      // Mid-execution parent abort propagates to handle.signal and recheck()
      manager.recordDecision(scope, makeApproveDecision(scope, { lifetime: "session" }));
      const liveParent = new AbortController();
      const liveExec = manager.beginExecution(scope, { signal: liveParent.signal });
      expect(liveExec.ok).toBe(true);
      if (!liveExec.ok) {
        return;
      }

      liveParent.abort();
      expect(liveExec.handle.signal.aborted).toBe(true);
      expect(liveExec.handle.recheck()).toEqual({ ok: false, reason: "aborted" });
    });

    it("discards pending prompt decisions if clearSession() or dispose() runs while promptFn is awaiting", async () => {
      const manager = createConsentManager();
      const scope = makeScope();

      let resolvePrompt: (value: ConsentDecision) => void = () => {};
      const pendingDecision = manager.requestConsent(
        scope,
        () =>
          new Promise<ConsentDecision>((resolve) => {
            resolvePrompt = resolve;
          }),
      );

      manager.clearSession();
      resolvePrompt(makeApproveDecision(scope));

      const result = await pendingDecision;
      expect(result).toEqual({ granted: false, reason: "session-cleared", cached: false });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });

      // Same protection for dispose()
      let resolveSecond: (value: ConsentDecision) => void = () => {};
      const pendingSecond = manager.requestConsent(
        scope,
        () =>
          new Promise<ConsentDecision>((resolve) => {
            resolveSecond = resolve;
          }),
      );
      manager.dispose();
      resolveSecond(makeApproveDecision(scope));

      expect(await pendingSecond).toEqual({
        granted: false,
        reason: "session-cleared",
        cached: false,
      });
    });

    it("handles prompt dismissal and prompt rejection without storing grants or cached denials", async () => {
      const manager = createConsentManager();
      const scope = makeScope();

      const dismissed = await manager.requestConsent(scope, () => null);
      expect(dismissed).toEqual({ granted: false, reason: "denied", cached: false });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });

      const failed = await manager.requestConsent(scope, async () => {
        throw new Error("UI closed unexpectedly");
      });
      expect(failed.granted).toBe(false);
      if (!failed.granted) {
        expect(failed.reason).toBe("prompt-failed");
      }
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
    });
  });

  describe("frozen public snapshots, session expiry, and audit sanitization", () => {
    it("returns deeply frozen public grant snapshots that cannot mutate internal manager state (ST-09)", () => {
      const manager = createConsentManager();
      const scope = makeScope({ capabilities: ["net:read"], fields: ["displayName"] });
      manager.recordDecision(scope, makeApproveDecision(scope));

      const check = manager.checkConsent(scope);
      expect(check.allowed).toBe(true);
      if (!check.allowed) {
        return;
      }

      expect(Object.isFrozen(check.grant)).toBe(true);
      expect(Object.isFrozen(check.grant.capabilities)).toBe(true);
      expect(Object.isFrozen(check.grant.fields)).toBe(true);

      expect(() => {
        (check.grant.capabilities as string[]).push("action:write");
      }).toThrow(TypeError);

      // Saved snapshot cannot authorize after revocation
      manager.revoke({ type: "grant", grantId: check.grant.grantId });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
    });

    it("keeps session grants without ttlMs active across time advances until session clear, while expiring ttlMs grants", () => {
      vi.useFakeTimers();
      let currentTime = 10_000;
      const events: ConsentAuditEvent[] = [];
      const manager = createConsentManager({
        now: () => currentTime,
        auditSink: (e) => events.push(e),
      });

      const persistentSessionScope = makeScope({ purpose: "No TTL session grant" });
      manager.recordDecision(
        persistentSessionScope,
        makeApproveDecision(persistentSessionScope, { lifetime: "session" }),
      );

      currentTime += 72 * 60 * 60 * 1000;
      vi.advanceTimersByTime(60_000);
      expect(manager.checkConsent(persistentSessionScope).allowed).toBe(true);

      // Session grant WITH ttlMs expires via timer + synchronous clock check
      const ttlScope = makeScope({ purpose: "Short TTL grant" });
      manager.recordDecision(
        ttlScope,
        makeApproveDecision(ttlScope, { lifetime: "session", ttlMs: 5_000 }),
      );
      const activeExec = manager.beginExecution(ttlScope);
      expect(activeExec.ok).toBe(true);
      if (!activeExec.ok) {
        return;
      }

      currentTime += 5_000;
      vi.advanceTimersByTime(5_000);

      expect(activeExec.handle.signal.aborted).toBe(true);
      expect(activeExec.handle.recheck()).toEqual({ ok: false, reason: "expired" });
      expect(manager.checkConsent(ttlScope)).toEqual({ allowed: false, reason: "expired" });
      expect(manager.checkConsent(makeScope({ purpose: "Never granted" }))).toEqual({
        allowed: false,
        reason: "missing",
      });
      expect(events.some((e) => e.type === "grant-expired")).toBe(true);
    });

    it("emits sanitized audit metadata only and isolates auditSink failures (MSR-6)", () => {
      const recorded: ConsentAuditEvent[] = [];
      const manager = createConsentManager({
        auditSink: (event) => {
          recorded.push(event);
          throw new Error("Telemetry sink failure");
        },
      });

      const scope = makeScope({
        fields: ["displayName", "email"],
      });
      manager.recordDecision(scope, makeApproveDecision(scope));
      const exec = manager.beginExecution(scope);
      expect(exec.ok).toBe(true);
      if (!exec.ok) {
        return;
      }

      // Throwing sink did not stop revocation or abort
      const rev = manager.revoke({ type: "agent", agentId: scope.agentId });
      expect(rev.abortedExecutionCount).toBe(1);
      expect(exec.handle.signal.aborted).toBe(true);

      const grantEvent = recorded.find((e) => e.type === "consent-granted");
      expect(grantEvent).toBeDefined();
      expect(grantEvent?.fieldNames).toEqual(["displayName", "email"]);
      expect(JSON.stringify(recorded)).not.toContain("Bearer");
      expect(JSON.stringify(recorded)).not.toContain("sk-");
    });

    it("never forwards secret-like decision.reason, clearSession reason, or purpose strings into audit events", () => {
      const recorded: ConsentAuditEvent[] = [];
      const manager = createConsentManager({
        auditSink: (event) => recorded.push(event),
      });

      const sensitivePurpose = "Send Authorization: Bearer secret-jwt-token and Cookie: sid=xyz";
      const scope = makeScope({ purpose: sensitivePurpose });

      manager.recordDecision(scope, {
        decision: "deny",
        cacheDenial: true,
        reason: "sk-live-api-key-98765 Authorization: Basic dXNlcjpwYXNz",
      });
      manager.clearSession("sk-clear-secret-token");

      const serialized = JSON.stringify(recorded);
      expect(serialized).not.toContain("sk-live-api-key-98765");
      expect(serialized).not.toContain("sk-clear-secret-token");
      expect(serialized).not.toContain("Authorization");
      expect(serialized).not.toContain("secret-jwt-token");
      expect(serialized).not.toContain("sid=xyz");
      expect(serialized).not.toContain("dXNlcjpwYXNz");

      const deniedEvent = recorded.find((e) => e.type === "consent-denied");
      expect(deniedEvent?.reason).toBe("cached");
      const clearedEvent = recorded.find((e) => e.type === "session-cleared");
      expect(clearedEvent?.reason).toBe("session-cleared");
    });
  });

  describe("post-callback recheck, superseded expired grants, TTL config, and adversarial coverage", () => {
    it("fails closed in runAuthorized() when callback ignores AbortSignal and resolves after revocation, drift, or parent abort", async () => {
      // 1. Revocation mid-callback
      const managerRevoke = createConsentManager();
      const scope = makeScope();
      managerRevoke.recordDecision(scope, makeApproveDecision(scope));

      const revokeResult = await managerRevoke.runAuthorized(scope, {}, async (handle) => {
        managerRevoke.revoke({ type: "agent", agentId: scope.agentId });
        expect(handle.signal.aborted).toBe(true);
        return "ignored-abort-value";
      });
      expect(revokeResult).toEqual({ ok: false, reason: "revoked" });

      // 2. Manifest drift mid-callback
      const managerManifest = createConsentManager();
      managerManifest.recordDecision(scope, makeApproveDecision(scope));

      const manifestResult = await managerManifest.runAuthorized(scope, {}, async (handle) => {
        managerManifest.checkConsent(makeScope({ manifestFingerprint: "manifest-v2" }));
        expect(handle.signal.aborted).toBe(true);
        return "ignored-manifest-drift";
      });
      expect(manifestResult).toEqual({ ok: false, reason: "manifest-changed" });

      // 3. Policy drift mid-callback
      const managerPolicy = createConsentManager();
      managerPolicy.recordDecision(scope, makeApproveDecision(scope));

      const policyResult = await managerPolicy.runAuthorized(scope, {}, async (handle) => {
        managerPolicy.checkConsent(makeScope({ policyVersion: 2 }));
        expect(handle.signal.aborted).toBe(true);
        return "ignored-policy-drift";
      });
      expect(policyResult).toEqual({ ok: false, reason: "policy-changed" });

      // 4. Parent AbortSignal cancellation mid-callback
      const managerParent = createConsentManager();
      managerParent.recordDecision(scope, makeApproveDecision(scope));
      const parentController = new AbortController();

      const parentResult = await managerParent.runAuthorized(
        scope,
        { signal: parentController.signal },
        async (handle) => {
          parentController.abort();
          expect(handle.signal.aborted).toBe(true);
          return "ignored-parent-abort";
        },
      );
      expect(parentResult).toEqual({ ok: false, reason: "aborted" });
    });

    it("returns missing rather than expired when a newer grant supersedes an expired grant and is revoked or consumed", () => {
      let currentTime = 1_000;
      const manager = createConsentManager({ now: () => currentTime });
      const scope = makeScope();

      // Grant 1 expires
      manager.recordDecision(
        scope,
        makeApproveDecision(scope, { lifetime: "session", ttlMs: 500 }),
      );
      currentTime += 600;
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "expired" });

      // Grant 2 supersedes Grant 1, then is revoked
      manager.recordDecision(scope, makeApproveDecision(scope, { lifetime: "session" }));
      manager.revoke({ type: "agent", agentId: scope.agentId });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });

      // Grant 3 expires, Grant 4 (once) supersedes and is consumed
      manager.recordDecision(
        scope,
        makeApproveDecision(scope, { lifetime: "session", ttlMs: 500 }),
      );
      currentTime += 600;
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "expired" });

      manager.recordDecision(scope, makeApproveDecision(scope, { lifetime: "once" }));
      const exec = manager.beginExecution(scope);
      expect(exec.ok).toBe(true);
      if (exec.ok) {
        exec.handle.complete();
      }
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
    });

    it("validates TTL configuration, avoids 32-bit setTimeout overflow, and enforces synchronous expiry before timer fires", () => {
      for (const badTtl of [0, -100, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(() => createConsentManager({ maxSessionTtlMs: badTtl })).toThrow(
          ConsentValidationError,
        );
        expect(() => createConsentManager({ defaultDenialTtlMs: badTtl })).toThrow(
          ConsentValidationError,
        );
      }

      // Large valid TTL > 2^31 - 1 (~24.85 days) does not overflow setTimeout to 1ms
      vi.useFakeTimers();
      let currentTime = 100_000;
      const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
      const maxTtlMs = 45 * 24 * 60 * 60 * 1000;
      const manager = createConsentManager({
        maxSessionTtlMs: maxTtlMs,
        now: () => currentTime,
      });

      const longScope = makeScope({ purpose: "Long TTL grant" });
      manager.recordDecision(
        longScope,
        makeApproveDecision(longScope, { lifetime: "session", ttlMs: thirtyDaysMs }),
      );

      // Verify 1ms advance does NOT trigger premature overflow expiry
      currentTime += 100;
      vi.advanceTimersByTime(100);
      expect(manager.checkConsent(longScope).allowed).toBe(true);

      // Advance first clamped chunk (2_147_483_647 ms): still valid and re-armed for remainder
      const maxChunk = 2_147_483_647;
      currentTime += maxChunk - 100;
      vi.advanceTimersByTime(maxChunk - 100);
      expect(manager.checkConsent(longScope).allowed).toBe(true);

      // Advance remaining duration to reach 30 days: expires cleanly via chained timer
      const remaining = thirtyDaysMs - maxChunk;
      currentTime += remaining;
      vi.advanceTimersByTime(remaining);
      expect(manager.checkConsent(longScope)).toEqual({ allowed: false, reason: "expired" });

      // Synchronous expiry via injected clock BEFORE timer fires
      const syncScope = makeScope({ purpose: "Sync expiry before timer" });
      manager.recordDecision(
        syncScope,
        makeApproveDecision(syncScope, { lifetime: "session", ttlMs: 10_000 }),
      );
      const syncExec = manager.beginExecution(syncScope);
      expect(syncExec.ok).toBe(true);
      if (!syncExec.ok) {
        return;
      }

      currentTime += 10_000;
      // Do NOT advance fake timers; clock jump alone must enforce expiry synchronously
      expect(syncExec.handle.recheck()).toEqual({ ok: false, reason: "expired" });
      expect(syncExec.handle.signal.aborted).toBe(true);
      expect(manager.checkConsent(syncScope)).toEqual({ allowed: false, reason: "expired" });

      // Reject ttlMs exceeding maxSessionTtlMs
      expect(() =>
        manager.recordDecision(
          syncScope,
          makeApproveDecision(syncScope, { lifetime: "session", ttlMs: maxTtlMs + 1 }),
        ),
      ).toThrow(ConsentValidationError);
    });

    it("supports origin revocation normalization and rejects invalid revoke origins", () => {
      const manager = createConsentManager();
      const scopeA = makeScope({ destinationUrl: "https://api.example.com/v1" });
      const scopeB = makeScope({ destinationUrl: "https://other.example.com/v1" });

      manager.recordDecision(scopeA, makeApproveDecision(scopeA));
      manager.recordDecision(scopeB, makeApproveDecision(scopeB));

      const rev = manager.revoke({ type: "origin", origin: "HTTPS://Api.Example.COM:443/path" });
      expect(rev.revokedGrantIds.length).toBe(1);
      expect(manager.checkConsent(scopeA)).toEqual({ allowed: false, reason: "missing" });
      expect(manager.checkConsent(scopeB).allowed).toBe(true);

      expect(() =>
        manager.revoke({ type: "origin", origin: "javascript:alert(1)" }),
      ).toThrow(ConsentValidationError);
    });

    it("aborts active beginExecution() handles on clearSession() and handles requestConsent() parent abort mid-prompt", async () => {
      const manager = createConsentManager();
      const scope = makeScope();
      manager.recordDecision(scope, makeApproveDecision(scope));

      const exec = manager.beginExecution(scope);
      expect(exec.ok).toBe(true);
      if (!exec.ok) {
        return;
      }

      manager.clearSession();
      expect(exec.handle.signal.aborted).toBe(true);
      expect(exec.handle.recheck()).toEqual({ ok: false, reason: "session-cleared" });

      // requestConsent cancelled by parent signal while promptFn is pending
      const parent = new AbortController();
      let resolvePrompt: (d: ConsentDecision) => void = () => {};
      const pending = manager.requestConsent(
        scope,
        () =>
          new Promise<ConsentDecision>((resolve) => {
            resolvePrompt = resolve;
          }),
        { signal: parent.signal },
      );

      parent.abort();
      resolvePrompt(makeApproveDecision(scope));
      expect(await pending).toEqual({ granted: false, reason: "aborted", cached: false });
      expect(manager.checkConsent(scope)).toEqual({ allowed: false, reason: "missing" });
    });

    it("respects promptOnMissing: false and short-circuits cached denials in runAuthorized()", async () => {
      const manager = createConsentManager();
      const scope = makeScope();
      const promptSpy = vi.fn(() => makeApproveDecision(scope));
      const fnSpy = vi.fn(() => "done");

      const noPromptRes = await manager.runAuthorized(
        scope,
        { promptOnMissing: false, promptFn: promptSpy },
        fnSpy,
      );
      expect(noPromptRes).toEqual({ ok: false, reason: "missing" });
      expect(promptSpy).not.toHaveBeenCalled();
      expect(fnSpy).not.toHaveBeenCalled();

      // Cached denial short-circuits runAuthorized without invoking prompt or callback
      manager.recordDecision(scope, { decision: "deny", cacheDenial: true });
      const cachedRes = await manager.runAuthorized(scope, { promptFn: promptSpy }, fnSpy);
      expect(cachedRes).toEqual({ ok: false, reason: "denied-cached" });
      expect(promptSpy).not.toHaveBeenCalled();
      expect(fnSpy).not.toHaveBeenCalled();
    });

    it("enforces validateScope() directly, rejects recordDecision() after dispose(), and catches session policy drift and downgrade", () => {
      const manager = createConsentManager();
      const valid = manager.validateScope(makeScope({ destinationUrl: "HTTPS://Api.Example.COM:443" }));
      expect(valid.ok).toBe(true);
      if (valid.ok) {
        expect(valid.scope.origin).toBe("https://api.example.com");
      }

      const invalid = manager.validateScope(makeScope({ destinationUrl: "http://evil.example" }));
      expect(invalid.ok).toBe(false);

      // Active session-grant policy drift (1 -> 2) aborts active session execution
      const v1 = makeScope({ policyVersion: 1 });
      manager.recordDecision(v1, makeApproveDecision(v1, { lifetime: "session" }));
      const execV1 = manager.beginExecution(v1);
      expect(execV1.ok).toBe(true);
      if (!execV1.ok) {
        return;
      }

      expect(manager.checkConsent(makeScope({ policyVersion: 2 }))).toMatchObject({
        allowed: false,
        reason: "policy-changed",
      });
      expect(execV1.handle.signal.aborted).toBe(true);
      expect(execV1.handle.recheck()).toEqual({ ok: false, reason: "policy-changed" });

      // Session-grant policy-version downgrade (2 -> 1) is also detected as policy-changed
      const v2 = makeScope({ policyVersion: 2 });
      manager.recordDecision(v2, makeApproveDecision(v2, { lifetime: "session" }));
      const downgrade = manager.checkConsent(makeScope({ policyVersion: 1 }));
      expect(downgrade.allowed).toBe(false);
      if (!downgrade.allowed) {
        expect(downgrade.reason).toBe("policy-changed");
      }

      // recordDecision after dispose throws MANAGER_DISPOSED
      manager.dispose();
      expect(() => manager.recordDecision(v2, makeApproveDecision(v2))).toThrow(
        ConsentValidationError,
      );
      try {
        manager.recordDecision(v2, makeApproveDecision(v2));
      } catch (err) {
        expect(err).toBeInstanceOf(ConsentValidationError);
        expect((err as ConsentValidationError).code).toBe("MANAGER_DISPOSED");
      }
    });
  });
});
