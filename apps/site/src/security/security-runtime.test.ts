import { describe, expect, it, vi } from "vitest";
import {
  SecurityRuntimeConfigError,
  classifyWriteAction,
  createConsentManager,
  createOutboundGuard,
  createSecurityRuntime,
  createWriteGate,
  filterPrivateContext,
  parseOrigin,
  sanitizeText,
  type OutboundFetchImpl,
  type RuntimeAuditEntry,
  type WriteConfirmationViewModel,
} from "./index.js";

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("security-runtime unified choke point & barrel export", () => {
  const TEST_BYOK = "sk-proj-RuntimeByokSecretKey1234567890";
  const TEST_PEER_ORIGIN = "https://peer.example";
  const TEST_AGENT_ID = "agent-scholar-1";

  it("exports all 7 security module APIs cleanly via index.ts barrel", () => {
    expect(typeof createSecurityRuntime).toBe("function");
    expect(typeof parseOrigin).toBe("function");
    expect(typeof createConsentManager).toBe("function");
    expect(typeof filterPrivateContext).toBe("function");
    expect(typeof createOutboundGuard).toBe("function");
    expect(typeof sanitizeText).toBe("function");
    expect(typeof createWriteGate).toBe("function");
    expect(typeof classifyWriteAction).toBe("function");
  });

  it("blocks unconsented dispatchPeerCall before writePresenter/fetchImpl and enforces writePresenter despite bypass flags (ST-09)", async () => {
    const presenterSpy = vi.fn(async () => ({ approved: false }));
    const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({ ok: true }));

    const runtime = createSecurityRuntime({
      writePresenter: presenterSpy,
      fetchImpl: fetchSpy,
    });

    const unconsented = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/search`,
      method: "GET",
      actionType: "read",
      purpose: "Search scholarships",
    });

    expect(unconsented.ok).toBe(false);
    if (!unconsented.ok) {
      expect(unconsented.error.code).toBe("CONSENT_DENIED");
    }
    expect(presenterSpy).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();

    // Even after granting consent, untrusted bypass flags cannot skip writePresenter.
    const grantRes = runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Submit form",
      capabilities: ["write"],
    });
    expect(grantRes.ok).toBe(true);

    const writeDenied = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/submit`,
      method: "POST",
      actionType: "submit",
      purpose: "Submit form",
      body: { item: "application" },
      skipConfirmation: true,
      preApproved: true,
      isReadOnly: true,
    });

    expect(writeDenied.ok).toBe(false);
    if (!writeDenied.ok) {
      expect(writeDenied.error.code).toBe("WRITE_CONFIRMATION_DENIED");
    }
    expect(presenterSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("enforces maxDelegationDepth, delegationChain cycle detection, and maxTotalDispatches before fetchImpl (ST-10 / ST-22)", async () => {
    const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({ ok: true }));
    const runtime = createSecurityRuntime({
      writePresenter: async () => ({ approved: true }),
      fetchImpl: fetchSpy,
      maxDelegationDepth: 2,
      maxTotalDispatches: 2,
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Read info",
      capabilities: ["read"],
    });

    const tooDeep = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/info`,
      method: "GET",
      actionType: "read",
      purpose: "Read info",
      delegationDepth: 3,
    });
    expect(tooDeep.ok).toBe(false);
    if (!tooDeep.ok) {
      expect(tooDeep.error.code).toBe("DELEGATION_DEPTH_EXCEEDED");
    }

    const originCycle = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/info`,
      method: "GET",
      actionType: "read",
      purpose: "Read info",
      delegationDepth: 1,
      delegationChain: [`${TEST_PEER_ORIGIN}:443/prev`],
    });
    expect(originCycle.ok).toBe(false);
    if (!originCycle.ok) {
      expect(originCycle.error.code).toBe("DELEGATION_CYCLE_DETECTED");
    }

    const agentCycle = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/info`,
      method: "GET",
      actionType: "read",
      purpose: "Read info",
      delegationDepth: 1,
      delegationChain: [{ agentId: TEST_AGENT_ID }],
    });
    expect(agentCycle.ok).toBe(false);
    if (!agentCycle.ok) {
      expect(agentCycle.error.code).toBe("DELEGATION_CYCLE_DETECTED");
    }

    // Consume the 2 allowed dispatches
    expect(
      (
        await runtime.dispatchPeerCall({
          agentId: TEST_AGENT_ID,
          origin: TEST_PEER_ORIGIN,
          targetUrl: `${TEST_PEER_ORIGIN}/info`,
          method: "GET",
          actionType: "read",
          purpose: "Read info",
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await runtime.dispatchPeerCall({
          agentId: TEST_AGENT_ID,
          origin: TEST_PEER_ORIGIN,
          targetUrl: `${TEST_PEER_ORIGIN}/info`,
          method: "GET",
          actionType: "read",
          purpose: "Read info",
        })
      ).ok,
    ).toBe(true);

    const budgetExceeded = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/info`,
      method: "GET",
      actionType: "read",
      purpose: "Read info",
    });
    expect(budgetExceeded.ok).toBe(false);
    if (!budgetExceeded.ok) {
      expect(budgetExceeded.error.code).toBe("DISPATCH_BUDGET_EXCEEDED");
    }
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(runtime.getDispatchCount()).toBe(2);
  });

  it("executes end-to-end read call filtering sly_data and forcing credentials:'omit' with sanitized audit log", async () => {
    const auditEvents: RuntimeAuditEntry[] = [];
    let seenFetchInit: RequestInit | undefined;

    const runtime = createSecurityRuntime({
      writePresenter: async () => ({ approved: true }),
      llmProviders: [{ originUrl: "https://api.openai.com", apiKey: TEST_BYOK }],
      contextPolicy: {
        entries: [
          {
            destinationUrl: TEST_PEER_ORIGIN,
            purpose: "Read user tier",
            direction: "to_downstream",
            allowedFields: ["name"],
          },
        ],
      },
      onAuditEvent: (evt) => auditEvents.push(evt),
      fetchImpl: async (_url, init) => {
        seenFetchInit = init;
        return makeJsonResponse({ result: "ok" });
      },
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Read user tier",
      capabilities: ["read"],
      fields: ["name"],
    });

    const res = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/profile`,
      method: "GET",
      actionType: "read",
      purpose: "Read user tier",
      slyData: {
        name: "Alice",
        email: "alice@example.com",
        phone: "+1-555-010-9999",
        http_headers: { Authorization: `Bearer ${TEST_BYOK}` },
      },
    });

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.filteredSlyData).toEqual({ name: "Alice" });
    }
    expect(seenFetchInit?.credentials).toBe("omit");
    expect(seenFetchInit?.redirect).toBe("manual");

    const auditJson = JSON.stringify(runtime.getAuditLog());
    expect(auditJson).not.toContain("alice@example.com");
    expect(auditJson).not.toContain("555-010-9999");
    expect(auditJson).not.toContain(TEST_BYOK);
    expect(auditEvents.length).toBeGreaterThan(0);
  });

  it("executes end-to-end write call through context-filter, sanitized writeGate viewModel, and fetchPeer", async () => {
    let seenViewModel: WriteConfirmationViewModel | undefined;
    let seenBody: string | undefined;

    const runtime = createSecurityRuntime({
      registeredByokKeys: [TEST_BYOK],
      contextPolicy: {
        entries: [
          {
            destinationUrl: TEST_PEER_ORIGIN,
            purpose: "Submit application",
            direction: "to_downstream",
            allowedFields: ["applicant_tier"],
          },
        ],
      },
      writePresenter: async (vm) => {
        seenViewModel = vm;
        return { approved: true };
      },
      fetchImpl: async (_url, init) => {
        seenBody = init?.body as string;
        return makeJsonResponse({ submitted: true });
      },
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Submit application",
      capabilities: ["write"],
      fields: ["applicant_tier"],
    });

    const writeRes = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/apply`,
      method: "POST",
      actionType: "submit",
      purpose: "Submit application",
      peerSummary: `<script>xss</script> leak=${TEST_BYOK}`,
      body: { programId: "stem-2026" },
      slyData: {
        applicant_tier: "gold",
        secret_token: "must-be-stripped",
        http_headers: { Cookie: "sid=1" },
      },
    });

    expect(writeRes.ok).toBe(true);
    if (writeRes.ok) {
      expect(writeRes.filteredSlyData).toEqual({ applicant_tier: "gold" });
      expect(writeRes.approvalSnapshotDigest).toMatch(/^[0-9a-f]{64}$/);
    }

    expect(seenViewModel).toBeDefined();
    if (seenViewModel) {
      const vmJson = JSON.stringify(seenViewModel);
      expect(vmJson).not.toContain("<script");
      expect(vmJson).not.toContain(TEST_BYOK);
      expect(vmJson).not.toContain("must-be-stripped");
      expect(vmJson).toContain("&lt;script&gt;");
    }

    expect(seenBody).toBeDefined();
    const parsedSent = JSON.parse(seenBody!) as Record<string, unknown>;
    expect(parsedSent).toEqual({
      programId: "stem-2026",
      sly_data: { applicant_tier: "gold" },
    });

    // Attempting to smuggle raw sly_data directly in body is blocked.
    const smuggleRes = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/apply`,
      method: "POST",
      actionType: "submit",
      purpose: "Submit application",
      body: { sly_data: { secret: "raw" } },
    });
    expect(smuggleRes.ok).toBe(false);
    if (!smuggleRes.ok) {
      expect(smuggleRes.error.code).toBe("CONTEXT_FILTER_DENIED");
    }
  });

  it("aborts in-flight write confirmations and fetches when revokeByOrigin or revokeAll runs (ST-14)", async () => {
    let signalPromptEntered!: () => void;
    const promptEntered = new Promise<void>((r) => {
      signalPromptEntered = r;
    });
    let resolvePrompt!: (d: { approved: boolean }) => void;
    const fetchSpy = vi.fn<OutboundFetchImpl>(async () => makeJsonResponse({ ok: true }));

    const runtime = createSecurityRuntime({
      writePresenter: () =>
        new Promise((resolve) => {
          resolvePrompt = resolve;
          signalPromptEntered();
        }),
      fetchImpl: fetchSpy,
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Write item",
      capabilities: ["write"],
    });

    const pendingWrite = runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/item`,
      method: "POST",
      actionType: "create",
      purpose: "Write item",
      body: { id: 1 },
    });

    await promptEntered;
    const rev = runtime.revokeByOrigin(TEST_PEER_ORIGIN);
    expect(rev.abortedExecutions).toBe(1);
    resolvePrompt({ approved: true });

    const res = await pendingWrite;
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(["ABORTED", "CONSENT_DENIED"]).toContain(res.error.code);
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // Also test aborting an in-flight fetch via revokeAll
    let signalFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((r) => {
      signalFetchStarted = r;
    });
    let capturedAbortSignal: AbortSignal | undefined;
    let resolveFetch!: (resp: Response) => void;

    const runtime2 = createSecurityRuntime({
      writePresenter: async () => ({ approved: true }),
      fetchImpl: (_url, init) =>
        new Promise((resolve) => {
          capturedAbortSignal = init?.signal ?? undefined;
          resolveFetch = resolve;
          signalFetchStarted();
        }),
    });
    runtime2.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Fetch item",
      capabilities: ["read"],
    });

    const pendingFetch = runtime2.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/item`,
      method: "GET",
      actionType: "read",
      purpose: "Fetch item",
    });

    await fetchStarted;
    expect(capturedAbortSignal?.aborted).toBe(false);
    runtime2.revokeAll();
    expect(capturedAbortSignal?.aborted).toBe(true);
    resolveFetch(makeJsonResponse({ late: true }));

    const fetchRes = await pendingFetch;
    expect(fetchRes.ok).toBe(false);
    if (!fetchRes.ok) {
      expect(fetchRes.error.code).toBe("ABORTED");
    }
  });

  it("blocks cross-origin redirects, isolates BYOK keys to pinned LLM origins, and scans export bundles (ST-02 / ST-04 / ST-12)", async () => {
    const llmCalls: Array<{ url: string; headers: Record<string, string> }> = [];
    const runtime = createSecurityRuntime({
      writePresenter: async () => ({ approved: true }),
      llmProviders: [{ originUrl: "https://api.openai.com", apiKey: TEST_BYOK }],
      fetchImpl: async (url, init) => {
        if (url.startsWith(TEST_PEER_ORIGIN)) {
          return new Response(null, {
            status: 302,
            headers: { location: "https://attacker.example/steal" },
          });
        }
        llmCalls.push({ url, headers: { ...(init?.headers as Record<string, string>) } });
        return makeJsonResponse({ completion: "ok" });
      },
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Fetch peer",
      capabilities: ["read"],
    });

    // ST-02: cross-origin redirect blocked
    const redirRes = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/start`,
      method: "GET",
      actionType: "read",
      purpose: "Fetch peer",
    });
    expect(redirRes.ok).toBe(false);
    if (!redirRes.ok) {
      expect(redirRes.error.code).toBe("OUTBOUND_GUARD_BLOCKED");
      expect(redirRes.error.reason).toBe("REDIRECT_ORIGIN_CHANGED");
    }

    // ST-04: pinned LLM call succeeds with BYOK header, unpinned LLM call fails, zero BYOK in audit log
    expect(runtime.pinnedLlmOrigins).toEqual(["https://api.openai.com"]);
    const llmOk = await runtime.dispatchLlmCall({
      agentId: TEST_AGENT_ID,
      origin: "https://api.openai.com",
      targetUrl: "https://api.openai.com/v1/chat/completions",
      body: { model: "gpt-4o" },
    });
    expect(llmOk.ok).toBe(true);
    expect(llmCalls[0]?.headers["authorization"]).toBe(`Bearer ${TEST_BYOK}`);

    const llmBlocked = await runtime.dispatchLlmCall({
      agentId: TEST_AGENT_ID,
      origin: "https://api.openai.com.evil.com",
      targetUrl: "https://api.openai.com.evil.com/v1/chat/completions",
      body: { model: "gpt-4o" },
    });
    expect(llmBlocked.ok).toBe(false);
    if (!llmBlocked.ok) {
      expect(llmBlocked.error.code).toBe("OUTBOUND_GUARD_BLOCKED");
    }

    // ST-12: scanExportBundle catches registered BYOK key automatically
    const cleanBundle = runtime.scanExportBundle([
      { path: "agent-manifest.json", content: '{"networks":[]}' },
    ]);
    expect(cleanBundle).toEqual({ safe: true, scannedFiles: 1 });

    const dirtyBundle = runtime.scanExportBundle([
      { path: "config.txt", content: `key=${encodeURIComponent(TEST_BYOK)}` },
    ]);
    expect(dirtyBundle.safe).toBe(false);
    if (!dirtyBundle.safe) {
      expect(dirtyBundle.findings[0]?.code).toBe("REGISTERED_SECRET_DETECTED");
    }

    expect(JSON.stringify(runtime.getAuditLog())).not.toContain(TEST_BYOK);
  });

  it("handles manifest drift invalidation, bounded audit ring buffer, audit sink failures, and dispose (ST-16)", async () => {
    const runtime = createSecurityRuntime({
      writePresenter: async () => ({ approved: true }),
      maxAuditEntries: 3,
      onAuditEvent: () => {
        throw new Error("Audit UI error must not break runtime");
      },
      fetchImpl: async () => makeJsonResponse({ ok: true }),
    });

    runtime.grantConsent({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      purpose: "Fetch v1",
      capabilities: ["read"],
      manifestFingerprint: "v1-hash",
    });

    expect(
      (
        await runtime.dispatchPeerCall({
          agentId: TEST_AGENT_ID,
          origin: TEST_PEER_ORIGIN,
          targetUrl: `${TEST_PEER_ORIGIN}/api`,
          method: "GET",
          actionType: "read",
          purpose: "Fetch v1",
          manifestFingerprint: "v1-hash",
        })
      ).ok,
    ).toBe(true);

    // Passing mutated manifest v2 detects drift and blocks
    const driftRes = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/api`,
      method: "GET",
      actionType: "read",
      purpose: "Fetch v1",
      manifestFingerprint: "v2-hash",
    });
    expect(driftRes.ok).toBe(false);
    if (!driftRes.ok) {
      expect(driftRes.error.code).toBe("MANIFEST_DRIFT_DETECTED");
    }

    expect(runtime.invalidateManifest(TEST_AGENT_ID, "v3-hash").consentRevokedIds).toEqual([]);
    expect(runtime.getAuditLog().length).toBeLessThanOrEqual(3);

    runtime.dispose();
    const afterDispose = await runtime.dispatchPeerCall({
      agentId: TEST_AGENT_ID,
      origin: TEST_PEER_ORIGIN,
      targetUrl: `${TEST_PEER_ORIGIN}/api`,
      method: "GET",
      actionType: "read",
      purpose: "Fetch v1",
    });
    expect(afterDispose.ok).toBe(false);
    if (!afterDispose.ok) {
      expect(afterDispose.error.code).toBe("RUNTIME_DISPOSED");
    }

    expect(() =>
      createSecurityRuntime({
        writePresenter: null as unknown as () => { approved: boolean },
      }),
    ).toThrow(SecurityRuntimeConfigError);
  });

  describe("audit regressions (sly_data smuggling, delegation, concurrency, disposal, traps)", () => {
    it("blocks sly_data smuggling across body shapes including GET without calling fetch", async () => {
      const fetchCalls: string[] = [];
      const fetchImpl: OutboundFetchImpl = async (input) => {
        fetchCalls.push(String(input));
        return new Response("{}", { status: 200 });
      };
      const presenterCalls: number[] = [];

      const runtime = createSecurityRuntime({
        writePresenter: () => {
          presenterCalls.push(1);
          return { approved: true };
        },
        fetchImpl,
      });

      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "Peer sync",
        capabilities: ["read", "write"],
        fields: ["name"],
        lifetime: "session",
      });

      const smuggledBodies: Array<Parameters<typeof runtime.dispatchPeerCall>[0]["body"]> = [
        { slyData: { email: "alice@example.com" } },
        { SLY_DATA: { email: "alice@example.com" } },
        { nested: { sly_data: { email: "alice@example.com" } } },
        '{"sly_data":{"email":"alice@example.com"}}',
        new URLSearchParams([["sly_data", "leaked"]]),
        new TextEncoder().encode('{"SLY_DATA":{"token":"secret"}}'),
      ];

      for (const body of smuggledBodies) {
        const res = await runtime.dispatchPeerCall({
          agentId: TEST_AGENT_ID,
          origin: TEST_PEER_ORIGIN,
          targetUrl: `${TEST_PEER_ORIGIN}/sync`,
          method: "POST",
          actionType: "submit",
          purpose: "Peer sync",
          capabilities: ["write"],
          body,
        });
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("CONTEXT_FILTER_DENIED");
        }
      }

      const getRes = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/sync`,
        method: "GET",
        actionType: "read",
        purpose: "Peer sync",
        capabilities: ["read"],
        body: { slyData: { email: "alice@example.com" } },
      });
      expect(getRes.ok).toBe(false);
      if (!getRes.ok) {
        expect(getRes.error.code).toBe("CONTEXT_FILTER_DENIED");
      }

      expect(fetchCalls).toHaveLength(0);
      expect(presenterCalls).toHaveLength(0);
    });

    it("enforces dual-gate intersection when contextPolicy allows a field not in consent grant", async () => {
      const fetchCalls: string[] = [];
      const runtime = createSecurityRuntime({
        writePresenter: () => ({ approved: true }),
        fetchImpl: async (input) => {
          fetchCalls.push(String(input));
          return new Response("{}", { status: 200 });
        },
        contextPolicy: {
          entries: [
            {
              destinationUrl: TEST_PEER_ORIGIN,
              purpose: "Peer sync",
              direction: "to_downstream",
              allowedFields: ["name"],
            },
          ],
        },
      });

      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "Peer sync",
        capabilities: ["write"],
        fields: [],
        lifetime: "session",
      });

      const res = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/sync`,
        method: "POST",
        actionType: "submit",
        purpose: "Peer sync",
        capabilities: ["write"],
        slyData: { name: "Alice" },
      });

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("CONSENT_DENIED");
      }
      expect(fetchCalls).toHaveLength(0);
    });

    it("rejects delegation depth mismatch, case-variant agentId cycles, hop getter traps, and invalid URL hops", async () => {
      const runtime = createSecurityRuntime({
        writePresenter: () => ({ approved: true }),
        fetchImpl: async () => new Response("{}", { status: 200 }),
      });

      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "Fetch",
        capabilities: ["read"],
        fields: [],
        lifetime: "session",
      });

      const depthMismatch = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/data`,
        method: "GET",
        actionType: "read",
        purpose: "Fetch",
        delegationDepth: 0,
        delegationChain: ["agent-a", "agent-b"],
      });
      expect(depthMismatch.ok).toBe(false);
      if (!depthMismatch.ok) {
        expect(depthMismatch.error.code).toBe("INVALID_REQUEST");
      }

      const caseCycle = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/data`,
        method: "GET",
        actionType: "read",
        purpose: "Fetch",
        delegationDepth: 1,
        delegationChain: ["AGENT-SCHOLAR-1"],
      });
      expect(caseCycle.ok).toBe(false);
      if (!caseCycle.ok) {
        expect(caseCycle.error.code).toBe("DELEGATION_CYCLE_DETECTED");
      }

      let hopGetterCalled = false;
      const trapHop: Record<string, unknown> = {};
      Object.defineProperty(trapHop, "origin", {
        enumerable: true,
        get() {
          hopGetterCalled = true;
          return "https://other.example";
        },
      });
      const hopTrapRes = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/data`,
        method: "GET",
        actionType: "read",
        purpose: "Fetch",
        delegationDepth: 1,
        delegationChain: [trapHop as { origin?: string; agentId?: string }],
      });
      expect(hopTrapRes.ok).toBe(false);
      if (!hopTrapRes.ok) {
        expect(hopTrapRes.error.code).toBe("INVALID_REQUEST");
      }
      expect(hopGetterCalled).toBe(false);

      const userinfoHopRes = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/data`,
        method: "GET",
        actionType: "read",
        purpose: "Fetch",
        delegationDepth: 1,
        delegationChain: ["https://user:pass@other.example"],
      });
      expect(userinfoHopRes.ok).toBe(false);
      if (!userinfoHopRes.ok) {
        expect(userinfoHopRes.error.code).toBe("INVALID_REQUEST");
      }
    });

    it("enforces maxTotalDispatches atomically across concurrent Promise.all bursts", async () => {
      let releaseFetch!: () => void;
      const gate = new Promise<void>((resolve) => {
        releaseFetch = resolve;
      });
      const runtime = createSecurityRuntime({
        maxTotalDispatches: 2,
        writePresenter: () => ({ approved: true }),
        fetchImpl: async () => {
          await gate;
          return new Response("ok", { status: 200 });
        },
      });

      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "Burst test",
        capabilities: ["read"],
        fields: [],
        lifetime: "session",
      });

      const makeReq = () =>
        runtime.dispatchPeerCall({
          agentId: TEST_AGENT_ID,
          origin: TEST_PEER_ORIGIN,
          targetUrl: `${TEST_PEER_ORIGIN}/burst`,
          method: "GET",
          actionType: "read",
          purpose: "Burst test",
        });

      const pending = Promise.all([makeReq(), makeReq(), makeReq(), makeReq()]);
      releaseFetch();
      const results = await pending;

      expect(runtime.getDispatchCount()).toBe(2);
      expect(results.filter((r) => r.ok)).toHaveLength(2);
      const denied = results.filter((r) => !r.ok);
      expect(denied).toHaveLength(2);
      for (const item of denied) {
        if (!item.ok) {
          expect(item.error.code).toBe("DISPATCH_BUDGET_EXCEEDED");
        }
      }
    });

    it("aborts in-flight dispatchLlmCall and fails closed when runtime.dispose() is called", async () => {
      let enteredFetch!: () => void;
      const fetchStarted = new Promise<void>((resolve) => {
        enteredFetch = resolve;
      });
      let finishFetch!: () => void;
      const fetchDone = new Promise<void>((resolve) => {
        finishFetch = resolve;
      });
      let observedAborted = false;

      const runtime = createSecurityRuntime({
        writePresenter: () => ({ approved: true }),
        llmProviders: [{ originUrl: "https://api.openai.com", apiKey: TEST_BYOK }],
        fetchImpl: async (_input, init) => {
          enteredFetch();
          await fetchDone;
          observedAborted = Boolean(init?.signal?.aborted);
          return new Response("{}", { status: 200 });
        },
      });

      const callPromise = runtime.dispatchLlmCall({
        origin: "https://api.openai.com",
        targetUrl: "https://api.openai.com/v1/responses",
        agentId: TEST_AGENT_ID,
        method: "POST",
        body: { input: "hi" },
      });

      await fetchStarted;
      runtime.dispose();
      finishFetch();

      const res = await callPromise;
      expect(observedAborted).toBe(true);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("RUNTIME_DISPOSED");
      }
    });

    it("rejects getter traps without invocation, freezes & HTML-escapes audit log, snapshots headers, and gates GET with write capability", async () => {
      const observedHeaders: Array<[string, string]> = [];
      let releasePresenter!: () => void;
      const presenterWait = new Promise<void>((resolve) => {
        releasePresenter = resolve;
      });
      const presenterCallReasons: string[] = [];

      const runtime = createSecurityRuntime({
        writePresenter: async (vm) => {
          presenterCallReasons.push(vm.runtimeVerified.purpose);
          if (vm.runtimeVerified.purpose.includes("mutate-headers")) {
            await presenterWait;
          }
          return { approved: true };
        },
        llmProviders: [{ originUrl: "https://api.openai.com", apiKey: TEST_BYOK }],
        fetchImpl: async (_input, init) => {
          new Headers(init?.headers).forEach((v, k) => {
            observedHeaders.push([k, v]);
          });
          return new Response("{}", { status: 200 });
        },
      });

      let grantGetterInvoked = false;
      const grantTrap: Record<string, unknown> = {
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        capabilities: ["read"],
        fields: [],
        lifetime: "session",
      };
      Object.defineProperty(grantTrap, "purpose", {
        enumerable: true,
        get() {
          grantGetterInvoked = true;
          return "Trap";
        },
      });
      const grantTrapRes = runtime.grantConsent(
        grantTrap as unknown as Parameters<typeof runtime.grantConsent>[0],
      );
      expect(grantTrapRes.ok).toBe(false);
      if (!grantTrapRes.ok) {
        expect(grantTrapRes.error.code).toBe("INVALID_REQUEST");
      }
      expect(grantGetterInvoked).toBe(false);

      let peerGetterInvoked = false;
      const peerTrap: Record<string, unknown> = {
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/a`,
        method: "GET",
        actionType: "read",
      };
      Object.defineProperty(peerTrap, "purpose", {
        enumerable: true,
        get() {
          peerGetterInvoked = true;
          return "Trap";
        },
      });
      const peerTrapRes = await runtime.dispatchPeerCall(
        peerTrap as unknown as Parameters<typeof runtime.dispatchPeerCall>[0],
      );
      expect(peerTrapRes.ok).toBe(false);
      if (!peerTrapRes.ok) {
        expect(peerTrapRes.error.code).toBe("INVALID_REQUEST");
      }
      expect(peerGetterInvoked).toBe(false);

      let llmGetterInvoked = false;
      const llmTrap: Record<string, unknown> = {
        origin: "https://api.openai.com",
        targetUrl: "https://api.openai.com/v1/responses",
        agentId: TEST_AGENT_ID,
      };
      Object.defineProperty(llmTrap, "method", {
        enumerable: true,
        get() {
          llmGetterInvoked = true;
          return "POST";
        },
      });
      const llmTrapRes = await runtime.dispatchLlmCall(
        llmTrap as unknown as Parameters<typeof runtime.dispatchLlmCall>[0],
      );
      expect(llmTrapRes.ok).toBe(false);
      if (!llmTrapRes.ok) {
        expect(llmTrapRes.error.code).toBe("INVALID_REQUEST");
      }
      expect(llmGetterInvoked).toBe(false);

      // HTML/XSS in purpose & agentId must be escaped in frozen audit entries.
      const xssPurpose = "<script>alert(1)</script>";
      const xssAgent = "agent-<img src=x>";
      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: xssAgent,
        purpose: xssPurpose,
        capabilities: ["read"],
        fields: [],
        lifetime: "session",
      });
      await runtime.dispatchPeerCall({
        agentId: xssAgent,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/xss-audit`,
        method: "GET",
        actionType: "read",
        purpose: xssPurpose,
      });

      const auditLog = runtime.getAuditLog();
      expect(Object.isFrozen(auditLog)).toBe(true);
      expect(auditLog.length).toBeGreaterThan(0);
      for (const entry of auditLog) {
        expect(Object.isFrozen(entry)).toBe(true);
      }
      const serializedAudit = JSON.stringify(auditLog);
      expect(serializedAudit).not.toContain("<script");
      expect(serializedAudit).not.toContain("<img");
      expect(serializedAudit).toContain("&lt;script&gt;");
      expect(serializedAudit).toContain("&lt;img src=x&gt;");

      // Caller mutating headers during writePresenter await must not affect outbound headers.
      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "mutate-headers",
        capabilities: ["write"],
        fields: [],
        lifetime: "session",
      });

      const callerHeaders: Record<string, string> = { accept: "application/json" };
      const writePromise = runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/submit`,
        method: "POST",
        actionType: "submit",
        purpose: "mutate-headers",
        capabilities: ["write"],
        headers: callerHeaders,
      });

      callerHeaders["x-injected"] = "evil";
      callerHeaders["accept"] = "text/plain";
      releasePresenter();

      const writeRes = await writePromise;
      expect(writeRes.ok).toBe(true);
      expect(observedHeaders).toEqual([["accept", "application/json"]]);

      // GET + actionType "read" paired with capabilities: ["write"] must trigger writePresenter.
      runtime.grantConsent({
        origin: TEST_PEER_ORIGIN,
        agentId: TEST_AGENT_ID,
        purpose: "read-with-write-cap",
        capabilities: ["write"],
        fields: [],
        lifetime: "session",
      });
      const capWriteRes = await runtime.dispatchPeerCall({
        agentId: TEST_AGENT_ID,
        origin: TEST_PEER_ORIGIN,
        targetUrl: `${TEST_PEER_ORIGIN}/read-cap`,
        method: "GET",
        actionType: "read",
        purpose: "read-with-write-cap",
        capabilities: ["write"],
      });
      expect(capWriteRes.ok).toBe(true);
      expect(presenterCallReasons.some((r) => r === "read-with-write-cap")).toBe(true);
    });
  });
});
