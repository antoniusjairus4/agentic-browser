import { describe, expect, it, vi } from "vitest";
import {
  WriteGateConfigError,
  classifyWriteAction,
  createWriteGate,
  type WriteActionProposal,
  type WriteConfirmationViewModel,
} from "./write-gate.js";

function makeProposal(overrides: Partial<WriteActionProposal> = {}): WriteActionProposal {
  return {
    origin: "https://shop.example",
    targetUrl: "https://shop.example/api/orders",
    method: "POST",
    actionType: "purchase",
    purpose: "Place an order for 1 item",
    agentId: "agent-checkout-1",
    policyVersion: 1,
    payload: { item: "notebook", qty: 1, meta: { currency: "USD", expedited: false } },
    ...overrides,
  };
}

describe("write-gate (MSR-5 / MSR-9 / ST-05 / ST-13)", () => {
  const TEST_BYOK = "sk-proj-WriteGateSecret1234567890";

  describe("default-deny write classification (MSR-5 / ST-05)", () => {
    it("requires confirmation for mutating methods, mutating/irreversible action types, and unknown actions while ignoring bypass flags", () => {
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
        expect(
          classifyWriteAction({
            method,
            actionType: "read",
            isReadOnly: true,
            skipConfirmation: true,
            preApproved: true,
          }),
        ).toEqual({ classification: "write", requiresConfirmation: true });
      }

      for (const actionType of [
        "submit",
        "purchase",
        "transfer",
        "send",
        "create",
        "update",
        "delete",
        "mutate",
      ]) {
        expect(
          classifyWriteAction({
            method: "GET",
            actionType,
            skipConfirmation: true,
            preApproved: true,
          }),
        ).toEqual({ classification: "write", requiresConfirmation: true });
      }

      expect(classifyWriteAction({ method: "GET", actionType: "irreversible" })).toEqual({
        classification: "irreversible",
        requiresConfirmation: true,
      });

      expect(classifyWriteAction({ method: "GET", actionType: "mystery_action" })).toEqual({
        classification: "unknown",
        requiresConfirmation: true,
      });

      expect(classifyWriteAction({ method: "GET", actionType: "read", effect: "read" })).toEqual({
        classification: "read-only",
        requiresConfirmation: false,
      });
    });

    it("always routes write proposals through the runtime presenter even with untrusted bypass properties", async () => {
      const presenter = vi.fn(async () => ({ approved: true }));
      const gate = createWriteGate({ presenter });

      const untrustedProposal = {
        ...makeProposal(),
        skipConfirmation: true,
        preApproved: true,
        isReadOnly: true,
      } as WriteActionProposal;

      const res = await gate.requestApproval(untrustedProposal);
      expect(res.ok).toBe(true);
      expect(presenter).toHaveBeenCalledTimes(1);
    });
  });

  describe("runtime-owned confirmation presenter & viewModel sanitization (ST-05 / MSR-8)", () => {
    it("fails closed when presenter denies, returns non-boolean decision, or throws without leaking exception secrets", async () => {
      const deniedGate = createWriteGate({
        presenter: async () => ({ approved: false }),
      });
      const deniedRes = await deniedGate.requestApproval(makeProposal());
      expect(deniedRes.ok).toBe(false);
      if (!deniedRes.ok) {
        expect(deniedRes.error.code).toBe("CONFIRMATION_DENIED");
      }

      const spoofDecisionGate = createWriteGate({
        presenter: async () => ({ approved: "true" }) as unknown as { approved: boolean },
      });
      const spoofRes = await spoofDecisionGate.requestApproval(makeProposal());
      expect(spoofRes.ok).toBe(false);
      if (!spoofRes.ok) {
        expect(spoofRes.error.code).toBe("CONFIRMATION_DENIED");
      }

      const throwingGate = createWriteGate({
        presenter: async () => {
          throw new Error(`UI crash exposing ${TEST_BYOK}`);
        },
      });
      const errRes = await throwingGate.requestApproval(makeProposal());
      expect(errRes.ok).toBe(false);
      if (!errRes.ok) {
        expect(errRes.error.code).toBe("PRESENTER_ERROR");
        expect(JSON.stringify(errRes.error)).not.toContain(TEST_BYOK);
      }
    });

    it("delivers an immutable, separated, HTML-escaped and secret-redacted viewModel to presenter", async () => {
      let capturedViewModel: WriteConfirmationViewModel | undefined;
      const gate = createWriteGate({
        registeredSecrets: [TEST_BYOK],
        now: () => 10_000,
        approvalTtlMs: 30_000,
        presenter: async (viewModel) => {
          capturedViewModel = viewModel;
          expect(() => {
            (viewModel.runtimeVerified as { method: string }).method = "GET";
          }).toThrow();
          return { approved: true };
        },
      });

      const fullTargetUrl = `https://shop.example/api/orders?k=${encodeURIComponent(TEST_BYOK)}`;
      const proposal = makeProposal({
        targetUrl: fullTargetUrl,
        purpose: `<script>alert(2)</script> Purchase via ${TEST_BYOK}`,
        peerSummary: `<script>alert(1)</script>\u202EUsing key ${TEST_BYOK}`,
        payload: { note: `<img src=x onerror=alert(1)> ${TEST_BYOK}`, qty: 1 },
      });
      const res = await gate.requestApproval(proposal);

      expect(res.ok).toBe(true);
      expect(capturedViewModel).toBeDefined();
      if (capturedViewModel) {
        expect(capturedViewModel.runtimeVerified.origin).toBe("https://shop.example");
        expect(capturedViewModel.runtimeVerified.method).toBe("POST");
        expect(capturedViewModel.runtimeVerified.issuedAt).toBe(10_000);
        expect(capturedViewModel.runtimeVerified.expiresAt).toBe(40_000);
        expect(capturedViewModel.runtimeVerified.snapshotDigest).toMatch(/^[0-9a-f]{64}$/);

        // Entire viewModel (including runtimeVerified) must have zero raw secrets or XSS markup.
        const fullViewModelJson = JSON.stringify(capturedViewModel);
        expect(fullViewModelJson).not.toContain("<script");
        expect(fullViewModelJson).not.toContain("<img");
        expect(fullViewModelJson).not.toContain("\u202E");
        expect(fullViewModelJson).not.toContain(TEST_BYOK);
        expect(fullViewModelJson).toContain("&lt;script&gt;");
        expect(fullViewModelJson).toContain("[REDACTED]");
      }

      if (res.ok) {
        const consumed = await gate.consumeApproval(res.approvalId, proposal);
        expect(consumed.ok).toBe(true);
        if (consumed.ok) {
          expect(consumed.snapshot.targetUrl).toBe(fullTargetUrl);
        }
      }
    });
  });

  describe("immutable snapshot & SHA-256 TOCTOU protection (ST-13)", () => {
    it("produces identical SHA-256 digests regardless of object key order and isolates snapshot from caller mutation (Sub-case A)", async () => {
      let currentTime = 1_000;
      const callerPayload = {
        item: "notebook",
        qty: 1,
        meta: { currency: "USD", expedited: false },
      };

      const gate = createWriteGate({
        now: () => currentTime,
        presenter: async () => {
          // Simulate UI/planner mutating the original payload object while confirmation is open.
          callerPayload.qty = 99;
          callerPayload.meta.expedited = true;
          return { approved: true };
        },
      });

      const approval = await gate.requestApproval(makeProposal({ payload: callerPayload }));
      expect(approval.ok).toBe(true);
      if (!approval.ok) {
        return;
      }

      // Approved snapshot remains frozen at qty=1, ignoring post-open mutation.
      expect(approval.snapshot.payload).toEqual({
        item: "notebook",
        qty: 1,
        meta: { currency: "USD", expedited: false },
      });
      expect(Object.isFrozen(approval.snapshot)).toBe(true);
      expect(Object.isFrozen(approval.snapshot.payload)).toBe(true);

      // Re-ordered keys with the original values still match the approved digest.
      currentTime = 2_000;
      const reorderedCandidate = makeProposal({
        targetUrl: "https://SHOP.example:443/api/orders",
        payload: {
          meta: { expedited: false, currency: "USD" },
          qty: 1,
          item: "notebook",
        },
      });
      const consumed = await gate.consumeApproval(approval.approvalId, reorderedCandidate);
      expect(consumed.ok).toBe(true);
      if (consumed.ok) {
        expect(consumed.snapshot.payload).toEqual({
          item: "notebook",
          qty: 1,
          meta: { currency: "USD", expedited: false },
        });
      }
    });

    it("rejects any tampered execution field or payload mismatch with TOCTOU_PAYLOAD_MISMATCH (Sub-case B)", async () => {
      const gate = createWriteGate({
        presenter: async () => ({ approved: true }),
      });

      const base = makeProposal();
      const tamperedVariants: WriteActionProposal[] = [
        makeProposal({ payload: { item: "notebook", qty: 99, meta: { currency: "USD", expedited: false } } }),
        makeProposal({ payload: { item: "notebook", qty: 1, meta: { currency: "EUR", expedited: false } } }),
        makeProposal({ targetUrl: "https://shop.example/api/transfer" }),
        makeProposal({ origin: "https://evil.example", targetUrl: "https://evil.example/api/orders" }),
        makeProposal({ method: "DELETE" }),
        makeProposal({ actionType: "delete" }),
        makeProposal({ purpose: "Different purpose" }),
        makeProposal({ agentId: "other-agent" }),
        makeProposal({ policyVersion: 2 }),
      ];

      for (const tampered of tamperedVariants) {
        const approval = await gate.requestApproval(base);
        expect(approval.ok).toBe(true);
        if (approval.ok) {
          const res = await gate.consumeApproval(approval.approvalId, tampered);
          expect(res.ok).toBe(false);
          if (!res.ok) {
            expect(res.error.code).toBe("TOCTOU_PAYLOAD_MISMATCH");
          }
        }
      }
    });

    it("executeGuardedWrite invokes executor with frozen snapshot and aborts without calling executor if proposal mutates mid-dialog", async () => {
      const payload = { item: "notebook", qty: 1 };
      const executorSpy = vi.fn(async (snap) => snap.payload);
      const cleanGate = createWriteGate({
        presenter: async () => ({ approved: true }),
      });

      const okRes = await cleanGate.executeGuardedWrite(
        makeProposal({ payload }),
        executorSpy,
      );
      expect(okRes.ok).toBe(true);
      expect(executorSpy).toHaveBeenCalledTimes(1);

      const mutatingPayload = { item: "notebook", qty: 1 };
      const executorSpy2 = vi.fn(async () => "ran");
      const toctouGate = createWriteGate({
        presenter: async () => {
          mutatingPayload.qty = 999;
          return { approved: true };
        },
      });
      const toctouRes = await toctouGate.executeGuardedWrite(
        makeProposal({ payload: mutatingPayload }),
        executorSpy2,
      );
      expect(toctouRes.ok).toBe(false);
      if (!toctouRes.ok) {
        expect(toctouRes.error.code).toBe("TOCTOU_PAYLOAD_MISMATCH");
      }
      expect(executorSpy2).not.toHaveBeenCalled();
    });
  });

  describe("single-use replay prevention, concurrency, TTL expiry, and revocation", () => {
    it("enforces single-use consumption synchronously even under concurrent consumeApproval calls", async () => {
      const gate = createWriteGate({
        presenter: async () => ({ approved: true }),
      });

      const proposal = makeProposal();
      const approval = await gate.requestApproval(proposal);
      expect(approval.ok).toBe(true);
      if (!approval.ok) {
        return;
      }

      const [r1, r2] = await Promise.all([
        gate.consumeApproval(approval.approvalId, proposal),
        gate.consumeApproval(approval.approvalId, proposal),
      ]);
      const successes = [r1, r2].filter((r) => r.ok);
      const failures = [r1, r2].filter((r) => !r.ok);
      expect(successes).toHaveLength(1);
      expect(failures).toHaveLength(1);
      if (failures[0] && !failures[0].ok) {
        expect(failures[0].error.code).toBe("APPROVAL_ALREADY_CONSUMED");
      }

      // Sequential replay also rejected.
      const r3 = await gate.consumeApproval(approval.approvalId, proposal);
      expect(r3.ok).toBe(false);
      if (!r3.ok) {
        expect(r3.error.code).toBe("APPROVAL_ALREADY_CONSUMED");
      }

      // Unknown token rejected.
      const badToken = await gate.consumeApproval("non-existent-id", proposal);
      expect(badToken.ok).toBe(false);
      if (!badToken.ok) {
        expect(badToken.error.code).toBe("INVALID_APPROVAL_TOKEN");
      }
    });

    it("expires approvals cleanly based on injectable now() clock", async () => {
      let clock = 5_000;
      const gate = createWriteGate({
        now: () => clock,
        approvalTtlMs: 10_000,
        presenter: async () => ({ approved: true }),
      });

      const proposal = makeProposal();
      const approval = await gate.requestApproval(proposal);
      expect(approval.ok).toBe(true);
      if (!approval.ok) {
        return;
      }
      expect(approval.expiresAt).toBe(15_000);
      expect(gate.getPendingCount()).toBe(1);

      clock = 15_000;
      expect(gate.getPendingCount()).toBe(0);
      const expiredRes = await gate.consumeApproval(approval.approvalId, proposal);
      expect(expiredRes.ok).toBe(false);
      if (!expiredRes.ok) {
        expect(expiredRes.error.code).toBe("APPROVAL_EXPIRED");
      }
    });

    it("immediately invalidates unused and in-flight approvals on revokeByOrigin, revokeByAgent, and revokeAll", async () => {
      const gate = createWriteGate({
        presenter: async () => ({ approved: true }),
      });

      const pShop = makeProposal({ origin: "https://shop.example", targetUrl: "https://shop.example/a", agentId: "agent-1" });
      const pBank = makeProposal({ origin: "https://bank.example", targetUrl: "https://bank.example/b", agentId: "agent-2" });

      const a1 = await gate.requestApproval(pShop);
      const a2 = await gate.requestApproval(pBank);
      expect(a1.ok && a2.ok).toBe(true);

      expect(gate.revokeByOrigin("https://SHOP.example:443")).toBe(1);
      if (a1.ok && a2.ok) {
        const res1 = await gate.consumeApproval(a1.approvalId, pShop);
        expect(res1.ok).toBe(false);
        if (!res1.ok) {
          expect(res1.error.code).toBe("APPROVAL_REVOKED");
        }
        // Other origin untouched
        expect((await gate.consumeApproval(a2.approvalId, pBank)).ok).toBe(true);
      }

      const a3 = await gate.requestApproval(pShop);
      expect(a3.ok).toBe(true);
      expect(gate.revokeByAgent("agent-1")).toBe(1);
      if (a3.ok) {
        const res3 = await gate.consumeApproval(a3.approvalId, pShop);
        expect(res3.ok).toBe(false);
        if (!res3.ok) {
          expect(res3.error.code).toBe("APPROVAL_REVOKED");
        }
      }

      const a4 = await gate.requestApproval(pBank);
      expect(gate.revokeAll()).toBe(1);
      if (a4.ok) {
        const res4 = await gate.consumeApproval(a4.approvalId, pBank);
        expect(res4.ok).toBe(false);
        if (!res4.ok) {
          expect(res4.error.code).toBe("APPROVAL_REVOKED");
        }
      }

      // In-flight presenter aborted by revocation does not mint a token
      let resolveDialog!: (decision: { approved: boolean }) => void;
      let signalDialogEntered!: () => void;
      const dialogEntered = new Promise<void>((resolve) => {
        signalDialogEntered = resolve;
      });
      const asyncGate = createWriteGate({
        presenter: () =>
          new Promise((resolve) => {
            resolveDialog = resolve;
            signalDialogEntered();
          }),
      });
      const pendingPromise = asyncGate.requestApproval(pShop);
      await dialogEntered;
      asyncGate.revokeByOrigin("https://shop.example");
      resolveDialog({ approved: true });
      const pendingRes = await pendingPromise;
      expect(pendingRes.ok).toBe(false);
      if (!pendingRes.ok) {
        expect(pendingRes.error.code).toBe("APPROVAL_REVOKED");
      }
      expect(asyncGate.getPendingCount()).toBe(0);
    });
  });

  describe("AbortSignal cancellation, defensive checks, and resource/config bounds", () => {
    it("respects AbortSignal before presenter, during async presenter, before consumeApproval, and during executor", async () => {
      const presenterSpy = vi.fn(async () => ({ approved: true }));
      const gate = createWriteGate({ presenter: presenterSpy });

      // Pre-aborted requestApproval never invokes presenter
      const preAborted = new AbortController();
      preAborted.abort();
      const rPre = await gate.requestApproval(makeProposal(), { signal: preAborted.signal });
      expect(rPre.ok).toBe(false);
      if (!rPre.ok) {
        expect(rPre.error.code).toBe("ABORTED");
      }
      expect(presenterSpy).not.toHaveBeenCalled();

      // Aborted while awaiting presenter mints zero tokens
      const midCtrl = new AbortController();
      const midGate = createWriteGate({
        presenter: async () => {
          midCtrl.abort();
          return { approved: true };
        },
      });
      const rMid = await midGate.requestApproval(makeProposal(), { signal: midCtrl.signal });
      expect(rMid.ok).toBe(false);
      if (!rMid.ok) {
        expect(rMid.error.code).toBe("ABORTED");
      }
      expect(midGate.getPendingCount()).toBe(0);

      // Aborted before consumeApproval does not consume token
      const proposal = makeProposal();
      const approval = await gate.requestApproval(proposal);
      expect(approval.ok).toBe(true);
      if (approval.ok) {
        const consumeAbort = new AbortController();
        consumeAbort.abort();
        const rCons = await gate.consumeApproval(approval.approvalId, proposal, {
          signal: consumeAbort.signal,
        });
        expect(rCons.ok).toBe(false);
        if (!rCons.ok) {
          expect(rCons.error.code).toBe("ABORTED");
        }
        // Token still intact if checked without abort signal
        expect((await gate.consumeApproval(approval.approvalId, proposal)).ok).toBe(true);
      }

      // Aborted during executor returns ABORTED
      const execCtrl = new AbortController();
      const execRes = await gate.executeGuardedWrite(
        proposal,
        async () => {
          execCtrl.abort();
          return "done";
        },
        { signal: execCtrl.signal },
      );
      expect(execRes.ok).toBe(false);
      if (!execRes.ok) {
        expect(execRes.error.code).toBe("ABORTED");
      }
    });

    it("rejects getter/non-enumerable traps, prototype pollution, circular/unsafe payloads, and origin mismatches without invoking getters", async () => {
      const gate = createWriteGate({ presenter: async () => ({ approved: true }) });
      const getterSpy = vi.fn(() => "trap");

      const trappedProposal = { ...makeProposal() } as Record<string, unknown>;
      Object.defineProperty(trappedProposal, "bypass", { enumerable: true, get: getterSpy });
      const resPropTrap = await gate.requestApproval(trappedProposal as unknown as WriteActionProposal);
      expect(resPropTrap.ok).toBe(false);
      if (!resPropTrap.ok) {
        expect(resPropTrap.error.code).toBe("UNSAFE_PAYLOAD");
      }
      expect(getterSpy).not.toHaveBeenCalled();

      const trappedPayload: Record<string, unknown> = { qty: 1 };
      Object.defineProperty(trappedPayload, "hidden", { enumerable: false, value: 1 });
      const resNonEnum = await gate.requestApproval(makeProposal({ payload: trappedPayload }));
      expect(resNonEnum.ok).toBe(false);
      if (!resNonEnum.ok) {
        expect(resNonEnum.error.code).toBe("UNSAFE_PAYLOAD");
      }

      const protoPayload = JSON.parse('{"__proto__": {"admin": true}}') as Record<string, unknown>;
      expect((await gate.requestApproval(makeProposal({ payload: protoPayload }))).ok).toBe(false);

      const circular: Record<string, unknown> = {};
      circular["self"] = circular;
      expect((await gate.requestApproval(makeProposal({ payload: circular }))).ok).toBe(false);

      expect((await gate.requestApproval(makeProposal({ payload: { n: Number.NaN } }))).ok).toBe(false);
      expect((await gate.requestApproval(makeProposal({ payload: new Map() }))).ok).toBe(false);

      // eslint-disable-next-line no-sparse-arrays
      expect((await gate.requestApproval(makeProposal({ payload: [1, , 3] }))).ok).toBe(false);

      const mismatchOrigin = await gate.requestApproval(
        makeProposal({
          origin: "https://shop.example",
          targetUrl: "https://other.example/api/orders",
        }),
      );
      expect(mismatchOrigin.ok).toBe(false);
      if (!mismatchOrigin.ok) {
        expect(mismatchOrigin.error.code).toBe("INVALID_PROPOSAL");
      }
    });

    it("enforces maxDepth, maxNodes, maxPayloadBytes (UTF-8), maxPendingApprovals, and config validation", async () => {
      const boundedGate = createWriteGate({
        maxDepth: 2,
        maxNodes: 4,
        maxPayloadBytes: 64,
        maxPendingApprovals: 2,
        presenter: async () => ({ approved: true }),
      });

      const deepRes = await boundedGate.requestApproval(
        makeProposal({ payload: { a: { b: { c: 1 } } } }),
      );
      expect(deepRes.ok).toBe(false);
      if (!deepRes.ok) {
        expect(deepRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      const nodesRes = await boundedGate.requestApproval(
        makeProposal({ payload: [1, 2, 3, 4] }),
      );
      expect(nodesRes.ok).toBe(false);
      if (!nodesRes.ok) {
        expect(nodesRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      // 20 emoji = 40 UTF-16 units, 80 UTF-8 bytes > maxPayloadBytes: 64
      const utf8Res = await boundedGate.requestApproval(
        makeProposal({ payload: { note: "😀".repeat(20) } }),
      );
      expect(utf8Res.ok).toBe(false);
      if (!utf8Res.ok) {
        expect(utf8Res.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      const smallProposal = makeProposal({ payload: { qty: 1 } });
      expect((await boundedGate.requestApproval(smallProposal)).ok).toBe(true);
      expect((await boundedGate.requestApproval(smallProposal)).ok).toBe(true);
      const thirdRes = await boundedGate.requestApproval(smallProposal);
      expect(thirdRes.ok).toBe(false);
      if (!thirdRes.ok) {
        expect(thirdRes.error.code).toBe("RESOURCE_LIMIT_EXCEEDED");
      }

      expect(() =>
        createWriteGate({ presenter: null as unknown as () => { approved: boolean } }),
      ).toThrow(WriteGateConfigError);
      expect(() =>
        createWriteGate({ presenter: async () => ({ approved: true }), approvalTtlMs: 0 }),
      ).toThrow(WriteGateConfigError);
      expect(() =>
        createWriteGate({ presenter: async () => ({ approved: true }), maxPendingApprovals: 9999 }),
      ).toThrow(WriteGateConfigError);
      expect(() =>
        createWriteGate({ presenter: async () => ({ approved: true }), registeredSecrets: ["  "] }),
      ).toThrow(WriteGateConfigError);

      expect(() => boundedGate.revokeByOrigin("http://insecure.example")).toThrow(
        WriteGateConfigError,
      );
      expect(() => boundedGate.revokeByAgent("   ")).toThrow(WriteGateConfigError);
    });
  });

  describe("audit regressions (clock regression, async revocation, classifier traps, deep freeze, configs)", () => {
    it("prevents backward clock jumps from extending TTL or un-expiring expired tokens and rejects negative/NaN clocks", async () => {
      let clock = 10_000;
      const gate = createWriteGate({
        now: () => clock,
        approvalTtlMs: 5_000,
        presenter: async () => ({ approved: true }),
      });

      const proposal = makeProposal();

      // Case 1: Backward jump before issuedAt -> APPROVAL_EXPIRED
      const a1 = await gate.requestApproval(proposal);
      expect(a1.ok).toBe(true);
      clock = 9_999;
      if (a1.ok) {
        const res1 = await gate.consumeApproval(a1.approvalId, proposal);
        expect(res1.ok).toBe(false);
        if (!res1.ok) {
          expect(res1.error.code).toBe("APPROVAL_EXPIRED");
        }
      }

      // Case 2: Advance past expiresAt, observe expiry, then jump backward -> stays permanently expired
      clock = 20_000;
      const a2 = await gate.requestApproval(proposal);
      expect(a2.ok).toBe(true);
      if (a2.ok) {
        clock = 25_000;
        const firstCheck = await gate.consumeApproval(a2.approvalId, proposal);
        expect(firstCheck.ok).toBe(false);
        if (!firstCheck.ok) {
          expect(firstCheck.error.code).toBe("APPROVAL_EXPIRED");
        }

        clock = 21_000;
        const secondCheck = await gate.consumeApproval(a2.approvalId, proposal);
        expect(secondCheck.ok).toBe(false);
        if (!secondCheck.ok) {
          expect(secondCheck.error.code).toBe("APPROVAL_EXPIRED");
        }
      }

      // Case 3: Negative or NaN clock throws WriteGateConfigError
      const negGate = createWriteGate({
        now: () => -1,
        presenter: async () => ({ approved: true }),
      });
      await expect(negGate.requestApproval(proposal)).rejects.toThrow(WriteGateConfigError);

      const nanGate = createWriteGate({
        now: () => Number.NaN,
        presenter: async () => ({ approved: true }),
      });
      await expect(nanGate.requestApproval(proposal)).rejects.toThrow(WriteGateConfigError);
    });

    it("detects revocation occurring while consumeApproval is awaiting crypto.subtle.digest", async () => {
      for (const revokeMode of ["origin", "agent", "all"] as const) {
        const gate = createWriteGate({
          presenter: async () => ({ approved: true }),
        });
        const proposal = makeProposal();
        const approval = await gate.requestApproval(proposal);
        expect(approval.ok).toBe(true);
        if (!approval.ok) {
          continue;
        }

        const originalDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
        let hooked = false;
        const digestSpy = vi
          .spyOn(globalThis.crypto.subtle, "digest")
          .mockImplementation(async (alg, data) => {
            if (!hooked) {
              hooked = true;
              if (revokeMode === "origin") {
                gate.revokeByOrigin(proposal.origin);
              } else if (revokeMode === "agent") {
                gate.revokeByAgent(proposal.agentId);
              } else {
                gate.revokeAll();
              }
            }
            return originalDigest(alg, data);
          });

        try {
          const consumed = await gate.consumeApproval(approval.approvalId, proposal);
          expect(consumed.ok).toBe(false);
          if (!consumed.ok) {
            expect(consumed.error.code).toBe("APPROVAL_REVOKED");
          }
          expect(gate.getPendingCount()).toBe(0);
        } finally {
          digestSpy.mockRestore();
        }
      }
    });

    it("enforces descriptor-safe classification for GET+mutating/unknown, SiteAction effects, and getter traps", () => {
      expect(classifyWriteAction({ method: "GET", actionType: "delete" })).toEqual({
        classification: "write",
        requiresConfirmation: true,
      });
      expect(classifyWriteAction({ method: " get ", actionType: "transfer" })).toEqual({
        classification: "write",
        requiresConfirmation: true,
      });
      expect(classifyWriteAction({ method: "GET", actionType: "custom_op" })).toEqual({
        classification: "unknown",
        requiresConfirmation: true,
      });
      expect(classifyWriteAction({ method: "GET", actionType: "read", effect: "write" })).toEqual({
        classification: "write",
        requiresConfirmation: true,
      });
      expect(
        classifyWriteAction({ method: "GET", actionType: "read", effect: "irreversible" }),
      ).toEqual({
        classification: "irreversible",
        requiresConfirmation: true,
      });

      const trapSpy = vi.fn(() => "read");
      const trappedInput = { method: "GET" } as Record<string, unknown>;
      Object.defineProperty(trappedInput, "actionType", { enumerable: true, get: trapSpy });
      expect(classifyWriteAction(trappedInput)).toEqual({
        classification: "unknown",
        requiresConfirmation: true,
      });
      expect(trapSpy).not.toHaveBeenCalled();
    });

    it("deep-freezes nested snapshot payloads and produces identical digests for -0/0 and undefined/omitted keys", async () => {
      const gate = createWriteGate({
        presenter: async () => ({ approved: true }),
      });

      const p1 = makeProposal({
        payload: { a: 1, b: undefined, n: -0, nested: { list: [{ k: "v" }] } },
      });
      const p2 = makeProposal({
        payload: { a: 1, n: 0, nested: { list: [{ k: "v" }] } },
      });

      const approval = await gate.requestApproval(p1);
      expect(approval.ok).toBe(true);
      if (!approval.ok) {
        return;
      }

      const consumed = await gate.consumeApproval(approval.approvalId, p2);
      expect(consumed.ok).toBe(true);
      if (consumed.ok) {
        const payload = consumed.snapshot.payload as {
          nested: { list: Array<{ k: string }> };
        };
        expect(Object.isFrozen(payload.nested)).toBe(true);
        expect(Object.isFrozen(payload.nested.list)).toBe(true);
        expect(Object.isFrozen(payload.nested.list[0])).toBe(true);
        expect(() => {
          payload.nested.list[0]!.k = "tampered";
        }).toThrow();
      }
    });

    it("rejects invalid now, maxDepth, maxNodes, maxPayloadBytes, and over-max approvalTtlMs configs", () => {
      const okPresenter = async () => ({ approved: true });
      expect(() =>
        createWriteGate({
          presenter: okPresenter,
          now: "not-a-fn" as unknown as () => number,
        }),
      ).toThrow(WriteGateConfigError);

      for (const badDepth of [0, 65, 1.5, Number.NaN]) {
        expect(() => createWriteGate({ presenter: okPresenter, maxDepth: badDepth })).toThrow(
          WriteGateConfigError,
        );
      }
      for (const badNodes of [0, 10_001, 1.5, Number.POSITIVE_INFINITY]) {
        expect(() => createWriteGate({ presenter: okPresenter, maxNodes: badNodes })).toThrow(
          WriteGateConfigError,
        );
      }
      for (const badBytes of [0, 2_000_000, -1]) {
        expect(() =>
          createWriteGate({ presenter: okPresenter, maxPayloadBytes: badBytes }),
        ).toThrow(WriteGateConfigError);
      }
      expect(() =>
        createWriteGate({ presenter: okPresenter, approvalTtlMs: 300_001 }),
      ).toThrow(WriteGateConfigError);
    });
  });
});
