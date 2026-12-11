// packages/scaffold/src/__tests__/request-handler-release.test.ts
//
// The secret-release path in `handleUpstreamRequest` (browser provider plan
// §2.3, §2.7, Card D; Card B adjudication notes D1-D3).
//
// Attacker: sandbox code (a prompt-injected model) that wants a stored
//   credential released without the owner's out-of-band approval: through
//   the in-band form (no APPROVALS binding), through an approval that names
//   no vault entry or a different one, or with a malformed release request
//   the gate might read loosely.
// Control: an `elicit` entry whose `approval.release` is set is denied
//   outright without a gate (`release-needs-approvals`, NO_RELEASE) before any
//   form, lookup, token mint or send. With a gate, the handler calls the hook
//   on the frozen request inside try/catch and passes only a plain
//   `{ ref, version? }` (`isReleaseRef` / `isReleaseVersion`) to
//   `gate.require`; any other return or a throw denies
//   (`approval-request-invalid`, the fixed unavailable text) with no RPC. A
//   Papers Please without the "release" feature is unavailable
//   (`release-unsupported`). On a grant the transport's `send` gets the
//   redeemed `grantId`; a pending envelope carries no display facts.

import { describe, it, expect, vi, afterEach } from "vitest";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../request-handler";
import { approvalGate, requestDigestHex, unavailableMessage, type ApprovalGate, type Caller } from "../approval";
import { createStubProviderApi, type StubProviderApi } from "../approval/testing/stub-provider-api";
import { NO_RELEASE } from "../secrets/texts";
import { APPROVAL_CONTRACT } from "@papers-please/contract";
import type { TransportMeta, UpstreamTransport } from "../api-provider";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { InspectRequest, SurfaceReview, SurfaceReviewEntry, UpstreamLookup } from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const ok = { "200": { description: "OK" } };
const hostParam = [{ name: "host", in: "path", required: true, schema: { type: "string" } }];
const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://browser.invalid" }],
  paths: {
    "/credentials/{host}": { get: { operationId: "credentials.lookup", parameters: hostParam, responses: ok } },
    "/credentials/{host}/release": {
      post: { operationId: "credentials.release", parameters: hostParam, requestBody: json, responses: ok },
    },
    "/checked/{host}/release": {
      post: { operationId: "checked.release", parameters: hostParam, requestBody: json, responses: ok },
    },
    "/escalated/{host}/release": {
      post: { operationId: "escalated.release", parameters: hostParam, requestBody: json, responses: ok },
    },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

/** A vault label: it may reach the approval Display, never the model. */
const LABEL = "Example App (work account)";

type ReleaseHook = (req: InspectRequest) => unknown;
const bodyRelease: ReleaseHook = (req) => {
  const b = req.body as { ref: string; version?: string };
  return { ref: b.ref, ...(b.version !== undefined ? { version: b.version } : {}) };
};

function releaseEntry(release: ReleaseHook = bodyRelease, extra: Partial<SurfaceReviewEntry> = {}): SurfaceReviewEntry {
  return {
    decision: "elicit",
    category: "capability_escalation",
    inspect: () => ({
      decision: "allow",
      summary: { entry: LABEL, host: "app.example.com", access: "read-only (GET and HEAD)" },
    }),
    approval: {
      tier: 2,
      minTier: 2,
      grant: "once",
      target: (req) => ({ kind: "host", value: req.pathParams?.["host"] ?? "" }),
      describe: "Sign in to {target} in the browser with a stored credential (read-only)",
      release: release as unknown as (req: InspectRequest) => { ref: string; version?: string },
    },
    ...extra,
  };
}

function surfaceReview(release?: ReleaseHook): SurfaceReview {
  return {
    "credentials.lookup": { decision: "allow", category: "standard_read" },
    "credentials.release": releaseEntry(release),
    // Statically allow; its inspector escalates to elicit (the second no-gate site).
    "escalated.release": {
      decision: "allow",
      category: "capability_escalation",
      inspect: () => ({ decision: "elicit" }),
      approval: { release: () => ({ ref: "r1" }) },
    },
    "checked.release": releaseEntry(bodyRelease, {
      inspectUpstream: async (req: InspectRequest, lookup: UpstreamLookup) => {
        await lookup.get(`/credentials/${req.pathParams?.["host"] ?? ""}`);
        return { decision: "allow" };
      },
    }),
  };
}

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };
const RELEASE: UpstreamCtx = {
  method: "POST",
  path: "/credentials/app.example.com/release",
  body: { ref: "r1", version: "v1" },
};

interface Opts {
  withGate?: boolean;
  features?: string[];
  release?: ReleaseHook;
  canAsk?: boolean;
}

function harness(opts: Opts = {}) {
  const fetchSpy = vi.fn<typeof fetch>(async () => new Response("{}", { status: 200 }));
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const elicitInput = vi.fn(async () => ({ action: "accept", content: { confirm: true } }));
  const mint = vi.fn(async () => "AT-x");
  const sent: Array<{ url: string; meta: TransportMeta }> = [];
  const transport: UpstreamTransport = {
    send: vi.fn(async (url: string, _init: RequestInit, meta: TransportMeta) => {
      sent.push({ url, meta });
      return new Response(JSON.stringify({ status: "injected", host: "app.example.com" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
    scrubValues: () => [],
    beginRun: () => ({ scrubValues: () => [], end: () => {} }),
    close: async () => {},
  };
  const stub: StubProviderApi = createStubProviderApi(
    opts.features !== undefined
      ? { hello: { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: opts.features } }
      : undefined,
  );
  const gate: ApprovalGate | undefined = opts.withGate === false ? undefined : approvalGate(stub, { caller: CALLER });
  const requireSpy = gate ? vi.spyOn(gate, "require") : undefined;
  const waited: Promise<unknown>[] = [];
  const base: HandleArgs<Record<string, unknown>> = {
    ctx: RELEASE,
    spec: SPEC,
    surfaceReview: surfaceReview(opts.release),
    apiBaseUrl: "https://browser.invalid",
    deploymentName: "browser-dev",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: {
      server: { getClientCapabilities: () => (opts.canAsk === false ? {} : { elicitation: {} }), elicitInput },
    } as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: { waitUntil: (p) => void waited.push(p) },
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: mint },
    },
    upstreamTransport: transport,
    ...(gate ? { approvalGate: gate, providerName: "browser", approvalSlot: () => true } : {}),
  };
  return {
    stub,
    gate,
    requireSpy,
    transport,
    sent,
    fetchSpy,
    elicitInput,
    mint,
    call: (ctx: UpstreamCtx = RELEASE) => handleUpstreamRequest({ ...base, ctx, runKey: {} }),
    audit: () =>
      logSpy.mock.calls
        .map((c) => c[0])
        .filter((s: unknown): s is string => typeof s === "string" && s.startsWith("AUDIT "))
        .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

type Envelope = { success: boolean; errors: Array<{ code: string; message: string }>; approval?: Record<string, unknown> };

function expectNothingHappened(h: ReturnType<typeof harness>): void {
  expect(h.elicitInput).not.toHaveBeenCalled();
  expect(h.mint).not.toHaveBeenCalled();
  expect(h.transport.send).not.toHaveBeenCalled();
  expect(h.fetchSpy).not.toHaveBeenCalled();
}

describe("release without an approval gate", () => {
  it("denies release-needs-approvals with NO_RELEASE: no elicitInput, no mint, no send", async () => {
    const h = harness({ withGate: false });
    await expect(h.call()).rejects.toThrow(NO_RELEASE);
    expectNothingHappened(h);
    const line = h.audit().find((l) => l.reason === "release-needs-approvals");
    expect(line).toMatchObject({ decision: "deny", operationId: "credentials.release" });
    expect(JSON.stringify(h.audit())).not.toContain(LABEL);
  });

  it("the error is exactly NO_RELEASE (no label, no operation detail)", async () => {
    const h = harness({ withGate: false });
    const err = (await h.call().catch((e: unknown) => e)) as Error;
    expect(err.message).toBe(NO_RELEASE);
  });

  it("an allow entry escalated to elicit by its inspector is denied the same way (no gate, the client can ask)", async () => {
    const h = harness({ withGate: false, canAsk: true });
    const err = (await h.call({ ...RELEASE, path: "/escalated/app.example.com/release" }).catch((e: unknown) => e)) as Error;
    expect(err.message).toBe(NO_RELEASE);
    expectNothingHappened(h);
    expect(h.audit().find((l) => l.reason === "release-needs-approvals")).toMatchObject({
      decision: "deny",
      operationId: "escalated.release",
    });
  });

  it("an entry with inspectUpstream is denied before its lookups run, even when the client cannot ask", async () => {
    for (const canAsk of [true, false]) {
      const h = harness({ withGate: false, canAsk });
      await expect(h.call({ ...RELEASE, path: "/checked/app.example.com/release" })).rejects.toThrow(NO_RELEASE);
      expectNothingHappened(h);
      expect(h.audit().some((l) => l.reason === "release-needs-approvals")).toBe(true);
    }
  });
});

describe("release with the stub gate", () => {
  it("gate.require gets release from the body; the pending envelope has no facts or label", async () => {
    const h = harness({ features: ["release"] });
    const res = (await h.call()) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.requireSpy).toHaveBeenCalledTimes(1);
    expect(h.requireSpy!.mock.calls[0]![0].release).toEqual({ ref: "r1", version: "v1" });
    const [req] = h.stub.callsOf("requestApproval") as Array<Record<string, unknown>>;
    expect(req!.release).toEqual({ ref: "r1", version: "v1" });
    expect(req!.capability).toBe("browser:credentials.release");
    expect(req!.target).toEqual({ kind: "host", value: "app.example.com" });
    // The label is in the Display (for the owner's phone) only.
    expect(JSON.stringify(req!.display)).toContain(LABEL);
    expect(Object.keys(res.approval!).sort()).toEqual(["action", "approvalId", "expiresAt", "status", "tier", "url"]);
    expect(JSON.stringify(res)).not.toContain(LABEL);
    expect(JSON.stringify(res)).not.toContain("read-only (GET and HEAD)");
    expectNothingHappened(h);
  });

  it("a release without version passes { ref } only", async () => {
    const h = harness({ features: ["release"] });
    await h.call({ ...RELEASE, body: { ref: "r1" } });
    expect(h.requireSpy!.mock.calls[0]![0].release).toEqual({ ref: "r1" });
  });

  it("the requestDigest covers the release body (the C12 vector's fields)", async () => {
    const h = harness({ features: ["release"] });
    await h.call();
    const [req] = h.stub.callsOf("requestApproval") as Array<Record<string, unknown>>;
    expect(req!.requestDigest).toBe(
      await requestDigestHex({
        deployment: "browser-dev",
        operationId: "credentials.release",
        method: "POST",
        path: "/credentials/app.example.com/release",
        query: {},
        contentType: "application/json",
        body: { kind: "json", text: '{"ref":"r1","version":"v1"}' },
      }),
    );
    // The PP-C12 pinned vector for this request.
    expect(req!.requestDigest).toBe("75c147c6e5fb57c46b3bd2f2de31494905024823b7e647108fb6d0be3967f260");
  });

  it("on granted, send gets meta.grantId (the redeemed grant) and lookup: false", async () => {
    const h = harness({ features: ["release"] });
    await h.call();
    const approvalId = h.stub.lastApprovalId()!;
    h.stub.approve(approvalId);
    const res = (await h.call()) as { success: boolean };
    expect(res.success).toBe(true);
    expect(h.sent).toHaveLength(1);
    const grant = h.stub.grants.find((g) => g.approvalId === approvalId)!;
    expect(h.sent[0]!.meta).toEqual({ operationId: "credentials.release", lookup: false, grantId: grant.grantId });
    expect(h.elicitInput).not.toHaveBeenCalled();
  });

  it("a plain allow send through the same transport carries no grantId", async () => {
    const h = harness({ features: ["release"] });
    await h.call({ method: "GET", path: "/credentials/app.example.com" });
    expect(h.sent[0]!.meta).toEqual({ operationId: "credentials.lookup", lookup: false });
  });
});

describe("release hook validation (B-adj D1): approval-request-invalid, no RPC, no send", () => {
  class Box {
    ref = "r1";
  }
  const cases: Array<[string, ReleaseHook]> = [
    ["a throw", () => {
      throw new Error(`vault says ${LABEL}`);
    }],
    ["an undefined return", () => undefined],
    ["a null return", () => null],
    ["an extra key", () => ({ ref: "r1", version: "v1", label: LABEL })],
    ["an array", () => ["r1"]],
    ["a string", () => "r1"],
    ["a ref failing isReleaseRef", () => ({ ref: "r 1" })],
    ["an empty ref", () => ({ ref: "" })],
    ["a non-string ref", () => ({ ref: 1 })],
    ["a version failing isReleaseVersion", () => ({ ref: "r1", version: "v:1" })],
    ["a version key holding undefined", () => ({ ref: "r1", version: undefined })],
    ["a class instance", () => new Box()],
    ["a promise", async () => ({ ref: "r1" })],
    ["a symbol key", () => ({ ref: "r1", [Symbol("x")]: 1 })],
    [
      "a throwing getter",
      () =>
        Object.defineProperty({}, "ref", {
          enumerable: true,
          get() {
            throw new Error("boom");
          },
        }),
    ],
  ];
  for (const [name, hook] of cases) {
    it(`${name} → deny approval-request-invalid with the fixed unavailable text`, async () => {
      const h = harness({ features: ["release"], release: hook });
      const err = (await h.call().catch((e: unknown) => e)) as Error;
      expect(err.message).toBe(unavailableMessage("credentials.release"));
      expect(h.requireSpy).not.toHaveBeenCalled();
      expect(h.stub.calls).toEqual([]);
      expectNothingHappened(h);
      const line = h.audit().find((l) => l.reason === "approval-request-invalid");
      expect(line).toMatchObject({ decision: "elicit", approval: { state: "unavailable" } });
      expect(JSON.stringify(h.audit())).not.toContain("vault says");
    });
  }

  it("a release that is not a function (a misconfigured entry) denies the same way", async () => {
    const h = harness({ features: ["release"], release: "r1" as unknown as ReleaseHook });
    const err = (await h.call().catch((e: unknown) => e)) as Error;
    expect(err.message).toBe(unavailableMessage("credentials.release"));
    expect(h.stub.calls).toEqual([]);
    expect(h.audit().some((l) => l.reason === "approval-request-invalid")).toBe(true);
  });

  it("the hook sees the frozen request (it cannot change what is sent)", async () => {
    let frozen: boolean | undefined;
    const h = harness({
      features: ["release"],
      release: (req) => {
        frozen = Object.isFrozen(req) && Object.isFrozen(req.body);
        return bodyRelease(req);
      },
    });
    await h.call();
    expect(frozen).toBe(true);
  });
});

describe("gate errors route through the gate-error mapping (B-adj D2)", () => {
  it("release-unsupported: the stub's default hello (features: []) → audit reason release-unsupported, fixed text, no send", async () => {
    const h = harness();
    const err = (await h.call().catch((e: unknown) => e)) as Error;
    expect(err.message).toBe(unavailableMessage("credentials.release"));
    const line = h.audit().find((l) => (l.approval as { state?: string } | undefined)?.state === "unavailable");
    expect(line).toMatchObject({ reason: "release-unsupported" });
    expect(h.stub.callsOf("requestApproval")).toEqual([]);
    expect(h.stub.callsOf("redeemGrant")).toEqual([]);
    expectNothingHappened(h);
  });
});
