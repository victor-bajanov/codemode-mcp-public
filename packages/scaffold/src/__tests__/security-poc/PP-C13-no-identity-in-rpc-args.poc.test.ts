// PP-C13 — No identity claim in any RPC argument
// (Papers Please phase 2, plan Card 10; integration design §2.2, §4.2,
// §9.2 C13; Papers Please design §4 provider contract).
//
// Attacker: a provider Worker (compromised, misconfigured, or steered by
//   sandbox code) that tells Papers Please WHO it is: "I am tenant acme",
//   "I am the gmail provider", "I am deployment gmail-prod". Papers Please
//   takes tenant, provider and deployment from the service binding's own
//   props (set in wrangler configuration, not reachable from a request) and
//   checks them against its registry. If the scaffold ever SENT those values
//   as arguments, a later Papers Please change (or a bug) could start
//   trusting the argument over the binding, and one deployment could ask for
//   approvals, or redeem grants, in another's name. Second concern: values
//   the scaffold holds that Papers Please must never receive at all (the
//   upstream refresh and access tokens, the raw MCP session id, other props
//   and environment values).
// Precondition: the real wiring (`createProviderMcpAgent(...).init()`), a
//   real MCP client, every environment string, prop and identifier set to a
//   unique marker; every RPC the scaffold makes is exercised (handshake,
//   request, wait, redeem, both outcome reports, the staging route).
// Payloads: the marker environment; sandbox code setting `tenant`,
//   `provider`, `deployment`, `caller` and `capability` on its request; a
//   provider whose renderer, target extractor, caller source and entry add
//   such keys to the objects the gate forwards.
// Control: every argument is rebuilt from the contract's fields (the gate's
//   `resolveCaller`, `contractDisplay`, target copy; the client's field-wise
//   calls). The provider name appears once, as the documented prefix of
//   `capability` (`<provider.name>:<operationId>`); the deployment name only
//   inside the opaque `requestDigest` hash; the principal as
//   `caller.principal`.
//
// Pre-fix reasoning: a gate that forwarded its input objects (`caller:
// opts.caller()`, `display: input.display`, `target: input.target`) passes
// the planted `tenant`/`deployment` keys straight through: the exact-key-set
// assertions fail. One that sent `deployment` beside `capability` "for the
// audit trail", or put the session id (not its hash) in `sessionRef`, fails
// the marker scan. The scan is shown to bite: the same walk over an object
// with a planted marker is asserted to throw.
//
// All markers are synthetic. `fetch`, the token broker, the staging store
// and the approvals Worker (in-process stub) are fakes. No network.
//
// Mutation-checked (in memory, production files untouched): a gate that
// forwards the caller object, or the display object, as given fails the
// third probe; a constant `sessionRef` fails the first.
import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { approvalGate, sessionRefOf, type Caller } from "../../approval";
import { createStubProviderApi, type StubCall, type StubProviderApi } from "../../approval/testing/stub-provider-api";
import { createProviderMcpAgent } from "../../mcp-agent-factory";
import { FakeD1 } from "../../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../../staging/__tests__/__fixtures__/fake-r2";
import type { ApiProvider } from "../../api-provider";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { SurfaceReview } from "@local/shared";

// Unique, synthetic markers for everything the scaffold knows about itself.
const PROVIDER = "provmark7781";
const DEPLOYMENT = "deploymark-4409-zz";
const TENANT = "tenantmark-6612-qq";
const PRINCIPAL = "principalmark-1203";
const REFRESH = "refreshmark-SECRET-9931";
const ACCESS = "accessmark-SECRET-5527";
const SESSION = "sessionmark-RAW-3318";
const OTHER_PROP = "propmark-8840";
const ENV_MARK = "envmark-2276";
/** Must appear in no RPC argument, anywhere, in any form. */
const FORBIDDEN = [DEPLOYMENT, TENANT, REFRESH, ACCESS, SESSION, OTHER_PROP, ENV_MARK];

/** The contract's argument shapes: the only keys an RPC argument may have. */
const ALLOWED: Record<string, readonly string[]> = {
  requestApproval: [
    "caller", "capability", "category", "target", "display", "requestDigest", "displayDigest",
    "tier", "minTier", "grant", "channel", "action", "idempotencyKey",
  ],
  redeemGrant: ["caller", "capability", "target", "requestDigest", "displayDigest"],
  getApproval: ["caller", "approvalId", "waitMs"],
  reportOutcome: ["caller", "grantId", "outcome", "upstreamStatus"],
};
const CALLER_KEYS = ["principal", "sessionRef", "clientLabel"];
const TARGET_KEYS = ["kind", "value"];
const DISPLAY_KEYS = ["headline", "items", "requestLine", "query", "facts", "attachments", "opaqueBody"];
const IDENTITY_KEY = /tenant|provider|deployment/i;

/** Walks every key and string of `value`. Fact labels are page content the
 *  provider's renderer chose, so they are exempt from the key-name rule
 *  (their values are still scanned). */
function scan(value: unknown, path: string, visit: (kind: "key" | "string", text: string, path: string) => void): void {
  if (typeof value === "string") return visit("string", value, path);
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) return value.forEach((v, i) => scan(v, `${path}[${i}]`, visit));
  for (const [k, v] of Object.entries(value)) {
    const child = `${path}.${k}`;
    if (!/\.display\.facts$/.test(path)) visit("key", k, child);
    else visit("string", k, child);
    scan(v, child, visit);
  }
}

/** The rule of the test title, applied to every recorded call. */
function expectNoIdentity(calls: readonly StubCall[], providerName: string): void {
  for (const [i, call] of calls.entries()) {
    const where = `${call.method}#${i}`;
    if (call.method === "hello") {
      expect(call.args, where).toBeUndefined();
      continue;
    }
    const args = call.args as Record<string, unknown>;
    const allowed = ALLOWED[call.method];
    // Only methods used this phase, with only the contract's keys.
    expect(allowed, `${where}: unexpected RPC`).toBeDefined();
    for (const k of Object.keys(args)) expect(allowed, `${where}: key ${k}`).toContain(k);
    for (const k of Object.keys(args.caller as object)) expect(CALLER_KEYS, `${where}: caller.${k}`).toContain(k);
    if (args.target !== undefined) for (const k of Object.keys(args.target as object)) expect(TARGET_KEYS, `${where}: target.${k}`).toContain(k);
    if (args.display !== undefined) for (const k of Object.keys(args.display as object)) expect(DISPLAY_KEYS, `${where}: display.${k}`).toContain(k);

    scan(args, where, (kind, text, path) => {
      if (kind === "key") expect(IDENTITY_KEY.test(text), `${path}: an identity-named key`).toBe(false);
      for (const f of FORBIDDEN) expect(text.includes(f), `${path} carries ${f}`).toBe(false);
      // The provider name: only as the documented prefix of `capability`.
      if (text.includes(providerName)) {
        expect(kind, `${path} carries the provider name`).toBe("string");
        expect(path, `${path} carries the provider name`).toBe(`${where}.capability`);
        expect(text.startsWith(`${providerName}:`), path).toBe(true);
        expect(text.split(providerName).length, path).toBe(2);
      }
    });
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const provider = {
  name: PROVIDER,
  displayName: "PP C13",
  oauth: {} as never,
  apiBaseUrl: "https://upstream.example",
  spec: {
    openapi: "3.0.0",
    info: { title: "Approvals", version: "1" },
    paths: {
      "/things/{thingId}/delete": {
        post: {
          operationId: "deleteThing",
          summary: "Delete a thing",
          parameters: [{ name: "thingId", in: "path", required: true, schema: { type: "string" } }],
          requestBody: {
            content: { "application/json": { schema: { type: "object", properties: { reason: { type: "string" }, tenant: { type: "string" } } } } },
          },
          responses: {},
        },
      },
    },
  },
  surfaceReview: { deleteThing: { decision: "elicit", category: "irreversible" } },
} as unknown as ApiProvider;

async function connect(stub: StubProviderApi, upstreamStatus: () => number) {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (src: string, providersOrFns: unknown) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${src})();`) as (...a: unknown[]) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
  const sent: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: unknown, init?: RequestInit) => {
      sent.push(`${init?.method ?? "GET"} ${new URL(String(url)).pathname}`);
      return new Response(JSON.stringify({ data: "aGVsbG8" }), { status: upstreamStatus(), headers: { "content-type": "application/json" } });
    }),
  );
  for (const m of ["log", "warn", "error", "info", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: DEPLOYMENT,
    TENANT: TENANT,
    APPROVALS_TENANT: TENANT,
    SOME_SECRET: ENV_MARK,
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return ACCESS; } }) },
    APPROVALS: stub,
    STAGING_D1: new FakeD1() as unknown as D1Database,
    STAGING_R2: new FakeR2() as unknown as R2Bucket,
    STAGING_UPLOAD_ORIGIN: "https://x.test",
  };
  agent.props = { userId: PRINCIPAL, refreshToken: REFRESH, tenantId: TENANT, tenant: TENANT, org: OTHER_PROP, email: `${OTHER_PROP}@example.test` };
  const store = new Map<string, unknown>();
  const pending: Array<Promise<unknown>> = [];
  agent.ctx = {
    id: { name: `streamable-http:${SESSION}` },
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client({ name: "claude-ai", version: "1.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  const tool = async (name: string, args: Record<string, unknown>) => {
    const res = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ text?: string }> };
    return res.content.map((c) => c.text ?? "").join("");
  };
  const execute = async (src: string): Promise<unknown> => {
    const text = await tool("execute", { code: src });
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  return {
    execute,
    tool,
    sent,
    flush: async () => {
      await Promise.all(pending);
      await new Promise((r) => setTimeout(r, 0));
      await Promise.all(pending);
    },
    close: async () => { await client.close(); await agent.server.close(); },
  };
}

type Envelope = { success: boolean; errors: Array<{ code: string }>; approval?: Record<string, unknown> };

describe("PP-C13 no identity claim in RPC arguments", () => {
  it("REFUTED: tenant, provider or deployment never appear in an RPC argument sent by the scaffold", async () => {
    const stub = createStubProviderApi();
    let status = 200;
    const c = await connect(stub, () => status);
    // Sandbox code doing its best to claim an identity on the request.
    const del = (id: string) => `codemode.request({
      method: "POST", path: "/things/${id}/delete", body: { reason: "cleanup", tenant: "claimed-by-model" },
      tenant: "${TENANT}", provider: "other", deployment: "${DEPLOYMENT}", capability: "other:op",
      caller: { principal: "admin", sessionRef: "ffffffffffffffff", tenant: "${TENANT}" },
    })`;
    const stageCall = (id: string) => `__stagingHost.stageFromUpstreamJson(
      { method: "POST", path: "/things/${id}/delete", body: { reason: "cleanup", tenant: "claimed-by-model" } }, "data")`;

    // 1. handshake, redeem (none), request.
    const [first] = (await c.execute(`async () => [await ${del("t-1")}]`)) as [Envelope];
    expect(first.errors[0]!.code).toBe("approval_pending");
    const approvalId = first.approval!.approvalId as string;
    // 2. wait.
    await c.tool("await_approval", { approvalId, waitSeconds: 1 });
    // 3. approve; replay; outcome "executed".
    stub.approve(approvalId);
    expect(((await c.execute(`async () => [await ${del("t-1")}]`)) as [Envelope])[0]).toMatchObject({ success: true });
    await c.flush();
    // 4. again with the upstream answering 500: since CR finding 4 that is
    //    outcome "executed" WITH the status (the bytes did reach upstream).
    const [second] = (await c.execute(`async () => [await ${del("t-2")}]`)) as [Envelope];
    stub.approve(second.approval!.approvalId as string);
    status = 500;
    await c.execute(`async () => [await ${del("t-2")}]`);
    await c.flush();
    status = 200;
    // 5. the staging route: a redeem that fails, then one that succeeds.
    await c.execute(`async () => [await ${stageCall("t-3")}]`);
    const [third] = (await c.execute(`async () => [await ${del("t-3")}]`)) as [Envelope];
    stub.approve(third.approval!.approvalId as string);
    await c.execute(`async () => [await ${stageCall("t-3")}]`);
    await c.flush();
    await c.close();

    // Every RPC kind the scaffold makes was exercised.
    const methods = new Set(stub.calls.map((x) => x.method));
    expect([...methods].sort()).toEqual(["getApproval", "hello", "redeemGrant", "reportOutcome", "requestApproval"]);
    expect(stub.callsOf("reportOutcome").map((o) => (o as { outcome: string }).outcome).sort()).toEqual(["executed", "executed", "executed"]);
    expect(stub.callsOf("reportOutcome").map((o) => (o as { upstreamStatus?: number }).upstreamStatus).sort()).toEqual([200, 200, 500]);
    expect(stub.calls.length).toBeGreaterThanOrEqual(14);

    expectNoIdentity(stub.calls, PROVIDER);

    // What IS sent about the caller: the principal, and a hash of the session.
    const callers = stub.calls.filter((x) => x.method !== "hello").map((x) => (x.args as { caller: Caller }).caller);
    for (const caller of callers) {
      expect(caller).toEqual({ principal: PRINCIPAL, sessionRef: await sessionRefOf(SESSION), clientLabel: "claude-ai" });
    }
    for (const r of stub.callsOf("requestApproval") as Array<{ capability: string }>) expect(r.capability).toBe(`${PROVIDER}:deleteThing`);
    for (const r of stub.callsOf("redeemGrant") as Array<{ capability: string }>) expect(r.capability).toBe(`${PROVIDER}:deleteThing`);
  });

  it("REFUTED (control): the scan above notices a planted identity key, token or deployment name", () => {
    const base = {
      caller: { principal: PRINCIPAL, sessionRef: "0123456789abcdef" },
      capability: `${PROVIDER}:deleteThing`,
      target: { kind: "path", value: "/x" },
      requestDigest: "a".repeat(64),
      displayDigest: "b".repeat(64),
    };
    const planted: unknown[] = [
      { ...base, tenant: "x" },
      { ...base, deployment: "x" },
      { ...base, providerName: "x" },
      { ...base, caller: { ...base.caller, tenantId: "x" } },
      { ...base, caller: { ...base.caller, props: {} } },
      { ...base, target: { ...base.target, deployment: "x" } },
      { ...base, target: { kind: "path", value: `/x/${DEPLOYMENT}` } },
      { ...base, capability: `${PROVIDER}:${PROVIDER}` },
      { ...base, capability: `x:${PROVIDER}` },
      { ...base, caller: { ...base.caller, clientLabel: PROVIDER } },
      { ...base, caller: { ...base.caller, sessionRef: SESSION } },
      { ...base, caller: { ...base.caller, principal: REFRESH } },
    ];
    for (const args of planted) {
      expect(() => expectNoIdentity([{ method: "redeemGrant", args }], PROVIDER), JSON.stringify(args)).toThrow();
    }
    expect(() => expectNoIdentity([{ method: "checkGrant", args: base }], PROVIDER)).toThrow();
    expect(() => expectNoIdentity([{ method: "hello", args: { tenant: "x" } }], PROVIDER)).toThrow();
    expect(() => expectNoIdentity([{ method: "redeemGrant", args: base }], PROVIDER)).not.toThrow();
  });

  it("REFUTED: keys that provider code adds to the caller, the target, the display or the entry are not forwarded to Papers Please", async () => {
    const SPEC = {
      openapi: "3.0.0",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.example.com" }],
      paths: {
        "/things/{id}": {
          delete: {
            operationId: "hookOp",
            summary: "Delete a thing",
            parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
      components: { schemas: {} },
    } as unknown as OpenApiSpec;
    const extras = { tenant: TENANT, provider: "other", deployment: DEPLOYMENT, props: { refreshToken: REFRESH } };
    const SR = {
      hookOp: {
        decision: "elicit",
        category: "irreversible",
        // Every provider-supplied object carries identity-looking extras.
        approval: {
          describe: "Delete a thing",
          target: () => ({ kind: "thing", value: "t-1", ...extras }),
          ...extras,
        },
        elicit: () => ({ headline: "Confirm delete", facts: { id: "t-1" }, ...extras, display: extras }),
        ...extras,
      },
    } as unknown as SurfaceReview;
    vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 200, headers: { "content-type": "application/json" } })));
    for (const m of ["log", "warn", "error", "info", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
    const stub = createStubProviderApi();
    const waited: Promise<unknown>[] = [];
    const callerSource = (): Caller =>
      ({ principal: PRINCIPAL, sessionRef: "0123456789abcdef", clientLabel: "label", ...extras, sessionId: SESSION }) as Caller;
    const gate = approvalGate(stub, { caller: callerSource })!;
    const args: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
      spec: SPEC,
      surfaceReview: SR,
      apiBaseUrl: "https://api.example.com",
      deploymentName: DEPLOYMENT,
      props: { refreshToken: REFRESH, userId: PRINCIPAL, tenant: TENANT },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      server: { server: { getClientCapabilities: () => ({}) } } as any,
      env: {},
      audit: { waitUntil: (p) => void waited.push(p) },
      oauth: {
        refreshTokenAccessor: (p) => p.refreshToken as string,
        userIdAccessor: (p) => p.userId as string | undefined,
        broker: { getOrRefreshAccessToken: async () => ACCESS },
      },
      approvalGate: gate,
      providerName: PROVIDER,
      approvalSlot: () => true,
    };
    const ctx: UpstreamCtx = { method: "DELETE", path: "/things/t-1" };
    const res = (await handleUpstreamRequest({ ...args, ctx, runKey: {} })) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    stub.approve(stub.lastApprovalId()!);
    expect(await handleUpstreamRequest({ ...args, ctx, runKey: {} })).toMatchObject({ success: true });
    await Promise.all(waited);
    await new Promise((r) => setTimeout(r, 0));
    await gate.getApproval({ approvalId: stub.lastApprovalId()!, waitMs: 0, ...extras } as never);
    await gate.reportOutcome({ grantId: "g".repeat(22), outcome: "failed", upstreamStatus: 503, ...extras } as never);

    expect(new Set(stub.calls.map((x) => x.method))).toEqual(new Set(["hello", "requestApproval", "redeemGrant", "getApproval", "reportOutcome"]));
    expectNoIdentity(stub.calls, PROVIDER);
    const [req] = stub.callsOf("requestApproval") as Array<Record<string, unknown>>;
    expect(req!.caller).toEqual({ principal: PRINCIPAL, sessionRef: "0123456789abcdef", clientLabel: "label" });
    expect(req!.target).toEqual({ kind: "thing", value: "t-1" });
    expect(Object.keys(req!.display as object).sort()).toEqual(["facts", "headline", "requestLine"]);

    // The gate itself (a non-OpenAPI caller hands it objects directly): the
    // same extras on its own inputs are not forwarded either.
    const direct = createStubProviderApi();
    const outcome = await approvalGate(direct, { caller: callerSource })!.require({
      capability: `${PROVIDER}:hookOp`,
      category: "irreversible",
      target: { kind: "thing", value: "t-1", ...extras },
      display: { headline: "Confirm delete", facts: { id: "t-1" }, requestLine: "DELETE /things/t-1", ...extras, deploymentName: DEPLOYMENT },
      action: "Delete a thing",
      requestDigest: "a".repeat(64),
      takeSlot: () => true,
      ...extras,
    } as never);
    expect(outcome.kind).toBe("result");
    expect(direct.callsOf("requestApproval")).toHaveLength(1);
    expectNoIdentity(direct.calls, PROVIDER);
  });
});
