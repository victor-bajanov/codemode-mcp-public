// packages/scaffold/src/__tests__/transport-session.test.ts
//
// Session wiring of the upstream transport (browser provider plan §2.3,
// Card I; Card B adjudication notes I-1, I-2; Card C adjudication I-C1).
//
// The factory creates at most one transport per session DO, lazily (never at
// init), hands it to the request handler in place of the global `fetch`, and
// gives it a `TransportContext` whose gate is the very `approvalGate()`
// instance the handler uses and whose caller is the gate's caller source.
// `destroy()` awaits `close("session-end")` (bounded) and then tears the DO
// down; a provider without `createTransport` behaves exactly as before.

import { describe, it, expect, expectTypeOf, vi, afterEach } from "vitest";
import { REDACTED } from "../secrets/scrub";
import { McpAgent } from "agents/mcp";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  createProviderMcpAgent,
  EXECUTE_OUTPUT_WITHHELD,
  SESSION_ENDED_TEXT,
  TRANSPORT_CLOSE_TIMEOUT_MS,
} from "../mcp-agent-factory";
import { createStubProviderApi, type StubProviderApi } from "../approval/testing/stub-provider-api";
import { sessionRefOf } from "../approval";
import type { ReleaseCapableGate } from "../approval/gate";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import type {
  ApiProvider,
  TransportContext,
  TransportMeta,
  TransportRun,
  UpstreamTransport,
} from "../api-provider";

describe("the transport interface has per-run scopes (C adjudication I-C1)", () => {
  it("UpstreamTransport has beginRun(): TransportRun and no endRun", () => {
    // Type-level: `pnpm --filter @local/scaffold typecheck` is the assertion.
    expectTypeOf<UpstreamTransport>().toHaveProperty("beginRun");
    expectTypeOf<UpstreamTransport>().not.toHaveProperty("endRun");
    expectTypeOf<ReturnType<UpstreamTransport["beginRun"]>>().toEqualTypeOf<TransportRun>();
    expectTypeOf<ReturnType<TransportRun["scrubValues"]>>().toEqualTypeOf<readonly string[]>();
    expectTypeOf<TransportRun["end"]>().toEqualTypeOf<() => void>();
    expectTypeOf<ReturnType<UpstreamTransport["scrubValues"]>>().toEqualTypeOf<readonly string[]>();
    expectTypeOf<TransportContext<unknown>["gate"]>().toEqualTypeOf<ReleaseCapableGate | undefined>();
  });
});

const SPEC = {
  openapi: "3.0.0",
  info: { title: "Transport", version: "1" },
  paths: {
    "/things": { get: { operationId: "listThings", summary: "List things", responses: {} } },
    "/things/{thingId}/delete": {
      post: {
        operationId: "deleteThing",
        summary: "Delete a thing",
        parameters: [{ name: "thingId", in: "path", required: true, schema: { type: "string" } }],
        responses: {},
      },
    },
  },
};

const SURFACE = {
  listThings: { decision: "allow", category: "standard_read" },
  deleteThing: { decision: "elicit", category: "standard_write" },
};

const baseProvider = {
  name: "transport-e2e",
  displayName: "Transport e2e",
  oauth: {} as never,
  apiBaseUrl: "https://upstream.example",
  spec: SPEC,
  surfaceReview: SURFACE,
};

interface FakeTransport extends UpstreamTransport {
  ctx: TransportContext<Record<string, unknown>>;
  sent: Array<{ url: string; meta: TransportMeta }>;
  closed: string[];
}

/** A provider whose `createTransport` records every context and transport. */
function transportProvider(opts: { close?: (t: FakeTransport) => Promise<void> } = {}) {
  const created: FakeTransport[] = [];
  const createTransport = vi.fn((ctx: TransportContext<Record<string, unknown>>): UpstreamTransport => {
    const t: FakeTransport = {
      ctx,
      sent: [],
      closed: [],
      send: vi.fn(async (url: string, _init: RequestInit, meta: TransportMeta) => {
        t.sent.push({ url, meta });
        return new Response(JSON.stringify({ via: "transport" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
      scrubValues: () => [],
      beginRun: vi.fn(() => ({ scrubValues: () => [], end: () => {} })),
      close: vi.fn(async (reason: "session-end") => {
        t.closed.push(reason);
        if (opts.close) await opts.close(t);
      }),
    };
    created.push(t);
    return t;
  });
  const provider = { ...baseProvider, createTransport } as unknown as ApiProvider;
  return { provider, created, createTransport };
}

const broker = { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) };
const SESSION_ID = "session-transport";

function stubExecutorWithNodeEval(): void {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
}

function stubFetch() {
  const f = vi.fn(async () => new Response(JSON.stringify({ via: "fetch" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  }));
  vi.stubGlobal("fetch", f);
  return f;
}

function quietLogs(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  return lines;
}

interface ConnectOpts {
  approvals?: StubProviderApi;
  env?: Record<string, unknown>;
  props?: Record<string, unknown>;
  elicitation?: boolean;
}

async function connect(provider: ApiProvider, opts: ConnectOpts = {}) {
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "transport-deployment",
    TOKEN_BROKER: broker,
    ...(opts.approvals ? { APPROVALS: opts.approvals } : {}),
    ...(opts.env ?? {}),
  };
  agent.props = opts.props ?? { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  const pending: Array<Promise<unknown>> = [];
  const waitUntil = vi.fn((p: Promise<unknown>) => void pending.push(p));
  agent.ctx = {
    id: { name: `streamable-http:${SESSION_ID}` },
    waitUntil,
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client(
    { name: "claude-ai", version: "1.0" },
    { capabilities: opts.elicitation ? { elicitation: {} } : {} },
  );
  if (opts.elicitation) {
    client.setRequestHandler(ElicitRequestSchema, async () => ({ action: "accept", content: { confirm: true } }));
  }
  await client.connect(clientTransport);
  const execute = async (code: string) => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    return { isError: res.isError === true, text: res.content.map((c) => c.text ?? "").join("") };
  };
  return {
    agent,
    client,
    execute,
    waitUntil,
    flush: async () => void (await Promise.all(pending)),
    close: async () => {
      await client.close();
      await agent.server.close();
    },
  };
}

const LIST = `async () => await codemode.request({ method: "GET", path: "/things" })`;
const DELETE = `async () => await codemode.request({ method: "POST", path: "/things/t-1/delete", body: {} })`;

/** `super.destroy` of the factory's class: stubbed (the real one aborts the isolate). */
function stubSuperDestroy() {
  return vi.spyOn(McpAgent.prototype, "destroy").mockImplementation(async () => {});
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("one transport per session DO, created lazily", () => {
  it("init() does not create it; the first execute does; later executes reuse it", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const fetchSpy = stubFetch();
    const { provider, created, createTransport } = transportProvider();
    const s = await connect(provider);
    expect(createTransport).not.toHaveBeenCalled();
    await s.client.listTools();
    expect(createTransport).not.toHaveBeenCalled();
    const first = await s.execute(LIST);
    expect(first.isError).toBe(false);
    expect(first.text).toContain("transport");
    await s.execute(LIST);
    expect(createTransport).toHaveBeenCalledTimes(1);
    expect(created[0]!.sent).toHaveLength(2);
    expect(fetchSpy).not.toHaveBeenCalled();
    await s.close();
  });

  it("two session DOs get two transports", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const a = await connect(provider);
    const b = await connect(provider);
    await a.execute(LIST);
    await b.execute(LIST);
    expect(created).toHaveLength(2);
    expect(created[0]!.sent).toHaveLength(1);
    expect(created[1]!.sent).toHaveLength(1);
    await a.close();
    await b.close();
  });

  it("buildUpstreamArgs passes it: send gets the URL and meta { operationId, lookup: false } and fetch is never called", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const fetchSpy = stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    expect(created[0]!.sent[0]!.url).toBe("https://upstream.example/things");
    expect(created[0]!.sent[0]!.meta).toMatchObject({ operationId: "listThings", lookup: false });
    expect(created[0]!.sent[0]!.meta.grantId).toBeUndefined();
    expect(fetchSpy).not.toHaveBeenCalled();
    await s.close();
  });

  it("a transport provider never gets staging, even with the staging bindings (nothing released may be persisted)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider } = transportProvider();
    const s = await connect(provider, {
      env: {
        STAGING_D1: new FakeD1(),
        STAGING_R2: new FakeR2(),
        STAGING_UPLOAD_ORIGIN: "https://transport.example",
      },
    });
    const { tools } = await s.client.listTools();
    expect(tools.map((t) => t.name)).not.toContain("register_file_handle");
    const out = await s.execute(`async () => typeof __stagingHost`);
    expect(out.text).toContain("undefined");
    await s.close();
  });
});

describe("the TransportContext", () => {
  it("without APPROVALS: gate is undefined, env is the DO env, caller() is still the session's caller", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    const ctx = created[0]!.ctx;
    expect(ctx.gate).toBeUndefined();
    expect(ctx.env).toBe(s.agent.env);
    expect(ctx.caller()).toEqual({
      principal: "u1",
      sessionRef: await sessionRefOf(SESSION_ID),
      clientLabel: "claude-ai",
    });
    await s.close();
  });

  it("with APPROVALS: gate is the same approvalGate() instance the handler uses (a gated call goes through ctx.gate.require)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const stub = createStubProviderApi();
    const { provider, created } = transportProvider();
    const s = await connect(provider, { approvals: stub });
    await s.execute(LIST);
    const gate = created[0]!.ctx.gate!;
    expect(typeof gate.checkGrant).toBe("function");
    expect(typeof gate.releaseGrants).toBe("function");
    const requireSpy = vi.spyOn(gate, "require");
    const out = await s.execute(DELETE);
    expect(out.text).toContain("approval_pending");
    expect(requireSpy).toHaveBeenCalledTimes(1);
    await s.close();
  });

  it("caller() is the gate's caller: principal, sessionRef and client label, as sent to Papers Please", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const stub = createStubProviderApi();
    const { provider, created } = transportProvider();
    const s = await connect(provider, { approvals: stub });
    await s.execute(DELETE);
    await s.execute(LIST);
    const caller = created[0]!.ctx.caller();
    const sessionRef = await sessionRefOf(SESSION_ID);
    expect(caller).toEqual({ principal: "u1", sessionRef, clientLabel: "claude-ai" });
    const [req] = stub.callsOf("requestApproval") as Array<{ caller: unknown }>;
    expect(req!.caller).toEqual(caller);
    await s.close();
  });

  it("caller() is null without a session principal", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider, { approvals: createStubProviderApi(), props: { refreshToken: "RT" } });
    // No principal: the handler refuses before any send, so make the transport exist via a run.
    await s.execute(LIST);
    expect(created).toHaveLength(1);
    expect(created[0]!.ctx.caller()).toBeNull();
    await s.close();
  });

  it("waitUntil is the DO's waitUntil", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    const p = Promise.resolve("x");
    created[0]!.ctx.waitUntil(p);
    expect(s.waitUntil).toHaveBeenCalledWith(p);
    await s.close();
  });

  it("audit writes one AUDIT line with fixed keys under `transport`, the decision and reason lifted out", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    created[0]!.ctx.audit({ event: "grants-release-failed", decision: "deny", reason: "release-failed", n: 2, ok: false });
    await s.flush();
    const lines = logs
      .filter((l) => l.startsWith("AUDIT "))
      .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
      .filter((l) => l.method === "TRANSPORT");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({
      deployment: "transport-deployment",
      method: "TRANSPORT",
      path: "transport",
      decision: "deny",
      reason: "release-failed",
      principalId: "u1",
      transport: { event: "grants-release-failed", n: 2, ok: false },
    });
    await s.close();
  });

  it("audit drops keys that are not short identifiers and values that are not string, number or boolean, and caps strings", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    created[0]!.ctx.audit({
      event: "x".repeat(500),
      "bad key": "v",
      ["k".repeat(40)]: "v",
      obj: { nested: true } as unknown as string,
      inf: Number.POSITIVE_INFINITY,
    });
    await s.flush();
    const line = logs
      .filter((l) => l.startsWith("AUDIT "))
      .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
      .find((l) => l.method === "TRANSPORT")!;
    const t = line.transport as Record<string, unknown>;
    expect(Object.keys(t)).toEqual(["event"]);
    expect((t.event as string).length).toBe(128);
    expect(line.decision).toBe("deny");
    await s.close();
  });
});

describe("transport audit lines: default decision and fail closed (sec-i 6, 8)", () => {
  async function auditLineFor(
    fields: Record<string, string | number | boolean>,
    scrubValues?: () => readonly string[],
  ): Promise<Record<string, unknown>> {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    if (scrubValues) created[0]!.scrubValues = scrubValues;
    created[0]!.ctx.audit(fields);
    await s.flush();
    await s.close();
    const all = logs.filter((l) => l.startsWith("AUDIT ") && l.includes('"TRANSPORT"'));
    expect(all).toHaveLength(1);
    return JSON.parse(all[0]!.slice(6)) as Record<string, unknown>;
  }
  const V = "dummyKeyValue01";

  it("a line without a decision is recorded as deny", async () => {
    const line = await auditLineFor({ event: "grants-release-failed" });
    expect(line.decision).toBe("deny");
  });

  it("scrubValues throws: every string (reason included) is [redacted]; numbers, booleans and decision kept", async () => {
    const line = await auditLineFor({ detail: `oops ${V}`, reason: "x", n: 3, ok: true, decision: "allow" }, () => {
      throw new Error(`no ${V}`);
    });
    expect(line).toMatchObject({ decision: "allow", reason: REDACTED, transport: { detail: REDACTED, n: 3, ok: true } });
    expect(JSON.stringify(line)).not.toContain(V);
  });

  it("scrubValues answers a non-list: the same fail-closed line", async () => {
    const line = await auditLineFor({ detail: `oops ${V}`, reason: "x", n: 3, ok: true }, () => 5 as unknown as string[]);
    expect(line).toMatchObject({ reason: REDACTED, transport: { detail: REDACTED, n: 3, ok: true } });
    expect(JSON.stringify(line)).not.toContain(V);
  });

  it("a key that is a held value is dropped", async () => {
    const line = await auditLineFor({ [V]: "a", event: "e" }, () => [V]);
    expect(line.transport).toEqual({ event: "e" });
    expect(JSON.stringify(line)).not.toContain(V);
  });
});

describe("transport audit lines are scrubbed (defence in depth)", () => {
  it("a string field carrying a held value is written as [redacted]", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    const value = "dummy-audit-VALUE-1";
    created[0]!.scrubValues = () => [value];
    created[0]!.ctx.audit({ event: `oops ${value}` });
    await s.flush();
    const text = logs.filter((l) => l.startsWith("AUDIT ")).join("\n");
    expect(text).not.toContain(value);
    expect(text).toContain("oops [redacted]");
    await s.close();
  });
});

describe("destroy()", () => {
  it("awaits transport.close('session-end') and then calls super.destroy", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const order: string[] = [];
    const { provider, created } = transportProvider({
      close: async () => {
        await new Promise((r) => setTimeout(r, 5));
        order.push("close-settled");
      },
    });
    const superDestroy = stubSuperDestroy().mockImplementation(async () => void order.push("super.destroy"));
    const s = await connect(provider);
    await s.execute(LIST);
    await s.agent.destroy();
    expect(created[0]!.closed).toEqual(["session-end"]);
    expect(order).toEqual(["close-settled", "super.destroy"]);
    expect(superDestroy).toHaveBeenCalledTimes(1);
    await s.close();
  });

  it("with the stub provider API: close → gate.releaseGrants() is an RPC carrying the session's caller, and resolves true", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const stub = createStubProviderApi();
    const results: boolean[] = [];
    const { provider } = transportProvider({
      close: async (t) => {
        results.push(await t.ctx.gate!.releaseGrants());
      },
    });
    stubSuperDestroy();
    const s = await connect(provider, { approvals: stub });
    await s.execute(LIST);
    await s.close();
    await s.agent.destroy();
    expect(results).toEqual([true]);
    const calls = stub.callsOf("releaseGrants") as Array<{ caller: unknown; grantIds?: unknown }>;
    expect(calls).toHaveLength(1);
    expect(calls[0]!.caller).toEqual({
      principal: "u1",
      sessionRef: await sessionRefOf(SESSION_ID),
      clientLabel: "claude-ai",
    });
    expect(calls[0]!.grantIds).toBeUndefined();
  });

  it("drains a releaseGrants handed to ctx.waitUntil (not awaited by close) before super.destroy", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const order: string[] = [];
    const stub = createStubProviderApi().script("releaseGrants", { delayMs: 0 });
    const { provider } = transportProvider({
      close: async (t) => {
        t.ctx.waitUntil(t.ctx.gate!.releaseGrants().then((ok) => void order.push(`released:${ok}`)));
      },
    });
    stubSuperDestroy().mockImplementation(async () => void order.push("super.destroy"));
    const s = await connect(provider, { approvals: stub });
    await s.execute(LIST);
    await s.close();
    await s.agent.destroy();
    expect(order).toEqual(["released:true", "super.destroy"]);
  });

  it("a rejecting close still drains a releaseGrants it deferred via ctx.waitUntil before super.destroy", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const order: string[] = [];
    const stub = createStubProviderApi().script("releaseGrants", { delayMs: 0 });
    const { provider } = transportProvider({
      close: async (t) => {
        t.ctx.waitUntil(t.ctx.gate!.releaseGrants().then((ok) => void order.push(`released:${ok}`)));
        throw new Error("close failed");
      },
    });
    stubSuperDestroy().mockImplementation(async () => void order.push("super.destroy"));
    const s = await connect(provider, { approvals: stub });
    await s.execute(LIST);
    await s.close();
    await s.agent.destroy();
    expect(order).toEqual(["released:true", "super.destroy"]);
    await s.flush();
    const reasons = logs
      .filter((l) => l.startsWith("AUDIT ") && l.includes('"TRANSPORT"'))
      .map((l) => (JSON.parse(l.slice(6)) as Record<string, unknown>).reason);
    expect(reasons).toEqual(["transport-close-failed"]);
  });

  it("drains a chained waitUntil (registered by a waitUntil callback) before super.destroy", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const order: string[] = [];
    const tick = () => new Promise((r) => setTimeout(r, 0));
    const { provider } = transportProvider({
      close: async (t) => {
        t.ctx.waitUntil(
          (async () => {
            await tick();
            t.ctx.waitUntil(
              (async () => {
                await tick();
                order.push("chained");
              })(),
            );
          })(),
        );
      },
    });
    stubSuperDestroy().mockImplementation(async () => void order.push("super.destroy"));
    const s = await connect(provider);
    await s.execute(LIST);
    await s.close();
    await s.agent.destroy();
    expect(order).toEqual(["chained", "super.destroy"]);
  });

  it("a waitUntil that never settles: super.destroy at exactly TRANSPORT_CLOSE_TIMEOUT_MS (one budget), timeout audited once", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider } = transportProvider({
      close: async (t) => {
        await new Promise((r) => setTimeout(r, 1_000));
        t.ctx.waitUntil(new Promise(() => {}));
      },
    });
    const superDestroy = stubSuperDestroy();
    const s = await connect(provider);
    await s.execute(LIST);
    await s.close();
    vi.useFakeTimers();
    const done = s.agent.destroy();
    await vi.advanceTimersByTimeAsync(TRANSPORT_CLOSE_TIMEOUT_MS - 1);
    expect(superDestroy).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await done;
    expect(superDestroy).toHaveBeenCalledTimes(1);
    await vi.runAllTimersAsync();
    const reasons = logs
      .filter((l) => l.startsWith("AUDIT ") && l.includes('"TRANSPORT"'))
      .map((l) => (JSON.parse(l.slice(6)) as Record<string, unknown>).reason);
    expect(reasons).toEqual(["transport-close-timeout"]);
  });

  it("two destroy() calls before the close settles: close once; neither tears down before it settled; both resolve", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const order: string[] = [];
    let release!: () => void;
    const { provider, created } = transportProvider({
      close: () =>
        new Promise<void>((r) => {
          release = () => {
            order.push("close-settled");
            r();
          };
        }),
    });
    const superDestroy = stubSuperDestroy().mockImplementation(async () => void order.push("super.destroy"));
    const s = await connect(provider);
    await s.execute(LIST);
    await s.close();
    const d1 = s.agent.destroy();
    const d2 = s.agent.destroy();
    await new Promise((r) => setTimeout(r, 5));
    expect(superDestroy).not.toHaveBeenCalled();
    release();
    await Promise.all([d1, d2]);
    expect(created[0]!.close).toHaveBeenCalledTimes(1);
    expect(order).toEqual(["close-settled", "super.destroy", "super.destroy"]);
  });

  it("ctx.waitUntil still hands each original promise to the DO", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created } = transportProvider();
    const s = await connect(provider);
    await s.execute(LIST);
    const a = Promise.resolve(1);
    const b = Promise.reject(new Error("x"));
    b.catch(() => {});
    created[0]!.ctx.waitUntil(a);
    created[0]!.ctx.waitUntil(b);
    expect(s.waitUntil).toHaveBeenCalledWith(a);
    expect(s.waitUntil).toHaveBeenCalledWith(b);
    await s.close();
  });

  it("a run after (or racing) destroy never creates a second, unclosed transport", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, created, createTransport } = transportProvider();
    stubSuperDestroy();
    const s = await connect(provider);
    await s.execute(LIST);
    await s.agent.destroy();
    await s.execute(LIST);
    expect(createTransport).toHaveBeenCalledTimes(1);
    expect(created[0]!.closed).toEqual(["session-end"]);
    await s.close();
  });

  it("after destroy, a never-used transport provider's run gets the session-ended text, not the withheld text (CR #5)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider, createTransport } = transportProvider();
    stubSuperDestroy();
    const s = await connect(provider);
    await s.agent.destroy();
    const out = await s.execute(LIST);
    expect(out.isError).toBe(true);
    expect(out.text).toBe(`Error: ${SESSION_ENDED_TEXT}`);
    expect(SESSION_ENDED_TEXT).toBe("this MCP session has ended; reconnect");
    expect(createTransport).not.toHaveBeenCalled();
    await s.close();
  });

  it("without a transport created yet: createTransport is never called just to close it", async () => {
    const { provider, createTransport } = transportProvider();
    const superDestroy = stubSuperDestroy();
    const s = await connect(provider);
    await s.agent.destroy();
    expect(createTransport).not.toHaveBeenCalled();
    expect(superDestroy).toHaveBeenCalledTimes(1);
    await s.close();
  });

  it("a rejecting close still tears the DO down, and the rejection text is not logged", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubFetch();
    const { provider } = transportProvider({
      close: async () => {
        throw new Error("browser said SECRET-TEXT-1");
      },
    });
    const superDestroy = stubSuperDestroy();
    const s = await connect(provider);
    await s.execute(LIST);
    await expect(s.agent.destroy()).resolves.toBeUndefined();
    expect(superDestroy).toHaveBeenCalledTimes(1);
    await s.flush();
    expect(logs.join("\n")).not.toContain("SECRET-TEXT-1");
    const line = logs
      .filter((l) => l.startsWith("AUDIT "))
      .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
      .find((l) => l.method === "TRANSPORT");
    expect(line).toMatchObject({ path: "transport", decision: "deny", reason: "transport-close-failed" });
    await s.close();
  });

  it("a close that never settles is abandoned after TRANSPORT_CLOSE_TIMEOUT_MS, then super.destroy runs", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubFetch();
    const { provider } = transportProvider({ close: () => new Promise<void>(() => {}) });
    const superDestroy = stubSuperDestroy();
    const logs = (console.log as unknown as { mock: { calls: unknown[][] } }).mock.calls;
    const s = await connect(provider);
    await s.execute(LIST);
    await s.close();
    vi.useFakeTimers();
    const done = s.agent.destroy();
    await vi.advanceTimersByTimeAsync(TRANSPORT_CLOSE_TIMEOUT_MS - 1);
    expect(superDestroy).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await done;
    expect(superDestroy).toHaveBeenCalledTimes(1);
    await vi.runAllTimersAsync();
    const reasons = logs
      .map((c) => String(c[0]))
      .filter((l) => l.startsWith("AUDIT "))
      .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
      .filter((l) => l.method === "TRANSPORT")
      .map((l) => l.reason);
    expect(reasons).toEqual(["transport-close-timeout"]);
  });
});

describe("providers without createTransport (parity)", () => {
  async function surfaces(provider: ApiProvider, approvals?: StubProviderApi) {
    const s = await connect(provider, approvals ? { approvals } : {});
    const tools = await s.client.listTools();
    const res = await s.client.listResources();
    await s.close();
    return JSON.stringify({ tools, res });
  }

  it("tools/list, the docs enum, the compact descriptions and resources are byte-identical with and without createTransport", async () => {
    const plain = { ...baseProvider } as unknown as ApiProvider;
    const { provider: withTransport } = transportProvider();
    expect(await surfaces(withTransport)).toBe(await surfaces(plain));
    expect(await surfaces(withTransport, createStubProviderApi())).toBe(
      await surfaces(plain, createStubProviderApi()),
    );
  });

  it("execute output and the request path are unchanged: global fetch is called, and destroy makes no releaseGrants RPC", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const fetchSpy = stubFetch();
    const stub = createStubProviderApi();
    const superDestroy = stubSuperDestroy();
    const plain = { ...baseProvider } as unknown as ApiProvider;
    const s = await connect(plain, { approvals: stub });
    const out = await s.execute(LIST);
    expect(out.text).toContain("fetch");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    await s.close();
    await s.agent.destroy();
    expect(superDestroy).toHaveBeenCalledTimes(1);
    expect(stub.callsOf("releaseGrants")).toHaveLength(0);
  });
});
