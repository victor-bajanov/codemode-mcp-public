// packages/scaffold/src/__tests__/secrets-session-no-persist.test.ts
//
// S8 at the session (browser provider plan §2.2 suite S mapping, Card I), and
// the phase 2 exit test: "a fake consumer obtains a grant, has a test secret
// released by the stub vault Worker, uses it, and every leak test is green;
// with either binding removed, the consumer refuses".
//
// Attacker: sandbox code (a prompt-injected model) driving a full credential
//   flow, hoping a released value lands somewhere durable (DO storage, KV,
//   R2, D1) or in what the model reads (tool results, envelopes, errors) or
//   in a log line.
// Control: the factory's real init() and execute path, with the stub Papers
//   Please Worker on APPROVALS, the stub vault Worker on VAULT and a fake
//   provider transport built on the scaffold's own `vaultClient` and
//   `SecretHolder` (the browser provider's channel is a recording fake).
//   Across lookup → gate (granted) → release → inject → purge → destroy, the
//   DO storage, KV, R2 and D1 record zero writes after init; the value
//   reaches the fake channel, and never a model-bound byte or a log line.

import { describe, it, expect, vi, afterEach } from "vitest";
import { McpAgent } from "agents/mcp";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { APPROVAL_CONTRACT } from "@papers-please/contract";
import { createProviderMcpAgent } from "../mcp-agent-factory";
import { createStubProviderApi, type StubProviderApi } from "../approval/testing/stub-provider-api";
import { StubConsumerApi } from "../secrets/testing/stub-consumer-api";
import { vaultClient } from "../secrets/vault-client";
import { SecretHolder } from "../secrets/holder";
import { SecretUnavailable } from "../secrets/errors";
import { NO_RELEASE } from "../secrets/texts";
import { scrubForms, REDACTED } from "../secrets/scrub";
import { makeDoStorage } from "./fake-do-state";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import type { ApiProvider, TransportContext, TransportMeta, UpstreamTransport } from "../api-provider";
import type { InspectRequest } from "@local/shared";

/** Dummy values only. */
const VALUE = "dummy-cookie-VALUE-0123456789";
const LABEL = "Example App (personal, label never for the model)";
const HOST = "app.example.com";
const REF = "entry-1";

const hostParam = [{ name: "host", in: "path", required: true, schema: { type: "string" } }];
const jsonBody = { content: { "application/json": { schema: { type: "object" } } } };
const SPEC = {
  openapi: "3.0.0",
  info: { title: "Fake browser", version: "1" },
  paths: {
    "/credentials/{host}": { get: { operationId: "credentials.lookup", parameters: hostParam, responses: {} } },
    "/credentials/{host}/release": {
      post: { operationId: "credentials.release", parameters: hostParam, requestBody: jsonBody, responses: {} },
    },
    "/navigate/{host}": { post: { operationId: "page.navigate", parameters: hostParam, responses: {} } },
    "/close": { post: { operationId: "browser.close", responses: {} } },
  },
};

const SURFACE = {
  "credentials.lookup": { decision: "allow", category: "standard_read" },
  "page.navigate": { decision: "allow", category: "standard_read" },
  "browser.close": { decision: "allow", category: "standard_read" },
  "credentials.release": {
    decision: "elicit",
    category: "capability_escalation",
    approval: {
      tier: 2,
      minTier: 2,
      grant: "once",
      target: (req: InspectRequest) => ({ kind: "host", value: req.pathParams?.["host"] ?? "" }),
      describe: "Sign in to {target} with a stored credential",
      release: (req: InspectRequest) => ({ ref: (req.body as { ref: string }).ref }),
    },
  },
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A provider transport assembled from the scaffold's secrets package, the
 *  way the browser provider does it, with a recording channel. */
function fakeBrowserProvider(consumer: StubConsumerApi | undefined) {
  const channel: Array<{ method: string; params: unknown }> = [];
  const contexts: Array<TransportContext<Record<string, unknown>>> = [];
  const createTransport = (ctx: TransportContext<Record<string, unknown>>): UpstreamTransport => {
    contexts.push(ctx);
    const vault = vaultClient(ctx.env as { VAULT?: unknown; APPROVALS?: unknown }, { caller: ctx.caller });
    const holder = new SecretHolder({
      now: () => Date.now(),
      checkGrant: async (id) => {
        if (!ctx.gate) throw new Error("no gate");
        return ctx.gate.checkGrant(id);
      },
      onPurge: () => {},
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    });
    const refuse = (code: string) => json({ error: { message: code } }, 403);
    return {
      async send(url: string, init: RequestInit, meta: TransportMeta) {
        const path = new URL(url).pathname;
        try {
          switch (meta.operationId) {
            case "credentials.lookup": {
              if (!vault) return refuse(NO_RELEASE);
              const entries = await vault.listEntries(HOST);
              // Metadata the model may see: refs only, never a label.
              return json({ entries: entries.map((e) => ({ ref: e.ref })) });
            }
            case "credentials.release": {
              if (!vault || !meta.grantId) return refuse(NO_RELEASE);
              // The vault Worker learns of the grant from Papers Please.
              consumer?.allowGrant(meta.grantId);
              const body = JSON.parse(String(init.body)) as { ref: string };
              const released = await vault.release({
                grantId: meta.grantId,
                capability: "fake-browser:credentials.release",
                target: { kind: "host", value: HOST },
                ref: body.ref,
              });
              holder.hold(meta.grantId, {
                host: HOST,
                fields: released.fields,
                leaseSeconds: released.leaseSeconds,
                ...(released.notAfter !== undefined ? { notAfter: released.notAfter } : {}),
              });
              return json({ status: "released", host: HOST });
            }
            case "page.navigate": {
              const use = await holder.use(path.split("/")[2] ?? "");
              if (use) {
                channel.push({
                  method: "Network.setCookies",
                  params: { cookies: use.fields.map((f) => ({ name: f.name, value: f.value, domain: HOST })) },
                });
              }
              // A careless page echo: the exit scrub must catch it.
              return json({ status: "navigated", echoed: use?.fields[0]?.value ?? null });
            }
            case "browser.close":
              holder.purge("all", "closed");
              return json({ status: "closed" });
            default:
              return refuse("unknown");
          }
        } catch (e) {
          return refuse(e instanceof SecretUnavailable ? e.code : "failed");
        }
      },
      scrubValues: () => holder.scrubValues(),
      beginRun: () => holder.beginRun(),
      async close() {
        holder.dispose();
        if (ctx.gate) ctx.waitUntil(ctx.gate.releaseGrants());
      },
    };
  };
  const provider = {
    name: "fake-browser",
    displayName: "Fake browser",
    oauth: {} as never,
    apiBaseUrl: "https://browser.invalid",
    spec: SPEC,
    surfaceReview: SURFACE,
    createTransport,
  } as unknown as ApiProvider;
  return { provider, channel, contexts };
}

function stubExecutorWithNodeEval(): void {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>;
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)), logs: [] };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
}

function captureLogs(): string[] {
  const lines: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  }
  return lines;
}

/** A KV namespace whose every call is recorded. */
function recordingKv() {
  const writes: string[] = [];
  return {
    writes,
    kv: {
      get: vi.fn(async () => null),
      list: vi.fn(async () => ({ keys: [], list_complete: true })),
      put: vi.fn(async (k: string) => void writes.push(`put ${k}`)),
      delete: vi.fn(async (k: string) => void writes.push(`delete ${k}`)),
    },
  };
}

async function connect(
  provider: ApiProvider,
  opts: { approvals?: StubProviderApi; vault?: StubConsumerApi },
) {
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  const kv = recordingKv();
  const r2 = new FakeR2();
  const d1 = new FakeD1();
  const r2Put = vi.spyOn(r2, "put");
  const d1Prepare = vi.spyOn(d1, "prepare");
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "fake-browser-dev",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
    OAUTH_KV: kv.kv,
    STAGING_R2: r2,
    STAGING_D1: d1,
    STAGING_UPLOAD_ORIGIN: "https://fake-browser.example",
    ...(opts.approvals ? { APPROVALS: opts.approvals } : {}),
    ...(opts.vault ? { VAULT: opts.vault } : {}),
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  // The fake DO storage, plus every other write-capable surface of the
  // runtime's storage API (all recorded).
  const storage = Object.assign(makeDoStorage(), {
    deleteAll: vi.fn(async () => {}),
    transaction: vi.fn(async (fn: (t: unknown) => unknown) => fn({})),
    transactionSync: vi.fn((fn: () => unknown) => fn()),
    sync: vi.fn(async () => {}),
    sql: { exec: vi.fn(() => ({ toArray: () => [], one: () => undefined })) },
    kv: { get: vi.fn(() => undefined), put: vi.fn(), delete: vi.fn(), list: vi.fn(() => []) },
  });
  const surfaces = () => ({
    put: storage.put,
    delete: storage.delete,
    setAlarm: storage.setAlarm,
    deleteAlarm: storage.deleteAlarm,
    deleteAll: storage.deleteAll,
    transaction: storage.transaction,
    transactionSync: storage.transactionSync,
    sync: storage.sync,
    sqlExec: storage.sql.exec,
    kvPut: storage.kv.put,
    kvDelete: storage.kv.delete,
  });
  const pending: Array<Promise<unknown>> = [];
  agent.ctx = {
    id: { name: "streamable-http:s8-session" },
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    storage,
  };
  await agent.init();
  // Init binds the session to its principal (F-16): that one write is not a
  // credential. Count from here on.
  for (const f of Object.values(surfaces())) f.mockClear();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(st);
  const client = new Client({ name: "claude-ai", version: "1.0" });
  await client.connect(ct);
  const modelBound: string[] = [];
  const execute = async (code: string) => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    const text = res.content.map((c) => c.text ?? "").join("");
    modelBound.push(text);
    return { isError: res.isError === true, text };
  };
  return {
    agent,
    execute,
    modelBound,
    flush: async () => void (await Promise.all(pending)),
    writes: () => ({
      storage: Object.values(surfaces()).reduce((n, f) => n + f.mock.calls.length, 0),
      kv: kv.writes.length,
      r2: r2Put.mock.calls.length,
      d1: d1Prepare.mock.calls.length,
    }),
    close: async () => {
      await client.close();
      await agent.server.close();
    },
  };
}

const LOOKUP = `async () => await codemode.request({ method: "GET", path: "/credentials/${HOST}" })`;
const RELEASE = `async () => await codemode.request({ method: "POST", path: "/credentials/${HOST}/release", body: { ref: "${REF}" } })`;
const NAVIGATE = `async () => await codemode.request({ method: "POST", path: "/navigate/${HOST}" })`;
const CLOSE = `async () => await codemode.request({ method: "POST", path: "/close" })`;

function stubs() {
  const approvals = createStubProviderApi({
    hello: { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: ["release"] },
  });
  const vault = new StubConsumerApi({
    entries: [{ ref: REF, label: LABEL, locators: [{ host: HOST, match: "exact" }] }],
    secrets: { [REF]: { fields: [{ name: "session", value: VALUE, kind: "cookie" }] } },
  });
  return { approvals, vault };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("S8: a full credential flow writes nothing durable and leaks nothing to the model", () => {
  it("lookup → gate (granted) → release → inject → purge → destroy: zero DO storage, KV, R2 and D1 writes", async () => {
    stubExecutorWithNodeEval();
    const logs = captureLogs();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("no global fetch with a transport"); }));
    vi.spyOn(McpAgent.prototype, "destroy").mockImplementation(async () => {});
    const { approvals, vault } = stubs();
    const { provider, channel } = fakeBrowserProvider(vault);
    const s = await connect(provider, { approvals, vault });

    // 1. lookup: refs only.
    const lookup = await s.execute(LOOKUP);
    expect(lookup.text).toContain(REF);

    // 2. release: pending until the owner approves out of band.
    const pending = await s.execute(RELEASE);
    expect(pending.text).toContain("approval_pending");
    const approvalId = approvals.lastApprovalId()!;
    approvals.approve(approvalId);

    // 3. the identical re-send redeems the grant; the stub vault releases.
    const released = await s.execute(RELEASE);
    expect(released.isError).toBe(false);
    expect(released.text).toContain("released");
    expect(vault.callsOf("release")).toHaveLength(1);

    // 4. inject: the value reaches the channel, and an echo of it is scrubbed.
    const nav = await s.execute(NAVIGATE);
    expect(JSON.stringify(channel)).toContain(VALUE);
    expect(nav.text).toContain(REDACTED);

    // 5. purge, then a run that still holds... nothing: nothing is injected any more.
    await s.execute(CLOSE);
    const after = await s.execute(NAVIGATE);
    expect(after.text).toContain('"echoed": null');
    expect(channel).toHaveLength(1);

    // 6. destroy: close the transport, release the session's grants.
    await s.close();
    await s.agent.destroy();
    await s.flush();
    expect(approvals.callsOf("releaseGrants")).toHaveLength(1);

    expect(s.writes()).toEqual({ storage: 0, kv: 0, r2: 0, d1: 0 });
    const everything = [...s.modelBound, ...logs].join("\n");
    for (const form of scrubForms(VALUE)) expect(everything).not.toContain(form);
    expect(everything).not.toContain(LABEL);
  });

  it("without VAULT (APPROVALS bound): the consumer refuses with NO_RELEASE and the vault is never asked", async () => {
    stubExecutorWithNodeEval();
    captureLogs();
    const { approvals, vault } = stubs();
    const { provider, channel } = fakeBrowserProvider(undefined);
    const s = await connect(provider, { approvals });
    await s.execute(RELEASE);
    approvals.approve(approvals.lastApprovalId()!);
    const out = await s.execute(RELEASE);
    expect(out.text).toContain(NO_RELEASE);
    expect(vault.calls).toHaveLength(0);
    expect(channel).toHaveLength(0);
    expect(s.writes()).toEqual({ storage: 0, kv: 0, r2: 0, d1: 0 });
    await s.close();
  });

  it("without APPROVALS (VAULT bound): the release is denied before any approval or vault call (NO_RELEASE)", async () => {
    stubExecutorWithNodeEval();
    captureLogs();
    const { vault } = stubs();
    const { provider, channel, contexts } = fakeBrowserProvider(vault);
    const s = await connect(provider, { vault });
    const out = await s.execute(RELEASE);
    expect(out.text).toContain(NO_RELEASE);
    // The transport exists (the run opened it) but has no gate.
    expect(contexts[0]!.gate).toBeUndefined();
    // And its vault client refuses every call without a release path.
    const lookup = await s.execute(LOOKUP);
    expect(lookup.text).toContain("no-release");
    expect(vault.calls).toHaveLength(0);
    expect(channel).toHaveLength(0);
    expect(s.writes()).toEqual({ storage: 0, kv: 0, r2: 0, d1: 0 });
    await s.close();
  });
});
