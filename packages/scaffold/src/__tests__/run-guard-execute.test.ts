// Run guard, end to end through the real `execute` path (run-guard plan,
// Task 3). The agent's real init() builds the MCP server; a real MCP client
// (with elicitation) calls `execute`; the codemode-generated sandbox string is
// evaluated in Node with the real capability wiring. Only `fetch`, the token
// broker and the client's answer to the approval dialog are fakes.

import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import { createProviderMcpAgent } from "../mcp-agent-factory";
import { APPROVAL_RUN_STOPPED_MESSAGE } from "../run-guard";
import type { ApiProvider } from "../api-provider";

const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  paths: {
    "/a": { post: { operationId: "writeA", responses: {} } },
    "/b": { post: { operationId: "gatedB", responses: {} } },
    "/c": { post: { operationId: "writeC", responses: {} } },
    "/d": { get: { operationId: "readD", responses: {} } },
  },
};

const provider = {
  name: "run-guard-e2e",
  displayName: "Run guard e2e",
  oauth: {} as never,
  apiBaseUrl: "https://test.example",
  spec: SPEC,
  surfaceReview: {
    writeA: { decision: "allow", category: "standard_write" },
    gatedB: { decision: "elicit", category: "standard_write" },
    writeC: { decision: "allow", category: "standard_write" },
    readD: { decision: "allow", category: "standard_read" },
  },
} as unknown as ApiProvider;

const broker = { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) };

function stagingEnv() {
  return {
    STAGING_D1: new FakeD1() as unknown as D1Database,
    STAGING_R2: new FakeR2() as unknown as R2Bucket,
    STAGING_UPLOAD_ORIGIN: "https://x.test",
  };
}

/** Evaluates the real codemode-generated sandbox string in Node: each
 *  `{name, fns}` provider becomes a free variable of the code. */
function stubExecutorWithNodeEval() {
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
    return { result: await fn(...providers.map((p) => p.fns)) };
  } as never);
}

/** Upstream stand-in: records each request as "METHOD /path" and answers
 *  JSON with a marker of which path it served. */
function stubUpstream(): string[] {
  const sent: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: unknown, init?: RequestInit) => {
      const path = new URL(String(url)).pathname;
      sent.push(`${init?.method ?? "GET"} ${path}`);
      return new Response(JSON.stringify({ from: path, data: "aGVsbG8" }), {
        status: path === "/a" ? 201 : 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return sent;
}

/** The agent's real init(), with a real MCP client that supports elicitation
 *  and declines every dialog. One connection is one MCP session. */
async function connect(envOverrides: Record<string, unknown> = {}) {
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = { LOADER: {}, DEPLOYMENT_NAME: "test-deployment", TOKEN_BROKER: broker, ...envOverrides };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  agent.ctx = {
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client({ name: "test", version: "1.0" }, { capabilities: { elicitation: {} } });
  const dialogs: string[] = [];
  client.setRequestHandler(ElicitRequestSchema, async (req) => {
    dialogs.push(req.params.message);
    return { action: "decline" };
  });
  await client.connect(clientTransport);
  const execute = async (code: string): Promise<string> => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    // A tool-level error would leave resultOf parsing the wrong text.
    expect(res.isError).not.toBe(true);
    return res.content.map((c) => c.text ?? "").join("");
  };
  return {
    execute,
    dialogs,
    close: async () => {
      await client.close();
      await agent.server.close();
    },
  };
}

/** The execute tool's text holds the sandbox return value as JSON. */
function resultOf(text: string): unknown {
  return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
}

const GATED_RUN = `async () => {
  await codemode.request({ method: "POST", path: "/a", body: { n: 1 } });
  try { await codemode.request({ method: "POST", path: "/b", body: { n: 2 } }); } catch {}
  return [
    await codemode.request({ method: "POST", path: "/c", body: { n: 3 } }),
    await codemode.request({ method: "GET", path: "/d" }),
  ];
}`;

describe("run guard through execute (run-guard plan, Task 3)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("a declined gate the code catches: the later write is refused with sentEarlier [A], the read goes through", async () => {
    stubExecutorWithNodeEval();
    vi.spyOn(console, "log").mockImplementation(() => {});
    const sent = stubUpstream();
    const { execute, dialogs, close } = await connect();

    const out = resultOf(await execute(GATED_RUN)) as [Record<string, unknown>, Record<string, unknown>];

    expect(dialogs).toHaveLength(1); // B was asked, and declined
    expect(out[0]).toEqual({
      success: false,
      status: 0,
      result: null,
      errors: [{ code: "approval_run_stopped", message: APPROVAL_RUN_STOPPED_MESSAGE }],
      sentEarlier: [{ operationId: "writeA", method: "POST", status: 201 }],
    });
    expect(out[1]).toMatchObject({ success: true, status: 200, result: { from: "/d" } });
    // A and D went upstream; B (declined) and C (refused) did not.
    expect(sent).toEqual(["POST /a", "GET /d"]);
    await close();
  });

  it("the stop is per run: a second execute in the same session sends writes normally", async () => {
    stubExecutorWithNodeEval();
    vi.spyOn(console, "log").mockImplementation(() => {});
    const sent = stubUpstream();
    const { execute, close } = await connect();

    const first = resultOf(await execute(GATED_RUN)) as [Record<string, unknown>, Record<string, unknown>];
    // The first run really was stopped, so the second run's success shows the
    // stop did not carry over.
    expect(first[0]).toMatchObject({ errors: [{ code: "approval_run_stopped" }] });
    sent.length = 0;
    const out = resultOf(
      await execute(`async () => [
        await codemode.request({ method: "POST", path: "/c", body: { n: 4 } }),
        await codemode.request({ method: "POST", path: "/a", body: { n: 5 } }),
      ]`),
    ) as Array<Record<string, unknown>>;

    expect(out[0]).toMatchObject({ success: true, status: 200, result: { from: "/c" } });
    expect(out[1]).toMatchObject({ success: true, status: 201, result: { from: "/a" } });
    expect(sent).toEqual(["POST /c", "POST /a"]);
    await close();
  });

  it("staging inner request: after a stop, stageFromUpstreamJson on a write fails the normal way and sends nothing", async () => {
    stubExecutorWithNodeEval();
    vi.spyOn(console, "log").mockImplementation(() => {});
    const sent = stubUpstream();
    const { execute, dialogs, close } = await connect(stagingEnv());

    const out = resultOf(
      await execute(`async () => {
        try { await codemode.request({ method: "POST", path: "/b", body: { n: 2 } }); } catch {}
        const staged = await __stagingHost.stageFromUpstreamJson({ method: "POST", path: "/c", body: { n: 3 } }, "data");
        return [staged];
      }`),
    ) as [Record<string, unknown>];

    // The capability's ordinary failure shape for a non-success envelope.
    expect(dialogs).toHaveLength(1); // B was asked, and declined: the stop came from the gate
    expect(out[0]).toEqual({ ok: false, status: 502, message: "upstream non-2xx" });
    expect(sent).toEqual([]);
    await close();
  });

  it("control: without a stop, the same staging call on the write is sent", async () => {
    stubExecutorWithNodeEval();
    vi.spyOn(console, "log").mockImplementation(() => {});
    const sent = stubUpstream();
    const { execute, close } = await connect(stagingEnv());

    const out = resultOf(
      await execute(`async () => [
        await __stagingHost.stageFromUpstreamJson({ method: "POST", path: "/c", body: { n: 3 } }, "data"),
      ]`),
    ) as [Record<string, unknown>];

    expect(out[0]).toMatchObject({ ok: true });
    expect(sent).toEqual(["POST /c"]);
    await close();
  });
});
