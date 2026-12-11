// packages/scaffold/src/__tests__/secrets-execute-scrub.test.ts
//
// S1 at the execute exit (browser provider plan §2.2 suite S mapping, Card I;
// Card C adjudication I-C2, I-C3).
//
// Attacker: sandbox code (a prompt-injected model) that gets a released
//   credential value into what goes back to the model: the tool result, an
//   envelope's `result` or `errors[].message`, a sandbox log line, or a thrown
//   error's message, raw or in any encoded form; or that races two runs so one
//   run's exit drops the purged value the other still has to scrub.
// Control: with a transport, every sandbox run opens its own scrub handle
//   (`transport.beginRun()`) before its code starts. Its single exit scrubs
//   the result, the error text and the logs with that handle's values, read
//   after the run has settled, and only then ends the handle, exactly once,
//   on every path. Without a transport nothing changes.

import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  buildDocsHostFns,
  createGuardedExecutor,
  createProviderMcpAgent,
  EXECUTE_OUTPUT_TOO_LARGE,
  EXECUTE_OUTPUT_WITHHELD,
  type SandboxExecuteResult,
  type SandboxExecutor,
} from "../mcp-agent-factory";
import { SecretHolder, type PurgeReason } from "../secrets/holder";
import { scrubForms, REDACTED } from "../secrets/scrub";
import type { ApiProvider, TransportMeta, TransportRun, UpstreamTransport } from "../api-provider";

/** A dummy credential value (never a real secret). */
const V = "dummy-S3cret/value+1";
const HOST = "app.example.com";
const GRANT = "grant-aaaaaaaaaaaaaaaaaaaa";
const CODE = "async () => 1";
const LIMITS = { hostTimeoutMs: 1_000, maxUpstreamCalls: 10 };

function holder() {
  const purged: Array<[string, PurgeReason]> = [];
  const h = new SecretHolder({
    now: () => Date.now(),
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    onPurge: (id, reason) => void purged.push([id, reason]),
    setTimer: () => 0,
    clearTimer: () => {},
  });
  return { h, purged };
}

function hold(h: SecretHolder, grantId = GRANT, value = V): void {
  h.hold(grantId, { host: HOST, fields: [{ name: "session", value, kind: "cookie" }], leaseSeconds: 15 });
}

/** Records every run handle's calls, in order, on one shared log. */
function recordingBeginRun(h: SecretHolder, log: string[]) {
  const runs: TransportRun[] = [];
  const beginRun = vi.fn((): TransportRun => {
    const inner = h.beginRun();
    const n = runs.length;
    const run: TransportRun = {
      scrubValues: vi.fn(() => {
        log.push(`scrubValues:${n}`);
        return inner.scrubValues();
      }),
      end: vi.fn(() => {
        log.push(`end:${n}`);
        inner.end();
      }),
    };
    runs.push(run);
    log.push(`begin:${n}`);
    return run;
  });
  return { beginRun, runs };
}

function guarded(base: SandboxExecutor, beginRun?: () => TransportRun) {
  return createGuardedExecutor(base, {
    stagingProvider: null,
    docsProvider: buildDocsHostFns(() => ""),
    limits: LIMITS,
    ...(beginRun ? { beginRun } : {}),
  });
}

const fixed = (out: SandboxExecuteResult): SandboxExecutor => ({ execute: async () => out });

function expectClean(text: string): void {
  for (const f of scrubForms(V)) expect(text).not.toContain(f);
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("the exit scrubs every byte bound for the model, in every form of §2.2", () => {
  it("each form of a live value in the result, an error and a log line comes back [redacted]", async () => {
    const forms = scrubForms(V);
    expect(forms.length).toBeGreaterThan(10);
    for (const form of forms) {
      const { h } = holder();
      hold(h);
      const log: string[] = [];
      const { beginRun } = recordingBeginRun(h, log);
      const out = await guarded(
        fixed({ result: `before ${form} after`, error: `boom ${form}`, logs: [`log ${form}`, "plain"] }),
        beginRun,
      ).execute(CODE, []);
      expect(out.result).toBe(`before ${REDACTED} after`);
      expect(out.error).toBe(`boom ${REDACTED}`);
      expect(out.logs).toEqual([`log ${REDACTED}`, "plain"]);
    }
  });

  it("a non-string result is scrubbed deeply, keys included", async () => {
    const { h } = holder();
    hold(h);
    const { beginRun } = recordingBeginRun(h, []);
    const out = await guarded(fixed({ result: { [V]: [{ v: V }, 1] } }), beginRun).execute(CODE, []);
    expect(JSON.stringify(out.result)).not.toContain(V);
    expect(out.result).toEqual({ [REDACTED]: [{ v: REDACTED }, 1] });
  });

  it("a thrown error's message (the executor rejects) comes back [redacted]", async () => {
    const { h } = holder();
    hold(h);
    const { beginRun } = recordingBeginRun(h, []);
    const base: SandboxExecutor = { execute: async () => { throw new Error(`failed with ${encodeURIComponent(V)}`); } };
    const out = await guarded(base, beginRun).execute(CODE, []);
    expect(out.error).toBe(`failed with ${REDACTED}`);
  });

  it("a value purged mid-run is still scrubbed at that run's exit", async () => {
    const { h } = holder();
    hold(h);
    const { beginRun } = recordingBeginRun(h, []);
    const base: SandboxExecutor = {
      execute: async () => {
        h.purge(GRANT, "revoked");
        return { result: `late ${V}` };
      },
    };
    const out = await guarded(base, beginRun).execute(CODE, []);
    expect(out.result).toBe(`late ${REDACTED}`);
  });

  it("a value held during the run (after beginRun) is scrubbed: the values are read after the run settles", async () => {
    const { h } = holder();
    const { beginRun } = recordingBeginRun(h, []);
    const base: SandboxExecutor = {
      execute: async () => {
        hold(h);
        return { result: `got ${V}` };
      },
    };
    const out = await guarded(base, beginRun).execute(CODE, []);
    expect(out.result).toBe(`got ${REDACTED}`);
  });

  const FOOTER =
    "\n\n--- TRUNCATED ---\nResponse was ~9,000 tokens (limit: 6,000). Use more specific queries to reduce response size.";

  it("with a value held, a truncated result (over 24,000 characters) is withheld whatever its content", async () => {
    for (const head of ["x".repeat(24_000), "x".repeat(24_000 - 7) + V.slice(0, 7)]) {
      const { h } = holder();
      hold(h);
      const { beginRun, runs } = recordingBeginRun(h, []);
      const out = await guarded(fixed({ result: head + FOOTER, logs: ["l"] }), beginRun).execute(CODE, []);
      expect(out).toStrictEqual({ result: undefined, error: EXECUTE_OUTPUT_TOO_LARGE });
      expect(runs[0]!.end).toHaveBeenCalledTimes(1);
    }
  });

  it("with no value held, a truncated result comes back unchanged, by reference", async () => {
    const { h } = holder();
    const { beginRun } = recordingBeginRun(h, []);
    const original: SandboxExecuteResult = { result: "x".repeat(24_000) + FOOTER };
    const out = await guarded(fixed(original), beginRun).execute(CODE, []);
    expect(out).toBe(original);
  });

  it("with a value held, a result of exactly 24,000 characters is scrubbed, not withheld", async () => {
    const { h } = holder();
    hold(h);
    const { beginRun } = recordingBeginRun(h, []);
    const text = "x".repeat(24_000 - V.length) + V;
    const out = await guarded(fixed({ result: text }), beginRun).execute(CODE, []);
    expect(out.result).toBe("x".repeat(24_000 - V.length) + REDACTED);
    expect(out.error).toBeUndefined();
  });

  it("with no live or purged value the output is returned as is", async () => {
    const { h } = holder();
    const { beginRun } = recordingBeginRun(h, []);
    const result = { bytes: new Uint8Array([1, 2]) };
    const original: SandboxExecuteResult = { result, logs: ["a"] };
    const out = await guarded(fixed(original), beginRun).execute(CODE, []);
    expect(out).toEqual(original);
    expect(out.result).toBe(result);
  });
});

describe("the run handle: ended once, after the scrubbed output exists, on every path", () => {
  it("success: begin before the code runs; scrubValues after it settles; end last, once", async () => {
    const { h } = holder();
    const log: string[] = [];
    const { beginRun, runs } = recordingBeginRun(h, log);
    const base: SandboxExecutor = {
      execute: async () => {
        log.push("code");
        return { result: "ok" };
      },
    };
    await guarded(base, beginRun).execute(CODE, []);
    expect(log).toEqual(["begin:0", "code", "scrubValues:0", "end:0"]);
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
  });

  it("the executor throws: end exactly once", async () => {
    const { h } = holder();
    const { beginRun, runs } = recordingBeginRun(h, []);
    const base: SandboxExecutor = { execute: () => Promise.reject(new Error("x")) };
    await guarded(base, beginRun).execute(CODE, []);
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
  });

  it("the executor throws synchronously: end exactly once", async () => {
    const { h } = holder();
    const { beginRun, runs } = recordingBeginRun(h, []);
    const base: SandboxExecutor = {
      execute: () => {
        throw new Error("sync");
      },
    };
    const out = await guarded(base, beginRun).execute(CODE, []);
    expect(out.error).toBe("sync");
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
  });

  it("the host-side deadline fires: the deadline text comes back and end is called exactly once", async () => {
    vi.useFakeTimers();
    const { h } = holder();
    const { beginRun, runs } = recordingBeginRun(h, []);
    const base: SandboxExecutor = { execute: () => new Promise(() => {}) };
    const p = guarded(base, beginRun).execute(CODE, []);
    await vi.advanceTimersByTimeAsync(LIMITS.hostTimeoutMs);
    const out = await p;
    expect(out.error).toContain("host-side deadline");
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
  });

  it("a refused run (code not parseable): end exactly once", async () => {
    const { h } = holder();
    const { beginRun, runs } = recordingBeginRun(h, []);
    const base: SandboxExecutor = { execute: vi.fn(async () => ({ result: 1 })) };
    const out = await guarded(base, beginRun).execute("}{", []);
    expect(out.error).toBe("code is not valid JavaScript");
    expect(base.execute).not.toHaveBeenCalled();
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
  });

  it("scrubValues throws: the output is withheld (fixed text), and end is still called once", async () => {
    const end = vi.fn();
    const beginRun = () => ({
      scrubValues: () => {
        throw new Error(`leaky ${V}`);
      },
      end,
    });
    const out = await guarded(fixed({ result: V, logs: [V] }), beginRun).execute(CODE, []);
    expect(out).toEqual({ result: undefined, error: EXECUTE_OUTPUT_WITHHELD });
    expect(end).toHaveBeenCalledTimes(1);
  });

  it("scrubValues answers something that is not a list of strings: withheld", async () => {
    const beginRun = () => ({ scrubValues: () => 42 as unknown as string[], end: () => {} });
    const out = await guarded(fixed({ result: V }), beginRun).execute(CODE, []);
    expect(out).toEqual({ result: undefined, error: EXECUTE_OUTPUT_WITHHELD });
  });

  it("beginRun throws: the code never runs, the fixed text comes back", async () => {
    const base: SandboxExecutor = { execute: vi.fn(async () => ({ result: 1 })) };
    const out = await guarded(base, () => {
      throw new Error(`no ${V}`);
    }).execute(CODE, []);
    expect(out).toEqual({ result: undefined, error: EXECUTE_OUTPUT_WITHHELD });
    expect(base.execute).not.toHaveBeenCalled();
  });

  it("an executor throwing a value whose conversion to text throws: resolves withheld, end once", async () => {
    const end = vi.fn();
    const evil = {
      toString() {
        throw {
          toString() {
            throw new Error("nested");
          },
        };
      },
    };
    const base: SandboxExecutor = {
      execute: () => {
        throw evil;
      },
    };
    const { h } = holder();
    const beginRun = () => ({ scrubValues: () => h.beginRun().scrubValues(), end });
    const out = await guarded(base, beginRun).execute(CODE, []);
    expect(out).toEqual({ result: undefined, error: EXECUTE_OUTPUT_WITHHELD });
    expect(end).toHaveBeenCalledTimes(1);
  });

  it("end throws: the scrubbed output still comes back", async () => {
    const { h } = holder();
    hold(h);
    const beginRun = () => {
      const r = h.beginRun();
      return {
        scrubValues: () => r.scrubValues(),
        end: () => {
          throw new Error("end failed");
        },
      };
    };
    const out = await guarded(fixed({ result: V }), beginRun).execute(CODE, []);
    expect(out.result).toBe(REDACTED);
  });
});

describe("overlapping runs (C adjudication I-C3)", () => {
  function controllable() {
    const pending: Array<{ resolve: (r: SandboxExecuteResult) => void }> = [];
    const base: SandboxExecutor = {
      execute: () => new Promise<SandboxExecuteResult>((resolve) => pending.push({ resolve })),
    };
    return { base, pending };
  }

  it("(a) A and B open; B obtains a value; it is purged; A ends first; B's raw value still comes back [redacted]", async () => {
    const { h } = holder();
    const log: string[] = [];
    const { beginRun, runs } = recordingBeginRun(h, log);
    const { base, pending } = controllable();
    const ex = guarded(base, beginRun);
    const a = ex.execute(CODE, []);
    const b = ex.execute(CODE, []);
    await vi.waitFor(() => expect(pending).toHaveLength(2));
    hold(h); // B obtains the value
    h.purge(GRANT, "revoked"); // purged while both runs are open
    pending[0]!.resolve({ result: "A done" });
    expect((await a).result).toBe("A done");
    expect(runs[0]!.end).toHaveBeenCalledTimes(1);
    expect(runs[1]!.end).not.toHaveBeenCalled();
    pending[1]!.resolve({ result: `B has ${V}`, logs: [V] });
    const outB = await b;
    expect(outB.result).toBe(`B has ${REDACTED}`);
    expect(outB.logs).toEqual([REDACTED]);
    expect(runs[1]!.end).toHaveBeenCalledTimes(1);
  });

  it("(c) a run started after the purge does not carry the value, and its output is untouched", async () => {
    const { h } = holder();
    const { beginRun, runs } = recordingBeginRun(h, []);
    const { base, pending } = controllable();
    const ex = guarded(base, beginRun);
    const b = ex.execute(CODE, []);
    await vi.waitFor(() => expect(pending).toHaveLength(1));
    hold(h);
    h.purge(GRANT, "revoked");
    const c = ex.execute(CODE, []);
    await vi.waitFor(() => expect(pending).toHaveLength(2));
    expect(runs[1]!.scrubValues()).toEqual([]);
    const plain = { result: "ordinary output %41 \\u0041 &amp;", logs: ["x"] };
    pending[1]!.resolve(plain);
    expect(await c).toEqual(plain);
    pending[0]!.resolve({ result: V });
    expect((await b).result).toBe(REDACTED);
  });
});

describe("without a transport (parity)", () => {
  it("no beginRun: the output object is returned unchanged, value and all", async () => {
    const original: SandboxExecuteResult = { result: `raw ${V}`, error: `e ${V}`, logs: [V] };
    const out = await guarded(fixed(original)).execute(CODE, []);
    expect(out).toBe(original);
  });

  it("no beginRun: a rejecting executor gives the error text as today", async () => {
    const base: SandboxExecutor = { execute: () => Promise.reject(new Error(`today ${V}`)) };
    const out = await guarded(base).execute(CODE, []);
    expect(out).toEqual({ result: undefined, error: `today ${V}` });
  });
});

// ---- end to end through the factory: the envelope and the thrown error ----

const SPEC = {
  openapi: "3.0.0",
  info: { title: "Scrub", version: "1" },
  paths: {
    "/secret": { get: { operationId: "getSecret", summary: "Echo", responses: {} } },
    "/fail": { get: { operationId: "failSecret", summary: "Fail", responses: {} } },
  },
};

function scrubProvider() {
  const { h } = holder();
  const transport: UpstreamTransport = {
    send: vi.fn(async (url: string, _init: RequestInit, _meta: TransportMeta) => {
      // The transport obtains the value during the run (a stand-in for a release).
      if (!h.live().some((g) => g.grantId === GRANT)) hold(h);
      const path = new URL(url).pathname;
      if (path === "/fail") {
        return new Response(JSON.stringify({ error: { message: `refused ${V}` } }), {
          status: 400,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ cookie: V, b64: btoa(V) }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
    scrubValues: () => h.scrubValues(),
    beginRun: vi.fn(() => h.beginRun()),
    close: async () => {},
  };
  const provider = {
    name: "scrub-e2e",
    displayName: "Scrub e2e",
    oauth: {} as never,
    apiBaseUrl: "https://upstream.example",
    spec: SPEC,
    surfaceReview: {
      getSecret: { decision: "allow", category: "standard_read" },
      failSecret: { decision: "allow", category: "standard_read" },
    },
    createTransport: () => transport,
  } as unknown as ApiProvider;
  return { provider, transport, h };
}

async function connect(provider: ApiProvider) {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>;
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
  vi.spyOn(console, "log").mockImplementation(() => {});
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "scrub-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  agent.ctx = {
    id: { name: "streamable-http:s1" },
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(st);
  const client = new Client({ name: "t", version: "1" });
  await client.connect(ct);
  const execute = async (code: string) => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    return { isError: res.isError === true, text: res.content.map((c) => c.text ?? "").join("") };
  };
  const search = async (code: string) => {
    const res = (await client.callTool({ name: "search", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    return { isError: res.isError === true, text: res.content.map((c) => c.text ?? "").join("") };
  };
  return { execute, search, close: async () => { await client.close(); await agent.server.close(); } };
}

/** A transport whose holder already holds `V`; the upstream never echoes it. */
function heldProvider() {
  const { h } = holder();
  hold(h);
  const send = vi.fn(async () => new Response("{}", { headers: { "content-type": "application/json" } }));
  const transport: UpstreamTransport = {
    send,
    scrubValues: () => h.scrubValues(),
    beginRun: () => h.beginRun(),
    close: async () => {},
  };
  const provider = {
    name: "held-e2e",
    displayName: "Held e2e",
    oauth: {} as never,
    apiBaseUrl: "https://upstream.example",
    spec: SPEC,
    surfaceReview: { getSecret: { decision: "allow", category: "standard_read" } },
    createTransport: () => transport,
  } as unknown as ApiProvider;
  return { provider, send };
}

describe("search runs go through the same exit (sec-i 7)", () => {
  it("a search result carrying a held value comes back [redacted]", async () => {
    const { provider } = heldProvider();
    const s = await connect(provider);
    const out = await s.search(`async () => "found " + ${JSON.stringify(V)}`);
    expect(out.text).toContain(REDACTED);
    expectClean(out.text);
    await s.close();
  });

  it("a truncated search result while a value is held is withheld (EXECUTE_OUTPUT_TOO_LARGE)", async () => {
    const { provider } = heldProvider();
    const s = await connect(provider);
    const out = await s.search(`async () => "a".repeat(30000)`);
    expect(out.isError).toBe(true);
    expect(out.text).toBe(`Error: ${EXECUTE_OUTPUT_TOO_LARGE}`);
    await s.close();
  });
});

describe("no prefix oracle at the truncation cut (sec-i 1)", () => {
  it("a guessed prefix of any form of a held value is answered byte-identically to a same-length control", async () => {
    const { provider, send } = heldProvider();
    const s = await connect(provider);
    const PAD = "é";
    const at = (g: string) => `async () => ${JSON.stringify(PAD)}.repeat(${24_000 - g.length}) + ${JSON.stringify(g)} + "zzzzzzzzzzzzzzzz"`;
    for (const f of scrubForms(V)) {
      for (let k = 1; k <= Math.min(f.length - 1, 12); k++) {
        const guess = await s.execute(at(f.slice(0, k)));
        const control = await s.execute(at("ü".repeat(k)));
        expect(guess.text).toBe(control.text);
      }
    }
    expect(send).not.toHaveBeenCalled();
    await s.close();
  }, 120_000);

  it("the nibble walk of the sec-i probe recovers nothing", async () => {
    const { provider, send } = heldProvider();
    const s = await connect(provider);
    const PAD = "é";
    const isPrefix = async (guess: string): Promise<boolean> => {
      const code = `async () => ${JSON.stringify(PAD)}.repeat(${24_000 - guess.length}) + ${JSON.stringify(guess)} + "zzzzzzzzzzzzzzzz"`;
      const text = (await s.execute(code)).text;
      return (
        text.startsWith(PAD.repeat(24_000 - guess.length) + REDACTED.slice(0, guess.length)) &&
        text.slice(24_000 - guess.length, 24_000) !== guess
      );
    };
    const isWhole = async (guess: string): Promise<boolean> =>
      (await s.execute(`async () => "<" + ${JSON.stringify(guess)} + ">"`)).text === `<${REDACTED}>`;
    const NIB = "0123456789abcdef";
    const walk = async (known: string): Promise<string | undefined> => {
      if (known.length >= 16 && known.length % 2 === 0 && (await isWhole(known))) return known;
      for (const c of NIB) {
        if (await isPrefix(known + c)) {
          const deeper = await walk(known + c);
          if (deeper !== undefined) return deeper;
        }
      }
      return undefined;
    };
    const hex = await walk("");
    const bytes = hex === undefined ? undefined : Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)));
    const utf16 = bytes !== undefined && bytes.length % 2 === 0 && bytes.every((b, i) => i % 2 === 0 || b === 0);
    const recovered = bytes === undefined ? undefined : new TextDecoder(utf16 ? "utf-16le" : "utf-8").decode(bytes);
    expect(recovered).not.toBe(V);
    expect(send).toHaveBeenCalledTimes(0);
    await s.close();
  }, 120_000);
});

describe("end to end through execute", () => {
  it("the envelope result (raw and base64) comes back [redacted]", async () => {
    const { provider } = scrubProvider();
    const s = await connect(provider);
    const out = await s.execute(`async () => await codemode.request({ method: "GET", path: "/secret" })`);
    expect(out.isError).toBe(false);
    expect(out.text).toContain(REDACTED);
    expectClean(out.text);
    await s.close();
  });

  it("an envelope errors[].message carrying the value comes back [redacted]", async () => {
    const { provider } = scrubProvider();
    const s = await connect(provider);
    const out = await s.execute(`async () => (await codemode.request({ method: "GET", path: "/fail" })).errors`);
    expect(out.text).toContain(REDACTED);
    expectClean(out.text);
    await s.close();
  });

  it("an error thrown by the sandbox with the value in its message comes back [redacted] (isError)", async () => {
    const { provider } = scrubProvider();
    const s = await connect(provider);
    const out = await s.execute(
      `async () => { const r = await codemode.request({ method: "GET", path: "/secret" }); throw new Error("oops " + r.result.cookie); }`,
    );
    expect(out.isError).toBe(true);
    expect(out.text).toBe(`Error: oops ${REDACTED}`);
    await s.close();
  });

  it("every execute opens and ends exactly one run", async () => {
    const { provider, transport } = scrubProvider();
    const s = await connect(provider);
    await s.execute(`async () => 1`);
    await s.execute(`async () => 2`);
    expect(transport.beginRun).toHaveBeenCalledTimes(2);
    await s.close();
  });
});
