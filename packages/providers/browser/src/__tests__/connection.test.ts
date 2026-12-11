// Card H: the Browser Run CDP connection (plan §2.4; H-adj fix round 1).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BROWSER_RUN_KEEP_ALIVE_MS,
  COMMAND_TIMEOUT_MS,
  CONNECT_TIMEOUT_MS,
  HEARTBEAT_MS,
  IDLE_CLOSE_MS,
  MAX_ACQUIRE_BODY_BYTES,
  MAX_BROWSER_AGE_MS,
  browserRunAcquireUrl,
  browserRunSessionUrl,
  openBrowserConnection,
  type ConnectionDeps,
} from "../cdp/connection";
import { MAX_RESULT_BYTES } from "../cdp/proxy";
import { BROWSER_TEXTS, BrowserError } from "../texts";
import { ACCOUNT, TOKEN, fakeUpgrade, flush, sessionIdOf, type FakeUpgrade } from "./fake-browser-run";

let up: FakeUpgrade;
let ends: string[];
let waits: Array<Promise<unknown>>;
let orphans: number;
let dropped: number;
let latest: string;

const SID = sessionIdOf(1);

function deps(extra: Partial<ConnectionDeps> = {}): ConnectionDeps {
  return {
    fetch: up.fetch,
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    onEnd: (reason) => ends.push(reason),
    waitUntil: (p) => {
      waits.push(p);
    },
    auth: () => ({ accountId: ACCOUNT, accessToken: latest }),
    onOrphan: () => {
      orphans++;
    },
    onDropped: () => {
      dropped++;
    },
    ...extra,
  };
}

const open = (extra: Partial<ConnectionDeps> = {}) =>
  openBrowserConnection({ accountId: ACCOUNT, accessToken: TOKEN }, deps(extra));

/** Frames other than the 10 s heartbeat. */
const own = (i = 0) => up.sockets[i]!.methods().filter((m) => m !== "Browser.getVersion");

beforeEach(() => {
  up = fakeUpgrade();
  ends = [];
  waits = [];
  orphans = 0;
  dropped = 0;
  latest = TOKEN;
});
afterEach(() => {
  vi.useRealTimers();
});

describe("acquire and upgrade (fix 3)", () => {
  it("acquires with POST …/devtools/browser?keep_alive=30000, then upgrades on the session URL with no query", async () => {
    await open();
    expect(up.acquires).toHaveLength(1);
    const a = new URL(up.acquires[0]!.url);
    expect(a.origin + a.pathname).toBe(`https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/browser-run/devtools/browser`);
    expect(a.search).toBe("?keep_alive=30000");
    expect(BROWSER_RUN_KEEP_ALIVE_MS).toBe(30_000);
    expect(up.acquires[0]!.url).toBe(browserRunAcquireUrl(ACCOUNT));
    expect(up.acquires[0]!.init.method).toBe("POST");
    expect(up.acquires[0]!.init.redirect).toBe("manual");
    expect(new Headers(up.acquires[0]!.init.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(up.calls).toHaveLength(1);
    expect(up.calls[0]!.url).toBe(`https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/browser-run/devtools/browser/${SID}`);
    expect(up.calls[0]!.url).toBe(browserRunSessionUrl(ACCOUNT, SID));
    expect(new URL(up.calls[0]!.url).search).toBe("");
  });

  it("never asks for recording, targets (Live View), lab or browser in either URL", async () => {
    await open();
    for (const u of [up.acquires[0]!.url, up.calls[0]!.url]) {
      const q = new URL(u).search;
      for (const banned of ["recording", "targets", "lab", "browser"]) expect(q).not.toContain(banned);
    }
  });

  it("sends the bearer and the websocket upgrade, never follows a redirect", async () => {
    await open();
    const h = new Headers(up.calls[0]!.init.headers);
    expect(h.get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(h.get("upgrade")).toBe("websocket");
    expect(up.calls[0]!.init.redirect).toBe("manual");
    expect(up.sockets[0]!.accepted).toBe(true);
  });

  it("takes a top-level sessionId too", async () => {
    up.acquireBody = (id) => JSON.stringify({ sessionId: id });
    await open();
    expect(up.calls[0]!.url.endsWith(SID)).toBe(true);
  });

  it.each(["", "0123", "0123456789ABCDEF0123456789ABCDEF", `${ACCOUNT}/../x`, `${ACCOUNT}0`, undefined])(
    "refuses account id %j with fixed text and opens nothing",
    async (accountId) => {
      await expect(
        openBrowserConnection({ accountId: accountId as string, accessToken: TOKEN }, deps()),
      ).rejects.toThrow(BROWSER_TEXTS.BROWSER_START_FAILED);
      expect(up.acquires).toHaveLength(0);
    },
  );

  it.each([undefined, "", "has space", "x".repeat(5000)])("refuses access token %j and opens nothing", async (tok) => {
    const err = await openBrowserConnection({ accountId: ACCOUNT, accessToken: tok as string }, deps()).catch((e) => e);
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    expect(up.acquires).toHaveLength(0);
  });

  it.each([401, 403, 429, 500])("an acquire answering %i is BROWSER_START_FAILED with the status only, and no upgrade", async (status) => {
    up.acquireStatus = status;
    const err = await open().catch((e) => e);
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(`${BROWSER_TEXTS.BROWSER_START_FAILED} (status ${status})`);
    expect(up.calls).toHaveLength(0);
    expect(up.deletes).toHaveLength(0);
  });

  it.each([
    ["no id", () => JSON.stringify({ success: true, result: {} })],
    ["a malformed id", () => JSON.stringify({ result: { sessionId: "../../x" } })],
    ["an upper-case id", (id: string) => JSON.stringify({ sessionId: id.replace(/1/g, "A") })],
    ["not JSON", () => "<html>"],
    ["a body over 64 KiB", (id: string) => JSON.stringify({ sessionId: id, pad: "x".repeat(MAX_ACQUIRE_BODY_BYTES) })],
  ])("an acquire with %s is BROWSER_START_FAILED with no status, and no upgrade", async (_n, body) => {
    up.acquireBody = body;
    const err = await open().catch((e) => e);
    expect((err as Error).message).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    expect(up.calls).toHaveLength(0);
    expect(MAX_ACQUIRE_BODY_BYTES).toBe(64 * 1024);
  });

  it.each([200, 403, 500])("an upgrade answering %i deletes the session and is BROWSER_START_FAILED", async (status) => {
    up.status = status;
    const err = await open().catch((e) => e);
    expect((err as Error).message).toBe(`${BROWSER_TEXTS.BROWSER_START_FAILED} (status ${status})`);
    await Promise.all(waits);
    expect(up.deletes.map((d) => d.url)).toEqual([browserRunSessionUrl(ACCOUNT, SID)]);
  });

  it("a throwing fetch is BROWSER_START_FAILED with no upstream text", async () => {
    const err = await open({
      fetch: async () => {
        throw new Error(`upstream said ${TOKEN}`);
      },
    }).catch((e) => e);
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
  });

  it("an acquire answering after the 30 s deadline is deleted; the caller failed at 30 s (fix 5)", async () => {
    vi.useFakeTimers();
    let release!: () => void;
    up.acquireGate = new Promise<void>((r) => (release = r));
    const p = open().catch((e) => e);
    await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS);
    expect(((await p) as Error).message).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    release();
    await vi.advanceTimersByTimeAsync(1_000);
    await Promise.all(waits);
    expect(up.deletes).toHaveLength(1);
    expect(up.calls).toHaveLength(0);
  });

  it("an upgrade answering after the deadline has its socket closed 1000 and its session deleted (fix 5)", async () => {
    vi.useFakeTimers();
    let release!: () => void;
    up.upgradeGate = new Promise<void>((r) => (release = r));
    const p = open().catch((e) => e);
    await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS);
    expect(((await p) as Error).message).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    release();
    await vi.advanceTimersByTimeAsync(1_000);
    await Promise.all(waits);
    expect(up.sockets[0]!.accepted).toBe(true);
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
    expect(up.deletes).toHaveLength(1);
  });
});

describe("session delete on every end (fix 3)", () => {
  it("a socket drop deletes the session once, through waitUntil, with the latest bearer", async () => {
    const c = await open();
    latest = "dummy-access-token-BBBBBBBBBBBB";
    up.sockets[0]!.drop();
    up.sockets[0]!.error();
    expect(waits).toHaveLength(1);
    await Promise.all(waits);
    expect(up.deletes).toHaveLength(1);
    expect(up.deletes[0]!.url).toBe(browserRunSessionUrl(ACCOUNT, SID));
    expect(up.deletes[0]!.init.method).toBe("DELETE");
    expect(new Headers(up.deletes[0]!.init.headers).get("authorization")).toBe(`Bearer ${latest}`);
    expect(own()).not.toContain("Browser.close");
    expect(c.closed).toBe(true);
  });

  it("close() deletes the session once, after the Browser.close frame and the socket close", async () => {
    const c = await open();
    await c.close("revoked");
    await c.close("closed");
    await Promise.all(waits);
    expect(own()).toEqual(["Browser.close"]);
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
    expect(up.deletes).toHaveLength(1);
  });

  it("404 counts as deleted; 500 twice (one retry after 2 s) reports the orphan once", async () => {
    vi.useFakeTimers();
    up.deleteStatuses = [404];
    const c1 = await open();
    await c1.close("closed");
    await vi.advanceTimersByTimeAsync(5_000);
    expect(up.deletes).toHaveLength(1);
    expect(orphans).toBe(0);
    up.deleteStatuses = [500, 500];
    const c2 = await open();
    await c2.close("closed");
    await vi.advanceTimersByTimeAsync(1_999);
    expect(up.deletes).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(up.deletes).toHaveLength(3);
    expect(orphans).toBe(1);
  });

  it("the session id never appears in a CDP frame", async () => {
    const c = await open();
    await c.send("Page.enable");
    await c.close("closed");
    expect(up.sockets[0]!.raw.join("\n")).not.toContain(SID);
  });
});

describe("commands", () => {
  it("frames commands as { id, method, params, sessionId } with increasing ids", async () => {
    const c = await open();
    up.responder = (f) => ({ result: { echo: f.method } });
    await expect(c.send("Page.enable")).resolves.toEqual({ echo: "Page.enable" });
    await c.send("Page.navigate", { url: "https://a.example/" }, "S1");
    const [a, b] = up.sockets[0]!.frames;
    expect(a).toEqual({ id: 1, method: "Page.enable", params: {} });
    expect(b).toEqual({ id: 2, method: "Page.navigate", params: { url: "https://a.example/" }, sessionId: "S1" });
  });

  it("maps a CDP error by code to a fixed text, never Chrome's message", async () => {
    const c = await open();
    up.responder = (f) =>
      f.method === "A.missing"
        ? { error: { code: -32601, message: `'A.missing' wasn't found ${TOKEN}` } }
        : f.method === "A.bad"
          ? { error: { code: -32602, message: "Invalid parameters SECRETVALUE" } }
          : { error: { code: -32000, message: "Cannot navigate SECRETVALUE" } };
    for (const [m, text] of [
      ["A.missing", BROWSER_TEXTS.CDP_METHOD_NOT_FOUND],
      ["A.bad", BROWSER_TEXTS.CDP_INVALID_PARAMS],
      ["A.other", BROWSER_TEXTS.CDP_FAILED],
    ] as const) {
      const err = await c.send(m).catch((e) => e);
      expect(err).toBeInstanceOf(BrowserError);
      expect((err as Error).message).toBe(text);
    }
  });

  it("times a command out after 30 s with a fixed text", async () => {
    vi.useFakeTimers();
    const c = await open();
    up.responder = (f) => (f.method === "Page.enable" ? "hang" : undefined);
    const p = c.send("Page.enable").catch((e) => e);
    await vi.advanceTimersByTimeAsync(COMMAND_TIMEOUT_MS - 1);
    let settled = false;
    void p.then(() => (settled = true));
    await flush();
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const err = await p;
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.CDP_FAILED);
    expect(COMMAND_TIMEOUT_MS).toBe(30_000);
  });

  it("ignores answers with unknown ids, malformed frames and binary junk", async () => {
    const c = await open();
    const ws = up.sockets[0]!;
    ws.deliver("not json");
    ws.deliver({ id: 999, result: {} });
    ws.deliver({ nothing: true });
    ws.deliver(42);
    await expect(c.send("Page.enable")).resolves.toEqual({});
  });

  it("never puts the Authorization value in a CDP frame", async () => {
    const c = await open();
    await c.send("Page.enable");
    await c.send("Runtime.evaluate", { expression: "1" }, "S");
    await c.close("closed");
    expect(up.sockets[0]!.raw.join("\n")).not.toContain(TOKEN);
    expect(up.sockets[0]!.raw.join("\n").toLowerCase()).not.toContain("authorization");
  });
});

describe("inbound frame cap (fix 6)", () => {
  it("an answer frame over 16 MiB rejects its command with RESULT_TOO_LARGE without being parsed", async () => {
    const c = await open();
    up.responder = (f) => (f.method === "Page.captureScreenshot" ? "hang" : undefined);
    const p = c.send("Page.captureScreenshot").catch((e) => e);
    const id = up.sockets[0]!.frames.at(-1)!.id;
    const parse = vi.spyOn(JSON, "parse");
    // Not valid JSON after the id prefix: a parse would throw and be ignored.
    up.sockets[0]!.deliver(`{"id":${id},"result":{"data":"${"A".repeat(MAX_RESULT_BYTES)}"`);
    const err = await p;
    expect(parse).not.toHaveBeenCalled();
    parse.mockRestore();
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.RESULT_TOO_LARGE);
    expect(c.closed).toBe(false);
  });

  it("an event frame over 16 MiB is dropped unparsed and counted", async () => {
    const c = await open();
    const seen: string[] = [];
    c.onEvent((e) => seen.push(e.method));
    const parse = vi.spyOn(JSON, "parse");
    up.sockets[0]!.deliver(`{"method":"Runtime.consoleAPICalled","params":{"x":"${"b".repeat(MAX_RESULT_BYTES)}"}}`);
    expect(parse).not.toHaveBeenCalled();
    parse.mockRestore();
    expect(seen).toEqual([]);
    expect(dropped).toBe(1);
  });

  // CR #6: the cap is in UTF-8 bytes, not UTF-16 code units.
  const wide = "€".repeat(Math.ceil(MAX_RESULT_BYTES / 3) + 1);

  it("an event frame under 16 MiB in code units but over it in UTF-8 bytes is dropped", async () => {
    const c = await open();
    const seen: string[] = [];
    c.onEvent((e) => seen.push(e.method));
    const frame = `{"method":"X.y","params":{"s":"${wide}"}}`;
    expect(frame.length).toBeLessThan(MAX_RESULT_BYTES);
    up.sockets[0]!.deliver(frame);
    expect(seen).toEqual([]);
    expect(dropped).toBe(1);
  });

  it("an answer frame under 16 MiB in code units but over it in UTF-8 bytes rejects with RESULT_TOO_LARGE", async () => {
    const c = await open();
    up.responder = (f) => (f.method === "Page.captureScreenshot" ? "hang" : undefined);
    const p = c.send("Page.captureScreenshot").catch((e) => e);
    const id = up.sockets[0]!.frames.at(-1)!.id;
    const frame = `{"id":${id},"result":{"s":"${wide}"}}`;
    expect(frame.length).toBeLessThan(MAX_RESULT_BYTES);
    up.sockets[0]!.deliver(frame);
    const err = await p;
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.RESULT_TOO_LARGE);
    expect(c.closed).toBe(false);
  });
});

describe("events", () => {
  it("delivers events as { method, params, sessionId? } and unsubscribes", async () => {
    const c = await open();
    const seen: unknown[] = [];
    const off = c.onEvent((e) => seen.push(e));
    up.sockets[0]!.deliver({ method: "Page.loadEventFired", params: { timestamp: 1 } });
    up.sockets[0]!.deliver({ method: "Fetch.requestPaused", params: { requestId: "r" }, sessionId: "S9" });
    off();
    up.sockets[0]!.deliver({ method: "Page.frameNavigated", params: {} });
    expect(seen).toEqual([
      { method: "Page.loadEventFired", params: { timestamp: 1 } },
      { method: "Fetch.requestPaused", params: { requestId: "r" }, sessionId: "S9" },
    ]);
  });

  it("a throwing handler does not stop delivery to the others", async () => {
    const c = await open();
    const seen: string[] = [];
    c.onEvent(() => {
      throw new Error("boom");
    });
    c.onEvent((e) => seen.push(e.method));
    up.sockets[0]!.deliver({ method: "Page.loadEventFired", params: {} });
    expect(seen).toEqual(["Page.loadEventFired"]);
  });
});

describe("interceptionArmed (G-adj H-G1, H-G6)", () => {
  it("is false until armed, then true", async () => {
    const c = await open();
    expect(c.interceptionArmed).toBe(false);
    c.markArmed(true);
    expect(c.interceptionArmed).toBe(true);
  });

  it.each(["drop", "error", "close", "idle"] as const)("becomes false on %s before onEnd runs, and stays false", async (how) => {
    if (how === "idle") vi.useFakeTimers();
    const seen: boolean[] = [];
    const c = await openBrowserConnection(
      { accountId: ACCOUNT, accessToken: TOKEN },
      deps({ onEnd: () => seen.push(c.interceptionArmed) }),
    );
    c.markArmed(true);
    const ws = up.sockets[0]!;
    if (how === "drop") ws.drop();
    else if (how === "error") ws.error();
    else if (how === "close") {
      const p = c.close("closed");
      expect(c.interceptionArmed).toBe(false);
      await p;
    } else await vi.advanceTimersByTimeAsync(IDLE_CLOSE_MS + 2_000);
    expect(c.interceptionArmed).toBe(false);
    expect(seen).toEqual([false]);
    c.markArmed(true);
    expect(c.interceptionArmed).toBe(false);
  });
});

describe("heartbeat (fix 4)", () => {
  it("sends Browser.getVersion on the root session every 10 s; the idle close has not fired at 60 s", async () => {
    vi.useFakeTimers();
    const c = await open();
    await vi.advanceTimersByTimeAsync(60_000);
    const hb = up.sockets[0]!.frames.filter((f) => f.method === "Browser.getVersion");
    expect(hb).toHaveLength(6);
    expect(hb.every((f) => f.sessionId === undefined)).toBe(true);
    expect(c.closed).toBe(false);
    expect(HEARTBEAT_MS).toBe(10_000);
  });

  it("a heartbeat with no answer within 10 s ends the connection as browser-lost and deletes the session", async () => {
    vi.useFakeTimers();
    const c = await open();
    up.responder = (f) => (f.method === "Browser.getVersion" ? "hang" : undefined);
    await vi.advanceTimersByTimeAsync(HEARTBEAT_MS + 10_000);
    expect(c.closed).toBe(true);
    expect(ends).toEqual(["browser-lost"]);
    await Promise.all(waits);
    expect(up.deletes).toHaveLength(1);
  });

  it("a rejected heartbeat is a loss too", async () => {
    vi.useFakeTimers();
    const c = await open();
    up.responder = (f) => (f.method === "Browser.getVersion" ? { error: { code: -32000, message: "x" } } : undefined);
    await vi.advanceTimersByTimeAsync(HEARTBEAT_MS);
    expect(c.closed).toBe(true);
    expect(ends).toEqual(["browser-lost"]);
  });

  it("heartbeats stop at the end", async () => {
    vi.useFakeTimers();
    const c = await open();
    await c.close("closed");
    const n = up.sockets[0]!.frames.length;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(up.sockets[0]!.frames.length).toBe(n);
  });
});

describe("idle and age (fixes 1, 2)", () => {
  it("closes after 240 s without touch(); host sends and heartbeats do not delay it, touch() does", async () => {
    vi.useFakeTimers();
    const c = await open();
    await vi.advanceTimersByTimeAsync(IDLE_CLOSE_MS - 1_000);
    await c.send("Page.enable");
    await vi.advanceTimersByTimeAsync(1_000);
    expect(c.closed).toBe(true);
    expect(ends).toEqual(["closed"]);
    expect(IDLE_CLOSE_MS).toBe(240_000);

    const c2 = await open();
    await vi.advanceTimersByTimeAsync(IDLE_CLOSE_MS - 1_000);
    c2.touch();
    await vi.advanceTimersByTimeAsync(IDLE_CLOSE_MS - 1);
    expect(c2.closed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(c2.closed).toBe(true);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(own(1)).toEqual(["Browser.close"]);
    expect(up.sockets[1]!.closedWith?.code).toBe(1000);
  });

  it("closes 60 minutes after it opened, whatever the activity", async () => {
    vi.useFakeTimers();
    const c = await open();
    for (let t = 0; t < 59; t++) {
      await vi.advanceTimersByTimeAsync(60_000);
      c.touch();
    }
    expect(c.closed).toBe(false);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(c.closed).toBe(true);
    expect(ends).toEqual(["closed"]);
    expect(MAX_BROWSER_AGE_MS).toBe(3_600_000);
  });

  it("onEnd runs before Browser.close settles (fix 1b)", async () => {
    vi.useFakeTimers();
    const c = await open();
    up.responder = (f) => (f.method === "Browser.close" ? "hang" : undefined);
    const p = c.close("closed");
    expect(ends).toEqual(["closed"]);
    let done = false;
    void p.then(() => (done = true));
    await vi.advanceTimersByTimeAsync(1_999);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
  });
});

describe("loss and close", () => {
  it("a socket close rejects every pending command with BROWSER_LOST and ends once (browser-lost)", async () => {
    const c = await open();
    up.responder = () => "hang";
    const a = c.send("Page.enable").catch((e) => e);
    const b = c.send("Network.enable").catch((e) => e);
    up.sockets[0]!.drop();
    for (const err of [await a, await b]) {
      expect(err).toBeInstanceOf(BrowserError);
      expect((err as Error).message).toBe(BROWSER_TEXTS.BROWSER_LOST);
    }
    up.sockets[0]!.error();
    expect(ends).toEqual(["browser-lost"]);
    expect(c.closed).toBe(true);
    await expect(c.send("Page.enable")).rejects.toThrow(BROWSER_TEXTS.BROWSER_LOST);
  });

  it("a socket error is a loss too", async () => {
    const c = await open();
    up.sockets[0]!.error();
    expect(ends).toEqual(["browser-lost"]);
    expect(c.closed).toBe(true);
  });

  it("close(reason) sends Browser.close on the root session, closes the socket 1000, ends once, is idempotent", async () => {
    const c = await open();
    await c.close("revoked");
    await c.close("closed");
    const ws = up.sockets[0]!;
    expect(ws.frames.map((f) => [f.method, f.sessionId])).toEqual([["Browser.close", undefined]]);
    expect(ws.closedWith?.code).toBe(1000);
    expect(ends).toEqual(["revoked"]);
    await expect(c.send("Page.enable")).rejects.toThrow(BROWSER_TEXTS.BROWSER_LOST);
  });

  it("close() rejects commands in flight with BROWSER_LOST and does not wait more than 2 s for Browser.close", async () => {
    vi.useFakeTimers();
    const c = await open();
    up.responder = () => "hang";
    const pending = c.send("Page.enable").catch((e) => e);
    const closing = c.close("closed");
    expect(((await pending) as Error).message).toBe(BROWSER_TEXTS.BROWSER_LOST);
    let done = false;
    void closing.then(() => (done = true));
    await vi.advanceTimersByTimeAsync(1_999);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
  });

  it("a fresh connection after a close acquires a new session and never reuses the old id", async () => {
    const c1 = await open();
    await c1.close("closed");
    const c2 = await open();
    expect(up.acquires).toHaveLength(2);
    expect(up.calls[1]!.url).toBe(browserRunSessionUrl(ACCOUNT, sessionIdOf(2)));
    expect(c2).not.toBe(c1);
    await expect(c2.send("Page.enable")).resolves.toEqual({});
  });
});
