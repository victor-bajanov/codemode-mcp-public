// Card H: event routing, redaction, the ring buffer and events.poll (plan §2.6; M-adj H1).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  EVENT_BUFFER_MAX_BYTES,
  EVENT_BUFFER_MAX_EVENTS,
  EventBuffer,
  parsePollBody,
  routeEvent,
  type EventBufferDeps,
} from "../cdp/events";
import { REDACTED, isDroppedEvent, redactEvent } from "../cdp/redact";
import type { CdpEvent } from "../cdp/channel";
import { BROWSER_TEXTS, BrowserError } from "../texts";

const SECRET = "dummy-secret-value-0123456789";

let values: string[];
let headers: Set<string>;

function buffer(extra: Partial<EventBufferDeps> = {}): EventBuffer {
  return new EventBuffer({
    sensitiveHeaders: () => headers,
    scrubValues: () => values,
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    ...extra,
  });
}

const ev = (method: string, params: unknown = {}, sessionId?: string): CdpEvent => ({
  method,
  params,
  ...(sessionId !== undefined ? { sessionId } : {}),
});

beforeEach(() => {
  values = [];
  headers = new Set();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("routing (M-adj H1)", () => {
  it.each([undefined, "S1"])("Fetch.requestPaused with sessionId %j goes to the injector only", async (sid) => {
    const b = buffer();
    const paused: CdpEvent[] = [];
    routeEvent(ev("Fetch.requestPaused", { requestId: "r1", request: { url: "https://a.example/", headers: { Cookie: SECRET } } }, sid), {
      onPaused: (e) => paused.push(e),
      buffer: b,
    });
    expect(paused).toHaveLength(1);
    expect(paused[0]!.sessionId).toBe(sid);
    expect(b.size).toBe(0);
    expect((await b.poll({ max: 200, waitMs: 0 })).events).toEqual([]);
  });

  it.each(["Fetch.authRequired", "Fetch.whatever"])("%s never reaches the buffer", (method) => {
    const b = buffer();
    const paused: CdpEvent[] = [];
    routeEvent(ev(method, { requestId: "r" }), { onPaused: (e) => paused.push(e), buffer: b });
    expect(b.size).toBe(0);
    expect(paused).toEqual([]);
  });

  it("other events go to the buffer, not the injector", () => {
    const b = buffer();
    const paused: CdpEvent[] = [];
    routeEvent(ev("Page.loadEventFired", { timestamp: 1 }), { onPaused: (e) => paused.push(e), buffer: b });
    expect(paused).toEqual([]);
    expect(b.size).toBe(1);
  });

  it("an injector that throws does not leak the event into the buffer", () => {
    const b = buffer();
    routeEvent(ev("Fetch.requestPaused", { requestId: "r" }), {
      onPaused: () => {
        throw new Error("x");
      },
      buffer: b,
    });
    expect(b.size).toBe(0);
  });
});

describe("dropped events", () => {
  it.each([
    "Fetch.requestPaused",
    "Network.requestIntercepted",
    "Target.receivedMessageFromTarget",
    "Tracing.dataCollected",
    "Tracing.tracingComplete",
    "Cloudflare.liveViewReady",
    "NoSuchDomain.event",
    "Network.reportingApiReportAdded",
  ])("%s is never buffered", (method) => {
    const b = buffer();
    b.ingest(ev(method, { x: 1 }));
    expect(b.size).toBe(0);
  });

  it("isDroppedEvent runs before redactEvent, and a dropped event is never redacted", () => {
    const calls: string[] = [];
    const b = buffer({
      isDroppedEvent: (m) => {
        calls.push(`drop?${m}`);
        return isDroppedEvent(m);
      },
      redactEvent: (m, p, h) => {
        calls.push(`redact:${m}`);
        return redactEvent(m, p, h);
      },
    });
    b.ingest(ev("Fetch.requestPaused", {}));
    b.ingest(ev("Page.loadEventFired", {}));
    expect(calls).toEqual(["drop?Fetch.requestPaused", "drop?Page.loadEventFired", "redact:Page.loadEventFired"]);
  });
});

describe("redaction before buffering (F1)", () => {
  it("ExtraInfo arriving before requestWillBeSent is redacted at ingest, for any host", async () => {
    let redactCalls = 0;
    const b = buffer({
      redactEvent: (m, p, h) => {
        redactCalls++;
        return redactEvent(m, p, h);
      },
    });
    headers = new Set(["x-api-key"]);
    b.ingest(
      ev("Network.requestWillBeSentExtraInfo", {
        requestId: "1.1",
        associatedCookies: [],
        headers: { Cookie: `sid=${SECRET}`, "X-Api-Key": SECRET, Accept: "text/html" },
        connectTiming: { requestTime: 1 },
      }),
    );
    expect(redactCalls).toBe(1);
    const { events } = await b.poll({ max: 10, waitMs: 0 });
    const h = (events[0]!.params as { headers: Record<string, string> }).headers;
    expect(h.Cookie).toBe(REDACTED);
    expect(h["X-Api-Key"]).toBe(REDACTED);
    expect(h.Accept).toBe("text/html");
  });

  it("responseReceivedExtraInfo Set-Cookie and raw header text are redacted", async () => {
    const b = buffer();
    b.ingest(
      ev("Network.responseReceivedExtraInfo", {
        requestId: "1",
        blockedCookies: [],
        headers: { "set-cookie": `sid=${SECRET}`, "content-type": "text/html" },
        resourceIPAddressSpace: "Public",
        statusCode: 200,
        headersText: `HTTP/1.1 200 OK\r\nset-cookie: sid=${SECRET}\r\n`,
        cookiePartitionKeyOpaque: false,
      }),
    );
    const { events } = await b.poll({ max: 10, waitMs: 0 });
    expect(JSON.stringify(events)).not.toContain(SECRET);
  });

  it("scrubs at ingest with the values live then", async () => {
    values = [SECRET];
    const b = buffer();
    b.ingest(ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: `x${SECRET}x` }] }));
    values = [];
    const { events } = await b.poll({ max: 10, waitMs: 0 });
    expect(JSON.stringify(events)).not.toContain(SECRET);
  });

  it("scrubs again at poll time with values released after buffering", async () => {
    const b = buffer();
    b.ingest(ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: SECRET }] }));
    values = [SECRET];
    const { events } = await b.poll({ max: 10, waitMs: 0 });
    expect(JSON.stringify(events)).not.toContain(SECRET);
    expect(JSON.stringify(events)).toContain(REDACTED);
  });
});

describe("ring caps", () => {
  it("holds at most 500 events, drops the oldest, counts them and resets the count on poll", async () => {
    const b = buffer();
    for (let i = 0; i < EVENT_BUFFER_MAX_EVENTS + 7; i++) b.ingest(ev("Page.frameNavigated", { i }));
    expect(EVENT_BUFFER_MAX_EVENTS).toBe(500);
    expect(b.size).toBe(500);
    const first = await b.poll({ max: 200, waitMs: 0 });
    expect(first.dropped).toBe(7);
    expect((first.events[0]!.params as { i: number }).i).toBe(7);
    const second = await b.poll({ max: 1, waitMs: 0 });
    expect(second.dropped).toBe(0);
  });

  it("holds at most 2 MiB of serialised JSON, oldest dropped first", async () => {
    const b = buffer();
    const big = "a".repeat(400 * 1024);
    for (let i = 0; i < 6; i++) b.ingest(ev("Runtime.consoleAPICalled", { i, args: [{ type: "string", value: big }] }));
    expect(EVENT_BUFFER_MAX_BYTES).toBe(2 * 1024 * 1024);
    expect(b.bytes).toBeLessThanOrEqual(EVENT_BUFFER_MAX_BYTES);
    const r = await b.poll({ max: 200, waitMs: 0 });
    expect(r.dropped).toBe(6 - r.events.length);
    expect(r.events.length).toBe(5);
    expect((r.events[0]!.params as { i: number }).i).toBe(1);
  });

  it("a single event over the byte cap is dropped and counted", async () => {
    const b = buffer();
    b.ingest(ev("Runtime.consoleAPICalled", { args: [{ type: "string", value: "b".repeat(EVENT_BUFFER_MAX_BYTES) }] }));
    expect(b.size).toBe(0);
    expect((await b.poll({ max: 1, waitMs: 0 })).dropped).toBe(1);
  });

  it("clear() empties the buffer and the dropped count", async () => {
    const b = buffer();
    for (let i = 0; i < 501; i++) b.ingest(ev("Page.frameNavigated", { i }));
    b.clear();
    expect(b.size).toBe(0);
    expect(b.bytes).toBe(0);
    expect(await b.poll({ max: 10, waitMs: 0 })).toEqual({ events: [], dropped: 0 });
  });
});

describe("poll filters and bounds", () => {
  function filled(): EventBuffer {
    const b = buffer();
    b.ingest(ev("Page.loadEventFired", { n: 1 }, "S1"));
    b.ingest(ev("Network.requestWillBeSent", { n: 2 }, "S2"));
    b.ingest(ev("Network.responseReceived", { n: 3 }, "S1"));
    b.ingest(ev("Page.frameNavigated", { n: 4 }));
    return b;
  }
  const ns = (r: { events: Array<{ params: unknown }> }) => r.events.map((e) => (e.params as { n: number }).n);

  it("returns oldest first, as { method, sessionId?, params }", async () => {
    const r = await filled().poll({ max: 50, waitMs: 0 });
    expect(r.events[0]).toEqual({ method: "Page.loadEventFired", sessionId: "S1", params: { n: 1 } });
    expect(r.events[3]).toEqual({ method: "Page.frameNavigated", params: { n: 4 } });
    expect(ns(r)).toEqual([1, 2, 3, 4]);
  });

  it("filters by exact method and by Domain.*; unmatched events stay buffered", async () => {
    const b = filled();
    expect(ns(await b.poll({ max: 50, waitMs: 0, methods: ["Network.responseReceived"] }))).toEqual([3]);
    expect(ns(await b.poll({ max: 50, waitMs: 0, methods: ["Page.*"] }))).toEqual([1, 4]);
    expect(ns(await b.poll({ max: 50, waitMs: 0 }))).toEqual([2]);
  });

  it("filters by sessionId", async () => {
    expect(ns(await filled().poll({ max: 50, waitMs: 0, sessionId: "S1" }))).toEqual([1, 3]);
  });

  it("honours max", async () => {
    const b = filled();
    expect(ns(await b.poll({ max: 3, waitMs: 0 }))).toEqual([1, 2, 3]);
    expect(ns(await b.poll({ max: 3, waitMs: 0 }))).toEqual([4]);
  });

  it("waits up to waitMs for a first matching event", async () => {
    vi.useFakeTimers();
    const b = buffer();
    const p = b.poll({ max: 10, waitMs: 5_000, methods: ["Page.*"] });
    b.ingest(ev("Network.requestWillBeSent", { n: 0 }));
    await vi.advanceTimersByTimeAsync(1_000);
    b.ingest(ev("Page.loadEventFired", { n: 9 }));
    const r = await p;
    expect(ns(r)).toEqual([9]);
  });

  it("returns empty after waitMs with no match", async () => {
    vi.useFakeTimers();
    const b = buffer();
    const p = b.poll({ max: 10, waitMs: 2_000 });
    let done = false;
    void p.then(() => (done = true));
    await vi.advanceTimersByTimeAsync(1_999);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await p).toEqual({ events: [], dropped: 0 });
  });

  it("an aborted signal ends the wait", async () => {
    const b = buffer();
    const ac = new AbortController();
    const p = b.poll({ max: 10, waitMs: 10_000 }, ac.signal);
    ac.abort();
    await expect(p).rejects.toThrow(BROWSER_TEXTS.CDP_FAILED);
  });

  it("clear() wakes a waiter with nothing", async () => {
    const b = buffer();
    const p = b.poll({ max: 10, waitMs: 10_000 });
    b.clear();
    expect(await p).toEqual({ events: [], dropped: 0 });
  });
});

describe("parsePollBody", () => {
  it("defaults to max 50, waitMs 0", () => {
    expect(parsePollBody(undefined)).toEqual({ max: 50, waitMs: 0 });
    expect(parsePollBody({})).toEqual({ max: 50, waitMs: 0 });
  });

  it("accepts the documented shape", () => {
    expect(parsePollBody({ max: 200, waitMs: 10_000, methods: ["Page.*", "Network.requestWillBeSent"], sessionId: "S" })).toEqual({
      max: 200,
      waitMs: 10_000,
      methods: ["Page.*", "Network.requestWillBeSent"],
      sessionId: "S",
    });
  });

  it.each([
    { max: 0 },
    { max: 201 },
    { max: 1.5 },
    { max: "5" },
    { waitMs: -1 },
    { waitMs: 10_001 },
    { methods: "Page.*" },
    { methods: Array.from({ length: 21 }, () => "Page.*") },
    { methods: ["Page"] },
    { methods: ["*"] },
    { methods: ["Page.*.x"] },
    { methods: [1] },
    { sessionId: "" },
    { sessionId: "x".repeat(65) },
    { sessionId: 5 },
    { extra: 1 },
    [],
    "x",
    5,
  ])("refuses %j", (body) => {
    expect(parsePollBody(body)).toBeNull();
  });
});

describe("abort and dropped counting (fixes 6, 9)", () => {
  it("an aborted waiting poll throws CDP_FAILED and drains nothing", async () => {
    vi.useFakeTimers();
    const b = buffer();
    b.ingest(ev("Page.loadEventFired", { n: 1 }));
    const ac = new AbortController();
    const p = b.poll({ max: 10, waitMs: 5_000, methods: ["Network.*"] }, ac.signal).catch((e) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    ac.abort();
    const err = await p;
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as Error).message).toBe(BROWSER_TEXTS.CDP_FAILED);
    const r = await b.poll({ max: 10, waitMs: 0 });
    expect(r.events.map((e) => e.method)).toEqual(["Page.loadEventFired"]);
  });

  it("countDropped() adds to the dropped count", async () => {
    const b = buffer();
    b.countDropped();
    expect((await b.poll({ max: 1, waitMs: 0 })).dropped).toBe(1);
  });
});
